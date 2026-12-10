package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An API that bounds the working set before reading a carried ladder page.
type gkmMovedLadderReader interface {
	MovedLadderPage(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error)
}

// Reads moved history with an explicit reply limit.
func (self *GkmGroupClient) movedLadderPage(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	api, ok := self.args.Api.(gkmMovedLadderReader)
	if !ok {
		return nil, fmt.Errorf("%w: the store client has no bounded ladder read", ErrGkmUnavailable)
	}
	return api.MovedLadderPage(ctx, repoId, groupId, since)
}

// The verified moved form covering a generation in this device's group.
func (self *GkmGroupClient) movedFormFor(repoId Id, groupId Id, generation uint64) (*gkmVerifiedForm, error) {
	form, err := self.adoptedForm(repoId)
	if err != nil || form == nil || form.moved == nil || form.groupId != groupId || generation > form.generation {
		return nil, err
	}
	return form, nil
}

// One proof's sealed namespace, tied to the new group and the digest its verified form signs.
func gkmMovedLadderPrefix(repoId Id, form *gkmVerifiedForm) string {
	return gkmRepoRecordName(repoId, "moved-ladder/"+gkmPathId(form.groupId)+"/"+hex.EncodeToString(form.moved.Digest[:])+"/")
}

// Verifies a carried generation's membership before allowing its source-log signer and pin to go unjudged. A whole
// proof is committed to the keychain only after its last signed byte agrees with the form.
func (self *GkmGroupClient) parseMovedGeneration(ctx context.Context, repoId Id, form *gkmVerifiedForm, generation uint64, raw []byte, signed *bridge.Signed) (*GkmGeneration, error) {
	prefix := gkmMovedLadderPrefix(repoId, form)
	proof, err := self.checkMovedLadder(ctx, repoId, form, prefix)
	if err != nil {
		return nil, err
	}
	digest, err := self.getRecord(proof + strconv.FormatUint(generation, 10))
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(raw)
	if !bytes.Equal(digest, hash[:]) {
		return nil, fmt.Errorf("%w: gen/%d differs from the moved ladder", ErrGkmAuthentication, generation)
	}
	rotate, err := parseGkmGenRotateBody(signed)
	if err != nil {
		return nil, err
	}
	return &GkmGeneration{Signed: signed, SignerId: Id(signed.GetSignerId()), Rotate: rotate}, nil
}

// Keeps each signed entry's digest as it verifies the chain page by page, and commits the proof last.
func (self *GkmGroupClient) checkMovedLadder(ctx context.Context, repoId Id, form *gkmVerifiedForm, prefix string) (string, error) {
	held, err := self.getRecord(prefix + "verified")
	if err == nil {
		proofId, err := IdFromBytes(held)
		if err != nil {
			return "", fmt.Errorf("%w: a stored moved ladder proof", ErrGkmAuthentication)
		}
		return prefix + gkmPathId(proofId) + "/", nil
	}
	if !errors.Is(err, ErrGkmKeyMissing) {
		return "", err
	}
	proofId := NewId()
	proof := prefix + gkmPathId(proofId) + "/"
	var published bool
	var version uint64
	defer func() {
		if !published {
			for saved := version; saved > 0; saved-- {
				self.args.Secrets.Delete(proof + strconv.FormatUint(saved, 10))
			}
		}
	}()
	fold := NewGkmMovedLadderFold(repoId)
	for version < form.generation {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		reply, err := self.movedLadderPage(ctx, repoId, form.groupId, version)
		if err != nil {
			return "", err
		}
		if len(reply.GetGenerations()) == 0 {
			return "", fmt.Errorf("%w: the moved ladder ended at gen/%d", ErrGkmWait, version)
		}
		for _, signed := range reply.GetGenerations() {
			if version == form.generation {
				break
			}
			raw, err := gkmSignedBytes(signed)
			if err != nil {
				return "", err
			}
			if err := fold.Add(raw); err != nil {
				return "", err
			}
			version++
			hash := sha256.Sum256(raw)
			if err := self.args.Secrets.Put(proof+strconv.FormatUint(version, 10), hash[:]); err != nil {
				return "", err
			}
		}
	}
	if fold.Digest() != form.moved.Digest {
		return "", fmt.Errorf("%w: the carried ladder differs from its signed form", ErrGkmAuthentication)
	}
	published = true
	if err := self.args.Secrets.Put(prefix+"verified", proofId.Bytes()); err != nil {
		return "", err
	}
	return proof, nil
}
