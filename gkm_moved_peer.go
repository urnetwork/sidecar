package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"google.golang.org/protobuf/proto"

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
	reply, err := api.MovedLadderPage(ctx, repoId, groupId, since)
	if err != nil {
		return nil, err
	}
	if reply == nil || len(reply.GetGenerations()) > self.settings.LadderBatchCount || int64(proto.Size(reply)) > self.settings.MovedLadderReplyMaxByteCount {
		return nil, fmt.Errorf("%w: malformed or oversized ladder page", ErrGkmReplyInvalid)
	}
	return reply, nil
}

// The verified moved form covering a generation in this device's group.
func (self *GkmGroupClient) movedFormFor(repoId Id, groupId Id, generation uint64) (*gkmVerifiedForm, error) {
	form, err := self.adoptedForm(repoId)
	if err != nil || form == nil || form.moved == nil || form.groupId != groupId || generation > form.generation {
		return nil, err
	}
	return form, nil
}

// The prior format committed a pointer to per-generation digests under the group and ladder digest.
func gkmLegacyMovedLadderPrefix(repoId Id, form *gkmVerifiedForm) string {
	return gkmRepoRecordName(repoId, "moved-ladder/"+gkmPathId(form.groupId)+"/"+hex.EncodeToString(form.moved.Digest[:])+"/")
}

// Digest pages have a fixed on-disk layout. A page holds one 4 KiB block of SHA-256 values.
const gkmMovedLadderDigestsPerPage = 4096 / sha256.Size

// Verifies a carried generation's membership before allowing its source-log signer and pin to go unjudged.
func (self *GkmGroupClient) parseMovedGeneration(ctx context.Context, repoId Id, form *gkmVerifiedForm, generation uint64, raw []byte, signed *bridge.Signed) (*GkmGeneration, error) {
	defer lockGkmRepoRecords(repoId)()
	if err := self.records.checkForgotten(repoId); err != nil {
		return nil, err
	}
	if generation == 0 || form == nil || form.moved == nil || len(form.signedBytes) == 0 || generation > form.generation {
		return nil, fmt.Errorf("%w: gen/%d is outside the moved ladder", ErrGkmAuthentication, generation)
	}
	formDigest := sha256.Sum256(form.signedBytes)
	prefix := gkmRepoRecordName(repoId, "moved-ladder-v2/"+hex.EncodeToString(formDigest[:])+"/")
	proof, err := self.checkMovedLadder(ctx, repoId, form, prefix)
	if err != nil {
		return nil, err
	}
	pageNumber := (generation - 1) / gkmMovedLadderDigestsPerPage
	pageCount := min(gkmMovedLadderDigestsPerPage, form.generation-pageNumber*gkmMovedLadderDigestsPerPage)
	page, err := self.records.read(proof+strconv.FormatUint(pageNumber, 10), int(pageCount)*sha256.Size)
	if err != nil {
		return nil, err
	}
	if len(page) != int(pageCount)*sha256.Size {
		return nil, fmt.Errorf("%w: a stored moved ladder page", ErrGkmAuthentication)
	}
	offset := int((generation-1)%gkmMovedLadderDigestsPerPage) * sha256.Size
	hash := sha256.Sum256(raw)
	if !bytes.Equal(page[offset:offset+sha256.Size], hash[:]) {
		return nil, fmt.Errorf("%w: gen/%d differs from the moved ladder", ErrGkmAuthentication, generation)
	}
	encoded, err := gkmSignedBytes(signed)
	if err != nil || !bytes.Equal(raw, encoded) || len(signed.GetSignerId()) != len(Id{}) {
		return nil, fmt.Errorf("%w: the signed generation does not match the verified bytes", ErrGkmAuthentication)
	}
	rotate, err := parseGkmGenRotateBody(signed)
	if err != nil {
		return nil, err
	}
	if rotate.GetGeneration() != generation || !bytes.Equal(rotate.GetRepoId(), repoId.Bytes()) {
		return nil, fmt.Errorf("%w: a moved generation of a different repo or position", ErrGkmAuthentication)
	}
	return &GkmGeneration{Signed: signed, SignerId: Id(signed.GetSignerId()), Rotate: rotate}, nil
}

// Keeps each signed entry's digest in fixed-width sealed pages, and publishes only after the whole fold verifies.
func (self *GkmGroupClient) checkMovedLadder(ctx context.Context, repoId Id, form *gkmVerifiedForm, prefix string) (string, error) {
	marker := prefix + "verified"
	const markerSize = 8 + len(Id{})
	held, err := self.records.read(marker, markerSize)
	if err == nil {
		if len(held) != markerSize || binary.BigEndian.Uint64(held) != form.generation || Id(held[8:]) == (Id{}) {
			return "", fmt.Errorf("%w: a stored moved ladder proof", ErrGkmAuthentication)
		}
		return prefix + gkmPathId(Id(held[8:])) + "/", nil
	}
	if !errors.Is(err, ErrGkmKeyMissing) {
		return "", err
	}
	// An interrupted or rejected fold must never supply a page of a later, successful
	// attempt. The sealed path includes an unpredictable id committed with the floor.
	if err := self.records.removePrefix(prefix); err != nil {
		return "", err
	}
	proofId := NewId()
	proof := prefix + gkmPathId(proofId) + "/"
	var version uint64
	page := make([]byte, 0, gkmMovedLadderDigestsPerPage*sha256.Size)
	save := func(digest []byte) error {
		version++
		page = append(page, digest...)
		if len(page) < cap(page) && version < form.generation {
			return nil
		}
		name := proof + strconv.FormatUint((version-1)/gkmMovedLadderDigestsPerPage, 10)
		err := self.records.write(name, page)
		page = page[:0]
		return err
	}
	legacy, err := self.readLegacyMovedLadder(ctx, repoId, form, save)
	if err != nil {
		return "", err
	}
	if !legacy {
		if err := self.foldMovedLadder(ctx, repoId, form, save); err != nil {
			return "", err
		}
	}
	return proof, self.records.write(marker, append(binary.BigEndian.AppendUint64(nil, version), proofId.Bytes()...))
}

// Imports a complete legacy proof of this ladder. The signed fold, the destination group and the repo were in
// its namespace. Checking both ends of its generation range prevents a different floor sharing the digest.
func (self *GkmGroupClient) readLegacyMovedLadder(ctx context.Context, repoId Id, form *gkmVerifiedForm, save func([]byte) error) (bool, error) {
	prefix := gkmLegacyMovedLadderPrefix(repoId, form)
	held, err := self.getRecord(prefix + "verified")
	if errors.Is(err, ErrGkmKeyMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	proofId, err := IdFromBytes(held)
	if err != nil || proofId == (Id{}) {
		return false, fmt.Errorf("%w: a stored moved ladder proof", ErrGkmAuthentication)
	}
	proof := prefix + gkmPathId(proofId) + "/"
	if form.generation < ^uint64(0) {
		_, err := self.getRecord(proof + strconv.FormatUint(form.generation+1, 10))
		if !errors.Is(err, ErrGkmKeyMissing) {
			if err != nil {
				return false, err
			}
			return false, fmt.Errorf("%w: a stored moved ladder has a different floor", ErrGkmAuthentication)
		}
	}
	for version := uint64(0); version < form.generation; version++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		digest, err := self.getRecord(proof + strconv.FormatUint(version+1, 10))
		if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
			return false, err
		}
		if len(digest) != sha256.Size {
			return false, fmt.Errorf("%w: a stored moved ladder has no digest for gen/%d", ErrGkmAuthentication, version+1)
		}
		if err := save(digest); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Streams the ordered signed statements and checks the final digest before publishing proof.
func (self *GkmGroupClient) foldMovedLadder(ctx context.Context, repoId Id, form *gkmVerifiedForm, save func([]byte) error) error {
	fold := NewGkmMovedLadderFold(repoId)
	var version uint64
	for version < form.generation {
		if err := ctx.Err(); err != nil {
			return err
		}
		reply, err := self.movedLadderPage(ctx, repoId, form.groupId, version)
		if err != nil {
			return err
		}
		if len(reply.GetGenerations()) == 0 {
			return fmt.Errorf("%w: the moved ladder ended at gen/%d", ErrGkmWait, version)
		}
		for _, signed := range reply.GetGenerations() {
			if version == form.generation {
				break
			}
			raw, err := gkmSignedBytes(signed)
			if err != nil {
				return err
			}
			if err := fold.Add(raw); err != nil {
				return err
			}
			version++
			hash := sha256.Sum256(raw)
			if err := save(hash[:]); err != nil {
				return err
			}
		}
	}
	if fold.Digest() != form.moved.Digest {
		return fmt.Errorf("%w: the carried ladder differs from its signed form", ErrGkmAuthentication)
	}
	return nil
}

// The ordinary latest form read preserves historical forms and the empty-list answer. A repo that evs never placed, as
// one whose creation broke off after its statement, has no group either, and answers 404.
type gkmLatestGroupFormReader interface {
	LatestGroupForm(ctx context.Context, repoId Id) (*bridge.Signed, error)
}

// Reads the one form naming a specified group. The server checks the caller's repo scope.
type gkmPinnedFormReader interface {
	Group(ctx context.Context, repoId Id, groupId Id) (*protocol.GkmGroupReply, error)
}

// readServiceForm for a caller to whom a repo that gkm has no placement of is one with no group: nil for both.
func (self *GkmGroupClient) serviceForm(ctx context.Context, repoId Id, groupId Id) (*bridge.Signed, error) {
	signed, err := self.readServiceForm(ctx, repoId, groupId)
	if IsGkmStatus(err, http.StatusNotFound) {
		return nil, nil
	}
	return signed, err
}

// The repo's newest form for a caller that tells a repo with no group, nil, from one that gkm has no placement of, its
// 404. gkm keeps that answer for some seconds after the creator's PUT placed the repo (§11.8's resolve row), so nobody
// may take it to say that nothing was ever sealed to the repo.
func (self *GkmGroupClient) newestServiceForm(ctx context.Context, repoId Id) (*bridge.Signed, error) {
	return self.readServiceForm(ctx, repoId, Id{})
}

// Reads a single current or pinned form. Only old in-memory adapters which lack that method
// may use Forms. A failed lookup, an empty success or a mismatched identity never falls back. The ordinary read of the
// newest form passes gkm's 404 on; any other read's is a form that isn't there, nil.
func (self *GkmGroupClient) readServiceForm(ctx context.Context, repoId Id, groupId Id) (*bridge.Signed, error) {
	var signed *bridge.Signed
	var err error
	latest, readsLatest := self.args.Api.(gkmLatestGroupFormReader)
	migration, readsMigration := self.args.Api.(gkmMigrationFormReader)
	pinned, readsPinned := self.args.Api.(gkmPinnedFormReader)
	switch {
	case groupId == (Id{}) && readsLatest:
		signed, err = latest.LatestGroupForm(ctx, repoId)
		if signed == nil {
			return nil, err
		}
	case groupId == (Id{}) && readsMigration:
		signed, err = migration.LatestMigrationForm(ctx, repoId)
	case groupId != (Id{}) && readsPinned:
		var result *protocol.GkmGroupReply
		result, err = pinned.Group(ctx, repoId, groupId)
		signed = result.GetForm()
	case self.records.files != nil:
		return nil, fmt.Errorf("%w: the store has no single GroupForm read", ErrGkmUnavailable)
	default:
		forms, readErr := self.args.Api.Forms(ctx, repoId)
		if readErr != nil || len(forms.GetForms()) == 0 {
			return nil, readErr
		}
		if groupId != (Id{}) {
			signed = gkmFormOfGroup(forms.GetForms(), groupId)
			if signed == nil {
				return nil, nil
			}
		} else {
			signed = forms.GetForms()[len(forms.GetForms())-1]
		}
	}
	if IsGkmStatus(err, http.StatusNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	body := &protocol.GroupForm{}
	if proto.Unmarshal(signed.GetBody(), body) != nil || !bytes.Equal(body.GetRepoId(), repoId.Bytes()) ||
		len(body.GetGroupId()) != len(groupId) || bytes.Equal(body.GetGroupId(), (Id{}).Bytes()) ||
		groupId != (Id{}) && !bytes.Equal(body.GetGroupId(), groupId.Bytes()) {
		return nil, fmt.Errorf("%w: the returned GroupForm does not name the requested repo and group", ErrGkmReplyInvalid)
	}
	return signed, nil
}

// The native service bounds the count and bytes before decoding. An adapter without
// the native store may keep its ordinary generation API outside a carried group.
func (self *GkmGroupClient) usesBoundedGenerationPage(repoId Id, groupId Id) (bool, error) {
	_, single := self.args.Api.(gkmPinnedFormReader)
	if self.records.files != nil || single {
		return true, nil
	}
	form, err := self.adoptedForm(repoId)
	if err != nil {
		return false, err
	}
	return form != nil && form.groupId == groupId && form.moved != nil, nil
}

// Reads one generation page using the store's selected paging contract.
func (self *GkmGroupClient) generationPage(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	bounded, err := self.usesBoundedGenerationPage(repoId, groupId)
	if err != nil {
		return nil, err
	}
	if bounded {
		return self.movedLadderPage(ctx, repoId, groupId, since)
	}
	return self.args.Api.Generations(ctx, repoId, groupId, since)
}
