package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The source and placement a destination GroupForm attests to, with the signed ladder's digest
// and the first generation's cause. Its bytes are part of the GroupForm's identity signature.
type GkmMovedLadder struct {
	MigrationId   Id
	SourceGenesis [sha256.Size]byte
	Digest        [sha256.Size]byte
	Cause         GkmCause
}

// Checks a moved GroupForm at the exact destination authorization state at which its signer signed.
func GkmVerifyMovedGroupForm(state GkmAuthView, repoId Id, raw []byte) (*protocol.GroupForm, *GkmMovedLadder, error) {
	signed, form := &bridge.Signed{}, &protocol.GroupForm{}
	if err := proto.Unmarshal(raw, signed); err != nil || proto.Unmarshal(signed.GetBody(), form) != nil {
		return nil, nil, fmt.Errorf("%w: a moved GroupForm", ErrGkmMalformed)
	}
	move, err := ParseGkmMovedLadder(form)
	if err != nil {
		return nil, nil, err
	}
	if move == nil {
		return nil, nil, fmt.Errorf("%w: a moved GroupForm without a move or destination state", ErrGkmMalformed)
	}
	if _, err := gkmParseGroupForm(state, repoId, signed); err != nil {
		return nil, nil, err
	}
	return form, move, nil
}

// The exact retained authorization state that can verify a moved form.
func gkmMovedFormAuth(state GkmAuthView, pin *bridge.AuthPin) (GkmAuthView, error) {
	if state == nil {
		return nil, ErrGkmUnavailable
	}
	at, err := state.At(pin)
	if err != nil {
		return nil, err
	}
	if at == nil || at.Pin().GetVersion() != pin.GetVersion() || !bytes.Equal(at.Pin().GetChain(), pin.GetChain()) {
		return nil, ErrGkmAuthOffChain
	}
	return at, nil
}

// A GroupForm's moved ladder metadata, checked for shape. A form with no carry has no moved ladder.
func ParseGkmMovedLadder(form *protocol.GroupForm) (*GkmMovedLadder, error) {
	raw := form.GetMoved()
	if len(raw) == 0 {
		return nil, nil
	}
	const idEnd = len(Id{})
	const genesisEnd = idEnd + sha256.Size
	const digestEnd = genesisEnd + sha256.Size
	if len(raw) != digestEnd+1 || form.GetGeneration() == 0 || form.GetAuth().GetVersion() == 0 ||
		len(form.GetAuth().GetChain()) != sha256.Size {
		return nil, fmt.Errorf("%w: a moved GroupForm", ErrGkmMalformed)
	}
	migrationId := Id(raw[:idEnd])
	previousId, err := IdFromBytes(form.GetPreviousGroupId())
	cause := GkmCause(raw[digestEnd])
	if migrationId == (Id{}) || err != nil || previousId == (Id{}) || cause != GkmCauseRemove && cause != GkmCauseRequest {
		return nil, fmt.Errorf("%w: a moved GroupForm's move, previous group or rotation cause", ErrGkmMalformed)
	}
	return &GkmMovedLadder{
		MigrationId: migrationId, SourceGenesis: [sha256.Size]byte(raw[idEnd:genesisEnd]),
		Digest: [sha256.Size]byte(raw[genesisEnd:digestEnd]), Cause: cause,
	}, nil
}

// The GroupForm field in the signed wire order.
func (self *GkmMovedLadder) Bytes() []byte {
	raw := append(self.MigrationId.Bytes(), self.SourceGenesis[:]...)
	raw = append(raw, self.Digest[:]...)
	return append(raw, byte(self.Cause))
}

// Checks an ordered ladder one original signed generation at a time. A caller authenticates the
// source statements before signing its digest, or verifies a destination GroupForm attesting to that digest.
type GkmMovedLadderFold struct {
	repoId     Id
	generation uint64
	commitment []byte
	digest     hash.Hash
}

// A fold starting at generation zero. Each signed statement is length-delimited in the digest.
func NewGkmMovedLadderFold(repoId Id) *GkmMovedLadderFold {
	digest := sha256.New()
	digest.Write([]byte("urnetwork/gkm-moved-ladder/v1\x00"))
	return &GkmMovedLadderFold{repoId: repoId, digest: digest}
}

// Checks the next generation's repo, version, format and parent link before absorbing its exact signed bytes.
func (self *GkmMovedLadderFold) Add(raw []byte) error {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(raw, signed); err != nil || signed.GetType() != uint32(bridge.SignedType_SIGNED_GEN_ROTATE) ||
		len(signed.GetSignerId()) != len(Id{}) || len(signed.GetSignature()) == 0 {
		return fmt.Errorf("%w: a moved GenRotate envelope", ErrGkmMalformed)
	}
	rotate, err := parseGkmGenRotateBody(signed)
	if err != nil {
		return err
	}
	if !bytes.Equal(rotate.GetRepoId(), self.repoId.Bytes()) || rotate.GetGeneration() != self.generation+1 ||
		!bytes.Equal(rotate.GetParentCommitment(), self.commitment) {
		return fmt.Errorf("%w: a moved ladder's repo, generation or commitment", ErrGkmAuthentication)
	}
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(raw)))
	self.digest.Write(length[:])
	self.digest.Write(raw)
	self.generation = rotate.GetGeneration()
	self.commitment = rotate.GetCommitment()
	return nil
}

// The hash of the ordered signed bytes through the last added generation.
func (self *GkmMovedLadderFold) Digest() [sha256.Size]byte {
	return [sha256.Size]byte(self.digest.Sum(nil))
}

// Checks the complete ladder against the position and digest the verified GroupForm names.
func (self *GkmMovedLadderFold) CheckForm(form *protocol.GroupForm) error {
	move, err := ParseGkmMovedLadder(form)
	if err != nil {
		return err
	}
	if move == nil || form.GetGeneration() != self.generation || move.Digest != self.Digest() ||
		!bytes.Equal(form.GetRepoId(), self.repoId.Bytes()) {
		return fmt.Errorf("%w: a moved ladder differs from its GroupForm", ErrGkmAuthentication)
	}
	return nil
}

// Authenticates the signed generation in the carried ladder, using the verified destination form's digest. The reader
// returns one bounded original GenRotate at a time. Only the requested statement is kept after the fold.
func GkmVerifyMovedGeneration(repoId Id, form *GkmGroupFormFacts, generation uint64, read func(generation uint64) ([]byte, error)) (*protocol.GenRotate, error) {
	if form == nil || form.Moved == nil || generation == 0 || form.Generation < generation {
		return nil, ErrGkmMalformed
	}
	fold := NewGkmMovedLadderFold(repoId)
	var selected *protocol.GenRotate
	for version := uint64(1); version != 0 && version <= form.Generation; version++ {
		raw, err := read(version)
		if err != nil {
			return nil, err
		}
		if err := fold.Add(raw); err != nil {
			return nil, err
		}
		if generation == version {
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(raw, signed); err != nil {
				return nil, err
			}
			selected, err = parseGkmGenRotateBody(signed)
			if err != nil {
				return nil, err
			}
		}
	}
	if fold.Digest() != form.Moved.Digest {
		return nil, fmt.Errorf("%w: the generation is in a different moved ladder", ErrGkmAuthentication)
	}
	return selected, nil
}
