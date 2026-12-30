//go:build !sidecar_http

// The bridge the group flows' external tests reach a client's keychain records through: what a device holds of a
// repo, seeded as a join would leave it and read back as a flow left it. Tests only.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Keeps generation with key as this client holds one it opened and judged, and moves the repo's pins to it.
func (self *GkmGroupClient) TestHoldGeneration(repoId Id, groupId Id, generation *GkmGeneration, key *EvsRepoKey) error {
	if err := self.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generation, key: key}); err != nil {
		return err
	}
	return self.advancePins(repoId, func(pins *gkmRepoPins) {
		pins.groupId = groupId
		if pins.generation <= generation.Rotate.GetGeneration() {
			pins.generation = generation.Rotate.GetGeneration()
			pins.commitment = generation.Rotate.GetCommitment()
		}
	})
}

// Keeps generation with key as a first wrap leaves one that failed its checks: poisoned, and no generation pinned.
func (self *GkmGroupClient) TestHoldPoisonedFirst(repoId Id, groupId Id, generation *GkmGeneration, key *EvsRepoKey) error {
	if err := self.putHeldGeneration(repoId, &gkmHeldGeneration{generation: generation, key: key, poisoned: true}); err != nil {
		return err
	}
	return self.advancePins(repoId, func(pins *gkmRepoPins) { pins.groupId = groupId })
}

// Verifies a form gkm serves and keeps it, as a device that meets its group does.
func (self *GkmGroupClient) TestVerifyServedForm(repoId Id, signed *bridge.Signed) error {
	state, err := self.currentState()
	if err != nil {
		return err
	}
	_, err = self.verifyServedForm(context.Background(), state, repoId, signed)
	return err
}

// The group of the re-form's form this client keeps for the repo, false for none.
func (self *GkmGroupClient) TestAdoptedForm(repoId Id) (Id, bool, error) {
	form, err := self.adoptedForm(repoId)
	if err != nil || form == nil {
		return Id{}, false, err
	}
	return form.groupId, true, nil
}

// Marks the held generation of a repo as poisoned, as a ladder that does not chain on it does.
func (self *GkmGroupClient) TestPoisonGeneration(repoId Id, generation uint64) error {
	held, err := self.heldGeneration(repoId, generation)
	if err != nil {
		return err
	}
	held.poisoned = true
	return self.putHeldGeneration(repoId, held)
}

// Has the held generation carry a GenLink that opens nothing, as a rotator that lies files one. Returns what puts it back.
func (self *GkmGroupClient) TestBreakGenLink(repoId Id, generation uint64) (restore func() error, err error) {
	name := gkmGenerationRecordName(repoId, generation)
	before, err := self.args.Secrets.Get(name)
	if err != nil {
		return nil, err
	}
	held, err := decodeGkmHeldGeneration(before)
	if err != nil {
		return nil, err
	}
	held.generation.Rotate.Genlink[0] ^= 1
	if held.generation.Signed.Body, err = proto.Marshal(held.generation.Rotate); err != nil {
		return nil, err
	}
	broken, err := held.encode()
	if err != nil {
		return nil, err
	}
	return func() error { return self.args.Secrets.Put(name, before) }, self.args.Secrets.Put(name, broken)
}

// What this client holds of generation g: its key, nil for one it never opened, and whether it holds it as poisoned;
// found false for none.
func (self *GkmGroupClient) TestHeldGeneration(repoId Id, generation uint64) (key *EvsRepoKey, poisoned bool, found bool, err error) {
	held, err := self.heldGeneration(repoId, generation)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil, false, false, nil
	}
	if err != nil {
		return nil, false, false, err
	}
	return held.key, held.poisoned, true, nil
}

// The repo's pins as this client keeps them: its group and its newest generation.
func (self *GkmGroupClient) TestPins(repoId Id) (groupId Id, generation uint64, err error) {
	pins, err := self.repoPins(repoId)
	if err != nil {
		return Id{}, 0, err
	}
	return pins.groupId, pins.generation, nil
}

// The log the repo's records are named of, nil for none.
func (self *GkmGroupClient) TestRecordsLog(repoId Id) ([]byte, error) {
	return self.recordsLog(repoId)
}

// Names the log the repo's records are of, as a flow at a state of it does.
func (self *GkmGroupClient) TestNameRecordsLog(repoId Id, log []byte) error {
	return self.putRecordsLog(repoId, log)
}

// Leaves the repo's pins and sync record in the keychain as a build from before 2026-12-27 kept them
// (gkm_records_earlier.go), with a fork of the generation at forkedAt, or none for 0.
func (self *GkmGroupClient) TestKeepRecordsAsEarlier(repoId Id, forkedAt uint64) error {
	pins, err := self.repoPins(repoId)
	if err != nil {
		return err
	}
	encoded := append([]byte{1}, pins.groupId.Bytes()...)
	encoded = append(encoded, make([]byte, 8+2+2)...)
	encoded = binary.BigEndian.AppendUint64(encoded, pins.generation)
	encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(pins.commitment)))
	if err := self.args.Secrets.Put(gkmRepoRecordName(repoId, "pins"), append(encoded, pins.commitment...)); err != nil {
		return err
	}
	sync := append([]byte{1, 0}, make([]byte, 8+8)...)
	if forkedAt != 0 {
		sync[1] = 1 << 2
	}
	return self.args.Secrets.Put(gkmRepoRecordName(repoId, "sync"), binary.BigEndian.AppendUint64(sync, forkedAt))
}

// Whether the keychain holds a rotation draft for the repo.
func (self *GkmGroupClient) TestHasRotateDraft(repoId Id) bool {
	_, err := self.args.Secrets.Get(gkmRepoRecordName(repoId, "draft"))
	return err == nil
}

// Whether the repo's pending record holds KF1's draft, and whether that draft holds its signed request yet: a bootstrap
// draft holds its group and RK_1 alone until CreateGroup signs it.
func (self *GkmGroupClient) TestCreateDraft(repoId Id) (kept bool, signed bool, err error) {
	record, err := self.manager(repoId).pendingRecord()
	if err != nil || record.create == nil {
		return false, false, err
	}
	return true, 0 < len(record.create.request), nil
}

// C_g computed from the key's own RK_g, SHA-256("UR evs 1.0 commit" || repo_id || u64be(g) || RK_g), for a test to
// hold a commitment some statement names to the secret itself.
func (self *EvsRepoKey) TestCommitmentOfKey() []byte {
	return gkmCommitment(self.repoId, self.generation, self.repoKey)
}

// Takes the repo's flow as a flow that waits on gkm holds it, until the answer is called.
func (self *GkmGroupClient) TestHoldFlow(repoId Id) func() {
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	return manager.flowLock.Unlock
}
