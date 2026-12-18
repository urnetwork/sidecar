//go:build !ios_extension

// A signed create for the person's own cloud authorizes one durable local
// instruction (QD-2027). The provider's idempotent steps may wait for a
// console sign-in. The gate can reconcile the instruction on a restart
// without dialing a cloud, the broker or the vault.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// Each device keeps the canonical digest and the digest of the immutable
// stack parameters together, under the reserved approval use's effect key.
type cloudCreateInstruction struct {
	device    *Sidecar
	canonical []byte
	stack     [sha256.Size]byte
}

// A separate namespace from UR creation and the stack's credential.
func cloudInstructionName(key []byte) string {
	return "cloud-create-" + hex.EncodeToString(key)
}

// Only a signed spend of these exact bytes may issue the instruction.
// A standing grant has neither a spend nor an effect key.
func (self *cloudCreateInstruction) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || len(key) != sha256.Size || spend.ApprovalId == (Id{}) ||
		len(spend.Decisions) == 0 || !bytes.Equal(self.canonical, spend.Action) {
		return nil, ErrSidecarEffectNotDone
	}
	stored, err := ParseStoredCanonicalAction(self.canonical)
	if err != nil || stored.Action.GetEnclave().GetRegion() == "" {
		return nil, ErrSidecarEffectNotDone
	}
	expected := ApprovalEffectKey(spend.ApprovalId, stored.ActionId(spend.ApprovalId))
	secrets := self.device.currentCoreSecrets()
	if !bytes.Equal(key, expected[:]) || secrets == nil {
		return nil, ErrSidecarEffectNotDone
	}
	hash := sha256.Sum256(self.canonical)
	value := append(hash[:], self.stack[:]...)
	name := cloudInstructionName(key)
	existing, err := secrets.Get(name)
	switch {
	case err == nil:
		if !bytes.Equal(value, existing) {
			return nil, ErrSidecarGateDenied
		}
	case errors.Is(err, ErrSidecarStoreAbsent):
		if err := secrets.Put(name, value); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	return bytes.Clone(self.stack[:]), nil
}

// A missing receipt proves nothing if the issuing device is locked or
// was interrupted during its write. Only the matching receipt proves done.
func (self *Sidecar) cloudCreateLookup(ctx context.Context, canonical, key []byte) (*SidecarOutcome, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil || len(key) != sha256.Size {
		return nil, ErrSidecarGateDenied
	}
	value, err := secrets.Get(cloudInstructionName(key))
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(canonical)
	if len(value) != sha256.Size*2 || !bytes.Equal(value[:sha256.Size], hash[:]) {
		return nil, ErrSidecarGateDenied
	}
	return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: bytes.Clone(value[sha256.Size:])}, nil
}
