//go:build !ios_extension && !sidecar_http

// An active daemon generation can ask for a fresh lifecycle pass.
// A tool, catalog lookup, listing or page never carries this witness.
package sidecar

import "context"

// An extra liveness check, never a replacement for provider, keeper,
// current vault, image, effect or admission proof.
type enclaveHousekeepKey struct{}

// One pass has a current host and a single dispatch for each operation.
// A claim only prevents repetition. It confers no authority.
type enclaveHousekeepProof struct {
	live  func() bool
	claim func(EnclaveLifecycleTarget, bool) bool
	// Set once the whole directory was read, to how many enclaves it holds.
	count *int
}

// Direct lifecycle users keep their own effect guards. A background
// pass additionally suppresses a second uncertain submission.
func enclaveHousekeepClaim(ctx context.Context, target EnclaveLifecycleTarget, revoke bool) bool {
	proof, ok := ctx.Value(enclaveHousekeepKey{}).(*enclaveHousekeepProof)
	if !ok {
		return ctx.Err() == nil
	}
	return proof != nil && proof.claim != nil && enclaveHousekeepCurrent(ctx) && proof.claim(target, revoke)
}

// Ordinary foreground operations have no housekeeping witness. A
// background operation must keep its original host throughout.
func enclaveHousekeepCurrent(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	proof, ok := ctx.Value(enclaveHousekeepKey{}).(*enclaveHousekeepProof)
	return !ok || proof != nil && proof.live != nil && proof.live()
}

// Resolve the full current directory before a single effect. Keep the
// IDs alone, then re-read each signed file and the provider's status at
// use. No answer is ever inferred from an incomplete directory.
func (self *EnclaveLifecycle) Housekeep(ctx context.Context) error {
	proof, ok := ctx.Value(enclaveHousekeepKey{}).(*enclaveHousekeepProof)
	if !ok || proof == nil || proof.claim == nil || self == nil || self.Sidecar == nil || self.Store == nil || self.Keeper == nil ||
		self.Keeper.Store != self.Store || !enclaveHousekeepCurrent(ctx) {
		return ErrSidecarGateDenied
	}
	var ids []Id
	seen := map[Id]bool{}
	if err := self.Store.walk(ctx, func(file *EnclaveSettingsFile) error {
		if file.EnclaveId == (Id{}) || seen[file.EnclaveId] {
			return ErrEnclaveSettingsConflict
		}
		seen[file.EnclaveId] = true
		if _, _, err := enclaveAdmittedTarget(file, self.Store.settings); err == nil {
			ids = append(ids, file.EnclaveId)
		}
		return nil
	}); err != nil {
		return err
	}
	if proof.count != nil {
		*proof.count = len(seen)
	}
	// A pending effect for one setting does not block an independent
	// setting. All of them still depend on a current hosted generation.
	var first error
	for _, id := range ids {
		if !enclaveHousekeepCurrent(ctx) {
			return ErrSidecarGateDenied
		}
		if _, err := self.Keeper.Housekeep(ctx, id); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Saves that a room runs whose start was cut off (EnclaveKeeper.finishStart), for the running ones among cards that the
// settings don't show as running yet. A phone's app has no daemon's pass and calls it with its person's own list. The
// list itself only reads, so nothing that an agent asks for saves anything. The first error; each is tried all the same.
func (self *Sidecar) FinishEnclaveStarts(ctx context.Context, cards []*EnclaveSummary) error {
	var first error
	for _, card := range cards {
		if card == nil || !card.unsaved || card.State != "running" {
			continue
		}
		lifecycle, err := self.EnclaveLifecycle()
		if err == nil {
			_, err = lifecycle.Keeper.finishStart(ctx, card.EnclaveId)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}
