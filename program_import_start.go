//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person's own Start of a stopped import (DESIGN-COMPUTE §43.7, §16.3). The shipped launch source proves the person's
// word, their press on a device that may approve for them (AuthorizeEnclaveStart), so it starts with no approval. With a
// source that proves none the Start asks kind 19 as any other start does, and waits for the answer: it never starts on less
// than one of the two. A run's message to a stopped import always asks kind 19 (harnessImportWakes).
package sidecar

import "context"

// Starts the import's enclave as the person's own act, by the approval its host asks for where that host proves none
// itself.
func (self *programImportOwner) startByPerson(ctx context.Context, facts *programImportFacts) (EnclaveLifecycleTarget, error) {
	launcher, err := self.member.EnclaveLauncher()
	if err != nil {
		return EnclaveLifecycleTarget{}, err
	}
	if host, ok := launcher.host.(*EnclaveProvisioner); ok {
		if _, proves := enclaveProvisionSourceAs[EnclaveStartAuthority](host.EnclaveProvisionSource); !proves {
			return launcher.startApproved(ctx, facts.lifecycle.Store, facts.target)
		}
	}
	return facts.lifecycle.Start(ctx, facts.target, SidecarActConfirmed)
}

// Whether the import is still the stopped one the Start was asked for: declined, timed out or refused before anything
// was written, so another Start may follow.
func (self *programImportOwner) startsStill(ctx context.Context, facts *programImportFacts) bool {
	card, err := facts.lifecycle.Keeper.Card(context.WithoutCancel(ctx), facts.target.EnclaveId)
	return err == nil && card != nil && card.Target == facts.target && card.CanStart
}

// Starts target's next incarnation on the same shape and provider once a person has approved it, kind 19.
func (self *EnclaveLauncher) startApproved(ctx context.Context, store *EnclaveSettingsStore, target EnclaveLifecycleTarget) (EnclaveLifecycleTarget, error) {
	none := EnclaveLifecycleTarget{}
	current := func() (*EnclaveSettingsFile, EnclaveLifecycleTarget, error) {
		read, err := store.Read(ctx, target.EnclaveId)
		if err != nil || read == nil || read.File == nil {
			return nil, none, ErrEnclaveSettingsUnavailable
		}
		at, _, err := enclaveKeeperTarget(read.File, store.settings)
		return read.File, at, err
	}
	file, at, err := current()
	if err != nil || at != target {
		return none, ErrEnclaveSettingsConflict
	}
	reserve := false
	spec := EnclaveLaunchSpec{StartId: target.EnclaveId, Name: file.Name, ReserveMonth: &reserve}
	review, err := self.Plan(ctx, spec)
	if err != nil {
		return none, err
	}
	if review.EnclaveId != target.EnclaveId || review.Incarnation != target.Incarnation+1 || review.NeedsDisclosure {
		return none, ErrEnclaveLaunchChanged
	}
	if err := self.Launch(ctx, spec, *review, SidecarActConfirmed); err != nil {
		return none, err
	}
	_, next, err := current()
	if err != nil || next.EnclaveId != target.EnclaveId || next.Incarnation != target.Incarnation+1 {
		return none, ErrEnclaveSettingsConflict
	}
	return next, nil
}
