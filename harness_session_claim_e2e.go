//go:build linux && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && sidecar_e2e && sidecar_pending && sidecar_localstack && sidecar_testhooks

// DEC-6 advances only the local lease timer. All access checks, writers,
// signatures, record encryption and competing version checks remain real.
package sidecar

import (
	"context"
	"time"
)

// A single synthetic run in the local test world's enrolled member vault.
type SessionClaimFixture struct {
	owner  *Sidecar
	vault  Id
	run    Id
	claims *harnessSessionClaims
	held   *harnessSessionLease
}

// The production lease duration with a renewal deliberately near expiry.
func NewSessionClaimFixture(owner *Sidecar, clock Clock, vault, run Id) (*SessionClaimFixture, error) {
	if owner == nil || clock == nil || vault == (Id{}) || run == (Id{}) {
		return nil, ErrSessionClaimUnavailable
	}
	settings := DefaultHarnessSettings()
	settings.SessionClaimRenewAfter = settings.SessionClaimDuration - time.Second
	claims := &harnessSessionClaims{open: func() (*sessionClaimVault, error) {
		current, err := owner.sessionClaimVault()
		if err != nil || current.repo.RepoId() != vault {
			return nil, ErrSessionClaimUnavailable
		}
		return current, nil
	}, clock: clock, settings: settings}
	if _, err := claims.openCurrent(); err != nil {
		return nil, err
	}
	return &SessionClaimFixture{owner: owner, vault: vault, run: run, claims: claims}, nil
}

// Acquire exactly this run through the same device view as a new agent.
func (self *SessionClaimFixture) Acquire(ctx context.Context) error {
	if self.held != nil {
		return ErrSessionClaimUnavailable
	}
	lease, err := self.claims.acquire(ctx, self.run)
	if err == nil {
		self.held = lease
	}
	return err
}

// This is the same holder projection a session list consumes.
func (self *SessionClaimFixture) Read(ctx context.Context) *SessionRunSize {
	row := &SessionRunSize{RunId: self.run}
	self.claims.project(ctx, &SessionSizes{LogId: self.vault, Runs: []*SessionRunSize{row}})
	return row
}

// Stop the renewing goroutine without recording an orderly release.
func (self *SessionClaimFixture) Interrupt(ctx context.Context) error {
	if self.held == nil || !self.held.verify(ctx) {
		return ErrSessionClaimUnavailable
	}
	self.held.cancel()
	select {
	case <-self.held.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Exercise the real writer's version guard even after an interruption.
func (self *SessionClaimFixture) Release() {
	if self.held != nil {
		self.held.release()
		self.held = nil
	}
}

// A verified successor still needs a local daemon registry to resume.
// Refuse to use a nonempty directory even in this isolated test.
func (self *SessionClaimFixture) VerifyNoResume(ctx context.Context) error {
	if self.held == nil || !self.held.verify(ctx) {
		return ErrSessionClaimUnavailable
	}
	registry := &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		return self.owner.LocalStore().Directory(harnessComponentName, harnessComponentName)
	}}
	rows, err := registry.List()
	if err != nil || len(rows) != 0 {
		return ErrSessionClaimUnavailable
	}
	harness := &Harness{sessionClaims: self.claims, openRuns: registry, runReader: &harnessSidecarRunReader{sidecar: self.owner}}
	agents, err := harness.Reopen(ctx)
	if err != nil || len(agents) != 0 || !self.held.verify(ctx) {
		return ErrSessionClaimUnavailable
	}
	return nil
}
