//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// An external session can be idle before there is any native run. QD-2166
// names the same sealed claim across devices without exposing a session
// label to storage. Acquiring it grants no native Join or resume authority.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"unicode/utf8"
)

// Exact authenticated bytes only. Neither a rotating process or device nor a
// particular turn of the session may distinguish competing claimants.
func attachedSessionClaimId(network, vault Id, harness, session string) (Id, error) {
	if network == (Id{}) || vault == (Id{}) || attachedDisplayName(harness) == "" || !utf8.ValidString(session) ||
		strings.TrimSpace(session) == "" || strings.Contains(session, "/") || uint64(len(session)) > 1<<32-1 {
		return Id{}, ErrSessionClaimUnavailable
	}
	key := []byte("UR-ATTACHED-SESSION-CLAIM-1")
	key = append(key, network[:]...)
	key = append(key, vault[:]...)
	for _, value := range []string{harness, session} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(value)))
		key = append(key, value...)
	}
	sum := sha256.Sum256(key)
	id := Id(sum[:16])
	if id == (Id{}) {
		return Id{}, ErrSessionClaimUnavailable
	}
	return id, nil
}

// The binding is immutable for the life of one registration. A hook with
// the same display name cannot inherit the prior registration's lease.
type attachedSessionClaim struct {
	lease        *harnessSessionLease
	relay        *AttachedHarnessRelay
	registration Id
	network      Id
	member       Id
	vault        Id
	device       Id
	process      ProcessIdentity
	session      string
	harness      string
	client       string
	version      string
	agent        string
	// How often the keychain had closed as the claim was taken, or was last found standing (closedSince). Under the
	// host's lock.
	lockCount uint64
}

// Also used by the renewal goroutine, which cannot take the host lock:
// shutdown holds that lock while joining the renewing writer.
func (self *attachedSessionClaim) matches(vault *attachedVault, relay *AttachedHarnessRelay) bool {
	return vault != nil && vault.place != nil && vault.vaultId == self.vault &&
		vault.place.sidecarId == self.device && vault.place.memberId == self.member &&
		relay == self.relay && relay.NetworkId == self.network && relay.Process == self.process &&
		relay.Binary == self.harness && relay.Client == self.client && relay.Version == self.version &&
		relay.Agent == self.agent && relay.Current != nil && relay.Current()
}

// Acquire before advertising or registering a new task destination. A
// detached fixture without any member vault has no shared EVS namespace.
func (self *AttachedHarnessHost) claimSession(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay, session string, registration Id) (*attachedSessionClaim, error) {
	return self.takeClaim(ctx, vault, relay, session, registration, sessionClaimStart{})
}

// claimSession's work, asked for as how says.
func (self *AttachedHarnessHost) takeClaim(ctx context.Context, vault *attachedVault, relay *AttachedHarnessRelay, session string, registration Id, how sessionClaimStart) (*attachedSessionClaim, error) {
	if vault == nil || vault.agents == nil || ctx.Err() != nil || self.eligible == nil {
		return nil, ErrSessionClaimUnavailable
	}
	if self.claims == nil && vault.vaultId == (Id{}) {
		return nil, nil
	}
	if self.claims == nil || vault.place == nil || vault.place.memberId == (Id{}) || registration == (Id{}) ||
		relay == nil || !relay.Process.Known() || relay.Process.StartMillis <= 0 ||
		!AttachedHarnessClient(relay.Binary, relay.Client) || checkAgentMessageSubject(session, vault.agents.settings.CardFieldMaxByteCount) != nil {
		return nil, ErrSessionClaimUnavailable
	}
	id, err := attachedSessionClaimId(relay.NetworkId, vault.vaultId, relay.Binary, session)
	if err != nil {
		return nil, err
	}
	claim := &attachedSessionClaim{
		relay: relay, registration: registration, network: relay.NetworkId, vault: vault.vaultId,
		member: vault.place.memberId, device: vault.place.sidecarId, process: relay.Process,
		session: session, harness: relay.Binary, client: relay.Client, version: relay.Version, agent: relay.Agent,
		lockCount: self.lockCount(),
	}
	if !claim.matches(vault, relay) {
		return nil, ErrSessionClaimUnavailable
	}
	source, err := self.claims.openCurrent()
	if err != nil || source.device != claim.device || source.repo.RepoId() != claim.vault ||
		source.repo.Client().NetworkId() != claim.network || source.attached != nil {
		return nil, ErrSessionClaimUnavailable
	}
	// Do not change the native reader, even when both hosts share a client.
	bound := *source
	currentGate := func(ctx context.Context) error {
		current, err := self.vault()
		if err != nil || !claim.matches(current, relay) || self.eligible == nil {
			return errAttachedStale
		}
		return self.eligible(ctx, current, relay)
	}
	// A policy refusal follows the authenticated grant and process checks.
	// The lease only names the device that speaks for this open session, so
	// it outlives a policy that refuses the session new tasks: that device
	// must answer what waits, and take tasks again once the policy allows it.
	// Each task still needs the full gate (holdsSession). Nor does it end where
	// the person's settings give no answer for a moment.
	bound.attached = func(ctx context.Context) bool {
		err := currentGate(ctx)
		return err == nil || attachedPolicyRefusal(claim.harness, err) || attachedPolicyUnread(err)
	}
	lease, err := self.claims.acquireLease(ctx, id, &bound, how)
	if err != nil {
		return nil, err
	}
	claim.lease = lease
	return claim, nil
}

// Use the observed registration and a fresh signed version even if a
// sleep kept the local renewal timer from advancing.
func (self *AttachedHarnessHost) holdsRegistration(ctx context.Context, vault *attachedVault, row *attachedHostSession) bool {
	held, _ := self.checkRegistration(ctx, vault, row)
	return held
}

// Whether the row's registration is over.
func (self *AttachedHarnessHost) lostRegistration(ctx context.Context, vault *attachedVault, row *attachedHostSession) bool {
	_, over := self.checkRegistration(ctx, vault, row)
	return over
}

// Whether the row's registration stands, and whether it is over. Neither is
// known where the check ended with its caller, at a hook's deadline or a
// closing pipe, or the store did not answer for the claim: that proves nothing
// about the session, whose lease goes on until its renewals or its term end it.
// Nor is it known while the keychain is closed, or of a lease that ended with
// it, until publish has asked for the claim again (claimAgain).
func (self *AttachedHarnessHost) checkRegistration(ctx context.Context, vault *attachedVault, row *attachedHostSession) (held bool, over bool) {
	if ctx.Err() != nil {
		return false, false
	}
	if row == nil || row.session == nil || vault == nil {
		return false, true
	}
	claim := row.claim
	if claim == nil {
		if self.keychainClosed() {
			return false, false
		}
		held = self.claims == nil && vault.vaultId == (Id{})
		return held, !held
	}
	if row.registration != claim.registration || row.session.Session != claim.session ||
		row.session.Harness != claim.harness || row.session.Version != claim.version || !claim.matches(vault, row.relay) {
		return false, true
	}
	if self.keychainClosed() {
		return false, false
	}
	count := self.lockCount()
	if held = claim.lease.verify(ctx); held {
		claim.lockCount = count
	}
	return held, !held && ctx.Err() == nil && !claim.lease.live() && !self.closedSince(row)
}

// Whether this device was the last to hold the session. Unlike a lease's own
// check it asks nothing of the harness, which is gone once its session is over,
// and a claim this device has given up since is still its own.
func (self *AttachedHarnessHost) heldLast(ctx context.Context, claim *attachedSessionClaim) (bool, error) {
	source, err := self.claims.openCurrent()
	if err != nil {
		return false, err
	}
	if source.device != claim.device || source.repo.RepoId() != claim.vault || source.repo.Client().NetworkId() != claim.network {
		return false, nil
	}
	// Only names the attached sessions' files. Nothing is claimed here.
	bound := *source
	bound.attached = func(context.Context) bool { return false }
	operation, cancel := context.WithCancel(ctx)
	defer cancel()
	stopWait := self.claims.clock.AfterFunc(self.claims.settings.SessionClaimTimeout, cancel)
	defer stopWait()
	last, _, err := bound.read(operation, claim.lease.claim.RunId, self.claims.settings)
	return err == nil && last != nil && last.Holder == claim.device, err
}

// Reading any task, reusing a checkout or issuing a delivery requires the
// full current gate, even when the registration still permits a refusal.
func (self *AttachedHarnessHost) holdsSession(ctx context.Context, vault *attachedVault, row *attachedHostSession) bool {
	return self.holdsRegistration(ctx, vault, row) && self.eligible != nil && self.eligible(ctx, vault, row.relay) == nil
}

// End only the exact current registration. A delayed cancellation from a
// former lease cannot withdraw its successor or a new process's offers.
func (self *AttachedHarnessHost) watchClaim(claim *attachedSessionClaim) {
	if claim == nil {
		return
	}
	context.AfterFunc(claim.lease.ctx, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if row := self.sessions[claim.session]; row != nil && row.claim == claim {
			if !self.closedSince(row) {
				self.forget(claim.session)
			}
			self.publish(context.Background())
		}
	})
}
