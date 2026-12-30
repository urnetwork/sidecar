//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// A local inspection never starts a task or grants the authority to run
// a command. Only the checkout observer can attest literal arguments.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
)

// The checked source of a request. The observer must resolve the same
// repository independently from the physical checkout.
type attachedFinishTarget struct {
	Thread, Version, Device      Id
	Harness, Session, Repository string
}

// Immutable facts from the host. Fresh requires a separate session
// reserved by the trusted observer, never a second turn on a busy one.
type attachedFinishBinding struct {
	Process                            ProcessIdentity
	Device, Network, Member            Id
	Session, Harness, Directory, Offer string
	Fresh                              bool
}

// A stable read-only next-run receipt issued after checking the checkout.
type attachedFinishProof struct {
	Run                       Id
	Session, Directory, Where string
	Source                    attachedFinishBinding
	Target                    attachedFinishTarget
}

// These callbacks must never enter the host. No command or permission
// decision is taken from the model or from an RPC parameter.
type attachedFinishObserver interface {
	inspect(context.Context, attachedFinishTarget, attachedFinishBinding) (*attachedFinishProof, error)
	current(context.Context, attachedFinishProof) error
	begin(context.Context, attachedFinishProof) error
	close(attachedFinishProof)
}

// An inspection has no queue claim. Joining a changed checkout, session
// or enrollment requires an independent review and new receipt.
type attachedFinishReservation struct {
	claim                     *attachedSessionClaim
	Run, Device               Id
	Session, Directory, Where string
	host                      *AttachedHarnessHost
	relay                     *AttachedHarnessRelay
	proof                     attachedFinishProof
	begun, closed             bool
	stop                      func() bool
	// closes as the reservation does
	ended chan struct{}
}

// Select a single verified checkout observer for this daemon's lifetime.
func (self *AttachedHarnessHost) bindFinish(observer attachedFinishObserver) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.finishObserver != nil || observer == nil {
		return errAttachedSession
	}
	self.finishObserver = observer
	self.inspections = map[*attachedFinishReservation]struct{}{}
	self.finishing = map[Id]*attachedFinishReservation{}
	return nil
}

// Match the current, signed row with the exact local registration. The
// review digest includes the publication time and the registered agent.
func (self *AttachedHarnessHost) finishBinding(ctx context.Context, target attachedFinishTarget) (*AttachedHarnessRelay, attachedFinishBinding, error) {
	empty := attachedFinishBinding{}
	if ctx.Err() != nil || self.finishObserver == nil || target.Thread == (Id{}) || target.Version == (Id{}) || target.Repository == "" {
		return nil, empty, errAttachedSession
	}
	// A scanned folder lacks an originating session. Accept it only when
	// exactly one registration names the same checkout, without aliases.
	session, harness := target.Session, target.Harness
	if session == "" && harness == "" {
		for key, candidate := range self.sessions {
			if candidate.hook.Directory == target.Repository {
				if session != "" {
					return nil, empty, errAttachedSession
				}
				session, harness = key, candidate.hook.Binary
			}
		}
	}
	if session == "" || harness == "" {
		return nil, empty, errAttachedSession
	}
	row := self.sessions[session]
	if row == nil || row.registration == (Id{}) || row.hook.Directory != target.Repository || row.session == nil || row.session.Session != session || row.session.Harness != harness || row.hook.RecordStart == nil || row.hook.ReadOnly ||
		row.relay == nil || !row.relay.Process.Known() || row.relay.Process.StartMillis <= 0 || row.hook.Process != row.relay.Process ||
		row.relay.Binary != harness || !AttachedHarnessClient(row.relay.Binary, row.relay.Client) || row.relay.Version != row.session.Version ||
		row.hook.NetworkId == (Id{}) || row.hook.NetworkId != row.relay.NetworkId || row.hook.Session != session || row.hook.Binary != harness ||
		!filepath.IsAbs(row.hook.Directory) || filepath.Clean(row.hook.Directory) != row.hook.Directory {
		return nil, empty, errAttachedSession
	}
	vault, err := self.vault()
	if err != nil || target.Device != vault.place.sidecarId || !vault.place.attachedWriter(target.Device, false) ||
		!self.holdsSession(ctx, vault, row) || !vault.paths.enabled(row.relay.Binary, row.relay.Version, row.session.Path) ||
		self.consent == nil || self.consent(ctx, harness) != nil {
		return nil, empty, errAttachedSession
	}
	offers, err := vault.offers(ctx)
	if err != nil {
		return nil, empty, err
	}
	local, err := json.Marshal(row.session)
	if err != nil {
		return nil, empty, err
	}
	for _, offer := range offers {
		if offer.stale || offer.hostId != target.Device || offer.session.Session != session {
			continue
		}
		remote, err := json.Marshal(offer.session)
		if err != nil || !bytes.Equal(local, remote) {
			return nil, empty, errAttachedStale
		}
		data, err := json.Marshal([]any{offer.updated, offer.agentId, offer.device, row.registration, row.session})
		if err != nil {
			return nil, empty, err
		}
		sum := sha256.Sum256(data)
		return row.relay, attachedFinishBinding{Process: row.relay.Process, Device: target.Device, Network: row.relay.NetworkId, Member: vault.place.memberId,
			Session: session, Harness: harness, Directory: row.hook.Directory, Offer: hex.EncodeToString(sum[:]), Fresh: !row.session.Idle || len(row.tasks) > 0}, nil
	}
	return nil, empty, errAttachedStale
}

// The refusal of a session that is open and at another Finish of its repository. ended closes when that run has given the
// session back.
type attachedFinishBusy struct {
	ended <-chan struct{}
}

// See error.
func (self *attachedFinishBusy) Error() string {
	return "finishing"
}

// The observer owns any stable reservation across repeated previews.
// Reject an unverified fresh fallback or a redirected repository.
func (self *AttachedHarnessHost) reserveFinish(ctx context.Context, target attachedFinishTarget) (*attachedFinishReservation, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	relay, source, err := self.finishBinding(ctx, target)
	if err != nil {
		return nil, err
	}
	for _, run := range self.finishing {
		if run.proof.Source.Session == source.Session || run.proof.Session == source.Session {
			return nil, &attachedFinishBusy{ended: run.ended}
		}
	}
	proof, err := self.finishObserver.inspect(ctx, target, source)
	if err != nil || proof == nil {
		return nil, errAttachedSession
	}
	for run := range self.inspections {
		if run.proof.Run == proof.Run && (run.begun || run.proof != *proof || run.relay != relay) {
			return nil, errAttachedStale
		}
	}
	for _, active := range self.finishing {
		if active.proof.Session == proof.Session {
			self.releaseFinish(*proof)
			return nil, &attachedFinishBusy{ended: active.ended}
		}
	}
	if proof.Target != target || proof.Source != source || proof.Run == (Id{}) || proof.Directory != source.Directory || proof.Where == "" ||
		proof.Session == "" || (proof.Session != source.Session) != source.Fresh || ctx.Err() != nil || source.Fresh && self.sessions[proof.Session] != nil {
		self.releaseFinish(*proof)
		return nil, errAttachedStale
	}
	reservation := &attachedFinishReservation{Run: proof.Run, Device: source.Device, Session: proof.Session, Directory: proof.Directory, Where: proof.Where,
		host: self, relay: relay, proof: *proof, ended: make(chan struct{})}
	self.inspections[reservation] = struct{}{}
	return reservation, nil
}

// Recheck the original observer receipt without entering the effect.
func (self *attachedFinishReservation) current(ctx context.Context) error {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	if err := self.currentWithLock(ctx); err != nil {
		self.closeWithLock()
		return err
	}
	return nil
}

// A new process or relay never inherits the same terminal label's grant.
func (self *attachedFinishReservation) currentWithLock(ctx context.Context) error {
	if self.closed || ctx.Err() != nil || self.proof.Source.Fresh && self.host.sessions[self.proof.Session] != nil ||
		self.Run != self.proof.Run || self.Session != self.proof.Session || self.Device != self.proof.Source.Device ||
		self.Directory != self.proof.Directory || self.Where != self.proof.Where {
		return errAttachedStale
	}
	relay, source, err := self.host.finishBinding(ctx, self.proof.Target)
	if err != nil || relay != self.relay || source != self.proof.Source {
		return errAttachedStale
	}
	if err := self.host.finishObserver.current(ctx, self.proof); err != nil {
		return err
	}
	if self.claim != nil && !self.claim.lease.verify(ctx) {
		return errAttachedStale
	}
	return ctx.Err()
}

// Begin consumes the unique receipt just once, on the confirmed path.
func (self *attachedFinishReservation) begin(ctx context.Context) error {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	if self.closed || self.begun {
		return errAttachedStale
	}
	if err := self.currentWithLock(ctx); err != nil {
		self.closeWithLock()
		return err
	}
	for _, other := range self.host.finishing {
		if other.proof.Run == self.proof.Run || other.proof.Session == self.proof.Session || other.proof.Source.Session == self.proof.Source.Session {
			self.closeWithLock()
			return errAttachedStale
		}
	}
	if self.proof.Source.Fresh {
		vault, err := self.host.vault()
		if err != nil {
			self.closeWithLock()
			return err
		}
		self.claim, err = self.host.claimSession(ctx, vault, self.relay, self.proof.Session, NewId())
		if err != nil {
			self.closeWithLock()
			return err
		}
		if self.claim != nil {
			context.AfterFunc(self.claim.lease.ctx, self.close)
		}
	}
	if err := self.currentWithLock(ctx); err != nil {
		self.closeWithLock()
		return err
	}
	if err := self.host.finishObserver.begin(ctx, self.proof); err != nil {
		self.closeWithLock()
		return err
	}
	self.host.finishing[self.Run] = self
	self.begun = true
	for other := range self.host.inspections {
		if other != self && other.proof.Run == self.proof.Run {
			other.closeWithLock()
		}
	}
	if err := ctx.Err(); err != nil {
		self.closeWithLock()
		return err
	}
	self.stop = context.AfterFunc(ctx, self.close)
	return nil
}

// Release an unconsumed preview or an in-flight run, including failures.
func (self *attachedFinishReservation) close() {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	self.closeWithLock()
}

// Remove only this exact claim. Revocation never reopens a receipt.
func (self *attachedFinishReservation) closeWithLock() {
	if !self.closed {
		self.closed = true
		if self.stop != nil {
			self.stop()
		}
		delete(self.host.inspections, self)
		if self.host.finishing[self.proof.Run] == self {
			delete(self.host.finishing, self.proof.Run)
		}
		close(self.ended)
		self.host.releaseFinish(self.proof)
		if self.claim != nil {
			self.claim.lease.release()
		}
	}
}

// Overlapping inspections may name the same future run. Retiring a preview
// must never close the confirmed receipt or another outstanding inspection.
func (self *AttachedHarnessHost) releaseFinish(proof attachedFinishProof) {
	for run := range self.inspections {
		if run.proof.Run == proof.Run {
			return
		}
	}
	self.finishObserver.close(proof)
}

// The same session label after reconnect does not inherit any receipts.
func (self *AttachedHarnessHost) forgetFinish(name string) {
	for run := range self.inspections {
		if run.proof.Source.Session == name || run.proof.Session == name {
			run.closeWithLock()
		}
	}
}
