//go:build !ios_extension && !sidecar_http

// A person continues a run in an agents' enclave (§24.7). A preview and its
// recheck use local state only. The confirmed command carries identifiers and
// the review, never context bodies. The receiver reads its own admitted vault.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
)

// An admitted agents' enclave at one incarnation. Resolve it from the signed
// local roster and the sponsor's settings, never from a command's fields.
type SessionEnclaveTarget struct {
	EnclaveId   Id                `json:"id"`
	SidecarId   Id                `json:"sidecar_id"`
	SponsorId   Id                `json:"sponsor_id"`
	Incarnation uint64            `json:"incarnation"`
	Name        string            `json:"name"`
	Role        string            `json:"role"`
	Egress      EnclaveEgressMode `json:"egress"`
	// A listener can make a send outward even with egress off.
	ReachesListeners bool `json:"reaches_listeners"`
}

// The destination, agent name and decision id shown in the app or terminal preview.
type SessionEnclaveReview struct {
	Target         SessionEnclaveTarget `json:"target"`
	ConfirmationId Id                   `json:"confirmation_id"`
	AgentName      string               `json:"agent_name,omitempty"`
}

// The sponsor's device reads its local roster before showing the preview.
// Only SendContinuation may open a link. The link authenticates its peer,
// binds the command to that incarnation and carries the confirmed origin.
type SessionEnclaveLink interface {
	LocalTarget(ctx context.Context, name string) (SessionEnclaveTarget, error)
	SendContinuation(ctx context.Context, plan SessionContinuePlan) (*SessionContinued, error)
}

// A different plan needs a new decision. A used decision can never start a second run.
var (
	// The review is missing or no longer matches.
	ErrSessionEnclaveConfirm = errors.New("session continue: review and confirm this run and destination again")
	// The enclave has already spent this decision.
	ErrSessionEnclaveReplay = errors.New("session continue: this decision was already used")
)

// Installs the host's link for person-confirmed continuations. Nil withdraws it.
func (self *Harness) SetSessionEnclaveLink(link SessionEnclaveLink) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.enclaveLink = link
}

// Takes one host binding for a single preview or recheck.
func (self *Harness) sessionEnclaveLink() SessionEnclaveLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil
	}
	return self.enclaveLink
}

// A record view that can verify the sponsor and enclave tag against one signed head.
type sessionEnclaveAdmission interface {
	AdmitsSessionEnclave(sidecarId Id, enclaveId Id, sponsorId Id) bool
}

// A device label or an ordinary membership is insufficient for an enclave.
// Check the standing admission, role and both suspensions against the same state.
func (self *configRecordAuth) AdmitsSessionEnclave(sidecarId Id, enclaveId Id, sponsorId Id) bool {
	if !self.state.AuthFeatureOn(AuthFeatureEnclaves) || self.state.Member(sponsorId) == nil ||
		self.acl.Suspended(sidecarId) || self.acl.Suspended(sponsorId) {
		return false
	}
	row, standing := self.state.standingSidecar(sidecarId, max(self.at.UnixMilli(), self.state.TimeMs()))
	admission, ok := ConfigRowEnclaveAdmission(row)
	return standing && ok && admission.Agents && admission.MemberId == sponsorId && admission.EnclaveTagId == EnclaveIdTagAtom(enclaveId)
}

// Refuses an enclave for a continuation. The person is told no more than that, so the log keeps which check it was, in
// fixed words.
func (self *SessionContinue) refuseEnclave(why string) error {
	if self.harness != nil && self.harness.log != nil {
		self.harness.log.Infof("[harness]no continuation in an enclave: %s", why)
	}
	return ErrSessionContinueEnclave
}

// Both devices must still be admitted to the same member's vault.
// The caller is the link's authenticated device, never a field of the plan.
func (self *SessionContinue) checkTarget(target SessionEnclaveTarget, caller Id) error {
	if target.Role != "agents" || target.Name == "" || target.EnclaveId == (Id{}) ||
		target.SidecarId == (Id{}) || target.SponsorId == (Id{}) || target.Incarnation == 0 ||
		!slices.Contains(EnclaveEgressModes, target.Egress) || caller == (Id{}) || caller == target.SidecarId {
		return self.refuseEnclave("its settings name no agents' enclave")
	}
	vault, err := self.reader.VaultId()
	if err != nil {
		return err
	}
	auth := self.reader.record.writer.auth()
	if auth == nil {
		return self.refuseEnclave("no verified roster")
	}
	member, ok := auth.Member(caller)
	if !ok || member != target.SponsorId || !auth.Consented(vault, caller) || !auth.Reads(vault, caller) {
		return self.refuseEnclave("the asking device is no consented device of its sponsor's")
	}
	// the enclave's admission is its consent: a tagged device holds no other, and reads its sponsor's vault by the grant
	// its admission makes (DESIGN-COMPUTE 11.4)
	admission, ok := auth.(sessionEnclaveAdmission)
	if !ok || !admission.AdmitsSessionEnclave(target.SidecarId, target.EnclaveId, member) {
		return self.refuseEnclave("it is not admitted for its sponsor")
	}
	if !auth.Reads(vault, target.SidecarId) {
		return self.refuseEnclave("it does not read its sponsor's vault")
	}
	return nil
}

// The local plan and route, pinned to the same incarnation throughout this decision.
func (self *SessionContinue) previewEnclave(ctx context.Context, spec *SessionContinueSpec) (*SessionContinuePlan, SessionEnclaveLink, error) {
	if self.harness == nil || self.harness.profile() != HarnessProfileLocal {
		return nil, nil, self.refuseEnclave("this harness is no device's own")
	}
	link := self.harness.sessionEnclaveLink()
	if link == nil {
		if native, ok := self.live.(interface{ sessionLink() SessionEnclaveLink }); ok {
			link = native.sessionLink()
		}
	}
	if link == nil {
		return nil, nil, self.refuseEnclave("no link to an enclave")
	}
	target, err := link.LocalTarget(ctx, spec.Enclave)
	if err != nil {
		return nil, nil, err
	}
	if target.Name != spec.Enclave {
		return nil, nil, self.refuseEnclave("its settings hold another name")
	}
	if err := self.checkTarget(target, self.reader.record.writer.sidecarId); err != nil {
		return nil, nil, err
	}
	local := *spec
	local.Enclave = ""
	local.Confirmed = nil
	work, err := self.plan(ctx, &local)
	if err != nil {
		return nil, nil, err
	}
	if work.plan.AgentId == (Id{}) {
		return nil, nil, ErrSessionContinueRefused
	}
	work.plan.Enclave = &SessionEnclaveReview{Target: target, ConfirmationId: NewId(), AgentName: spec.Name}
	return work.plan, link, nil
}

// Called only by the app's confirmed switch or the daemon's person-only
// command. A tool or relayed dialog does not authorize a continuation.
func (self *SessionContinue) ContinueConfirmed(ctx context.Context, spec *SessionContinueSpec, origin SidecarActOrigin) (*SessionContinued, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSessionEnclaveConfirm
	}
	if spec == nil || spec.Enclave == "" {
		return self.Continue(ctx, spec)
	}
	if spec.Confirmed == nil || spec.Confirmed.Enclave == nil || spec.Confirmed.Enclave.ConfirmationId == (Id{}) {
		return nil, ErrSessionEnclaveConfirm
	}
	seen := *spec.Confirmed
	review := *seen.Enclave
	fresh, link, err := self.previewEnclave(ctx, spec)
	if err != nil {
		return nil, err
	}
	if fresh.Live || fresh.LiveUnknown != "" {
		return nil, ErrSessionContinueLive
	}
	fresh.Enclave.ConfirmationId = review.ConfirmationId
	if review != *fresh.Enclave {
		return nil, ErrSessionEnclaveConfirm
	}
	seen.Enclave = fresh.Enclave
	if seen != *fresh {
		return nil, ErrSessionEnclaveConfirm
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return link.SendContinuation(ctx, *fresh)
}

// One receiver owns a private decision directory for the running incarnation.
// Reopening it after a restart retains every spent confirmation.
type SessionEnclaveContinue struct {
	continues    *SessionContinue
	current      func(context.Context) (SessionEnclaveTarget, error)
	decisions    SidecarStore
	decisionLock *sync.Mutex
}

// Current reads the admitted incarnation from the enclave's own state.
func NewSessionEnclaveContinue(continues *SessionContinue, store SidecarStore, current func(context.Context) (SessionEnclaveTarget, error)) (*SessionEnclaveContinue, error) {
	if continues == nil || continues.harness == nil || continues.harness.profile() != HarnessProfileEnclave || store == nil || current == nil {
		return nil, ErrSessionContinueEnclave
	}
	decisions, err := store.Directory("continuations", "session")
	if err != nil {
		return nil, err
	}
	return &SessionEnclaveContinue{continues: continues, current: current, decisions: decisions, decisionLock: &continues.harness.continuationLock}, nil
}

// All-zero, abbreviated and extended identifiers have no approval use.
func validContinuationEffectKey(key []byte) bool {
	return len(key) == sha256.Size && [sha256.Size]byte(key) != [sha256.Size]byte{}
}

// Commit before starting an agent. An uncertain outcome requires a new human decision.
func (self *SessionEnclaveContinue) spend(id Id, key []byte) error {
	self.decisionLock.Lock()
	defer self.decisionLock.Unlock()
	if id == (Id{}) || key != nil && !validContinuationEffectKey(key) {
		return ErrSessionEnclaveConfirm
	}
	if err := recordContinuationDecision(self.decisions, id.String(), id.Bytes()); err != nil || key == nil {
		return err
	}
	// A second write failing here burns the confirmation. Never infer
	// permission to resume a partially recorded action.
	return recordContinuationDecision(self.decisions, hex.EncodeToString(key), key)
}

// Both identifiers live in the same private store. Dashed ids cannot
// collide with full-length lowercase keys.
func recordContinuationDecision(decisions SidecarStore, name string, value []byte) error {
	if held, err := decisions.Open(name); err == nil {
		held.Close()
		return ErrSessionEnclaveReplay
	} else if !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	w, err := decisions.Create(name)
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err := w.Write(value); err != nil {
		return err
	}
	return w.Commit()
}

// Checks the authenticated caller and rebuilds the selected context in the
// enclave. Neither the caller's plan nor a dialog supplies a context body.
func (self *SessionEnclaveContinue) Receive(ctx context.Context, caller Id, origin SidecarActOrigin, plan SessionContinuePlan) (*SessionContinued, error) {
	return self.receive(ctx, caller, origin, plan, nil)
}

// A key arrives only on the separately authenticated kind 24 path.
func (self *SessionEnclaveContinue) receive(ctx context.Context, caller Id, origin SidecarActOrigin, plan SessionContinuePlan, key []byte) (*SessionContinued, error) {
	if origin != SidecarActConfirmed || plan.Enclave == nil || plan.Enclave.ConfirmationId == (Id{}) {
		return nil, ErrSessionEnclaveConfirm
	}
	review := *plan.Enclave
	current, err := self.current(ctx)
	if err != nil {
		return nil, err
	}
	if current != review.Target || current.SidecarId != self.continues.reader.record.writer.sidecarId {
		return nil, ErrSessionContinueEnclave
	}
	if err := self.continues.checkTarget(current, caller); err != nil {
		return nil, err
	}
	if err := self.spend(review.ConfirmationId, key); err != nil {
		return nil, err
	}
	spec := &SessionContinueSpec{RunId: plan.RunId, At: plan.NodeId.String(), Act: plan.Act, Model: plan.Model, Name: review.AgentName}
	work, err := self.continues.plan(ctx, spec)
	if err != nil {
		return nil, err
	}
	if work.plan.Live || work.liveErr != nil {
		return nil, ErrSessionContinueLive
	}
	// The sponsor's catalog may differ from this host's.
	plan.PreviousModelHere = work.plan.PreviousModelHere
	plan.Enclave = nil
	if plan.AgentId == (Id{}) || plan != *work.plan {
		return nil, ErrSessionEnclaveConfirm
	}
	if latest, err := self.current(ctx); err != nil || latest != current {
		return nil, ErrSessionContinueEnclave
	}
	if err := self.continues.checkTarget(current, caller); err != nil {
		return nil, err
	}
	work.effect = key
	work.plan.Enclave = &review
	return self.continues.start(ctx, spec, work)
}
