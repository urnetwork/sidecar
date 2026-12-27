//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The member's durable approvals gate spends a fresh, exact decision.
// Only the waiting invocation receives the result. No general write
// capability or credential crosses into the guest.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A single-use local effect runs only inside the verified gate. A prior
// recorded success cannot unlock a new call or repeat a lost host write.
type programImportRuntimeEffect struct {
	request  *StoredApprovalRequest
	memberId Id
	deviceId Id
	clock    Clock
	expires  time.Time
	current  func(context.Context) error
	// What Run asks in current's place where deliver proves the same itself before each of its acts. Nil for current.
	standing func(context.Context) error
	deliver  func(context.Context, programPullPermit) ([]byte, error)
	joint    ProgramSha256
	consumed atomic.Bool
}

// The gate verifies signatures, policy and expiry. Additionally require a
// device or presence decision by this sponsor and the exact effect key.
func (self *programImportRuntimeEffect) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || self.request == nil || self.clock == nil || self.current == nil ||
		spend.ApprovalId != self.request.ApprovalId() || !self.request.Request.GetTainted() || self.request.Request.GetUses() != 1 ||
		!harnessPersonSpend(spend, self.request.Action.Bytes, self.deviceId, self.memberId) {
		return nil, ErrSidecarEffectNotDone
	}
	id := self.request.ApprovalId()
	action := self.request.Action.ActionId(id)
	expected := ApprovalEffectKey(id, action)
	if !bytes.Equal(key, expected[:]) || !self.clock.Now().Before(self.expires) {
		return nil, ErrSidecarEffectNotDone
	}
	current := self.current
	if self.deliver != nil && self.standing != nil {
		current = self.standing
	}
	if current(ctx) != nil || ctx.Err() != nil || !self.consumed.CompareAndSwap(false, true) {
		if self.deliver != nil {
			// a store out of reach now: the same yes delivers it once the store answers (resumePulls)
			return nil, errProgramPullParked
		}
		return nil, ErrSidecarEffectNotDone
	}
	if self.deliver != nil {
		return self.deliver(ctx, programPullPermit{Request: id, Action: action, Joint: self.joint, EffectKey: expected})
	}
	return id.Bytes(), nil
}

// Use the existing tainted reader restriction to exclude automatic,
// standing and harness decisions, including on a retry.
func importPersonalAction(stored *StoredCanonicalAction, execution ProgramImportExecution, summary string) (*SidecarAction, error) {
	if !execution.Tainted || execution.RunId == (Id{}) || execution.AgentId == (Id{}) {
		return nil, ErrProgramImportHeld
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, &execution.RunId, &execution.AgentId)
	if err != nil {
		return nil, err
	}
	action.readerTarget = true
	action.Uses = 1
	action.Summary = summary
	return action, nil
}

// File first to pin the request id used by the joint review. No matching
// request with a different summary, scope or requester is interchangeable.
func (self *programImportRuntime) file(ctx context.Context, action *SidecarAction) (*StoredApprovalRequest, error) {
	member := self.owner.member
	gate, err := member.ApprovalGate()
	if err != nil || gate == nil || action == nil || action.RunId == nil || action.AgentId == nil ||
		gate.args.SidecarId != self.owner.deviceId || member.authorizePolicy(action.Kind) != nil {
		return nil, ErrProgramImportHeld
	}
	request, err := gate.Router().FindOrFile(ctx, action)
	if err != nil || request == nil || request.Action == nil || !request.Request.GetTainted() || request.Request.GetUses() != 1 ||
		!bytes.Equal(request.Action.Bytes, action.Canonical) || request.Request.GetSummary() != action.Summary ||
		!bytes.Equal(request.Request.GetRequesterSidecarId(), self.owner.deviceId.Bytes()) ||
		!bytes.Equal(request.Request.GetRunId(), action.RunId.Bytes()) || !bytes.Equal(request.Request.GetAgentId(), action.AgentId.Bytes()) {
		return nil, ErrProgramImportHeld
	}
	id := request.ApprovalId()
	member.emitEvent(SidecarEvent{Kind: SidecarEventApprovalPending, ApprovalId: &id})
	return request, nil
}

// Waits for the person's decision on request and answers their approval: an error where they refused it, at its
// not_after, or where the request no longer reads. The notification is armed before the ledger is read. pull tells the tap
// on a pull request, whose branch stays, from a write, which expires unrun (Appendix K's K-125 and K-126). A pull request
// whose delivery began and did not come to its end is approved still: what it did is read back before anything is sent.
func (self *programImportRuntime) approved(ctx context.Context, gate *ApprovalGate, request *StoredApprovalRequest, pull bool) (*ApprovalStatus, error) {
	id, clock := request.ApprovalId(), gate.args.Clock
	changed := make(chan struct{}, 1)
	remove := gate.Inbox().AddUpdateCallback(func(updated Id) {
		if id == updated {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	})
	defer remove()
	wait := &HarnessWait{Row: "K-126", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsCall, On: "your answer about an import's write",
		Deadline: time.UnixMilli(request.Request.GetNotAfterMillis())}
	if pull {
		wait.Row, wait.On = "K-125", "your tap on an import's pull request"
	}
	if !clock.Now().Before(wait.Deadline) {
		return nil, ErrProgramImportHeld
	}
	for {
		status, err := gate.Inbox().Status(id)
		if err != nil || status == nil || !status.Tainted || ctx.Err() != nil || !clock.Now().Before(status.NotAfter) {
			return nil, ErrProgramImportHeld
		}
		switch status.State {
		case ApprovalStatusApproved:
			return status, nil
		case ApprovalStatusUncertain:
			if pull {
				return status, nil
			}
			return nil, ErrProgramImportHeld
		case ApprovalStatusPending:
		default:
			return nil, ErrProgramImportHeld
		}
		if err := WaitRegistered(ctx, clock, wait, changed, nil); ctx.Err() != nil {
			return nil, ctx.Err()
		} else if err != nil {
			return nil, ErrProgramImportHeld
		}
	}
}

// The same immutable request owns expiry, refusal and the final synchronized spend.
func (self *programImportRuntime) spend(ctx context.Context, action *SidecarAction, effect *programImportRuntimeEffect) error {
	member := self.owner.member
	gate, err := member.ApprovalGate()
	if err != nil || gate == nil || action == nil || effect == nil || effect.current == nil || effect.request == nil ||
		effect.request.Action == nil || effect.request.Request == nil || gate.args.SidecarId != self.owner.deviceId ||
		!bytes.Equal(action.Canonical, effect.request.Action.Bytes) {
		return ErrProgramImportHeld
	}
	id := effect.request.ApprovalId()
	effect.clock = gate.args.Clock
	effect.deviceId, effect.memberId = self.owner.deviceId, self.binding.MemberId
	// the request's not_after bounds this wait, never the time its caller gives a call
	resume := programImportWait(ctx)
	defer resume()
	status, err := self.approved(ctx, gate, effect.request, effect.deliver != nil)
	if err != nil {
		return err
	}
	effect.expires = status.NotAfter
	if deadline := time.UnixMilli(effect.request.Request.GetNotAfterMillis()); deadline.Before(effect.expires) {
		effect.expires = deadline
	}
	action.Effect = effect
	action.mayReserve = func(approvalId Id) bool { return approvalId == id && ctx.Err() == nil }
	if resume() != nil || effect.current(ctx) != nil || member.Authorize(ctx, action, nil) != nil || action.Outcome == nil ||
		action.Outcome.State != ApprovalOutcomeDone || action.Outcome.Err != nil || !effect.consumed.Load() {
		return ErrProgramImportHeld
	}
	return ctx.Err()
}

// The card displays the full argument object or the complete git update.
// A fresh invocation id prevents a matching historical use from satisfying
// a later request for identical bytes.
func (self ProgramImportWrite) card(digest ProgramSha256, secrets SafetySecretMatcher) (*StoredCanonicalAction, error) {
	raw, err := programCanonicalJson(self)
	if err != nil || sha256.Sum256(raw) != digest || self.Name == "" || self.Operation == "" {
		return nil, ErrProgramImportHeld
	}
	payload := raw
	if self.Operation == "git.push" {
		if self.Branch == "" || SafetySecretHolds(self.Branch, secrets) {
			return nil, ErrProgramImportHeld
		}
	} else {
		canonical, err := CanonicalJson(self.Arguments)
		if err != nil || SafetySecretHolds(string(canonical), secrets) || SafetySecretHolds(string(self.Arguments), secrets) {
			return nil, ErrProgramImportHeld
		}
		payload = self.Arguments
	}
	if self.Private {
		payload = fmt.Appendf(bytes.Clone(payload), "\nWhat this reads is your private data. It goes into %s's container, which reaches the internet.", self.Name)
	}
	text := fmt.Sprintf("%s • %s\n%s\nReview %s\n%s", self.Name, self.Operation, payload, NewId(), digest.String())
	send := &protocol.SendFields{TargetMemberId: self.Execution.MemberId.Bytes(), TargetAgentId: self.Execution.AgentId.Bytes(), Text: text}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(send)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(encoded)
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute,
		BodySha256: hash[:], Subject: self.Execution.EnclaveId.Bytes(), Tool: "import.write", Send: send,
		TaintReasons: []string{string(harnessContainerTaint)}, Auto: SafetyAutoFields(SidecarActionTaintedSend,
			&SafetyAutoFacts{OutwardInAnyRun: true, PrivateContainer: true, Text: text, Secrets: secrets}, nil)})
}

// A review only unlocks this exact waiting call. It cannot waive the
// ordinary tool's own access checks or any further outward gate.
func (self *programImportRuntime) ConsumeImportWrite(ctx context.Context, request ProgramImportWrite, digest ProgramSha256) (*ProgramImportWriteUse, error) {
	current := func(ctx context.Context) error {
		active, err := self.CurrentImportRun(ctx)
		if err != nil || *active != request.Execution || request.Name != self.ref.Name {
			return ErrProgramImportHeld
		}
		return ctx.Err()
	}
	if current(ctx) != nil {
		return nil, ErrProgramImportHeld
	}
	secrets, err := self.owner.member.SecretMatcher()
	if err != nil || secrets == nil {
		return nil, ErrProgramImportHeld
	}
	stored, err := request.card(digest, secrets)
	if err != nil {
		return nil, err
	}
	action, err := importPersonalAction(stored, request.Execution, "")
	if err != nil {
		return nil, err
	}
	filed, err := self.file(ctx, action)
	if err != nil {
		return nil, err
	}
	effect := &programImportRuntimeEffect{request: filed, current: current}
	if err := self.spend(ctx, action, effect); err != nil {
		return nil, err
	}
	return &ProgramImportWriteUse{RequestId: filed.ApprovalId(), Digest: digest, NotAfter: effect.expires}, nil
}
