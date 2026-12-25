//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Build the one-use review from the same run and current tool that the
// daemon will execute. Arguments remain stand-ins (QD-2066).
func (self *HarnessRun) prepareCrossing(ctx context.Context, call *HarnessCall, view *harnessCrossingView, private bool) (*StoredCanonicalAction, error) {
	refuse := func(why string) (*StoredCanonicalAction, error) {
		return nil, fmt.Errorf("%w: %s", ErrConnectionPrivateContainer, why)
	}
	if !self.validCrossingCall(call) || !view.valid() || !view.reaches() {
		return refuse("no dispatched call, or no enclave that reaches out")
	}
	self.harness.stateLock.Lock()
	current := self.harness.agents[self.agentId]
	self.harness.stateLock.Unlock()
	if current != call.agent || current.toolSet == nil {
		return refuse("its agent is not the one that runs")
	}
	if _, _, ok := current.toolSet.tool(call.ToolName()); !ok {
		return refuse("its agent has not that tool")
	}
	reader, err := view.owner.SessionContinue()
	if err != nil || reader.harness != self.harness {
		return refuse("its record has no reader")
	}
	record, err := view.owner.Record()
	if err != nil {
		return refuse("its enclave keeps no record")
	}
	work, err := self.planCrossing(ctx, current, record, reader)
	if err != nil {
		return nil, err
	}
	fields, digest, err := harnessCrossingContext(work)
	if err != nil {
		return nil, err
	}
	if work.plan.WriterSidecarId != view.guest || work.plan.AgentId != self.agentId || work.plan.RunId != self.runId {
		return refuse("its plan is of another run")
	}
	return self.crossingCard(call, view, private, fields, digest)
}

// The run as its record holds it, up to the entry its agent stands at: what the record holds beside that path is state
// the model reads nothing of. A turn's entries leave this device when it ends, and the plan reads what left, so they
// are sent first.
func (self *HarnessRun) planCrossing(ctx context.Context, agent *harnessAgent, record *SidecarRecord, reader *SessionContinue) (*sessionContinueWork, error) {
	standing := func() string {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		if !agent.running || agent.closed {
			return ""
		}
		return agent.leafNodeId
	}
	leaf := standing()
	if leaf == "" {
		return nil, fmt.Errorf("%w: its agent is not in a turn", ErrConnectionPrivateContainer)
	}
	sent := record.Flush(ctx)
	work, err := reader.plan(ctx, &SessionContinueSpec{RunId: self.runId, leaf: leaf})
	if err != nil {
		return nil, fmt.Errorf("%w: its run could not be planned: %w", ErrConnectionPrivateContainer, errors.Join(err, sent))
	}
	if standing() != leaf || work.tip.entry.Id() != leaf {
		return nil, fmt.Errorf("%w: its agent moved on from the entry", ErrConnectionPrivateContainer)
	}
	return work, nil
}

// Keep the typed recipient, tool, direction and call bound to the
// complete context, independently of any later send or service gate.
func (self *HarnessRun) crossingCard(call *HarnessCall, view *harnessCrossingView, private bool, fields *protocol.ContextFields, digest []byte) (*StoredCanonicalAction, error) {
	mode, ok := enclaveEgressBridgeMode(view.mode)
	egress := uint32(mode)
	if view.mode == EnclaveEgressDirect {
		egress = approvalComputeEgressModeDirect
	} else if !ok {
		return nil, ErrConnectionPrivateContainer
	}
	direction := "private data to container"
	if private {
		direction = "container to private data"
	}
	send := &protocol.SendFields{TargetAgentId: self.agentId.Bytes(), TargetMemberId: view.sponsor.Bytes(),
		Text: fmt.Sprintf("%s, service dial %t, tool call %q, arguments SHA-256 %x", direction, view.dials, call.ToolCallId(), call.dispatchHash)}
	reasons := []string{}
	for _, reason := range self.TaintReasons() {
		reasons = append(reasons, string(reason))
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute,
		Tool: call.ToolName(), Subject: view.guest.Bytes(), Enclave: view.enclave, EgressMode: egress, Send: send, Context: fields,
		BodySha256: digest, TaintReasons: reasons,
		Auto: SafetyAutoFields(SidecarActionTaintedSend, &SafetyAutoFacts{PrivateContainer: true, OutwardInAnyRun: true}, nil)})
}

// A successful spend unlocks only the waiting invocation, once. A
// prior recorded outcome and an automatic or standing grant cannot.
type harnessCrossingEffect struct {
	action *StoredCanonicalAction
	view   *harnessCrossingView
	fresh  func(context.Context) (*harnessCrossingView, *StoredCanonicalAction, error)
	spent  atomic.Bool
}

// The gate already validated signatures, expiry, rule and action. The
// effect additionally requires a device or presence grant by the person.
func (self *harnessCrossingEffect) approved(spend *ApprovalSpend) bool {
	return harnessPersonSpend(spend, self.action.Bytes, self.view.guest, self.view.sponsor)
}

// Both a private crossing and a release require a real person on
// the exact current sponsor and requester, for just one use.
func harnessPersonSpend(spend *ApprovalSpend, canonical []byte, requester, sponsor Id) bool {
	if spend == nil || spend.ApprovalId == (Id{}) || len(spend.Decisions) == 0 ||
		!bytes.Equal(spend.Action, canonical) {
		return false
	}
	hash := sha256.Sum256(canonical)
	person := false
	for _, stored := range spend.Decisions {
		signed := &bridge.Signed{}
		decision := &protocol.ApprovalDecision{}
		if proto.Unmarshal(stored, signed) != nil || proto.Unmarshal(signed.GetBody(), decision) != nil ||
			!bytes.Equal(decision.GetApprovalId(), spend.ApprovalId.Bytes()) ||
			!bytes.Equal(decision.GetRequesterSidecarId(), requester.Bytes()) ||
			!bytes.Equal(decision.GetPayloadSha256(), hash[:]) || decision.GetUses() != 1 ||
			protocol.ApprovalVerdict(decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
			return false
		}
		switch protocol.ApprovalChannel(decision.GetChannel()) {
		case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE:
		default:
			return false
		}
		if bytes.Equal(decision.GetApproverMemberId(), sponsor.Bytes()) {
			person = true
		}
	}
	return person
}

// Rebuild the ticket before spending it, at the newest verified state. The effect grants no durable
// scope, and never records any private body in the effect reference.
func (self *harnessCrossingEffect) Run(ctx context.Context, key []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || len(key) != sha256.Size || !self.approved(spend) {
		return nil, ErrSidecarEffectNotDone
	}
	current, action, err := self.fresh(ctx)
	if err != nil || !current.valid() || current.owner != self.view.owner || action == nil || ctx.Err() != nil {
		return nil, ErrSidecarEffectNotDone
	}
	changed := self.view.changedTo(current)
	if len(changed) == 0 && !bytes.Equal(action.Bytes, self.action.Bytes) {
		changed = []string{harnessYesHeld}
	}
	if 0 < len(changed) {
		return nil, &harnessYesChangedError{what: changed}
	}
	if !self.spent.CompareAndSwap(false, true) {
		return nil, ErrSidecarEffectNotDone
	}
	return spend.ApprovalId.Bytes(), nil
}

// The same crossing may be asked for again once its person's yes no longer held (SidecarReaskedEffect).
func (self *harnessCrossingEffect) AsksAgain() bool { return true }

// Present with one use and no template. The caller still owns the run
// crossing lock while the person considers the current exact action. told
// is what changed since a yes that no longer holds, nil for a first ask.
func (self *HarnessRun) askCrossing(ctx context.Context, call *HarnessCall, role harnessCrossingRole, view *harnessCrossingView, private bool, told []string) error {
	var effect *harnessCrossingEffect
	outcome, err := self.authorizeHolding(ctx, call.agent, told, func(ctx context.Context) (*HarnessAuthorizeRequest, error) {
		if effect != nil {
			// asked again, of the enclave as it is now
			current, err := role.crossingView(ctx)
			if err != nil {
				return nil, err
			}
			view = current
		}
		action, err := self.prepareCrossing(ctx, call, view, private)
		if err != nil {
			return nil, err
		}
		effect = &harnessCrossingEffect{action: action, view: view, fresh: func(ctx context.Context) (*harnessCrossingView, *StoredCanonicalAction, error) {
			current, err := role.crossingView(ctx)
			if err != nil {
				return nil, nil, err
			}
			rebuilt, err := self.prepareCrossing(ctx, call, current, private)
			return current, rebuilt, err
		}}
		return &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: action, PolicyRisk: SidecarRiskNormal, AgentAskedRisk: SidecarRiskNormal, Uses: 1, Effect: effect}, nil
	})
	if errors.Is(err, ErrConnectionPrivateContainer) {
		return err
	}
	if err != nil || outcome == nil || outcome.State != ApprovalOutcomeDone || outcome.Err != nil || !effect.spent.Load() {
		refusal := fmt.Errorf("%w: its person's yes was not given or no longer held", ErrConnectionPrivateContainer)
		if errors.Is(err, errHarnessWaitRunLimit) {
			return fmt.Errorf("%w: %w", refusal, errHarnessWaitRunLimit)
		}
		var changed *harnessYesChangedError
		if err == nil && outcome != nil && errors.As(outcome.Err, &changed) {
			// for this device's log: the agent learns that it may not cross, and no more
			return fmt.Errorf("%w: %v", refusal, changed)
		}
		return refusal
	}
	call.agreedTo(view, private)
	return ctx.Err()
}

// Keeps the yes a crossing of the call just used. One into the container holds for an attempt the host makes again too.
func (self *HarnessCall) agreedTo(view *harnessCrossingView, private bool) {
	if private {
		return
	}
	self.agreed = view
	if self.crossingAhead {
		self.crossed = view
	}
}
