//go:build !ios_extension && !sidecar_http && !js

// A native tool may ask to move a run. Only the local person's K-30
// confirmation, plus an independent other-device spend when required,
// can cause a sponsor-person command to be sent (QD-1280, QD-2092).
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// One native local tool. The request cannot supply a caller, plan,
// approval, model, target writer or grant.
const HarnessToolContinue = "harness_continue"

// Only the native host owns a measured link and a local person's view.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{Name: HarnessToolContinue, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: newHarnessContinueTool})
}

// A new call reads all identity and history from the same live Sidecar.
type harnessContinueTool struct{ owner *Sidecar }

// Require production enrollment and the local execution profile.
func newHarnessContinueTool(h *Harness) (HarnessTool, error) {
	if h == nil || h.profile() != HarnessProfileLocal {
		return nil, ErrHarnessToolOff
	}
	network, ok := h.network.(*harnessSidecarNetwork)
	if !ok || network == nil || network.sidecar == nil {
		return nil, ErrHarnessToolOff
	}
	return &harnessContinueTool{owner: network.sidecar}, nil
}

// Stable name for the tool, action, and recovery dispatcher.
func (*harnessContinueTool) Name() string { return HarnessToolContinue }

// Describe the cost and human step before a request is made.
func (*harnessContinueTool) Description() string {
	return "Ask your person to continue a run in their agents' enclave. The enclave starts a new run after confirmation. An outward move of untrusted content also requires approval on another device."
}

// Only a run, a local enclave name, and an optional point in its tree.
func (*harnessContinueTool) Schema() []byte {
	return []byte(`{"type":"object","properties":{"run":{"type":"string"},"at":{"type":"string"},"enclave":{"type":"string"}},"required":["run","enclave"],"additionalProperties":false}`)
}

// One action at a time on the requesting agent.
func (*harnessContinueTool) Mode() string { return HarnessToolSequential }

// Never stream this tool early. Resolve actual outward reach before dispatch.
func (*harnessContinueTool) Tier() string { return HarnessToolTierWrite }

// Reject duplicate or unknown selectors before opening any reader.
func harnessContinuationArgs(raw []byte) (*SessionContinueSpec, string, error) {
	failure := refusalSaying(errHarnessAgentArguments, HarnessToolContinue+" takes run, a run's id, enclave, the enclave it goes on in, and at, the place in the run, each once")
	d := json.NewDecoder(bytes.NewReader(raw))
	if x, err := d.Token(); err != nil || x != json.Delim('{') {
		return nil, "", failure
	}
	values := map[string]string{}
	for d.More() {
		x, err := d.Token()
		name, ok := x.(string)
		if err != nil || !ok || name != "run" && name != "at" && name != "enclave" || values[name] != "" {
			return nil, "", failure
		}
		var value string
		if d.Decode(&value) != nil || value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "/\\\r\n\x00") {
			return nil, "", failure
		}
		values[name] = value
	}
	if x, err := d.Token(); err != nil || x != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return nil, "", failure
	}
	id, err := ParseId(values["run"])
	if err != nil || id == (Id{}) || values["enclave"] == "" {
		return nil, "", failure
	}
	return &SessionContinueSpec{RunId: id, At: values["at"], Act: SessionContinueActContinue}, values["enclave"], nil
}

// Only daemon-generated evidence survives the confirmation wait. No
// session item is retained. Each replay verifies the vault from scratch.
type harnessContinuationIntent struct {
	tool      *harnessContinueTool
	call      *HarnessCall
	args      []byte
	plan      SessionContinuePlan
	view      *harnessCrossingView
	requester Id
	tainted   bool
	reasons   []string
	tier      string
	review    string
	// What the review is a digest of (harness_crossing_rights.go).
	facts  []harnessYesFact
	fields *protocol.ContextFields
	body   []byte
}

// A run cannot grant itself a different agent's confirmed move.
func (self *harnessContinueTool) draft(ctx context.Context, call *HarnessCall, raw []byte) (*harnessContinuationIntent, error) {
	if ctx.Err() != nil || call == nil || call.Profile() != HarnessProfileLocal || call.ToolName() != HarnessToolContinue || call.ToolCallId() == "" ||
		call.run == nil || call.run.scheduleRestricted || call.agent == nil || call.agent.id != call.agentId || call.agent.run != call.run || call.agent.isClosed() {
		return nil, ErrSessionContinueRefused
	}
	spec, name, err := harnessContinuationArgs(raw)
	if err != nil {
		return nil, err
	}
	continues, err := self.owner.SessionContinue()
	if err != nil || continues == nil || continues.harness != call.agent.harness || continues.harness.profile() != HarnessProfileLocal {
		return nil, ErrSessionContinueRefused
	}
	agent, ok := continues.harness.agentOf(call.agentId)
	if !ok || agent != call.agent || agent.toolSet == nil {
		return nil, ErrSessionContinueRefused
	}
	if _, _, ok := agent.toolSet.tool(HarnessToolContinue); !ok {
		return nil, ErrSessionContinueRefused
	}
	intent := &harnessContinuationIntent{tool: self, call: call, args: bytes.Clone(raw), requester: continues.reader.record.writer.sidecarId}
	link := &harnessContinueLink{owner: self.owner}
	target, err := link.resolve(ctx, name, &intent.view)
	if err != nil || !intent.view.valid() || continues.checkTarget(target, intent.requester) != nil {
		return nil, ErrSessionContinueEnclave
	}
	work, err := continues.plan(ctx, spec)
	if err != nil || work.liveErr != nil || work.plan.Live || work.plan.LiveUnknown != "" || work.plan.AgentId == (Id{}) || work.plan.Act != SessionContinueActContinue {
		return nil, ErrSessionContinueRefused
	}
	intent.plan = *work.plan
	intent.plan.Enclave = &SessionEnclaveReview{Target: target}
	intent.tainted = call.run.Tainted()
	for _, r := range call.run.TaintReasons() {
		if r == "" || r == RunTaintFileMissing {
			return nil, ErrSessionContinueRefused
		}
		intent.reasons = append(intent.reasons, string(r))
	}
	if intent.tainted != (len(intent.reasons) != 0) {
		return nil, ErrSessionContinueRefused
	}
	intent.tier = harnessContinuationTier(intent.view.reaches(), intent.tainted, &intent.plan)
	if intent.tier == HarnessToolTierOutward {
		intent.fields, intent.body, err = harnessContextFields(work, approvalComputeContextActContinue)
		if err != nil {
			return nil, ErrSessionContinueRefused
		}
	}
	if err := intent.fingerprint(); err != nil {
		return nil, ErrSessionContinueRefused
	}
	return intent, nil
}

// Even a trusted requesting run needs the independent gate when a held
// item was untrusted or flagged and the target can reach out.
func harnessContinuationTier(reaches, tainted bool, plan *SessionContinuePlan) string {
	if reaches && (tainted || plan.FlaggedCount != 0 || plan.UntrustedCount != 0 || plan.Tainted) {
		return HarnessToolTierOutward
	}
	return HarnessToolTierWrite
}

// Match only the identical, still current review across K-30 and any
// subsequent approval wait. The confirmation id is issued by the UI.
// A later configuration alone is no other review: the facts hold all of it that the person's yes rests on.
func (self *harnessContinuationIntent) fingerprint() error {
	plan := self.plan
	plan.Enclave = &SessionEnclaveReview{Target: self.plan.Enclave.Target}
	run, err := json.Marshal([]any{plan, self.requester, self.call.agentId, self.call.run.Id(), self.call.ToolCallId(), self.tier, self.reasons,
		self.fields, self.body})
	if err != nil {
		return err
	}
	self.facts = append(self.view.facts(), newHarnessYesFact(harnessYesRun, run))
	data, err := json.Marshal(self.facts)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	self.review = hex.EncodeToString(digest[:])
	return nil
}

// The loop obtains the actual tier before a dialog or any effect.
func (self *harnessContinueTool) continuationTier(ctx context.Context, call *HarnessCall, raw []byte) (string, error) {
	draft, err := self.draft(ctx, call, raw)
	if err != nil {
		return "", err
	}
	return draft.tier, nil
}

// Ask locally. A pending dialog parks this call and returns no capability.
func (self *harnessContinueTool) confirm(ctx context.Context, call *HarnessCall, raw []byte, tier string) (*harnessContinuationIntent, error) {
	draft, err := self.draft(ctx, call, raw)
	if err != nil || draft.tier != tier || call.tier != tier || !call.Attached() {
		return nil, ErrSessionEnclaveConfirm
	}
	p := draft.plan
	t := p.Enclave.Target
	message := fmt.Sprintf("Continue run %s at %s on model %q in enclave %q (incarnation %d)? This starts a new run. Egress %q, listener access %t. %d nodes, %d flagged, %d untrusted. Calling run tainted %t. Private %t, limited use %t. Missing context %t, %d pruned parts.",
		p.RunId, p.NodeId, p.Model, t.Name, t.Incarnation, t.Egress, t.ReachesListeners, p.NodeCount, p.FlaggedCount, p.UntrustedCount, draft.tainted, p.Private, p.LimitedUse, p.Cut, p.PrunedPartCount)
	if tier == HarnessToolTierOutward {
		message += " You will also need to approve on another device."
	}
	told := call.changedFacts
	if before := call.dialogAnswer; before != nil && before.request != nil && before.request.continuationReview != "" {
		if before.request.continuationReview == draft.review {
			// the question this person answered, in the words it was asked in
			message, told = before.request.Message, nil
		} else {
			told = harnessYesChanged(before.request.continuationFacts, draft.facts)
		}
	}
	if 0 < len(told) {
		message = harnessYesAskedAgain(told) + " " + message
	}
	answer, err := call.Ask(ctx, &HarnessUiRequest{Method: HarnessUiConfirm, Title: "Continue in your enclave?", Message: message,
		continuationReview: draft.review, continuationFacts: draft.facts})
	if err != nil {
		return nil, err
	}
	if answer == nil || answer.Cancelled || answer.Confirmed == nil || !*answer.Confirmed || answer.continuationReview != draft.review {
		return nil, ErrSessionEnclaveConfirm
	}
	id, ok := harnessWatchId(answer.Id)
	if !ok {
		return nil, ErrSessionEnclaveConfirm
	}
	draft.plan.Enclave.ConfirmationId = id
	return draft, nil
}

// W sends only after confirmation. O's effect has already run inside
// the gate. A recorded outcome is never another permission to send.
func (self *harnessContinueTool) Execute(ctx context.Context, callId string, raw []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call == nil || call.ToolCallId() != callId || call.ToolName() != HarnessToolContinue {
		return nil, ErrSessionContinueRefused
	}
	var run Id
	switch call.tier {
	case HarnessToolTierOutward:
		outcome := call.Outcome()
		if outcome == nil || outcome.Err != nil || outcome.State != ApprovalOutcomeDone || len(outcome.EffectRef) != recordIdByteCount {
			return nil, ErrSessionContinueRefused
		}
		run = Id(outcome.EffectRef)
	case HarnessToolTierWrite:
		for asked := 1; ; asked += 1 {
			draft, err := self.confirm(ctx, call, raw, HarnessToolTierWrite)
			if err != nil {
				return nil, err
			}
			run, err = draft.send(ctx, nil)
			var changed *harnessYesChangedError
			if errors.As(err, &changed) && ctx.Err() == nil && asked < self.owner.settings.Harness.ChangedAskCount {
				// nothing was sent, so the person is asked again and told what changed
				call.changedFacts = changed.what
				continue
			}
			if err != nil {
				return nil, err
			}
			break
		}
	default:
		return nil, ErrHarnessToolUngated
	}
	if run == (Id{}) {
		return nil, ErrSessionContinueRefused
	}
	return harnessAgentResult(map[string]string{"run": run.String()}, HarnessToolTrusted)
}

// The person decision authorizes just this command on this host. Bind
// cancellation to both the calling run and the host's own lifetime. The
// run's context and any credentials it carries never become the person's.
func (self *harnessContinuationIntent) send(ctx context.Context, key []byte) (Id, error) {
	owner := self.tool.owner
	if owner.ctx == nil || self.plan.Enclave.ConfirmationId == (Id{}) ||
		(self.tier == HarnessToolTierOutward) != validContinuationEffectKey(key) || self.tier == HarnessToolTierWrite && key != nil {
		return Id{}, ErrSessionEnclaveConfirm
	}
	// The last look before the command leaves: where it finds a change, nothing was sent.
	var changed *harnessYesChangedError
	guard := func() bool {
		fresh, err := self.tool.draft(ctx, self.call, self.args)
		if err == nil && fresh.review != self.review {
			changed = &harnessYesChangedError{what: harnessYesChanged(self.facts, fresh.facts)}
		}
		return err == nil && changed == nil && ctx.Err() == nil
	}
	if !guard() {
		if changed != nil {
			return Id{}, changed
		}
		return Id{}, ErrSessionEnclaveConfirm
	}
	life, cancel := context.WithCancel(owner.ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	link := &harnessContinueLink{owner: owner}
	started, err := link.sendConfirmed(life, self.plan, key, guard)
	if changed != nil {
		return Id{}, changed
	}
	if err != nil {
		return Id{}, err
	}
	return started.NewRunId, nil
}
