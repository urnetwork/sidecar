//go:build !ios_extension && !sidecar_http && !js

// QD-2180. The enrolled local Harness can explicitly request one
// plain-text draft. Review examines its real mail action. Only the
// original effect may keep, queue or deliver the message.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Available only in a named tool ceiling on a native member device.
const harnessMailSendName = "mail_send"

// Header roles and thread identifiers cannot be derived from the
// canonical mail action. No attachments or multi-use grants are accepted.
const harnessMailSendSchema = `{"type":"object","properties":{"from_alias":{"type":"string","minLength":1},"to":{"type":"array","minItems":1,"items":{"type":"string","minLength":1}},"subject":{"type":"string"},"text":{"type":"string"}},"required":["from_alias","to","subject","text"],"additionalProperties":false}`

// Never include a recipient, body, replay key or credential in a refusal.
var errHarnessMailSend = errors.New("mail: this draft cannot be sent from the current device")

// One registered tool has no per-message state.
type harnessSendDraft struct {
	harness *Harness
	device  *Sidecar
}

// The profile has no entry on any other leg.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{Name: harnessMailSendName, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: newHarnessSendDraft})
}

// A detached registry or a replay cannot send.
func newHarnessSendDraft(harness *Harness) (HarnessTool, error) {
	device, err := harnessMailCalendarSidecar(harness)
	if err != nil {
		return nil, err
	}
	return &harnessSendDraft{harness: harness, device: device}, nil
}

// The explicit tool name.
func (self *harnessSendDraft) Name() string { return harnessMailSendName }

// Tell the worker about approval without promising delivery.
func (self *harnessSendDraft) Description() string {
	return "Prepares one plain-text message from your own alias. Use only canonical To addresses. Delivery may need the person's approval."
}

// The only accepted arguments.
func (self *harnessSendDraft) Schema() []byte { return []byte(harnessMailSendSchema) }

// Keep recipients and outcomes in call order.
func (self *harnessSendDraft) Mode() string { return HarnessToolSequential }

// Always enter the delivery before-hook. Only a fresh verification
// after the review may use the sender's clean W authority.
func (self *harnessSendDraft) Tier() string { return HarnessToolTierOutward }

// Refuse duplicate keys, case variants, nulls and every field not
// bound by the mail action. Subject controls cannot change its headers.
func harnessMailDraft(args []byte) (*MailSendArgs, error) {
	if !utf8.Valid(args) {
		return nil, errHarnessMailSend
	}
	decoder := json.NewDecoder(bytes.NewReader(args))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errHarnessMailSend
	}
	draft := &MailSendArgs{}
	fields := map[string]any{"from_alias": &draft.From, "to": &draft.To, "subject": &draft.Subject, "text": &draft.Text}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] == nil {
			return nil, errHarnessMailSend
		}
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, fields[key]) != nil {
			return nil, errHarnessMailSend
		}
		delete(fields, key)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(fields) != 0 {
		return nil, errHarnessMailSend
	}
	if _, err := decoder.Token(); err != io.EOF || draft.From == "" || len(draft.To) == 0 || strings.IndexFunc(draft.Subject, unicode.IsControl) >= 0 {
		return nil, errHarnessMailSend
	}
	seen := map[string]bool{}
	for _, address := range draft.To {
		if address == "" || seen[address] {
			return nil, errHarnessMailSend
		}
		seen[address] = true
	}
	return draft, nil
}

// Check decoded values, including escapes, immediately before either
// reviewer admission or delivery. Loss of the credential matcher blocks.
func harnessMailPublicDraft(draft *MailSendArgs, matches func([]byte) bool) bool {
	if draft == nil || matches == nil || draft.Category || len(draft.Cc) != 0 || len(draft.Bcc) != 0 || draft.InReplyTo != "" || draft.ReplySubject != "" || len(draft.References) != 0 || len(draft.Files) != 0 || draft.Uses != 0 ||
		matches([]byte(draft.From)) || matches([]byte(draft.Subject)) || matches([]byte(draft.Text)) {
		return false
	}
	for _, address := range draft.To {
		if matches([]byte(address)) {
			return false
		}
	}
	return true
}

// A native turn, a still living agent, and its own exact enrolled
// authority. A terminal overlay, enclave, or borrowed mailbox fails.
func (self *harnessSendDraft) owner(ctx context.Context, call *HarnessCall) (harnessMailOrigin, error) {
	if ctx.Err() != nil || self.harness == nil || self.device == nil || call == nil || call.profile != HarnessProfileLocal || call.toolName != harnessMailSendName ||
		call.toolCallId == "" || call.planFirst || call.agent == nil || call.run == nil || call.run.gate != self.device ||
		call.run.terminalCommand() || call.agent.harness != self.harness || call.agent.run != call.run ||
		call.run.AgentId() != call.agent.id || call.agent.lifeCtx == nil || call.agent.lifeCtx.Err() != nil || call.agent.isClosed() ||
		call.agent.spec == nil || self.device.mailCalendarLocalCheck() != nil {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	for agent := call.agent; agent.spec.Parent != nil; agent = agent.parent {
		if agent.parent == nil || agent.parent.spec == nil || agent.parent.id != *agent.spec.Parent {
			return harnessMailOrigin{}, errHarnessMailSend
		}
	}
	if _, shadow := mailRemoteActOf(ctx); shadow {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	if call.run.scheduleRestricted && (call.run.schedule == nil || call.run.schedule.checkWindow(ctx) != nil) {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	generation := self.device.runningGeneration()
	identity := self.device.currentIdentity()
	if generation == nil || generation.ctx == nil || generation.ctx.Err() != nil || identity == nil || identity.Generation <= 0 || generation.generation != identity.Generation ||
		generation.identity == nil || !identity.equal(generation.identity) || len(identity.IdentityPublicKey) != bridge.SigningPublicKeyByteCount {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	config, err := self.device.verifiedConfigState()
	if err != nil || config == nil || config.NetworkId() != identity.NetworkId || config.Suspended(identity.SidecarId) || config.Parked(identity.SidecarId) {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	row, active := config.standingSidecar(identity.SidecarId, self.harness.clock.Now().UnixMilli())
	member, ok := configRowMember(row)
	key := bridge.SigningKeyHash(identity.IdentityPublicKey)
	if !active || row.GetIdentityAlg() != configIdentityAlgDouble || !bytes.Equal(row.GetIdentityKeySha256(), key[:]) || !ok || member == (Id{}) || !configRowMemberDevice(row) || configRowReadOnly(row) || configRowEnclave(row) || config.Suspended(member) {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	client, err := self.device.Mail()
	if err != nil || client == nil || client.sidecar != self.device || client.sidecarId != identity.SidecarId {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	if remote, err := client.remoteFor(ctx); err != nil || remote != nil {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	binding, _, state, err := client.state()
	if err != nil || binding == nil || binding.Gate != self.device || binding.RunTainted == nil {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	if current, ok := mailMemberOf(state, client.sidecarId); !ok || current != member {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	mailbox, err := client.mailboxId()
	if err != nil || mailbox == (Id{}) || ctx.Err() != nil || generation.ctx.Err() != nil {
		return harnessMailOrigin{}, errHarnessMailSend
	}
	return harnessMailOrigin{generation: generation, member: member, client: client, source: harnessMailSourceOf(binding), mailbox: mailbox}, nil
}

// The live sender re-plans each draft. Canonicalization cannot merge
// recipients or change the sender after the model produced its arguments.
func (self *harnessSendDraft) plan(ctx context.Context, call *HarnessCall, draft *MailSendArgs) (harnessMailOrigin, *mailSendPlan, *StoredCanonicalAction, error) {
	origin, err := self.owner(ctx, call)
	if err != nil {
		return harnessMailOrigin{}, nil, nil, err
	}
	matches, err := self.harness.network.SecretMatcher()
	if err != nil || !harnessMailPublicDraft(draft, matches) {
		return harnessMailOrigin{}, nil, nil, errHarnessMailSend
	}
	plan, err := origin.client.planSend(ctx, draft)
	if err != nil || plan.binding.Gate != self.device || origin.source != harnessMailSourceOf(plan.binding) || plan.fromAddress != draft.From || !slices.Equal(plan.recipients, draft.To) ||
		len(plan.outsideRecipients()) > 0 && origin.client.mailWaits() {
		return harnessMailOrigin{}, nil, nil, errHarnessMailSend
	}
	// Only a launch naming mail all the way up can use the old write permission.
	for agent := call.agent; agent != nil; agent = agent.parent {
		if !slices.Contains(agent.spec.Tools, harnessMailSendName) {
			draft.agentAsksEach = true
			break
		}
		if agent.spec.Parent == nil {
			break
		}
	}
	if draft.agentAsksEach && draft.agentSend == nil {
		if _, err := origin.client.prepareAgentMail(ctx, plan, draft, true); err != nil {
			return harnessMailOrigin{}, nil, nil, err
		}
	}
	stored, err := mailSendAction(draft, plan, origin.client.sendSettings())
	if err != nil || ctx.Err() != nil || origin.generation.ctx.Err() != nil {
		return harnessMailOrigin{}, nil, nil, errHarnessMailSend
	}
	origin.draft = sha256.Sum256(stored.Bytes)
	return origin, plan, stored, nil
}

// Only a clean run with the exact existing authority is W. Scheduled
// tools also need every recipient and the current signed occurrence.
func harnessMailWriteAllowed(ctx context.Context, call *HarnessCall, client *MailClient, draft *MailSendArgs, plan *mailSendPlan) bool {
	run := call.run
	if draft.agentAsksEach || draft.agentSend != nil || ctx.Err() != nil || plan.binding.RunTainted == nil || call.mailPending || run.Tainted() || plan.binding.RunTainted(run.Id()) {
		return false
	}
	if run.scheduleRestricted || ctx.Value(approvalScheduleContextKey{}) != nil {
		if run.schedule == nil || !run.schedule.coversMail(ctx, draft.Action, plan.recipients) {
			return false
		}
	}
	outside := plan.outsideRecipients()
	if len(outside) > 0 && (!client.ApprovedRecipients().ApprovedAll(ctx, plan.fromAddress, outside) || client.sendTakenBack(ctx, plan, draft)) {
		return false
	}
	return ctx.Err() == nil && !run.Tainted() && !plan.binding.RunTainted(run.Id())
}

// Plan only. The effect holds the immutable copy, a fresh re-plan and
// the same exact action the daemon's review renderer examines.
func (self *harnessSendDraft) Outward(ctx context.Context, call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
	draft, err := harnessMailDraft(args)
	if err != nil || call == nil || call.run == nil || call.profile != HarnessProfileLocal {
		return nil, errHarnessMailSend
	}
	if err := harnessMailCalendarUse(ctx, call, self.device); err != nil {
		return nil, errHarnessMailSend
	}
	draft.Action.RunId, draft.Action.AgentId = call.run.commandOrigin()
	origin, _, action, err := self.plan(ctx, call, draft)
	if err != nil || call.resumingTier != "" && call.mailOrigin != origin {
		return nil, errHarnessMailSend
	}
	return harnessMailDraftRequest(call, draft, origin, action, self.plan), nil
}

// Keep the ordinary sender's late replan on every path, including W.
// A receipt or changed schedule cannot reconstruct this closure.
func harnessMailDraftRequest(call *HarnessCall, draft *MailSendArgs, origin harnessMailOrigin, action *StoredCanonicalAction,
	planDraft func(context.Context, *HarnessCall, *MailSendArgs) (harnessMailOrigin, *mailSendPlan, *StoredCanonicalAction, error)) *HarnessAuthorizeRequest {
	call.mailOrigin = origin
	effect := &mailSendEffect{client: origin.client, approved: action.Action, content: &mailSendContent{draft: draft, verifyCopy: true}}
	effect.replan = func(ctx context.Context) (*mailSendPlan, error) {
		current, plan, stored, err := planDraft(ctx, call, draft)
		if err != nil || current != origin || !bytes.Equal(stored.Bytes, action.Bytes) ||
			call.reviewRequired && (call.review == nil || !call.review.stands(ctx, call.agent)) ||
			call.tier == HarnessToolTierWrite && !harnessMailWriteAllowed(ctx, call, origin.client, draft, plan) ||
			!call.currentReview(ctx, action) {
			return nil, errHarnessMailSend
		}
		return plan, nil
	}
	request := &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: action, PolicyRisk: SidecarRiskNormal, Effect: effect, mailOrigin: origin}
	if draft.agentSend != nil {
		request.SessionYes = draft.agentSend
		effect.content.asksEach = true
	}
	return request
}

// Called after the independent review, including a person's kind 31
// decision when required. The only effect is the one just reviewed.
// Once O is pending the resumed call may not downgrade to W.
func (self *harnessSendDraft) authorizeMail(ctx context.Context, call *HarnessCall, request *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
	if request == nil || call == nil || call.run == nil || request.Action == nil || call.mailResult != nil || call.mailOrigin.client == nil ||
		call.mailOrigin.draft != sha256.Sum256(request.Action.Bytes) {
		return nil, errHarnessMailSend
	}
	effect, ok := request.Effect.(*mailSendEffect)
	if !ok || effect == nil || effect.replan == nil || request.Kind != SidecarActionMail || request.mailOrigin != call.mailOrigin ||
		effect.client != call.mailOrigin.client || effect.content == nil || effect.content.draft == nil || len(request.Template) != 0 || request.Uses != 0 {
		return nil, errHarnessMailSend
	}
	plan, err := effect.replan(ctx)
	if err != nil {
		return nil, err
	}
	effect.plan = plan
	var outcome *SidecarOutcome
	if harnessMailWriteAllowed(ctx, call, effect.client, effect.content.draft, plan) {
		call.tier = HarnessToolTierWrite
		ref, err := effect.Run(ctx, nil)
		if err != nil {
			return nil, errHarnessMailSend
		}
		outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}
	} else {
		call.mailPending = true
		outcome, err = call.run.authorize(ctx, request, call)
		if err != nil {
			return nil, err
		}
	}
	if outcome == nil || outcome.Err != nil || outcome.State != ApprovalOutcomeDone || ctx.Err() != nil {
		return nil, errHarnessMailSend
	}
	if at, before := outcome.DoneBefore(); before {
		// this same mail was sent before: its receipt names the send, and Execute says that nothing was sent now
		sendId, err := IdFromBytes(outcome.EffectRef)
		if err != nil || sendId == (Id{}) {
			return nil, ErrMailSendUncertain
		}
		call.mailResult = &MailSendResult{SendId: sendId, SentBefore: at, replayed: true}
		return outcome, nil
	}
	result := effect.answer()
	if result == nil && len(outcome.effectKey) == mailEffectKeyByteCount {
		result, err = effect.client.priorSend(ctx, plan, effect.content, outcome.effectKey)
	}
	if err != nil || result == nil || result.SendId == (Id{}) || !bytes.Equal(result.SendId.Bytes(), outcome.EffectRef) {
		return nil, ErrMailSendUncertain
	}
	call.mailResult = result
	return outcome, nil
}

// Project only a complete, unambiguous outcome. A recorded first
// use never calls Send again. No address or private body is echoed.
func (self *harnessSendDraft) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call == nil || call.toolCallId != callId || call.mailResult == nil || call.outcome == nil || ctx.Err() != nil {
		return nil, errHarnessMailSend
	}
	draft, err := harnessMailDraft(args)
	if err != nil {
		return nil, err
	}
	result := call.mailResult
	if !result.SentBefore.IsZero() {
		// the loop's note before it says when (HarnessCall.usedBeforeNote)
		return &HarnessToolResult{Text: "Sent or queued then. How it went for each recipient isn't in this record.", Trust: HarnessToolTrusted}, nil
	}
	if len(result.Recipients) != len(draft.To) {
		return nil, ErrMailSendUncertain
	}
	queued := false
	for index, recipient := range result.Recipients {
		if recipient == nil || recipient.Address != draft.To[index] {
			return nil, ErrMailSendUncertain
		}
		switch recipient.Outcome {
		case MailSendDelivered:
		case MailSendQueued:
			queued = true
		default:
			return nil, errHarnessMailSend
		}
	}
	text := "Delivered."
	if queued {
		text = "Queued for delivery."
	}
	return &HarnessToolResult{Text: text, Trust: HarnessToolTrusted}, nil
}
