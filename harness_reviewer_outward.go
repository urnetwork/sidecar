//go:build !ios_extension && !sidecar_http

// Daemon-built delivery previews. No untrusted summary, template,
// ciphertext or agent-supplied description stands in for the action.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// QD-2180. A native draft has a separate approval path.
// Its private method stays unavailable to outside tools.
type harnessMailGate interface {
	authorizeMail(context.Context, *HarnessCall, *HarnessAuthorizeRequest) (*SidecarOutcome, error)
}

// A new mailbox or enrollment cannot inherit an earlier approval,
// even on the same machine and even if the address still matches.
type harnessMailOrigin struct {
	generation *sidecarGeneration
	client     *MailClient
	source     harnessMailSource
	member     Id
	mailbox    Id
	draft      [sha256.Size]byte
}

// The store and the verified state a draft is planned over. The mail
// component binds a fresh copy of the same two on each of its passes, so
// the copy's address cannot tell a delivery that anything has changed.
type harnessMailSource struct {
	evs    *EvsClient
	engine *AclEngine
}

// The store and the verified state binding carries.
func harnessMailSourceOf(binding *MailBinding) harnessMailSource {
	return harnessMailSource{evs: binding.Evs, engine: binding.Engine}
}

// Only a checked loop call can obtain a binding. A parked call keeps
// this identity across the wait, independently of the agent's next turn.
type harnessReviewBinding struct {
	plan *harnessReviewPlan
	// Only a failed batch that actually created a kind 31 action holds this identity.
	failed     *HarnessReview
	mailOrigin harnessMailOrigin
	digest     [sha256.Size]byte
	preview    string
	detail     *SidecarActionDetail
	review     *harnessReviewAction
	released   bool
	// The person read a failed verdict in the run and chose Send anyway.
	chosen bool
	files  harnessReviewedFiles
	// The workspace they were read from: the run's own, or a later item's,
	// whose files reach the run's own when the item is delivered.
	workspace *harnessWorkspace
	// The enclave checkout the verdict judged, empty for a run with none.
	tree string
}

// Whether what the action was admitted on still stands. A passed verdict judged the files, so any change to them needs
// its own check. A person's Send anyway, in the run or as kind 31, rests on the action they were shown, whose digest,
// detail and preview releaseDelivery compares. The run's other work goes on while the action waits for them, or for an
// approval of its own (§49.8).
func (self *harnessReviewBinding) stands(ctx context.Context, agent *harnessAgent) bool {
	return self.review != nil || self.chosen || (self.files.matches(self.workspace) || self.files.matches(agent.workspace)) && agent.holdsReviewTree(ctx, self.tree)
}

// Copy available action data through the ordinary daemon renderer. Emit
// only the substantive fields, never the requester's words, keys or ids.
func (self *harnessAgent) reviewPreview(request *HarnessAuthorizeRequest) (string, error) {
	if request == nil || request.Effect == nil || request.Action == nil || request.Action.Action == nil ||
		request.Kind == SidecarActionDeliveryReview || request.Kind != SidecarActionKind(request.Action.Action.GetKind()) ||
		len(request.Template) != 0 || request.Uses > 1 || request.Action.Action.GetScope() {
		return "", ErrHarnessReviewBlocked
	}
	parsed, err := ParseStoredCanonicalAction(request.Action.Bytes)
	if err != nil || !proto.Equal(parsed.Action, request.Action.Action) || SidecarActionKind(parsed.Action.GetKind()) != request.Kind {
		return "", ErrHarnessReviewBlocked
	}
	raw := &protocol.ApprovalRequest{Uses: 1}
	if d := request.Detail; d != nil {
		raw.LocalPort, raw.Weight, raw.SocketName = d.LocalPort, d.Weight, d.SocketName
		raw.Alpn = slices.Clone(d.Alpn)
	}
	stored := &StoredApprovalRequest{Request: raw, Action: parsed}
	card := RenderApprovalRequest(stored)
	if card.Sealed {
		member, ok := self.harness.network.(*harnessSidecarNetwork)
		if !ok || member.sidecar == nil {
			return "", ErrHarnessReviewBlocked
		}
		if card.Version == canonicalActionVersionCompute {
			opened, err := member.sidecar.OpenActionDetail5(parsed)
			if err != nil {
				return "", ErrHarnessReviewBlocked
			}
			card = RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: stored, Detail: opened})
		} else {
			opened, err := member.sidecar.OpenActionDetail(parsed)
			if err != nil {
				return "", ErrHarnessReviewBlocked
			}
			card = RenderApprovalRequestDetail(stored, opened)
		}
	}
	if !card.Whole() || card.KindName == "" || len(card.Fields) == 0 {
		return "", ErrHarnessReviewBlocked
	}
	body := &deliveryReviewPreview{Kind: card.KindName, Fields: card.Fields}
	if request.Kind == SidecarActionMail {
		// ApprovalRender intentionally excludes an agent's summary and
		// the possibly truncated preview. Only the daemon's own immutable
		// draft, under the approved digest, can supply the actual message.
		effect, ok := request.Effect.(*mailSendEffect)
		if !ok || effect == nil || effect.content == nil || effect.content.draft == nil ||
			effect.content.raw != nil || !proto.Equal(effect.approved, parsed.Action) {
			return "", ErrHarnessReviewBlocked
		}
		draft := effect.content.draft
		plan := &mailSendPlan{fromAddress: parsed.Action.GetAlias(), recipients: parsed.Action.GetRecipients()}
		check, err := mailSendAction(draft, plan, DefaultMailSendSettings())
		if err != nil || !slices.Equal(check.Action.GetBodySha256(), parsed.Action.GetBodySha256()) ||
			agentMailAction(parsed.Action) && !slices.Equal(check.Bytes, parsed.Bytes) ||
			draft.Category || len(draft.Cc) != 0 || len(draft.Bcc) != 0 || draft.InReplyTo != "" || draft.ReplySubject != "" || len(draft.References) != 0 || len(draft.Files) != 0 || draft.Uses > 1 ||
			draft.From != plan.fromAddress || !slices.Equal(draft.To, plan.recipients) {
			return "", ErrHarnessReviewBlocked
		}
		body.Subject, body.Text = draft.Subject, draft.Text
	}
	if card.Compute != nil {
		body.Sections = card.Compute.Sections
	}
	encoded, err := json.Marshal(body)
	return string(encoded), err
}

// A completed review cannot outlive its original request or extend
// the first scheduled pause. Check again after any later gate or wait.
func (self *HarnessCall) currentReview(ctx context.Context, action *StoredCanonicalAction) bool {
	if ctx.Err() != nil || !self.timer.available() || self.reviewRequired && self.review == nil {
		return false
	}
	if self.review != nil && self.review.plan != nil && (!self.review.plan.current(ctx, self.agent) || !self.timer.available()) {
		return false
	}
	signed := self.review != nil && self.review.review != nil
	if !signed && self.reviewUntil.IsZero() {
		return true
	}
	if self.agent == nil || self.agent.harness == nil || self.agent.harness.clock == nil || self.run == nil {
		return false
	}
	now := self.agent.harness.clock.Now()
	if !self.reviewUntil.IsZero() && !now.Before(self.reviewUntil) {
		return false
	}
	if !signed {
		return true
	}
	approval := self.review.review.approval
	return approval != nil && approval.covers(action, self.run.Id(), approval.CallId, now)
}

// During execution a new request must describe exactly what was shown.
// A receipt for kind 31 releases this check alone. The underlying action
// still presents its own authority, approval, spend and one-use key.
func (self *HarnessCall) releaseDelivery(ctx context.Context, request *HarnessAuthorizeRequest) error {
	if !self.reviewRequired {
		return nil
	}
	bound := self.review
	if bound == nil || self.agent == nil || self.run == nil || request == nil || request.Action == nil ||
		request.mailOrigin != bound.mailOrigin || request.Action.PayloadSha256() != bound.digest || !request.Detail.Equal(bound.detail) || !bound.stands(ctx, self.agent) {
		return ErrHarnessReviewBlocked
	}
	preview, err := self.agent.reviewPreview(request)
	if err != nil || preview != bound.preview || !self.currentReview(ctx, request.Action) {
		return ErrHarnessReviewBlocked
	}
	if bound.review == nil || bound.released {
		return nil
	}
	outcome, err := self.run.authorize(ctx, bound.review.request(), self)
	if err != nil {
		return err
	}
	if !bound.review.released(outcome, request, self.run.Id(), self.agent.harness.clock.Now()) || !self.currentReview(ctx, request.Action) {
		return ErrHarnessReviewBlocked
	}
	bound.released = true
	return nil
}

// An immutable map for this batch alone. Identical tool ids on later
// turns cannot acquire an earlier turn's delivery permission.
type harnessReviewBatch map[string]*harnessReviewBinding

// Unforgeable context scope from the reviewed turn into its own calls.
type harnessReviewBatchKey struct{}

// Resolve the same built-in and the same tier as the invocation. This
// only prepares the canonical request. No approval or effect runs here.
func (self *harnessAgent) reviewTool(ctx context.Context, tc *HarnessPiToolCall) (*HarnessAuthorizeRequest, error) {
	tool, spec, ok := self.toolSet.tool(tc.Name)
	if !ok {
		return nil, ErrHarnessReviewBlocked
	}
	// what the call will do, as it was read and as the invocation gets it
	args, _, err := harnessJobArguments(tc)
	if err != nil {
		return nil, errHarnessAgentArguments
	}
	resolved := *tc
	resolved.Arguments, resolved.reading = args, nil
	if tc.Name == harnessToolUr {
		command, err := self.urInvocation(ctx, spec, args)
		if err != nil {
			return nil, err
		}
		tool, spec = command.tool, command.spec
		resolved.Name, resolved.Arguments = spec.Name, command.args
	}
	call := self.newLoopCall(self.run, &resolved)
	if err := CheckHumanInput(resolved.Name, resolved.Arguments); err != nil {
		return nil, err
	}
	tier, err := harnessCallTier(call, tool, resolved.Arguments)
	if err != nil || tier != HarnessToolTierOutward {
		return nil, err
	}
	if !slices.Contains(spec.Profiles, call.profile) || call.planFirst || ctx.Value(harnessReadOnlyKey{}) != nil {
		return nil, ErrHarnessReviewBlocked
	}
	outward, ok := tool.(HarnessOutwardTool)
	if !ok {
		return nil, ErrHarnessReviewBlocked
	}
	call.tier = tier
	call.parkable = nil
	request, err := outward.Outward(ctx, call, resolved.Arguments)
	if err != nil || request == nil || call.parkedDialog != nil {
		return nil, ErrHarnessReviewBlocked
	}
	return request, nil
}

// Collect all the previews before admitting any action from this turn.
// A retry goes onto a fresh branch and never runs the superseded calls.
func (self *harnessDeliveryReviewer) batch(ctx context.Context, message *HarnessPiMessage, calls []*HarnessPiToolCall, messages *[]*HarnessPiMessage) (harnessReviewBatch, bool, *harnessRunEnd) {
	agent := self.agent
	block := func() (harnessReviewBatch, bool, *harnessRunEnd) {
		return nil, false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: ErrHarnessReviewBlocked.Error()}
	}
	batch := harnessReviewBatch{}
	if message.StopReason() == HarnessPiStopLength {
		return batch, false, nil
	}
	admission := message.toolAdmission
	if admission == nil {
		admission = newHarnessToolSetAdmission(agent.toolSet, agent.contextStrength())
	}
	requests := map[string]*HarnessAuthorizeRequest{}
	previews := []string{}
	for _, tc := range calls {
		if tc == nil || tc.Id == "" {
			return block()
		}
		if agent.modelToolRefusal(ctx, admission, tc) != nil {
			continue
		}
		request, err := agent.reviewTool(ctx, tc)
		if err != nil {
			return block()
		}
		if request == nil {
			continue
		}
		if batch[tc.Id] != nil {
			return block()
		}
		preview, err := agent.reviewPreview(request)
		if err != nil {
			return block()
		}
		batch[tc.Id] = &harnessReviewBinding{plan: self.plan, mailOrigin: request.mailOrigin, digest: request.Action.PayloadSha256(), preview: preview, detail: request.Detail.clone()}
		requests[tc.Id] = request
		previews = append(previews, preview)
	}
	if len(batch) == 0 {
		return batch, false, nil
	}
	answer := message.Text()
	agent.amplifier.checks = agent.outcome(ctx, answer)
	if agent.amplifier.checks.status == "failed" || ctx.Err() != nil {
		return block()
	}
	retry, end := self.delivery(ctx, answer, previews, messages)
	if retry {
		return nil, true, nil
	}
	if end != nil && end.errorMessage != "Didn't pass review" {
		// nobody judged these actions, which go nowhere, and the person reads what kept the verdict, not that they failed one
		return nil, false, end
	}
	if self.last == nil || self.blocked || ctx.Err() != nil {
		return block()
	}
	for _, binding := range batch {
		binding.files, binding.workspace, binding.tree = self.files, agent.checkingWorkspace(), self.tree
	}
	if end == nil && self.last.Verdict.Pass {
		self.delivered = true
		return batch, false, nil
	}
	if self.last.Verdict.Pass {
		return block()
	}
	if agent.harness.ui.Attached(agent.run.Id()) {
		// A selection can never become a standing approval.
		title, card, err := harnessReviewQuestion(self.last, previews)
		if err != nil {
			return block()
		}
		options := []string{"Stop", "Send anyway"}
		if self.mayRetry() {
			options = append(options, "Retry")
		}
		response, err := agent.harness.ui.Ask(ctx, agent.run.Id(), agent.id, &HarnessUiRequest{Id: harnessReviewPromptPrefix + NewId().String(), Method: HarnessUiSelect, Title: title, Options: options, Review: card})
		choice := "Stop"
		if err == nil && response != nil && !response.Cancelled && response.Value != nil && slices.Contains(options, *response.Value) {
			choice = *response.Value
		}
		switch choice {
		case "Retry":
			retry, end := self.retry(ctx, self.last, messages)
			return nil, retry, end
		case "Send anyway":
			for _, binding := range batch {
				binding.chosen = true
			}
		default:
			// The person read the verdict and sent nothing, so the run reports that verdict as its result (§49.8).
			return nil, false, &harnessRunEnd{stopReason: HarnessStopCheckFailed, errorMessage: "Didn't pass review"}
		}
		self.delivered = true
		return batch, false, nil
	}
	if strings.TrimSpace(answer) == "" {
		answer = strings.Join(previews, "\n")
	}
	for id, request := range requests {
		target := batch[id]
		review, err := newHarnessReviewAction(agent.run.Id(), request, answer, target.preview, self.last, agent.harness.clock.Now(), time.Time{})
		if err != nil {
			return block()
		}
		target.review = review
		target.failed = self.last
	}
	self.delivered = true
	return batch, false, nil
}
