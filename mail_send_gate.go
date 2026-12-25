//go:build !ios_extension

// §15.10's step 1 for a send that is an outward action (QD-853, owner decision 288; R-MAIL-1, I-8, I-9, I-13;
// MAIL-M9-01): a send naming any internet recipient, or a tainted run's (mail_send.go's gate row), waits on §5.4's gate
// as one mail_send action, whether Send's draft, a host's submission through ur daemon's mail.send
// (mail_send_daemon.go) or a mail client's on the submission port (MailClient.SubmitMessage). Each starts from the
// same plan, so a send the gate holds was refused for no shape, zone or From, and then:
//
//	action    MCP-M3-02's mail_send row: every recipient, Bcc included, distinct with its delivery spelling in the order Send names
//	          them (To, Cc, Bcc; a submission's envelope order); the From in its one form as from_alias; body_sha256,
//	          for a draft SHA-256 over the subject, a CRLF and the text as the draft gives them (a subject holds no line
//	          break, so its first CRLF ends it), for a submission SHA-256 over the message's bytes as submitted; and a
//	          preview of the subject and text within MailSendSettings.PreviewMaxByteCount, which an approver renders as
//	          untrusted text. The same draft or the same submitted bytes build the same action, so a send made again
//	          after `ur approve <id>` meets its decision, and one that changes anything is another action
//	gate      the run and agent a decision binds, the agent's words and a decision in hand, from the send's
//	          MailConfigActionArgs; a submission and a host's call carry none, which is no run and so untainted
//	          (§16.6's spend step 1). A same-uid process may submit as ur does (owner decision 47), and the gate still
//	          holds what is outward
//	standing  while the network may send no internet mail, a send to internet recipients alone answers internet_refused
//	          and nobody is asked: a decision spent on a refused send stays with that exact message (AU4), which could
//	          then not go once the account is verified (DESIGN-COMPUTE §48.4). The queue still reads the standing itself
//	outbox    a send to internet recipients alone from a device that holds no outbox of its member's answers
//	          internet_waits, and nobody is asked either: a yes would be spent here on a send that cannot go
//	template  a draft's uses of 2 or more, mail_send's (owner decision 613): beside the action, a template of the From
//	          and every recipient, the allowed set (NewMailTemplateAction), which the gate files for those uses in the
//	          action's place where no decision covers this mail (SidecarAction.Template), so the send answers
//	          *ApprovalPendingError with the template's id; once a person approves it, this draft sent again and each
//	          later one from the same From to a subset of them spend its uses, each its own action as ever
//	effect    once the gate passes it, the send planned again, so a From that policy no longer grants at the spend is
//	          refused there, and then its delivery under the use's effect key: the member part deposits and the
//	          internet part queues at o/<h>/<effect_key> (mail_outbox.go), created only if absent, so a run the gate
//	          repeats after its queue committed (AU4) reads the receipt before keeping or depositing again. The outbox's
//	          Lookup, which the client registers on its gate for kind mail, reconciles a reserved use at a restart
//	answer    the delivery's MailSendResult; *ApprovalPendingError while a person's decision is awaited; a retry of a
//	          send whose use is done answers its send_id alone, the effect not run again (AU4), and whether it missed a
//	          recipient, which its checkpoint keeps: a mail client that sends the same bytes again is not told 250 for
//	          mail that never went. A submission whose use tried nothing ends not_done, and its bytes sent again ask anew
//	holder    on Community, where another device holds the member's store, the effect is a SidecarEffectHolder: a send
//	          that spends an I-8 decision, to a recipient with no approval record, waits for the holder (D-SMTP-24,
//	          §16.6's spend step 3), refused retryably with its *EvsHolderOfflineError before any use is reserved, so
//	          nothing is kept, deposited or queued meanwhile. A send records approve, or a standing grant's, spends no
//	          decision and is not held here
//
// Nothing here logs an address, a subject or a byte of the text (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The mark a preview cut at its bound ends with, so an approver knows more follows.
const mailSendPreviewCutMark = "…"

// Runs a planned send through the gate (see the file header), answering its delivery once the gate passes it.
func (self *MailClient) gatedSend(ctx context.Context, plan *mailSendPlan, content *mailSendContent, actionArgs MailConfigActionArgs, replan func(context.Context) (*mailSendPlan, error)) (*MailSendResult, error) {
	gate := plan.binding.Gate
	if gate == nil {
		return nil, ErrSidecarGateDenied
	}
	self.registerOutboxLookup(gate)
	stored, err := self.plannedSendAction(plan, content)
	if err != nil {
		return nil, err
	}
	effect := &mailSendEffect{client: self, replan: replan, content: content, approved: stored.Action}
	action := &SidecarAction{
		Kind:      SidecarActionMail,
		Canonical: stored.Bytes,
		Risk:      CanonicalActionRisk(stored, SidecarRiskNormal, actionArgs.Risk),
		RunId:     actionArgs.RunId,
		AgentId:   actionArgs.AgentId,
		Summary:   actionArgs.Summary,
		Effect:    effect,
		mayAsk: func(ctx context.Context) error {
			if len(plan.outsideRecipients()) == len(plan.recipients) && !self.holdsOutbox(plan) {
				return errMailSendNoOutbox
			}
			return mailSendMayAsk(plan.binding, plan)(ctx)
		},
	}
	if content.draft != nil && 1 < content.draft.Uses {
		template, err := NewMailTemplateAction(plan.fromAddress, plan.recipients)
		if err != nil {
			return nil, err
		}
		action.Template = template.Bytes
		action.Uses = content.draft.Uses
	}
	testHookBarrier("mail.send.gate.before", "")
	// a paired device's act runs under the key its own gate reserved, this device's gate asked nothing (D-MAIL-22)
	err = mailRemoteActGateOf(gate).Authorize(mailCompletionAction(ctx, action), action, actionArgs.Decision)
	testHookBarrier("mail.send.gate.after", "")
	if errors.Is(err, errMailSendStanding) {
		return mailSendUnaskedResult(plan, MailSendInternetRefused), nil
	}
	if errors.Is(err, errMailSendNoOutbox) {
		return mailSendUnaskedResult(plan, MailSendInternetWaits), nil
	}
	if err != nil {
		return nil, err
	}
	outcome := action.Outcome
	switch {
	case outcome == nil:
		return nil, fmt.Errorf("%w: the gate answered no outcome", ErrMailSendUncertain)
	case outcome.State == ApprovalOutcomeDone:
		if result := effect.answer(); result != nil {
			return result, nil
		}
		var checkpoint *mailSendCheckpoint
		if len(outcome.effectKey) == mailEffectKeyByteCount {
			if checkpoint, err = self.readSendCheckpoint(mailSendCheckpointName(outcome.effectKey)); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, err)
			}
		}
		// Earlier gate rows may hold a different id from the queue, or none after removal.
		if replay, err := self.priorSend(ctx, plan, content, outcome.effectKey); err != nil || replay != nil {
			return replay.missing(checkpoint), err
		}
		if len(outcome.EffectRef) == 0 {
			replay, err := content.replayedSend(Id{}, nil)
			if err != nil {
				return nil, err
			}
			// neither the use nor the outbox names a send
			replay.missed = true
			return replay, nil
		}
		sendId, err := IdFromBytes(outcome.EffectRef)
		if err != nil {
			return nil, fmt.Errorf("%w: the recorded outcome names no send", ErrMailSendUncertain)
		}
		replay, err := content.replayedSend(sendId, nil)
		return replay.missing(checkpoint), err
	case outcome.State == ApprovalOutcomeNotDone:
		if result := effect.answer(); result != nil {
			// nothing was tried, and the result says why for each recipient
			return result, nil
		}
		if outcome.Err != nil {
			return nil, outcome.Err
		}
		return nil, ErrSidecarEffectNotDone
	case outcome.Err != nil:
		return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, outcome.Err)
	}
	return nil, ErrMailSendUncertain
}

// The action a planned send passes the gate as, a draft's or a submission's.
func (self *MailClient) plannedSendAction(plan *mailSendPlan, content *mailSendContent) (*StoredCanonicalAction, error) {
	if content.draft != nil {
		return mailSendAction(content.draft, plan, self.sendSettings())
	}
	return self.mailSubmitAction(content.raw, plan)
}

// Whether the gate holds a use of this very send (MailBinding.SendReserved).
func (self *MailClient) sendReserved(plan *mailSendPlan, content *mailSendContent, actionArgs MailConfigActionArgs) (bool, error) {
	held := plan.binding.SendReserved
	if held == nil {
		return false, nil
	}
	stored, err := self.plannedSendAction(plan, content)
	if err != nil {
		return false, err
	}
	return held(stored, actionArgs.RunId, actionArgs.AgentId), nil
}

// Whether err is the gate's own word on a send, a person's, a policy's or the action's, which the same action asked
// again would only meet again. Any other error says that a step failed, not that the send may not be.
func mailSendGateRefused(err error) bool {
	return slices.ContainsFunc([]error{
		ErrSidecarGateDenied, ErrSidecarActionInvalid, ErrSidecarActionPolicy, ErrSidecarApprovalNotEligible,
		ErrApprovalDenied, ErrApprovalCancelled, ErrApprovalExpired, ErrApprovalRefused, ErrApprovalSpent,
		ErrApprovalNoLookup, ErrApprovalTemplateUse, ErrSpendRefused,
	}, func(refusal error) bool { return errors.Is(err, refusal) })
}

// Every recipient of a send is outside the network, whose standing lets it send no internet mail now.
var errMailSendStanding = errors.New("the network may not send internet mail")

// Every recipient of a send is outside the network, and this device holds no outbox of its member's to queue it in.
var errMailSendNoOutbox = errors.New("this device queues no internet mail")

// Whether standing lets the network send internet mail (mail_outbox.go's header, the standing row).
func mailOutboxStandingAllows(status *AbuseStatus) bool {
	if status == nil || !status.Verified {
		return false
	}
	switch status.Standing {
	case AbuseStandingStandard, AbuseStandingTrusted, AbuseStandingRestricted:
		return true
	}
	return false
}

// SidecarAction.mayAsk of plan's send over binding (the file header's standing row): errMailSendStanding while the
// network may not send to any of its recipients. A standing that does not read asks as ever.
func mailSendMayAsk(binding *MailBinding, plan *mailSendPlan) func(context.Context) error {
	return func(ctx context.Context) error {
		if binding.Standing == nil || len(plan.outsideRecipients()) < len(plan.recipients) {
			return nil
		}
		if status, err := binding.Standing(ctx); err != nil || mailOutboxStandingAllows(status) {
			return nil
		}
		return errMailSendStanding
	}
}

// What a send stopped before anybody was asked answers, outcome for every recipient: nothing was kept or queued, so it
// has no send id.
func mailSendUnaskedResult(plan *mailSendPlan, outcome MailSendOutcome) *MailSendResult {
	result := &MailSendResult{}
	for _, address := range plan.recipients {
		result.Recipients = append(result.Recipients, &MailSendRecipient{Address: address, Outcome: outcome})
	}
	return result
}

// The mail_send action plan's send of args passes the gate as (the file header's action row), held to its kind's
// row by NewCanonicalAction.
func mailSendAction(args *MailSendArgs, plan *mailSendPlan, settings *MailSendSettings) (*StoredCanonicalAction, error) {
	bodyHash := sha256.New()
	io.WriteString(bodyHash, args.Subject)
	io.WriteString(bodyHash, "\r\n")
	io.WriteString(bodyHash, args.Text)
	return NewCanonicalAction(&protocol.CanonicalAction{
		Kind:       uint32(SidecarActionMail),
		Recipients: slices.Clone(plan.recipients),
		BodySha256: bodyHash.Sum(nil),
		Preview:    mailSendPreview(args, settings.PreviewMaxByteCount),
		Alias:      plan.fromAddress,
	})
}

// The mail_send action of a submitted message (the file header's action row): its bytes hashed whole, read through
// once a chunk at a time and never held (owner decision 815), its subject and first text part previewed.
func (self *MailClient) mailSubmitAction(message BlobSource, plan *mailSendPlan) (*StoredCanonicalAction, error) {
	parseSettings := self.settings.Ingest.Parse
	if parseSettings == nil {
		parseSettings = DefaultMailParseSettings()
	}
	parsed, err := func() (*MailParsed, error) {
		reader := NewBlobReader(message)
		defer reader.Close()
		return MailParseMessage(reader, parseSettings)
	}()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
	}
	bodySha256, err := mailSourceSha256(message)
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{
		Kind:       uint32(SidecarActionMail),
		Recipients: slices.Clone(plan.recipients),
		BodySha256: bodySha256,
		Preview:    mailSendPreview(&MailSendArgs{Subject: parsed.Subject, Text: parsed.Text}, self.sendSettings().PreviewMaxByteCount),
		Alias:      plan.fromAddress,
	})
}

// What an approver sees of the message: its subject, a blank line and its text, cut at a rune within maxByteCount
// bytes and then ending with mailSendPreviewCutMark where the mark fits.
func mailSendPreview(args *MailSendArgs, maxByteCount int) string {
	preview := "Subject: " + args.Subject + "\n\n" + args.Text
	if len(preview) <= maxByteCount {
		return preview
	}
	mark := mailSendPreviewCutMark
	if maxByteCount < len(mark) {
		mark = ""
	}
	cut := maxByteCount - len(mark)
	for 0 < cut && !utf8.RuneStart(preview[cut]) {
		cut -= 1
	}
	return preview[:cut] + mark
}

// A copy of args whose lists are its own, so the effect sends the draft the action was built over.
func mailSendCopyArgs(args *MailSendArgs) *MailSendArgs {
	copied := *args
	copied.To, copied.Cc, copied.Bcc = slices.Clone(args.To), slices.Clone(args.Cc), slices.Clone(args.Bcc)
	return &copied
}

// The latest not_after among the decisions a use spends under, whence its o/ entry's retry window: zero under a
// standing grant or a send records approve, which spend none.
func mailSendApprovalNotAfter(ctx context.Context) time.Time {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok {
		return time.Time{}
	}
	notAfter := time.Time{}
	for _, storedSigned := range spend.Decisions {
		decision, err := ParseStoredApprovalDecision(storedSigned)
		if err != nil || decision.Decision == nil {
			continue
		}
		if decisionNotAfter := time.UnixMilli(decision.Decision.GetNotAfterMillis()); notAfter.Before(decisionNotAfter) {
			notAfter = decisionNotAfter
		}
	}
	return notAfter
}

// A gated send's effect, which the gate runs once it passes the action (plan-MCP-effect-seam): the delivery of the
// content the action was built over under the use's effect key, its answer kept for gatedSend. Safe for concurrent
// use.
type mailSendEffect struct {
	client *MailClient
	// the send's plan made again at the spend, held to policy as it stands then
	replan   func(context.Context) (*mailSendPlan, error)
	content  *mailSendContent
	approved *protocol.CanonicalAction

	stateLock sync.Mutex
	result    *MailSendResult
}

// See SidecarEffect. A standing grant has no ledger row and acquires its own fresh key. A reserved use records its
// plan first, so an error after that point can be reconciled against its checkpoint and queue.
func (self *mailSendEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	var checkpointName string
	if len(effectKey) == 0 {
		effectKey = mailSendStandingEffectKey()
	} else if len(effectKey) == mailEffectKeyByteCount {
		checkpointName = mailSendCheckpointName(effectKey)
		release, err := self.client.lockSendUse(ctx, checkpointName)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, err)
		}
		defer release()
	}
	plan, err := self.replan(ctx)
	if err == nil && (plan.fromAddress != self.approved.GetAlias() || !slices.Equal(plan.recipients, self.approved.GetRecipients())) {
		err = errors.New("the delivery addresses changed after approval")
	}
	if err != nil {
		if checkpointName != "" {
			if held, readErr := self.client.readSendCheckpoint(checkpointName); readErr != nil || held != nil {
				return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, err)
			}
		}
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	result, err := self.client.deliverSend(ctx, plan, self.content, effectKey, checkpointName)
	if errors.Is(err, ErrMailSendUncertain) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	// a use on a device or presence decision approves its internet recipients from now on (owner decision 280)
	if spend, ok := ApprovalSpendFromContext(ctx); ok {
		queued := []string{}
		for _, recipient := range result.Recipients {
			// a same-network deposit waiting for its Community holder is no internet recipient (WaitingFor)
			if recipient.Outcome == MailSendQueued && recipient.WaitingFor == "" {
				queued = append(queued, recipient.Address)
			}
		}
		if result.replayed && 0 < len(result.EffectKey) {
			// the use's own envelope, queued by an earlier try whose answer never came: it went to all of them at once
			queued = plan.outsideRecipients()
		}
		if 0 < len(queued) {
			self.client.ApprovedRecipients().Record(ctx, plan.fromAddress, queued, spend.Decisions, spend.Action)
		} else {
			self.client.log.Infof("[mail]an approved send queued no internet mail, so it approves no recipient from now on: %d recipients, replayed %t",
				len(result.Recipients), result.replayed)
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.result = result
	}()
	if self.content.draft == nil && result.SendId == (Id{}) && !result.replayed {
		// no deposit, queue or copy was tried. A mail client sends the same bytes until they go, so the use must not answer
		// for them as done
		return nil, fmt.Errorf("%w: no recipient could be tried", ErrSidecarEffectNotDone)
	}
	// A sent copy alone does not prove delivery. A retry sees only this ref, without the first call's
	// per-recipient failures.
	if result.SendId != (Id{}) && (result.replayed || len(result.EffectKey) != 0 || len(result.Delivered()) != 0) {
		return result.SendId.Bytes(), nil
	}
	return nil, nil
}

var (
	_ SidecarEffectHolder  = (*mailSendEffect)(nil)
	_ SidecarReaskedEffect = (*mailSendEffect)(nil)
)

// SidecarReaskedEffect's: a submission whose use sent nothing may be asked for again, since a mail client only ever sends
// its message's same bytes. A draft's sender sends another.
func (self *mailSendEffect) AsksAgain() bool {
	return self.content != nil && self.content.draft == nil
}

// SidecarEffectHolder's (the file header's holder row): the holder of this device's current store as its storage
// status reads it, nil on a hosted store, one this device holds or one whose holder answers.
func (self *mailSendEffect) HolderAway() error {
	return storageStateHolderAway(self.client.storageState())
}

// What the effect's run answered, nil where it did not run.
func (self *mailSendEffect) answer() *MailSendResult {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.result
}
