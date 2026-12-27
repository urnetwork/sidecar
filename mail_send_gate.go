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
//	          preview of the message within MailSendSettings.PreviewMaxByteCount (mail_send_preview.go), which an approver
//	          renders as untrusted text. The same draft or the same submitted bytes build the same action, so a send made again
//	          after `ur approve <id>` meets its decision, and one that changes anything is another action
//	gate      the run and agent a decision binds, the agent's words and a decision in hand, from the send's
//	          MailConfigActionArgs; a submission and a host's call carry none, which is no run and so untainted
//	          (§16.6's spend step 1). A same-uid process may submit as ur does (owner decision 47), and the gate still
//	          holds what is outward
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
//	          send whose use is done answers its send_id and when it was sent, the effect not run again (AU4), but for
//	          one that surely nobody has, which asks anew (mail_send_stands.go)
//	taken back  the very mail that the person took back passes only by a yes to it alone given since: no use of a
//	          template, no schedule and no older approval sends it (mail_send_taken_back.go, record_gate_taken_back.go)
//	holder    on Community, where another device holds the member's store, the effect is a SidecarEffectHolder: a send
//	          that spends an I-8 decision, to a recipient with no approval record, waits for the holder (D-SMTP-24,
//	          §16.6's spend step 3), refused retryably with its *EvsHolderOfflineError before any use is reserved, so
//	          nothing is kept, deposited or queued meanwhile. A send records approve, or a standing grant's, spends no
//	          decision and is not held here
//
// Nothing here logs an address, a subject or a byte of the text (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Runs a planned send through the gate (see the file header), answering its delivery once the gate passes it.
func (self *MailClient) gatedSend(ctx context.Context, plan *mailSendPlan, content *mailSendContent, actionArgs MailConfigActionArgs, replan func(context.Context) (*mailSendPlan, error)) (*MailSendResult, error) {
	gate := plan.binding.Gate
	if gate == nil {
		return nil, ErrSidecarGateDenied
	}
	self.registerOutboxLookup(gate)
	var stored *StoredCanonicalAction
	var err error
	if content.draft != nil {
		stored, err = mailSendAction(content.draft, plan, self.sendSettings())
	} else {
		stored, err = self.mailSubmitAction(content.raw, plan)
	}
	if err != nil {
		return nil, err
	}
	effect := &mailSendEffect{client: self, plan: plan, replan: replan, content: content, approved: stored.Action}
	action := &SidecarAction{
		Kind:      SidecarActionMail,
		Canonical: stored.Bytes,
		Risk:      CanonicalActionRisk(stored, SidecarRiskNormal, actionArgs.Risk),
		RunId:     actionArgs.RunId,
		AgentId:   actionArgs.AgentId,
		Summary:   actionArgs.Summary,
		Effect:    effect,
		earlier:   actionArgs.earlier,

		asksPerson: content.draft != nil && content.draft.asksEach,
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
		replay, err := self.recordedSend(ctx, plan, content, outcome)
		if err != nil {
			return nil, err
		}
		replay.SentBefore, _ = outcome.DoneBefore()
		return replay, nil
	case outcome.State == ApprovalOutcomeNotDone:
		if outcome.Err != nil {
			return nil, outcome.Err
		}
		return nil, ErrSidecarEffectNotDone
	case outcome.Err != nil:
		return nil, fmt.Errorf("%w: %w", ErrMailSendUncertain, outcome.Err)
	}
	return nil, ErrMailSendUncertain
}

// The send a done use names whose effect did not run in this call.
func (self *MailClient) recordedSend(ctx context.Context, plan *mailSendPlan, content *mailSendContent, outcome *SidecarOutcome) (*MailSendResult, error) {
	// Earlier gate rows may hold a different id from the queue, or none after removal.
	if replay, err := self.priorSend(ctx, plan, content, outcome.effectKey); err != nil || replay != nil {
		return replay, err
	}
	if len(outcome.EffectRef) == 0 {
		return content.replayedSend(Id{}, nil)
	}
	sendId, err := IdFromBytes(outcome.EffectRef)
	if err != nil {
		return nil, fmt.Errorf("%w: the recorded outcome names no send", ErrMailSendUncertain)
	}
	return content.replayedSend(sendId, nil)
}

// The mail_send action plan's send of args passes the gate as (the file header's action row), held to its kind's
// row by NewCanonicalAction.
func mailSendAction(args *MailSendArgs, plan *mailSendPlan, settings *MailSendSettings) (*StoredCanonicalAction, error) {
	bodyHash := sha256.New()
	io.WriteString(bodyHash, args.Subject)
	io.WriteString(bodyHash, "\r\n")
	io.WriteString(bodyHash, args.Text)
	bodySha256 := bodyHash.Sum(nil)
	if args.InReplyTo != "" || 0 < len(args.References) || 0 < len(args.Files) {
		bodySha256 = mailSendPartsDigest(args)
	}
	return NewCanonicalAction(&protocol.CanonicalAction{
		Kind:       uint32(SidecarActionMail),
		Recipients: slices.Clone(plan.recipients),
		BodySha256: bodySha256,
		Preview:    mailSendPreviewOf(args).preview(settings.PreviewMaxByteCount),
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
		Preview:    mailSendPreviewOfSubmitted(parsed, plan.fromAddress).preview(self.sendSettings().PreviewMaxByteCount),
		Alias:      plan.fromAddress,
	})
}

// What the action over a message with files or a reply's thread hashes. Its first byte, which no text of UTF-8 has, sets
// it apart from every message without them, and one with files alone from one of a thread; each value's length goes before
// it, and the references' count before them.
func mailSendPartsDigest(args *MailSendArgs) []byte {
	sum := sha256.New()
	put := func(value []byte) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		sum.Write(size[:])
		sum.Write(value)
	}
	number := func(value int64) { put(binary.BigEndian.AppendUint64(nil, uint64(value))) }
	threaded := args.InReplyTo != "" || 0 < len(args.References)
	if threaded {
		sum.Write([]byte{0xfe})
	} else {
		sum.Write([]byte{0xff})
	}
	put([]byte(args.Subject))
	put([]byte(args.Text))
	if threaded {
		put([]byte(args.InReplyTo))
		number(int64(len(args.References)))
		for _, messageId := range args.References {
			put([]byte(messageId))
		}
	}
	for _, file := range args.Files {
		put([]byte(file.Name))
		put([]byte(file.Type))
		number(file.ByteCount)
		put(file.Sha256)
	}
	return sum.Sum(nil)
}

// A copy of args whose lists are its own, so the effect sends the draft the action was built over.
func mailSendCopyArgs(args *MailSendArgs) *MailSendArgs {
	copied := *args
	copied.To, copied.Cc, copied.Bcc = slices.Clone(args.To), slices.Clone(args.Cc), slices.Clone(args.Bcc)
	copied.References = slices.Clone(args.References)
	copied.Files = nil
	for _, file := range args.Files {
		if file == nil {
			// refused wherever it goes
			copied.Files = append(copied.Files, nil)
			continue
		}
		own := *file
		own.Sha256 = bytes.Clone(file.Sha256)
		copied.Files = append(copied.Files, &own)
	}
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
	// the send as it was planned before the gate, by which a mail that the person took back is told (TakenBack)
	plan *mailSendPlan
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
	if spend, ok := ApprovalSpendFromContext(ctx); ok && (self.content.draft == nil || !self.content.draft.asksEach) {
		queued := []string{}
		for _, recipient := range result.Recipients {
			// a same-network deposit waiting for its Community holder is no internet recipient (WaitingFor)
			if recipient.Outcome == MailSendQueued && recipient.WaitingFor == "" {
				queued = append(queued, recipient.Address)
			}
		}
		if 0 < len(queued) {
			self.client.ApprovedRecipients().Record(ctx, plan.fromAddress, queued, spend.Decisions, spend.Action)
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.result = result
	}()
	// A sent copy alone does not prove delivery. A retry sees only this ref, without the first call's
	// per-recipient failures.
	if result.SendId != (Id{}) && (result.replayed || len(result.EffectKey) != 0 || len(result.Delivered()) != 0) {
		return result.SendId.Bytes(), nil
	}
	return nil, nil
}

var _ SidecarEffectHolder = (*mailSendEffect)(nil)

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
