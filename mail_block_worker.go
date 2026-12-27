//go:build !ios_extension && !sidecar_http

// The holder grants one device a ten-minute claim. A lost claim cannot
// replace another device's result. An approved POST is an idempotent job,
// and one automatic reply has one effect key across devices and retries.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// A stable outbox identity across retries and claim transfers.
func (self *mailBlockDecision) effectKey() []byte {
	hash := sha256.New()
	hash.Write([]byte("mail-unsubscribe\x00"))
	hash.Write(self.Batch[:])
	hash.Write([]byte(self.Card.Key))
	return hash.Sum(nil)
}

// The final attempt time, measured from approval's first POST or Done for a reply.
func (self *mailBlockDecision) deadline() time.Time {
	if self.Card.Unsubscribe == "mailto" {
		return time.UnixMilli(self.Finished).Add(self.schedule().ReplyTimeout)
	}
	if self.FirstAttempt == 0 {
		return time.Time{}
	}
	return time.UnixMilli(self.FirstAttempt).Add(self.schedule().PostTimeout)
}

// Whether a device can claim this job now, including an abandoned claim.
func (self *mailBlockDecision) due(device Id, now time.Time) bool {
	if self.Finished == 0 || self.Unblocked != 0 || (self.Card.Decision != "unsubscribe_block" && self.Card.Decision != "unsubscribe") || (self.State != "pending" && self.State != "queued" && self.State != "approval") {
		return false
	}
	return self.freeOn(device) <= now.UnixMilli()
}

// When device may take the job up, in unix milliseconds. While the person has not answered, the job stays with the device
// that asked her: her yes is to that device's request, so another that took the job up would ask her once more, and
// nothing would leave on the yes she gave. None takes it up before her Done, by its own clock: one whose clock is far
// behind the deciding device's would lose the claim to it again at once, and she would be asked twice.
func (self *mailBlockDecision) freeOn(device Id) int64 {
	if self.State == "approval" && self.Claim == device {
		return self.NextTry
	}
	return max(self.NextTry, self.ClaimUntil, self.Finished)
}

// Reserves the job at the authoritative holder for ten minutes.
func (self *mailBlockBook) claim(ctx context.Context, record *mailBlockDecision, now time.Time) (*mailBlockDecision, error) {
	if !record.due(self.vault.sidecarId, now) {
		return nil, ErrMailBlockChoice
	}
	next := *record
	next.Claim = self.vault.sidecarId
	next.ClaimUntil = now.Add(self.vault.settings.blockSettings().ClaimTimeout).UnixMilli()
	if err := self.save(ctx, []*mailBlockDecision{&next}, true); err != nil {
		return nil, err
	}
	return &next, nil
}

// Records one terminal outcome without retaining response text or a server address.
func (self *mailBlockDecision) fail(reason string) {
	self.State = "failed"
	self.Failure = reason
	self.NextTry = 0
}

// Schedules another check without extending the retry window.
func (self *mailBlockDecision) next(now time.Time, wait time.Duration) {
	deadline := self.deadline()
	self.NextTry = now.Add(wait).UnixMilli()
	if deadline.IsZero() {
		return
	}
	self.NextTry = min(self.NextTry, deadline.UnixMilli())
	if !now.Before(deadline) {
		self.fail("timeout")
	}
}

// A redirect or permanent refusal stops here. A temporary failure uses D-BW-8's delays.
func (self *mailBlockDecision) postResult(now time.Time, status int) {
	self.Attempts++
	self.NextTry = 0
	switch {
	case 200 <= status && status < 300:
		self.State = "unsubscribed"
	case 300 <= status && status < 500 && status != 408 && status != 429:
		self.fail("refused")
	default:
		self.State = "pending"
		delays := self.schedule().PostRetryIntervals
		self.next(now, delays[min(self.Attempts-1, len(delays)-1)])
	}
}

// A new session that reports a different provider before any request can leave.
func (self *mailBlockDecision) differentExit(open FetchSessionOpener) FetchSessionOpener {
	return func(ctx context.Context) (FetchSession, error) {
		for range self.schedule().ExitAttemptMaxCount {
			session, err := open(ctx)
			if err != nil {
				return nil, err
			}
			route, ok := session.(interface{ Exit() (Id, string) })
			if ok {
				id, _ := route.Exit()
				if id != (Id{}) && id != self.LastExit {
					self.LastExit = id
					return session, nil
				}
			}
			session.Close()
		}
		return nil, ErrMailUnsubscribeEgress
	}
}

// Follows an existing delivery or queues one plain-text reply under the decision key.
func (self *MailClient) blockReply(ctx context.Context, record *mailBlockDecision, now time.Time) error {
	key := record.effectKey()
	mailbox, _, err := self.sendMailbox()
	if err != nil {
		return err
	}
	_, outcomes, err := mailbox.ReadSendOutcomes(ctx, key)
	if err != nil && !errors.Is(err, ErrSmtpMailboxNotFound) {
		return err
	}
	for _, outcome := range outcomes {
		switch outcome.Outcome {
		case SmtpOutcomeSent, SmtpOutcomeUnconfirmed:
			// an unconfirmed reply may have arrived, and is not sent twice
			record.State = "sent"
			return nil
		case SmtpOutcomeRefused, SmtpOutcomeFailed, SmtpOutcomeTooLarge, SmtpOutcomeTlsRefused, SmtpOutcomeCancelled:
			record.fail("delivery")
			return nil
		}
	}
	held, err := HoldWait(&HarnessWait{Row: "K-133", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "one of your computers to send it",
		Deadline: record.deadline()}, time.UnixMilli(record.Finished))
	if err != nil {
		return err
	}
	if held.Over(now) {
		if err := mailbox.RemoveOutbox(ctx, key); err != nil && !errors.Is(err, ErrSmtpMailboxNotFound) {
			return err
		}
		record.fail("timeout")
		return nil
	}
	if record.State == "queued" {
		record.next(now, self.settings.Vault.blockSettings().RetryInterval)
		return nil
	}
	args, err := mailBlockReply(record.Target)
	if err != nil {
		return err
	}
	args.From = record.Inbox
	kind := self.inboxAddressKinds(ctx)[strings.ToLower(args.From)]
	if kind != "admin" && kind != "id" {
		return ErrMailBlockChoice
	}
	plan, err := self.planSend(ctx, args)
	if err != nil {
		return err
	}
	if len(plan.outsideRecipients()) != 1 || self.mailWaits() {
		return ErrMailUnsubscribeEgress
	}
	// Done approved this single reply. Deliver through the ordinary sender
	// and its outbox, without granting a future spend to the recipient.
	result, err := self.deliverSend(ctx, plan, &mailSendContent{draft: args, replyDeadline: record.deadline()}, key, "")
	if err != nil {
		return err
	}
	if len(result.EffectKey) == 0 {
		return ErrMailUnsubscribeEgress
	}
	record.State = "queued"
	record.next(now, self.settings.Vault.blockSettings().RetryInterval)
	return nil
}

// Advances a claim without permitting an older owner to replace the outcome.
func (self *MailClient) blockWork(ctx context.Context, book *mailBlockBook, record *mailBlockDecision, now time.Time) error {
	current, err := book.claim(ctx, record, now)
	if err != nil {
		return err
	}
	if current.ruled() && !current.begun() {
		// the rule may be off, or the list opened, since the rule decided on it
		err = self.listRuleCovers(ctx, current)
	}
	switch {
	case err != nil:
	case current.Card.Unsubscribe == "mailto":
		err = self.blockReply(ctx, current, now)
	case current.Card.Unsubscribe == "post":
		if current.FirstAttempt != 0 && !now.Before(current.deadline()) || len(current.Refs) == 0 {
			current.fail("timeout")
			break
		}
		var ref MailMessageRef
		ref, err = ParseMailMessageRef(current.Refs[0])
		if err == nil {
			_, err = self.requestUnsubscribe(ctx, ref, &MailUnsubscribeArgs{Confirmed: true}, book, current)
			if current.State == "approval" && self.unsubscribeAnswered(ctx, err) {
				_, err = self.requestUnsubscribe(ctx, ref, &MailUnsubscribeArgs{Confirmed: true}, book, current)
			}
		}
		// The effect persisted this attempt under the claim, including an
		// interrupted response. No second approval is spent on its retries.
		if current.Claim == (Id{}) {
			return err
		}
	default:
		err = ErrMailBlockChoice
	}
	if err != nil {
		self.log.Infof("[mail]an unsubscribe has not left yet: %s", mailBlockReason(err))
		var pending *ApprovalPendingError
		switch {
		case errors.Is(err, errMailListRuleOver):
			// nothing was sent, and nothing will be
			current.State, current.NextTry = mailListRuleStopped, 0
		case errors.As(err, &pending):
			current.State = "approval"
			current.next(now, self.settings.Vault.blockSettings().RetryInterval)
			if current.State == "approval" {
				// this device keeps the job for as long as it goes on asking, and another takes it up once this one is gone
				current.ClaimUntil = now.Add(self.settings.Vault.blockSettings().ClaimTimeout).UnixMilli()
				return book.save(ctx, []*mailBlockDecision{current}, true)
			}
		case errors.Is(err, ErrApprovalDenied), errors.Is(err, ErrApprovalExpired), errors.Is(err, ErrApprovalCancelled),
			errors.Is(err, ErrApprovalRefused), errors.Is(err, ErrSidecarActionPolicy):
			current.fail("approval")
		case errors.Is(err, ErrMailBlockChoice), errors.Is(err, ErrMailUnsubscribeSignature),
			errors.Is(err, ErrMailUnsubscribeTarget), errors.Is(err, ErrMailUnsubscribeScope), errors.Is(err, ErrMailUnsubscribeHeader):
			current.fail("ineligible")
		default:
			current.next(now, self.settings.Vault.blockSettings().RetryInterval)
		}
	}
	current.Claim = Id{}
	current.ClaimUntil = 0
	return book.save(ctx, []*mailBlockDecision{current}, true)
}

// The errors whose texts are fixed, which the log may hold.
var mailBlockReasons = []error{
	ErrMailUnsubscribeConfirmation, ErrMailUnsubscribeScope, ErrMailUnsubscribeHeader, ErrMailUnsubscribeTarget, ErrMailUnsubscribeSignature,
	ErrMailUnsubscribeEgress, ErrMailUnsubscribeUncertain, ErrMailBlockChoice, ErrMailStoreConflict, ErrMailUnbound, ErrApprovalDenied, ErrApprovalExpired,
	ErrApprovalCancelled, ErrApprovalRefused, ErrApprovalNoState, ErrApprovalSpent, ErrApprovalUnknown, ErrSidecarActionPolicy, ErrSidecarActionInvalid,
	ErrSidecarEffectNotDone, ErrSidecarGateDenied, context.DeadlineExceeded, context.Canceled,
}

// Why a job was put off or ended, for the log: the texts of mailBlockReasons in err and the types of the rest, so that no
// list, address or server of the person's is in it.
func mailBlockReason(err error) string {
	reasons := []string{}
	var walk func(err error)
	walk = func(err error) {
		switch wrapped := err.(type) {
		case interface{ Unwrap() []error }:
			for _, inner := range wrapped.Unwrap() {
				walk(inner)
			}
			return
		case interface{ Unwrap() error }:
			if inner := wrapped.Unwrap(); inner != nil {
				walk(inner)
				return
			}
		}
		if slices.ContainsFunc(mailBlockReasons, func(reason error) bool { return errors.Is(reason, err) }) {
			reasons = append(reasons, err.Error())
		} else {
			reasons = append(reasons, fmt.Sprintf("%T", err))
		}
	}
	walk(err)
	return strings.Join(reasons, ", ")
}

// What a gate that files requests answers of one, the Sidecar's among them: its log asked first while the request waits.
type mailBlockApprovals interface {
	ApprovalStatus(ctx context.Context, approvalId Id) (*ApprovalStatus, error)
}

// Whether the person has answered the request that err waits on. The gate reads its requests' log only now and then, so
// a job that found no answer there would leave a whole RetryInterval after her yes.
func (self *MailClient) unsubscribeAnswered(ctx context.Context, err error) bool {
	var pending *ApprovalPendingError
	if !errors.As(err, &pending) {
		return false
	}
	binding, _, err := self.bound()
	if err != nil {
		return false
	}
	approvals, ok := binding.Gate.(mailBlockApprovals)
	if !ok {
		return false
	}
	status, err := approvals.ApprovalStatus(ctx, pending.ApprovalId)
	return err == nil && status.State != ApprovalStatusPending
}

// Applies only explicit verdicts to at most the twenty references saved with the card. One device trains a decision,
// under the claim its other jobs take: two at once would each find a message untaught and count it twice.
func (self *MailClient) trainBlock(ctx context.Context, book *mailBlockBook, record *mailBlockDecision, now time.Time) error {
	if record.Trained || record.Finished == 0 || record.Unblocked != 0 {
		return nil
	}
	verdict := ""
	switch {
	case record.Card.Decision == "keep":
		verdict = MailInboxVerdictNotSpam
	case record.Card.Decision == "block" && record.Card.Kind == "spam":
		verdict = MailInboxVerdictSpam
	default:
		return nil
	}
	held := now.UnixMilli() < record.ClaimUntil
	if held && record.Claim != self.sidecarId {
		return nil
	}
	if !held {
		claimed := *record
		claimed.Claim = self.sidecarId
		claimed.ClaimUntil = now.Add(self.settings.Vault.blockSettings().ClaimTimeout).UnixMilli()
		if err := book.save(ctx, []*mailBlockDecision{&claimed}, true); err != nil {
			return err
		}
		record = &claimed
	}
	for _, text := range record.Refs {
		ref, err := ParseMailMessageRef(text)
		if err != nil {
			return err
		}
		_, err = self.SetMessageFlags(ctx, []MailMessageRef{ref}, &MailInboxFlags{Verdict: verdict, fromBlock: true})
		if errors.Is(err, ErrMailViewEntryAbsent) {
			// erased since her choice: it teaches nothing, and the card's others still do
			continue
		}
		if err != nil {
			return err
		}
	}
	next := *record
	next.Trained = true
	next.Claim = Id{}
	next.ClaimUntil = 0
	return book.save(ctx, []*mailBlockDecision{&next}, true)
}

// Refreshes receiver state and processes due jobs, returning the next wake interval.
// Barrier mail.block.pass.before, keyed by this device's sidecar, sits before anything is read.
func (self *MailClient) passMailBlocks(run *mailComponentRun) time.Duration {
	if self.sidecar == nil {
		return 0
	}
	testHookBarrier("mail.block.pass.before", self.sidecarId.String())
	if run.receiver != nil {
		self.followMailBlockShares(run)
	} else {
		self.stopMailBlockWatches(run)
	}
	binding, parts, state, err := self.state()
	if err != nil {
		return 0
	}
	var wait time.Duration
	if run.receiver != nil {
		leased := self.leaseMailBlocks(run, binding.Evs, parts, mailBlockSources(state, self.sidecarId, self.clock.Now()))
		wait = run.blockWatches.retry(self.settings.Vault.blockSettings(), leased)
		self.loadMailBlocks(run.ctx, state)
	}
	book, err := self.blockBook(run.ctx)
	if err != nil || len(book.decisions) == 0 {
		return wait
	}
	// the person blocked these senders before: what their receivers read is this device's to keep
	if err := self.publishMailBlocks(withStatementUpkeep(run.ctx), book); errors.Is(err, ErrDeviceSealNoReaderKey) {
		// a receiver that is away for a week holds up no unsubscribe, nor its end
		wait = cmp.Or(wait, self.settings.Vault.blockSettings().RetryInterval)
	} else if err != nil {
		return cmp.Or(wait, self.settings.Vault.blockSettings().RetryInterval)
	}
	now := self.clock.Now()
	for key, record := range book.decisions {
		if run.ctx.Err() != nil {
			return 0
		}
		if record.State == "sent" && record.Card.Unsubscribe == "mailto" && now.Before(record.deadline()) {
			// A late bounce revises history without another queue or claim.
			mailbox, _, err := self.sendMailbox()
			if err == nil {
				_, outcomes, err := mailbox.ReadSendOutcomes(run.ctx, record.effectKey())
				if err == nil && mailBlockBounced(outcomes) {
					failed := *record
					failed.fail("bounce")
					_ = book.save(run.ctx, []*mailBlockDecision{&failed}, true)
				}
			}
		}
		if err := self.trainBlock(run.ctx, book, record, now); err != nil {
			continue
		}
		if record.due(self.sidecarId, now) {
			_ = self.blockWork(run.ctx, book, record, now)
		}
		if err := self.labelListRule(run.ctx, book, book.decisions[key]); err != nil && run.ctx.Err() == nil {
			self.log.Warningf("[mail]a message a rule unsubscribed from has no label yet: %v", err)
		}
		next := book.decisions[key]
		if next.State == "pending" || next.State == "queued" || next.State == "approval" {
			remaining := time.UnixMilli(next.freeOn(self.sidecarId)).Sub(now)
			if remaining <= 0 {
				remaining = self.settings.Vault.blockSettings().RetryInterval
			}
			if wait == 0 || remaining < wait {
				wait = remaining
			}
		}
	}
	return mailBlockWait(wait, now, self.clock.Now())
}

// The wait a pass asks for once it ends at ended, of the wait it worked out from its start at began, zero for none: a
// server that kept a request waiting, or a phone asleep in the middle of one, puts no due job off.
func mailBlockWait(wait time.Duration, began time.Time, ended time.Time) time.Duration {
	if wait <= 0 {
		return 0
	}
	return max(time.Millisecond, wait-ended.Sub(began))
}

// B19 and the wizard apply the same score-independent proof. Show the
// action only on the latest delivery and never on spam or a group copy.
func (self *MailClient) checkUnsubscribeCard(ctx context.Context, ref MailMessageRef, method, target string) error {
	messages, own, selected, err := self.scanBlockMessages(ctx, ref.Id)
	if err != nil {
		return err
	}
	if selected != ref.String() {
		return ErrMailUnsubscribeScope
	}
	candidates := mailBlockCandidates(self.settings.Vault.blockSettings(), self.clock.Now(), messages, nil, own, selected)
	if len(candidates) != 1 || candidates[0].card.Unsubscribe != method {
		return ErrMailUnsubscribeScope
	}
	latest := candidates[0].messages[0]
	if latest.target != target {
		return ErrMailUnsubscribeTarget
	}
	for _, message := range candidates[0].messages {
		if message.ref == selected && message.received.Equal(latest.received) {
			return nil
		}
	}
	return ErrMailUnsubscribeScope
}

// A confirmed, signed mailto request queues one message. It creates no
// block and authorizes no further sends. Repeated taps on one message
// refer to the same job.
func (self *MailClient) queueUnsubscribeReply(ctx context.Context, ref MailMessageRef, item *mailBlockMessage) (*MailUnsubscribeResult, error) {
	book, err := self.blockBook(ctx)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(ref.String() + "\x00" + item.target))
	sender := mailBlockSender{Kind: "request", Value: mailBinaryName(digest[:])}
	if record := book.decisions[sender.key()]; record != nil {
		state := MailUnsubscribeStateQueued
		if record.State == "sent" {
			state = MailUnsubscribeStateSent
		}
		if record.State == "failed" {
			state = MailUnsubscribeStateRefused
		}
		return &MailUnsubscribeResult{State: state}, nil
	}
	now := self.clock.Now()
	record := &mailBlockDecision{
		Sender: sender, Device: self.sidecarId, Batch: NewId(), Created: now.UnixMilli(), Finished: now.UnixMilli(),
		Card: MailBlockCard{Key: sender.key(), Decision: "unsubscribe", Unsubscribe: "mailto"},
		Refs: []string{ref.String()}, State: "pending", Target: item.target, Inbox: item.inbox,
	}
	if err := book.save(ctx, []*mailBlockDecision{record}, true); err != nil {
		return nil, err
	}
	self.changedMailBlocks()
	return &MailUnsubscribeResult{State: MailUnsubscribeStateQueued}, nil
}

// A temporary deferral can still deliver. Only a permanent failure can
// replace the apparent success of an automatic reply.
func mailBlockBounced(outcomes []*SmtpDomainOutcome) bool {
	for _, outcome := range outcomes {
		switch outcome.Outcome {
		case SmtpOutcomeRefused, SmtpOutcomeFailed, SmtpOutcomeTooLarge, SmtpOutcomeTlsRefused:
			return true
		}
	}
	return false
}

// Jobs loaded by a mailbox use that mailbox's schedule. A standalone
// decision has no owner until it is saved.
func (self *mailBlockDecision) schedule() *MailBlockSettings {
	if self.settings == nil {
		return DefaultMailBlockSettings()
	}
	return self.settings
}
