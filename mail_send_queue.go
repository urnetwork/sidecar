//go:build !sidecar_http && !ios_extension

// The queue step of a send on the legs that send internet mail (§15.10's step 4; MAIL-M9-01, MAIL-M9-02): the member's
// outbox under the bound signer and standing, its envelope sender the mailbox's bounce address, and the outbox's
// Lookup on the client's gate for kind mail, so a restart reconciles a reserved send with no caller alive.
// mail_send_queue_http.go is the page Worker's twin, which queues nothing. Also MailClient.SmtpMailbox, the member's
// mailbox as §14's sender and outbox runner reach it.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The outbox settings, the defaults where none were set.
func (self *MailClient) outboxSettings() *MailOutboxSettings {
	if self.settings.Outbox != nil {
		return self.settings.Outbox
	}
	return DefaultMailOutboxSettings()
}

// Registers kind mail's Lookup on gate, and mail_tls_unauthenticated's with it, once a gate, in place of those on an
// earlier gate. §16.6's gate refuses a kind with no registered Lookup before its Reserve, so a caller must never find
// gate marked before its Lookup stands there: the mark is set only once the registration has returned, and
// outboxLookupLock is held from the read of the mark to its setting, so a send racing a Bind's first registration on a
// gate waits for it rather than going to the gate before it. A closed client registers nothing, and a registration the
// client closed under takes back what it added.
func (self *MailClient) registerOutboxLookup(gate MailConfigGate) {
	if gate == nil {
		return
	}
	if !self.outboxLookupLock.TryLock() {
		// marks that this caller waits on another holding the lock: a registration in flight, or a read of the mark
		testHookBarrier("mail.outbox.lookup.wait", self.sidecarId.String())
		self.outboxLookupLock.Lock()
	}
	defer self.outboxLookupLock.Unlock()
	previous, register := func() (func(), bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.outboxLookupGate == gate {
			return nil, false
		}
		previous := self.outboxLookupRemove
		self.outboxLookupGate, self.outboxLookupRemove = nil, nil
		return previous, true
	}()
	if !register {
		return
	}
	if previous != nil {
		previous()
	}
	removeTlsAllow := gate.RegisterEffectLookup(SidecarActionMailTlsUnauthenticated, self.tlsAllowanceLookup)
	removeMail := gate.RegisterEffectLookup(SidecarActionMail, self.outboxLookup)
	remove := func() {
		removeMail()
		removeTlsAllow()
	}
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.outboxLookupGate, self.outboxLookupRemove = gate, remove
		return true
	}()
	if !kept {
		remove()
	}
}

// Kind mail's Lookup: the member's outbox's (MailOutbox.Lookup), uncertain where the mailbox cannot be read.
func (self *MailClient) outboxLookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	if len(effectKey) != mailEffectKeyByteCount {
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	}
	name := mailSendCheckpointName(effectKey)
	release, _ := self.trySendUse(name)
	if release == nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	defer release()
	outbox, err := self.memberOutbox(nil)
	outcome := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	if err == nil {
		outcome, err = outbox.Lookup(ctx, canonical, effectKey)
		if err != nil || outcome.State == ApprovalOutcomeDone {
			return outcome, err
		}
	}
	checkpoint, err := self.readSendCheckpoint(name)
	if err != nil {
		return &SidecarOutcome{State: ApprovalOutcomeUncertain}, nil
	}
	if checkpoint != nil {
		return checkpoint.outcome(), nil
	}
	return outcome, nil
}

// The outbox of this device's member's mailbox over the bound parts, standing read through standing.
func (self *MailClient) memberOutbox(standing MailOutboxStanding) (*MailOutbox, error) {
	binding, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	var sign SmtpOutboxSigner
	if binding.Sign != nil {
		sign = binding.Sign
	}
	outbox, err := NewMailOutbox(&MailOutboxArgs{
		// read-only in a downgrade's grace until the mail repos move (mail_grace.go)
		Waits: self.mailWaits,
		// on Community, through the write queue while the holder is away (D-SMTP-24; mail_store.go's write row)
		Store:    mailOutboxStore(parts.store(mailboxId)),
		Sign:     sign,
		Standing: standing,
		Settings: self.outboxSettings(),
		Clock:    self.clock,
	})
	if err != nil {
		return nil, err
	}
	outbox.client = self
	return outbox, nil
}

// The receipt of an earlier send under this effect key. A device with no writable member mailbox has no outbox.
func (self *MailClient) queuedSend(ctx context.Context, plan *mailSendPlan, effectKey []byte) (*MailOutboxQueued, error) {
	mailboxId, err := self.mailboxId()
	if errors.Is(err, ErrMailNoMailbox) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !plan.authority.Writes(self.sidecarId, mailboxId) {
		return nil, nil
	}
	outbox, err := self.memberOutbox(nil)
	if err != nil {
		return nil, err
	}
	return outbox.sendReceipt(ctx, effectKey)
}

// The member's outbox, its standing read once, as one send's queue: nil and the outcome its internet recipients
// answer where this device may queue none (mail_send.go's queue row), with what keeps it inside where that is known.
func (self *MailClient) prepareQueue(ctx context.Context, plan *mailSendPlan) (mailSendQueue, MailSendOutcome, *QuotaRefusal) {
	mailboxId, err := self.mailboxId()
	if err != nil || !plan.authority.Writes(self.sidecarId, mailboxId) {
		// an agent's or an unconsented device holds no outbox of its member's
		return nil, MailSendInternetWaits, nil
	}
	if plan.binding.Sign == nil {
		return nil, MailSendFailed, nil
	}
	if plan.binding.Standing == nil {
		return nil, MailSendInternetRefused, nil
	}
	status, err := plan.binding.Standing(ctx)
	if err != nil {
		// a standing not read queues nothing, and a send again may find it
		return nil, MailSendFailed, nil
	}
	if !mailOutboxStandingAllows(status) {
		return nil, MailSendInternetRefused, mailInternetLimitOf(status)
	}
	outbox, err := self.memberOutbox(func(ctx context.Context) (*AbuseStatus, error) { return status, nil })
	if err != nil {
		return nil, MailSendFailed, nil
	}
	// the envelope the edge derives for the From as the network's strict domains stand now (QD-1129); the sender asks
	// again at each connection, which a later mapping or unmapping of a strict-mode MX host moves
	sender, err := self.BounceSender(ctx, plan.fromDomain)
	if err != nil {
		return nil, MailSendFailed, nil
	}
	return &mailSendOutboxQueue{outbox: outbox, sender: sender}, "", nil
}

// What keeps mail inside a network whose standing sends none, nil where status says no more than that.
func mailInternetLimitOf(status *AbuseStatus) *QuotaRefusal {
	switch {
	case status == nil:
		return nil
	case !status.Verified:
		return &QuotaRefusal{LimitKey: "verification"}
	case status.InternetMailTimeMs != 0:
		return &QuotaRefusal{LimitKey: QuotaTextMailOutside, UntilMs: status.InternetMailTimeMs}
	case status.Standing == AbuseStandingProbation:
		return &QuotaRefusal{LimitKey: QuotaTextMailOutside}
	}
	return nil
}

// One send's queue: the outbox and the envelope sender.
type mailSendOutboxQueue struct {
	outbox *MailOutbox
	sender string
	sent   *mailSendCopy
}

// Pins the choice of store through the write, including a holder leaving after an online listing.
func (self *mailSendOutboxQueue) withSentCopy(ctx context.Context, sent *mailSendCopy) (context.Context, bool) {
	store, ok := self.outbox.store.(*mailEvsStore)
	if !ok || !store.outbox {
		return ctx, false
	}
	client := store.repo.client
	ctx, endpoint := client.http.withQueueEndpoint(ctx)
	if _, remote := client.cacheHolderOf(endpoint); !remote {
		return ctx, false
	}
	self.sent = sent
	return ctx, true
}

// See mailSendQueue.
func (self *mailSendOutboxQueue) queue(ctx context.Context, args *mailSendQueueArgs) (*MailOutboxQueued, MailSendOutcome, error) {
	queued, err := self.outbox.queue(ctx, &MailOutboxQueueArgs{
		EffectKey:        args.effectKey,
		Sender:           self.sender,
		Recipients:       args.recipients,
		Source:           args.message,
		Flags:            args.flags,
		Tl4Domains:       self.outbox.client.allowedTlsDomains(args.recipients),
		ApprovalNotAfter: args.notAfter,
	}, true, self.sent)
	switch {
	case err == nil:
		if runner := self.outbox.client.outboxRunner(); runner != nil && queued.Created {
			// it counts from now on, not from the runner's next look (Sidecar.EndingStopsMail)
			runner.setSending(args.effectKey, true)
		}
		return queued, MailSendQueued, nil
	case errors.Is(err, ErrMailSendUncertain), errors.Is(err, ErrMailSendCopyFailed):
		return nil, "", err
	case errors.Is(err, ErrMailOutboxStanding):
		return nil, MailSendInternetRefused, nil
	case errors.Is(err, ErrMailOutboxWaits):
		return nil, MailSendInternetWaits, nil
	}
	return nil, MailSendFailed, nil
}

// The member's mailbox as §14's sender and outbox runner reach it (SmtpSenderArgs.Mailbox,
// SmtpOutboxRunnerArgs.Mailbox): o/, or/, p/ and DSN deposits through MAIL's formats alone (mail_smtp_mailbox.go).
// ErrMailNoMailbox for a device with no mailbox of its own.
func (self *MailClient) SmtpMailbox() (SmtpMailbox, error) {
	binding, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return nil, err
	}
	deposit := mailSendDepositRepoOf(binding, parts, mailboxId)
	if deposit == nil {
		return nil, fmt.Errorf("%w: no deposit into the mailbox", ErrMailUnbound)
	}
	// on Community the outbox's store, which queues away from the holder and reads or/ at it for a hand-off (D-SMTP-24)
	return newMailSmtpMailbox(mailOutboxStore(parts.store(mailboxId)), deposit, self.BounceRecipient, self.outboxSettings(), self.clock), nil
}

// Removes the member's or/ records past their 30 days (§15.7; mailSmtpMailbox.RemoveExpiredOutcomes) and answers the
// count removed. A device with no mailbox of its own removes nothing.
func (self *MailClient) RemoveExpiredOutcomes(ctx context.Context) (int, error) {
	_, parts, err := self.bound()
	if err != nil {
		return 0, err
	}
	mailboxId, err := self.mailboxId()
	if errors.Is(err, ErrMailNoMailbox) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return newMailSmtpMailbox(parts.store(mailboxId), nil, nil, self.outboxSettings(), self.clock).RemoveExpiredOutcomes(ctx)
}

// The component's sweep of or/ (mail_component.go's outcomes row): while mail is on, once an OutcomeSweepInterval a
// run. A sweep that fails is logged and tried again at the next interval. While mail is on, the run's send watch, which
// raises mail_send from or/, runs too, started at the first such pass of each run (mail_send_result.go).
func (self *MailClient) passOutcomes(run *mailComponentRun) {
	if !self.Enabled() {
		return
	}
	self.followSends(run)
	now := self.clock.Now()
	due := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if now.Before(run.outcomeSweepTime) {
			return false
		}
		run.outcomeSweepTime = now.Add(self.outboxSettings().OutcomeSweepInterval)
		return true
	}()
	if !due {
		return
	}
	if err := self.sweepSendCheckpoints(run.ctx, now); err != nil {
		self.log.Warningf("[mail]expired send checkpoints were not all removed")
	}
	// a draft that answers an erased message goes, whether or not an app opens (mail_draft.go)
	if drafts, err := self.Drafts(run.ctx); err != nil {
		self.log.Warningf("[mail]the drafts were not looked through: %v", err)
	} else if err := self.sweepDraftFiles(drafts); err != nil {
		self.log.Warningf("[mail]files of drafts that are gone were not all removed: %v", err)
	}
	if _, err := self.RemoveExpiredOutcomes(run.ctx); err != nil {
		self.log.Warningf("[mail]expired send outcomes were not all removed: %v", err)
	}
}
