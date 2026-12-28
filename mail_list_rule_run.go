//go:build !ios_extension && !sidecar_http

// Burner's rule at work (mail_list_rule.go). A device of the person's that holds a model looks through their mail once
// in 24 hours, whichever device it is: it takes the lists that pass the fixed limits, asks its model about each, and
// writes the ones to leave as jobs of Block Wizard's worker (mail_block_worker.go), which sends each request once.
//
//	no model       nothing runs here. The page says why, and another of the person's devices may run the rule.
//	busy, refused  no answer. The look keeps what it has and goes on later, and no list is judged by a busy moment.
//	off            the look's push fails over the changed record, and a job not begun is dropped as it is taken up.

package sidecar

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Starts the generation's looks: one at each wake, which the component's passes send, and one at the time the last
// look named. stop ends and joins them.
func (self *MailClient) startListRules(run *mailComponentRun) (stop func()) {
	ctx, cancel := context.WithCancel(run.ctx)
	run.listRulesWake = make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// a look cut short, or a device with no model, is not tried before its time, whatever wakes it
		var retryTime time.Time
		mailRunPasses(ctx, self.clock, 0, run.listRulesWake, func() time.Duration {
			return self.passListRules(ctx, &retryTime)
		})
	}()
	return func() {
		cancel()
		<-done
	}
}

// Asks for a look soon. Never blocks.
func (self *mailComponentRun) wakeListRules() {
	select {
	case self.listRulesWake <- struct{}{}:
	default:
	}
}

// One look where it is due. How long until the next, 0 where only a wake brings it.
func (self *MailClient) passListRules(ctx context.Context, retryTime *time.Time) time.Duration {
	now := self.clock.Now()
	if now.Before(*retryTime) {
		return retryTime.Sub(now)
	}
	if self.mailWaits() || self.onlyWoken() {
		return 0
	}
	vault, err := self.Vault()
	if err != nil {
		return 0
	}
	settings := vault.settings.blockSettings().ruleSettings()
	record, err := vault.listRule(ctx, MailListRuleUnopened, false)
	if err != nil || record == nil || !record.Rule.On {
		return 0
	}
	if due := time.UnixMilli(record.Rule.LastRun).Add(settings.RunInterval); record.Rule.LastRun != 0 && now.Before(due) {
		return due.Sub(now)
	}
	judge := self.listRuleJudge()
	wait := settings.ModelCheckInterval
	if judge.ready(ctx) == nil {
		if err := self.runListRule(ctx, judge, MailListRuleUnopened); err == nil {
			self.changedMailBlocks()
			return settings.RunInterval
		}
		wait = settings.RetryInterval
	}
	if ctx.Err() != nil {
		return 0
	}
	*retryTime = self.clock.Now().Add(wait)
	return wait
}

// What the fixed limits leave of the person's lists, and the mail's own snapshot they were taken over.
func (self *MailClient) listRuleScan(ctx context.Context, ruleId string) (*mailBlockBook, []*mailBlockCandidate, error) {
	if self.sidecar != nil {
		release, err := self.sidecar.awaitWorkItem(ctx)
		if err != nil {
			return nil, nil, err
		}
		defer release()
	}
	book, err := self.blockBook(ctx)
	if err != nil {
		return nil, nil, err
	}
	messages, own, _, err := self.scanMailMessages(ctx, Id{}, true)
	if err != nil {
		return nil, nil, err
	}
	return book, book.listRuleCandidates(ruleId, self.clock.Now(), messages, own), nil
}

// One look through the mail (the file header). An error where it has to go on later: what it decided until then is
// written.
func (self *MailClient) runListRule(ctx context.Context, judge mailListJudge, ruleId string) error {
	book, candidates, err := self.listRuleScan(ctx, ruleId)
	if err != nil {
		return err
	}
	now := self.clock.Now()
	rule := book.listRule(ruleId, now)
	if !rule.Rule.On {
		return errMailListRuleOver
	}
	settings := book.vault.settings.blockSettings().ruleSettings()
	leaveMaxCount := settings.DayMaxCount - len(rule.Rule.leftToday(now))
	answers := []*mailListRuleAnswer{}
	leaveCount := 0
	var askErr error
	for _, candidate := range candidates {
		if leaveMaxCount <= leaveCount || settings.AskMaxCount <= len(answers) {
			break
		}
		leave := false
		leave, askErr = judge.leave(ctx, candidate)
		if askErr != nil {
			break
		}
		answer := &mailListRuleAnswer{candidate: candidate, state: mailListRuleDeclined}
		if leave {
			answer.state = "pending"
			leaveCount += 1
		}
		answers = append(answers, answer)
	}
	if askErr != nil && len(answers) == 0 {
		return askErr
	}
	state := *rule.Rule
	// at the store's holder: the day's count is one for all of the person's devices
	if err := book.saveListRule(ctx, rule, &state, answers, askErr == nil, self.clock.Now(), true); err != nil {
		return err
	}
	if askErr != nil && 0 < leaveCount {
		self.changedMailBlocks()
	}
	return askErr
}

// Nil while the rule still covers record's request, asked before it is first sent: the rule is on at the store's
// holder by the same turning on, the list waits, and the person neither opened it nor decided on it since.
func (self *MailClient) listRuleCovers(ctx context.Context, record *mailBlockDecision) error {
	vault, err := self.Vault()
	if err != nil {
		return err
	}
	settings := vault.settings.blockSettings().ruleSettings()
	if !record.ruled() || record.RuleGrant == (Id{}) || record.Kept || record.begun() || record.State != "pending" ||
		!self.clock.Now().Before(time.UnixMilli(record.Created).Add(settings.PendingTimeout)) {
		return errMailListRuleOver
	}
	rule, err := vault.listRule(ctx, record.RuleId, true)
	if err != nil {
		return err
	}
	if rule == nil || !rule.Rule.On || rule.Rule.Grant != record.RuleGrant {
		return errMailListRuleOver
	}
	decision, err := vault.blockRecord(ctx, record.listRuleSubject(), true)
	if err != nil {
		return err
	}
	opened, err := self.listRuleOpened(ctx, record.Refs)
	if err != nil {
		return err
	}
	if opened || decision != nil && decision.personDecided() {
		return errMailListRuleOver
	}
	return nil
}

// Whether the person opened any of refs' messages.
func (self *MailClient) listRuleOpened(ctx context.Context, refs []string) (bool, error) {
	view, _, _, err := self.inboxView(nil)
	if err != nil {
		return false, err
	}
	for _, text := range refs {
		ref, err := ParseMailMessageRef(text)
		if err != nil {
			return false, err
		}
		entry, err := view.Entry(ctx, ref.Month, ref.Id)
		if errors.Is(err, ErrMailViewEntryAbsent) {
			continue
		}
		if err != nil {
			return false, err
		}
		if entry.Flags != nil && entry.Flags.Seen {
			return true, nil
		}
	}
	return false, nil
}

// Puts the rule's label on the message whose link record's request used once the list took it, and takes it off where
// a reply bounced after.
func (self *MailClient) labelListRule(ctx context.Context, book *mailBlockBook, record *mailBlockDecision) error {
	if record == nil || !record.ruled() || len(record.Refs) == 0 {
		return nil
	}
	set := record.State == "unsubscribed" || record.State == "sent"
	if record.Labeled == set {
		return nil
	}
	ref, err := ParseMailMessageRef(record.Refs[0])
	if err != nil {
		return err
	}
	if err := self.setListRuleLabel(ctx, ref, mailLabelRulePrefix+record.RuleId, set); err != nil && !errors.Is(err, ErrMailViewEntryAbsent) {
		return err
	}
	next := *record
	next.Labeled = set
	return book.save(ctx, []*mailBlockDecision{&next}, true)
}

// Sets or clears a rule's label on one message of the person's own mailbox.
func (self *MailClient) setListRuleLabel(ctx context.Context, ref MailMessageRef, label string, set bool) error {
	flagRepoId, err := self.mailboxId()
	if err != nil {
		return err
	}
	// past every op the view reads of the month, as SetMessageFlags does it
	hlc := NewMailHlc(self.flagClock(flagRepoId))
	view, mailboxId, parts, err := self.inboxView(hlc)
	if err != nil {
		return err
	}
	if _, err := view.Entry(ctx, ref.Month, ref.Id); err != nil {
		return err
	}
	writer := NewMailFlagWriter(parts.store(mailboxId), hlc, self.sidecarId, self.settings.Store)
	if _, err := writer.Apply(ctx, []*MailFlagChange{{Month: ref.Month, MessageId: ref.Id, Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Set: set, Label: label}}); err != nil {
		return err
	}
	self.invalidateMonth(mailboxId, ref.Month)
	return nil
}
