//go:build !ios_extension

// Burner's rule "Unsubscribe from lists I never open" (DESIGN-THIRD-PASS.md entry 5, part C; DESIGN §15.9.2), its
// records and its fixed limits. The rule leaves a list the person never opens as Block Wizard would, one unsubscribe
// request, and doesn't block it.
//
//	the person    turns it on over the lists it would leave today, each of which they may take out. That is the standing
//	              approval of every request after. Off, no record of it is spent (mail_list_rule_run.go; record_gate_rule.go).
//	the limits    a list whose newest message has an unsubscribe that passes §15.9.2's checks, at least MessageMinCount
//	              messages in ScanDays days, none of them opened in any folder. Never a person's address, a receipt, a
//	              sign-in code, mail to a category or a group, a list a person decided on, or one the rule left before.
//	              At most DayMaxCount in 24 hours, over all of the person's devices.
//	the model     on this device then may only take lists out (mail_list_rule_model.go).
//
// Everything is in the mailbox's bw/ family beside the wizard's decisions, which only the owner's consented devices
// read and MCP's tools refuse: one record of the rule, under the sender kind "rule", and one for each list it decided
// on, under "rule_list" with the wizard's key of the sender as its value, so the wizard's own record of that sender
// stays as it is. The day's count is in the rule's record, which every decision writes with its lists in one
// conditional push: two devices can't both spend it, and one that turned the rule off stops the other's push.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// The one rule, as every surface names it.
const MailListRuleUnopened = "unopened_lists"

// The label of the message whose unsubscribe link a rule used, before the rule's id (MAIL-FORMAT.md).
const mailLabelRulePrefix = "rule:"

// The label of the message whose unsubscribe link MailListRuleUnopened used.
const MailLabelRuleUnopened = mailLabelRulePrefix + MailListRuleUnopened

var (
	// What the person was shown changed: the rule on another device, or a list in the preview. They look again.
	ErrMailListRuleChanged = errors.New("mail_rule_changed")
	// No such rule or list, or a request a rule doesn't take.
	ErrMailListRuleInvalid = errors.New("mail_rule_invalid")
	// No model answers on this device, so it can't show what the rule would do (MailListRule.NotHere says why).
	ErrMailListRuleNotHere = errors.New("mail_rule_not_here")
	// The model on this device was busy for as long as a preview waits.
	ErrMailListRuleBusy = errors.New("mail_rule_busy")
	// The rule is off, was turned on anew, or no longer decides on this list.
	errMailListRuleOver = errors.New("the rule no longer covers this list")
)

// The sender kinds of the rules' own records.
const (
	mailListRuleKind     = "rule"
	mailListRuleListKind = "rule_list"
)

// The states of a list that a rule sent nothing for.
const (
	// The model said no: asked again after DeclineDays.
	mailListRuleDeclined = "declined"
	// The rule was turned off, or the person let it decide anew, before anything was sent.
	mailListRuleStopped = "stopped"
)

// The rules' bounds. Every device of the member decides by the same.
type MailListRuleSettings struct {
	// Least messages of a list in the wizard's ScanDays.
	MessageMinCount int
	// Most lists left in any 24 hours, over all of the person's devices.
	DayMaxCount int
	// Time between two looks through the mail.
	RunInterval time.Duration
	// Wait after a look that the model, the mailbox or another call cut short.
	RetryInterval time.Duration
	// Wait before a device whose model can't answer is asked again.
	ModelCheckInterval time.Duration
	// Days before a list the model kept is asked about again.
	DeclineDays int
	// Days after an unsubscribe in which a list may still write before Block Wizard offers it.
	GraceDays int
	// A request not begun by then is dropped, and its list decided on anew.
	PendingTimeout time.Duration
	// Most lists the model is asked about in one look.
	AskMaxCount int
	// Longest wait for one answer.
	AskTimeout time.Duration
	// Wait before a person's preview asks again after another call took the model.
	AskRetryInterval time.Duration
	// Most tokens of one answer.
	AnswerMaxTokenCount int
	// Most subjects of a list the model reads, newest first.
	SubjectMaxCount int
	// Most bytes of a name, an address or a subject the model reads.
	TextMaxByteCount int
	// How long a preview may be agreed to.
	PreviewTimeout time.Duration
}

// Fresh settings.
func DefaultMailListRuleSettings() *MailListRuleSettings {
	return &MailListRuleSettings{
		MessageMinCount: 4, DayMaxCount: 10, RunInterval: 24 * time.Hour, RetryInterval: 15 * time.Minute, ModelCheckInterval: time.Hour,
		DeclineDays: 30, GraceDays: 10, PendingTimeout: 24 * time.Hour, AskMaxCount: 40, AskTimeout: 2 * time.Minute, AskRetryInterval: 2 * time.Second,
		AnswerMaxTokenCount: 16, SubjectMaxCount: 8, TextMaxByteCount: 200, PreviewTimeout: 30 * time.Minute,
	}
}

// Whether every bound can be kept.
func (self *MailListRuleSettings) valid() bool {
	return self != nil && 0 < self.MessageMinCount && 0 < self.DayMaxCount && 0 < self.RunInterval && 0 < self.RetryInterval && 0 < self.ModelCheckInterval &&
		0 <= self.DeclineDays && 0 <= self.GraceDays && 0 < self.PendingTimeout && 0 < self.AskMaxCount && 0 < self.AskTimeout && 0 < self.AskRetryInterval &&
		0 < self.AnswerMaxTokenCount && 0 < self.SubjectMaxCount && 0 < self.TextMaxByteCount && 0 < self.PreviewTimeout
}

// The rules' settings in force: the defaults where none are set.
func (self *MailBlockSettings) ruleSettings() *MailListRuleSettings {
	if self == nil || self.Rule == nil {
		return DefaultMailListRuleSettings()
	}
	return self.Rule
}

// What a rule's own record holds.
type mailListRuleState struct {
	On bool `json:"on,omitempty"`
	// Names this turning on, which each request made under it repeats.
	Grant Id `json:"grant,omitempty"`
	// When it was last turned on or off, in Unix milliseconds.
	Changed int64 `json:"changed,omitempty"`
	// When each list of the last 24 hours was decided to be left, in Unix milliseconds.
	Left []int64 `json:"left,omitempty"`
	// The last whole look through the mail.
	LastRun int64 `json:"last_run,omitempty"`
}

// The part of Left in the 24 hours before now.
func (self *mailListRuleState) leftToday(now time.Time) []int64 {
	after := now.Add(-24 * time.Hour).UnixMilli()
	return slices.DeleteFunc(slices.Clone(self.Left), func(at int64) bool { return at <= after })
}

// The key of the rule's own record.
func mailListRuleSender(ruleId string) mailBlockSender {
	return mailBlockSender{Kind: mailListRuleKind, Value: ruleId}
}

// The key of what a rule decided on sender's list.
func mailListRuleListSender(sender mailBlockSender) mailBlockSender {
	return mailBlockSender{Kind: mailListRuleListKind, Value: sender.key()}
}

// Whether a rule decided on this record's list, and no person.
func (self *mailBlockDecision) ruled() bool {
	return self.Sender.Kind == mailListRuleListKind
}

// Whether a request for this list may have left the device.
func (self *mailBlockDecision) begun() bool {
	return self.FirstAttempt != 0 || self.State == "queued"
}

// The wizard's key of the sender whose list this record is about.
func (self *mailBlockDecision) listRuleSubject() mailBlockSender {
	kind, value, _ := strings.Cut(self.Sender.Value, ":")
	return mailBlockSender{Kind: kind, Value: value}
}

// Whether the person decided on this sender in Block Wizard, or is deciding now. Later leaves the choice open.
func (self *mailBlockDecision) personDecided() bool {
	return self.Finished == 0 || self.Card.Decision != "later"
}

// One record as it stands, nil where there is none. holder reads it at the store's holder, which refuses while it
// can't be reached: a request leaves only on the holder's word.
func (self *MailVault) blockRecord(ctx context.Context, sender mailBlockSender, holder bool) (*mailBlockDecision, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	limit := self.settings.blockSettings().DecisionMaxByteCount
	var content []byte
	var version uint64
	var err error
	if holder {
		content, version, err = mailStoreHolderOf(self.store).readAtHolder(ctx, sender.path(), limit)
	} else {
		content, version, err = self.store.Read(ctx, sender.path(), limit)
	}
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	record := &mailBlockDecision{}
	if json.Unmarshal(content, record) != nil || record.Sender != sender {
		return nil, errMailBlockInvalid
	}
	record.settings, record.version = self.settings.blockSettings(), version
	return record, nil
}

// The rule's record as blockRecord reads it, nil where the person never turned it on.
func (self *MailVault) listRule(ctx context.Context, ruleId string, holder bool) (*mailBlockDecision, error) {
	record, err := self.blockRecord(ctx, mailListRuleSender(ruleId), holder)
	if err == nil && record != nil && record.Rule == nil {
		return nil, errMailBlockInvalid
	}
	return record, err
}

// The rule's record in this snapshot, a new one that is off where there is none.
func (self *mailBlockBook) listRule(ruleId string, now time.Time) *mailBlockDecision {
	sender := mailListRuleSender(ruleId)
	record := self.decisions[sender.key()]
	if record != nil && record.Rule != nil {
		return record
	}
	// finished from the start, so it is never a card of the wizard's open batch
	return &mailBlockDecision{
		Card: MailBlockCard{Key: sender.key()}, Sender: sender, Batch: NewId(), Device: self.vault.sidecarId,
		Created: now.UnixMilli(), Finished: now.UnixMilli(), Rule: &mailListRuleState{},
	}
}

// Writes the rule on or off alone, whatever another device writes at once. No request is spent once it is off.
func (self *MailVault) turnOffListRule(ctx context.Context, ruleId string) error {
	for attempt := 0; ; attempt++ {
		record, err := self.listRule(ctx, ruleId, false)
		if err != nil || record == nil || !record.Rule.On {
			return err
		}
		next, state := *record, *record.Rule
		state.On, state.Grant, state.Changed = false, Id{}, self.clock.Now().UnixMilli()
		next.Rule, next.Device = &state, self.sidecarId
		book := &mailBlockBook{vault: self, decisions: map[string]*mailBlockDecision{}}
		err = book.save(ctx, []*mailBlockDecision{&next}, false)
		if err == nil || !mailStoreConflictOn(err, next.Sender.path()) || attempt >= self.settings.WriteRetryCount {
			return err
		}
	}
}

// Who may take a list out after the fixed limits: a model on this device, or a test's stand-in.
type mailListJudge interface {
	// Nil where a model answers on this device now, else why none does, as infer_local_question.go's errors say it.
	ready(ctx context.Context) error
	// Whether candidate's list may be left. An error is no answer, and the list is asked about again.
	leave(ctx context.Context, candidate *mailBlockCandidate) (bool, error)
}

// The client's rule parts beside its records. Safe for concurrent use.
type mailListRuleParts struct {
	stateLock sync.Mutex
	// a test's judge, nil for this device's model
	judge mailListJudge
	// the lists a person is being shown before they turn the rule on, one preview at a time
	preview *mailListRulePreviewing
}

// One preview, on the device that shows it.
type mailListRulePreviewing struct {
	review string
	ruleId string
	start  time.Time
	// the revision of the rule it was made over
	rule *mailBlockDecision
	// the most lists the rule may still leave today
	leaveMaxCount int
	candidates    []*mailBlockCandidate

	// held through one question, so two callers ask two
	askLock sync.Mutex
	// one for each list asked about, in the candidates' order
	answers []*mailListRuleAnswer
}

// What was decided on one list.
type mailListRuleAnswer struct {
	candidate *mailBlockCandidate
	// "pending" to leave it, "kept" where the person took it out, or mailListRuleDeclined
	state string
}

// The record of answer, one for each list, over an earlier one of the same list.
func (self *mailBlockBook) listRuleRecord(ruleId string, grant Id, answer *mailListRuleAnswer, now time.Time) *mailBlockDecision {
	candidate := answer.candidate
	latest := candidate.messages[0]
	record := &mailBlockDecision{
		RuleId: ruleId, RuleGrant: grant, Card: candidate.card, Sender: mailListRuleListSender(candidate.sender), Batch: NewId(), Device: self.vault.sidecarId,
		Created: now.UnixMilli(), Finished: now.UnixMilli(), Inbox: latest.inbox, Target: latest.target, SubscribeUrl: latest.subscribe,
		State: answer.state, Kept: answer.state == "kept",
	}
	record.Card.Key = record.Sender.key()
	record.Card.Decision = "unsubscribe"
	for _, message := range candidate.messages[:min(len(candidate.messages), self.vault.settings.blockSettings().ReferenceMaxCount)] {
		record.Refs = append(record.Refs, message.ref)
	}
	if previous := self.decisions[record.Card.Key]; previous != nil {
		record.version = previous.version
	}
	return record
}

// Writes rule and what it decided in one conditional push: all of it, or nothing where another device wrote either.
// done says the look went through all it had to. holder as mailBlockBook.save's.
func (self *mailBlockBook) saveListRule(ctx context.Context, rule *mailBlockDecision, state *mailListRuleState, answers []*mailListRuleAnswer, done bool, now time.Time, holder bool) error {
	state.Left = state.leftToday(now)
	records := []*mailBlockDecision{}
	for _, answer := range answers {
		if answer.state == "pending" {
			state.Left = append(state.Left, now.UnixMilli())
		}
		records = append(records, self.listRuleRecord(rule.Sender.Value, state.Grant, answer, now))
	}
	if self.vault.settings.blockSettings().ruleSettings().DayMaxCount < len(state.Left) {
		return ErrMailListRuleInvalid
	}
	if done {
		state.LastRun = now.UnixMilli()
	}
	next := *rule
	next.Rule, next.Device = state, self.vault.sidecarId
	return self.save(ctx, append(records, &next), holder)
}

// The lists that pass the fixed limits, the most unopened mail first. messages are the scan of every folder, so a
// message the person opened and then moved away counts as opened.
func (self *mailBlockBook) listRuleCandidates(ruleId string, now time.Time, messages []*mailBlockMessage, own map[string]bool) []*mailBlockCandidate {
	settings := self.vault.settings.blockSettings()
	limits := *settings
	limits.MessageMinCount = max(settings.MessageMinCount, settings.ruleSettings().MessageMinCount)
	return slices.DeleteFunc(mailBlockCandidates(&limits, now, messages, nil, own, ""), func(candidate *mailBlockCandidate) bool {
		card := &candidate.card
		if card.Kind != "list" || card.Opened != 0 || !card.Verified || (card.Unsubscribe != "post" && card.Unsubscribe != "mailto") || candidate.messages[0].target == "" {
			return true
		}
		return self.listRuleDecided(ruleId, candidate, now, limits.MessageMinCount)
	})
}

// Whether a person, or the rule before, decided on candidate's list, so the rule leaves it alone.
func (self *mailBlockBook) listRuleDecided(ruleId string, candidate *mailBlockCandidate, now time.Time, messageMinCount int) bool {
	senders := []mailBlockSender{candidate.sender}
	for _, message := range candidate.messages {
		address, domain := mailBlockAddress(message.address)
		organization, _ := mailRegistrableDomain(domain)
		for _, sender := range []mailBlockSender{{Kind: "address", Value: address}, {Kind: "domain", Value: domain}, {Kind: "domain", Value: organization}} {
			if sender.Value != "" && !slices.Contains(senders, sender) {
				senders = append(senders, sender)
			}
		}
	}
	for _, sender := range senders {
		if record := self.decisions[sender.key()]; record != nil && record.personDecided() {
			return true
		}
	}
	for _, record := range self.decisions {
		// the person asked this list themselves, from one of its messages
		if record.Sender.Kind == "request" && slices.ContainsFunc(candidate.messages, func(message *mailBlockMessage) bool {
			return record.Target == message.target || slices.Contains(record.Refs, message.ref)
		}) {
			return true
		}
	}
	record := self.decisions[mailListRuleListSender(candidate.sender).key()]
	switch {
	case record == nil:
		return false
	case record.Kept:
		return true
	case record.State == mailListRuleStopped:
		return false
	case record.State == mailListRuleDeclined:
		return now.Before(time.UnixMilli(record.Finished).AddDate(0, 0, self.vault.settings.blockSettings().ruleSettings().DeclineDays))
	case record.Released != 0:
		// left once, and the person lets the rule decide anew: only on mail that came since
		count := 0
		for _, message := range candidate.messages {
			if time.UnixMilli(record.Released).Before(message.received) {
				count += 1
			}
		}
		return count < messageMinCount
	case record.State == "pending" && !record.begun():
		// waits under the rule as it is on now. One of an earlier turning on is never sent.
		rule := self.listRule(ruleId, now)
		return rule.Rule.On && rule.Rule.Grant == record.RuleGrant
	}
	// unsubscribed from once
	return true
}

// Whether the wizard leaves candidate out for a rule's sake: a list the person told the rule to keep, one whose
// request is on its way, and one just left, which may still write for some days.
func (self *mailBlockBook) listRuleHides(candidate *mailBlockCandidate) bool {
	record := self.decisions[mailListRuleListSender(candidate.sender).key()]
	if record == nil {
		return false
	}
	switch record.State {
	case "pending", "queued":
		return true
	case "unsubscribed", "sent":
		grace := time.UnixMilli(record.Finished).AddDate(0, 0, self.vault.settings.blockSettings().ruleSettings().GraceDays)
		return record.Kept || !grace.Before(candidate.messages[0].received)
	}
	return record.Kept
}

// Keeps one of the rule's lists from now on, or lets the rule decide on it anew. Keeping stops a request not yet sent.
func (self *mailBlockBook) keepListRule(ctx context.Context, key string, kept bool) error {
	record := self.decisions[key]
	if record == nil || !record.ruled() || record.State == mailListRuleDeclined {
		return ErrMailListRuleInvalid
	}
	if record.Kept == kept {
		return nil
	}
	next := *record
	next.Kept = kept
	switch {
	case kept && (record.State == "pending" && !record.begun() || record.State == mailListRuleStopped):
		next.State, next.Claim, next.ClaimUntil, next.NextTry = "kept", Id{}, 0, 0
	case !kept && record.State == "kept":
		next.State = mailListRuleStopped
	}
	if !kept {
		next.Released = self.vault.clock.Now().UnixMilli()
	}
	return self.save(ctx, []*mailBlockDecision{&next}, false)
}

// Whether record is a list the rule asks to be left out of the history: nothing was sent, and nobody kept it.
func (self *mailBlockDecision) listRuleSilent() bool {
	return self.ruled() && (self.State == mailListRuleDeclined || self.State == mailListRuleStopped)
}

// MailListRule.NotHere's values.
const (
	// The device can't run a model.
	MailListRuleNoModel = "no_model"
	// It can, and its model isn't downloaded.
	MailListRuleModelNotReady = "model_not_ready"
	// What it can run wasn't read this time.
	MailListRuleModelUnread = "model_unread"
)

// The rule as the person reads it.
type MailListRule struct {
	Id string `json:"id"`
	On bool   `json:"on"`
	// Why the rule doesn't run on the device that answers, empty where it does: MailListRuleNoModel,
	// MailListRuleModelNotReady or MailListRuleModelUnread.
	NotHere string `json:"not_here,omitempty"`
	// Lists it unsubscribed from, in all and in the last 24 hours.
	DoneCount  int32 `json:"done_count"`
	TodayCount int32 `json:"today_count"`
	// The last whole look, in Unix milliseconds, 0 for none.
	LastRun         int64 `json:"last_run,omitempty"`
	MessageMinCount int32 `json:"message_min_count"`
	WindowDays      int32 `json:"window_days"`
	DayMaxCount     int32 `json:"day_max_count"`
}

// The rule as this snapshot has it.
func (self *mailBlockBook) mailListRule(ruleId string, now time.Time) *MailListRule {
	settings := self.vault.settings.blockSettings()
	limits := settings.ruleSettings()
	state := self.listRule(ruleId, now).Rule
	rule := &MailListRule{
		Id: ruleId, On: state.On, LastRun: state.LastRun, TodayCount: int32(len(state.leftToday(now))),
		MessageMinCount: int32(max(settings.MessageMinCount, limits.MessageMinCount)), WindowDays: int32(settings.ScanDays), DayMaxCount: int32(limits.DayMaxCount),
	}
	for _, record := range self.decisions {
		if record.ruled() && record.RuleId == ruleId && (record.State == "unsubscribed" || record.State == "sent") {
			rule.DoneCount += 1
		}
	}
	return rule
}

// Whether a's and b's records are the same revision of the rule, so what the person saw is what stands.
func mailListRuleSame(a, b *mailBlockDecision) bool {
	return a.version == b.version && bytes.Equal(a.Rule.Grant[:], b.Rule.Grant[:]) && a.Rule.On == b.Rule.On
}
