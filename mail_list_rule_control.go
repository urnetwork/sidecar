//go:build !ios_extension && !sidecar_http

// The person's side of Burner's rule (mail_list_rule.go): the rule as it stands, the preview of the lists it would
// leave today, turning it on over that preview, turning it off, and keeping one list. The native and remote SDKs use
// the same operations over a confirmed app call, never as an agent's tool (cli's mail.rule).

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// One confirmed operation:
//
//	list          the rules
//	preview       starts a preview of rule_id's lists
//	preview_next  asks this device's model about the next list of review's preview
//	turn_on       turns the preview's rule on, leaving its lists but those of keep
//	turn_off      turns rule_id off, on every device
//	keep          keeps key's list from the rule where kept is true, else lets the rule decide on it anew
type MailListRuleRequest struct {
	Network string   `json:"network,omitempty"`
	Action  string   `json:"action"`
	RuleId  string   `json:"rule_id,omitempty"`
	Review  string   `json:"review,omitempty"`
	Keep    []string `json:"keep,omitempty"`
	Key     string   `json:"key,omitempty"`
	Kept    *bool    `json:"kept,omitempty"`
}

// The answer to an operation: the rules to list, turn_on and turn_off, a preview to the preview's two.
type MailListRuleResult struct {
	Rules   []*MailListRule      `json:"rules,omitempty"`
	Preview *MailListRulePreview `json:"preview,omitempty"`
}

// The lists a rule would leave today, as far as they are known.
type MailListRulePreview struct {
	// Names this preview for preview_next and turn_on.
	Review string `json:"review"`
	RuleId string `json:"rule_id"`
	// The lists it would leave, the most unopened mail first.
	Lists []*MailListRulePreviewList `json:"lists"`
	// How many lists the model was asked about, and how many it will be. Equal once Done.
	CheckedCount int32 `json:"checked_count"`
	ToCheckCount int32 `json:"to_check_count"`
	Done         bool  `json:"done"`
}

// One list of a preview.
type MailListRulePreviewList struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Address  string `json:"address"`
	Verified bool   `json:"verified"`
	// Messages in the wizard's window, none opened, and the newest one's time in Unix milliseconds.
	MessageCount int32 `json:"message_count"`
	LastMillis   int64 `json:"last_millis"`
}

// The one entry for the person's operations. Mixed or incomplete arguments are refused before anything is read.
func (self *MailClient) ListRuleRequest(ctx context.Context, request *MailListRuleRequest) (*MailListRuleResult, error) {
	if request == nil {
		return nil, ErrMailListRuleInvalid
	}
	named := request.Action == "preview" || request.Action == "turn_off"
	reviewed := request.Action == "preview_next" || request.Action == "turn_on"
	if named != (request.RuleId != "") || reviewed != (request.Review != "") || (request.Action == "keep") != (request.Key != "") ||
		(request.Action == "keep") != (request.Kept != nil) || request.Action != "turn_on" && len(request.Keep) != 0 ||
		named && request.RuleId != MailListRuleUnopened {
		return nil, ErrMailListRuleInvalid
	}
	result := &MailListRuleResult{}
	var err error
	switch request.Action {
	case "list":
	case "preview":
		result.Preview, err = self.startListRulePreview(ctx, request.RuleId)
		return result, err
	case "preview_next":
		result.Preview, err = self.nextListRulePreview(ctx, request.Review)
		return result, err
	case "turn_on":
		err = self.turnOnListRule(ctx, request.Review, request.Keep)
	case "turn_off":
		err = self.turnOffListRule(ctx, request.RuleId)
	case "keep":
		err = self.keepListRule(ctx, request.Key, *request.Kept)
	default:
		err = ErrMailListRuleInvalid
	}
	if err != nil {
		return nil, err
	}
	result.Rules, err = self.ListRules(ctx)
	return result, err
}

// The rules a person can turn on, each as it stands on all of their devices and on this one.
func (self *MailClient) ListRules(ctx context.Context) ([]*MailListRule, error) {
	book, err := self.blockBook(ctx)
	if err != nil {
		return nil, err
	}
	rule := book.mailListRule(MailListRuleUnopened, self.clock.Now())
	rule.NotHere = mailListRuleNotHere(self.listRuleJudge().ready(ctx))
	return []*MailListRule{rule}, nil
}

// Starts a preview in place of the one before. The fixed limits are applied here, and no list is asked about yet.
func (self *MailClient) startListRulePreview(ctx context.Context, ruleId string) (*MailListRulePreview, error) {
	if err := self.listRuleJudge().ready(ctx); err != nil {
		return nil, errors.Join(ErrMailListRuleNotHere, err)
	}
	book, candidates, err := self.listRuleScan(ctx, ruleId)
	if err != nil {
		return nil, err
	}
	now := self.clock.Now()
	settings := book.vault.settings.blockSettings().ruleSettings()
	rule := book.listRule(ruleId, now)
	preview := &mailListRulePreviewing{
		review: NewId().String(), ruleId: ruleId, start: now, rule: rule,
		leaveMaxCount: max(0, settings.DayMaxCount-len(rule.Rule.leftToday(now))),
		candidates:    candidates[:min(len(candidates), settings.AskMaxCount)],
	}
	func() {
		self.listRules.stateLock.Lock()
		defer self.listRules.stateLock.Unlock()
		self.listRules.preview = preview
	}()
	preview.askLock.Lock()
	defer preview.askLock.Unlock()
	return preview.viewWithLock(), nil
}

// The lists to leave so far.
func (self *mailListRulePreviewing) leavingWithLock() []*mailListRuleAnswer {
	return slices.DeleteFunc(slices.Clone(self.answers), func(answer *mailListRuleAnswer) bool { return answer.state != "pending" })
}

// Whether every list is asked about, or the day's most are found.
func (self *mailListRulePreviewing) doneWithLock() bool {
	return len(self.candidates) <= len(self.answers) || self.leaveMaxCount <= len(self.leavingWithLock())
}

// The preview as the person reads it.
func (self *mailListRulePreviewing) viewWithLock() *MailListRulePreview {
	preview := &MailListRulePreview{
		Review: self.review, RuleId: self.ruleId, Lists: []*MailListRulePreviewList{},
		CheckedCount: int32(len(self.answers)), ToCheckCount: int32(len(self.candidates)), Done: self.doneWithLock(),
	}
	if preview.Done {
		preview.ToCheckCount = preview.CheckedCount
	}
	for _, answer := range self.leavingWithLock() {
		card, latest := &answer.candidate.card, answer.candidate.messages[0]
		preview.Lists = append(preview.Lists, &MailListRulePreviewList{
			Key: card.Key, Name: card.Name, Address: latest.address, Verified: card.Verified, MessageCount: card.Messages, LastMillis: latest.received.UnixMilli(),
		})
	}
	return preview
}

// The preview that review names, while it may still be agreed to.
func (self *MailClient) listRulePreview(review string) (*mailListRulePreviewing, error) {
	timeout := self.settings.Vault.blockSettings().ruleSettings().PreviewTimeout
	now := self.clock.Now()
	self.listRules.stateLock.Lock()
	defer self.listRules.stateLock.Unlock()
	preview := self.listRules.preview
	if preview == nil || preview.review != review || !now.Before(preview.start.Add(timeout)) {
		return nil, ErrMailListRuleChanged
	}
	return preview, nil
}

// Asks the model about one more list. A person waits, so a question that another call went before is asked again until
// AskTimeout.
func (self *MailClient) nextListRulePreview(ctx context.Context, review string) (*MailListRulePreview, error) {
	preview, err := self.listRulePreview(review)
	if err != nil {
		return nil, err
	}
	preview.askLock.Lock()
	defer preview.askLock.Unlock()
	if preview.doneWithLock() {
		return preview.viewWithLock(), nil
	}
	settings := self.settings.Vault.blockSettings().ruleSettings()
	judge := self.listRuleJudge()
	candidate := preview.candidates[len(preview.answers)]
	until := self.clock.Now().Add(settings.AskTimeout)
	for {
		leave, err := judge.leave(ctx, candidate)
		if err == nil {
			answer := &mailListRuleAnswer{candidate: candidate, state: mailListRuleDeclined}
			if leave {
				answer.state = "pending"
			}
			preview.answers = append(preview.answers, answer)
			return preview.viewWithLock(), nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !inferLocalBusy(err) {
			return nil, err
		}
		if !self.clock.Now().Before(until) {
			return nil, errors.Join(ErrMailListRuleBusy, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.clock.After(settings.AskRetryInterval):
		}
	}
}

// Turns the preview's rule on. The lists the person saw and left in are left now, and are the first of the day's
// count. ErrMailListRuleChanged, with nothing written, where the rule or one of those lists changed since.
func (self *MailClient) turnOnListRule(ctx context.Context, review string, keepKeys []string) error {
	preview, err := self.listRulePreview(review)
	if err != nil {
		return err
	}
	preview.askLock.Lock()
	defer preview.askLock.Unlock()
	if !preview.doneWithLock() {
		return ErrMailListRuleInvalid
	}
	leaving := preview.leavingWithLock()
	for _, key := range keepKeys {
		if !slices.ContainsFunc(leaving, func(answer *mailListRuleAnswer) bool { return answer.candidate.card.Key == key }) {
			return ErrMailListRuleInvalid
		}
	}
	book, err := self.blockBook(ctx)
	if err != nil {
		return err
	}
	now := self.clock.Now()
	settings := book.vault.settings.blockSettings()
	rule := book.listRule(preview.ruleId, now)
	if rule.Rule.On || !mailListRuleSame(rule, preview.rule) {
		return ErrMailListRuleChanged
	}
	answers := []*mailListRuleAnswer{}
	for _, answer := range preview.answers {
		// the preview's own answers stay as they are: a refused push may be looked at again
		next := *answer
		if answer.state == "pending" {
			if slices.Contains(keepKeys, answer.candidate.card.Key) {
				next.state = "kept"
			} else {
				refs := []string{}
				for _, message := range answer.candidate.messages {
					refs = append(refs, message.ref)
				}
				opened, err := self.listRuleOpened(ctx, refs)
				if err != nil {
					return err
				}
				if opened || book.listRuleDecided(preview.ruleId, answer.candidate, now, max(settings.MessageMinCount, settings.ruleSettings().MessageMinCount)) {
					return ErrMailListRuleChanged
				}
			}
		}
		answers = append(answers, &next)
	}
	state := *rule.Rule
	state.On, state.Grant, state.Changed = true, NewId(), now.UnixMilli()
	if err := book.saveListRule(ctx, rule, &state, answers, true, now, false); err != nil {
		conflict := &MailStoreConflictError{}
		if errors.As(err, &conflict) {
			return errors.Join(ErrMailListRuleChanged, err)
		}
		return err
	}
	func() {
		self.listRules.stateLock.Lock()
		defer self.listRules.stateLock.Unlock()
		if self.listRules.preview == preview {
			self.listRules.preview = nil
		}
	}()
	self.changedMailBlocks()
	return nil
}

// Turns the rule off. A request not begun is dropped, and one already sent finishes.
func (self *MailClient) turnOffListRule(ctx context.Context, ruleId string) error {
	vault, err := self.Vault()
	if err != nil {
		return err
	}
	if err := vault.turnOffListRule(ctx, ruleId); err != nil {
		return err
	}
	self.changedMailBlocks()
	return nil
}

// Keeps one list of the history from the rule, or lets the rule decide on it anew.
func (self *MailClient) keepListRule(ctx context.Context, key string, kept bool) error {
	book, err := self.blockBook(ctx)
	if err != nil {
		return err
	}
	if err := book.keepListRule(ctx, key, kept); err != nil {
		return err
	}
	self.changedMailBlocks()
	return nil
}
