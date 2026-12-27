//go:build !ios_extension

// The person's choice of a model that helps to find spam, and of who is told of spam (DESIGN §15.9's mail tools 2 and
// 3, §21.8; DESIGN-UI B18 and B20). It is one private file of the mailbox, vault/<h>/spam-choice, which only the
// owner's consented devices read and MCP's tools refuse, so it is the same on all of the person's devices.
//
//	the model    off, a model on this device, or one of the catalog's: in a TEE, a provider's, or behind the person's own
//	             key. It reads new mail of their inboxes and groups that the filter let through and they have not opened
//	             (mail_spam_choice_run.go), and can only move a message to Spam. Never a category's mail, a sign-in code,
//	             mail from somebody they wrote to or keep, or a message they decided on.
//	its verdict  a label of the message, spam-model:<model>, so every device and every mail app reads it alike. "Not
//	             spam" outranks it, as it does the filter, and teaches the filter. What the model let through wears
//	             spam-checked, so nothing is asked about twice.
//	the reports  URnetwork is told of spam that was sent through it, by the message's headers alone, once the person has
//	             read what a report sends, and unless they turned it off. The sender's provider is told only where they
//	             turned that on, by a mail of theirs that asks as any other (mail_spam_report.go).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The choice of this device's own model, whichever it is. Every other choice is a model's name in the catalog, and ""
// is the filter alone.
const MailSpamModelDevice = "device"

// The labels of the spam model and of the reports (MAIL-FORMAT.md): never a person's own.
const (
	// Before the name of the model that said spam.
	mailLabelSpamModelPrefix = "spam-model:"
	// The model read it and let it through.
	mailLabelSpamChecked = "spam-checked"
	// URnetwork was told of it.
	MailLabelSpamReported = "spam-reported"
	// A mail to its sender's provider was made, once: whether it goes out is the person's approval's to say.
	mailLabelSpamProviderAsked = "spam-provider-asked"
)

var (
	// A choice that is none, or a request the page doesn't make.
	ErrMailSpamInvalid = errors.New("mail_spam_invalid")
	// Another device changed the choice at the same time.
	ErrMailSpamChanged = errors.New("mail_spam_changed")
)

// Why the chosen model doesn't answer on this device now (MailSpamResult.NotHere).
const (
	MailSpamNoModel       = "no_model"
	MailSpamModelNotReady = "model_not_ready"
	MailSpamModelUnread   = "model_unread"
	// The person has to accept who reads what a model gets first: MailSpamResult.DisclosureId.
	MailSpamDisclosure = "disclosure"
	// The compute balance, a budget or the key's own limit is used up.
	MailSpamNoBalance = "no_balance"
	// The person's or the network's rules don't allow it, or the catalog no longer has it.
	MailSpamNotAllowed = "not_allowed"
	// It could not be asked: it is tried again.
	MailSpamNotReached = "not_reached"
	// It read as many messages today as it may.
	MailSpamDayLimit = "day_limit"
)

// The bounds of the model's work and of the reports. Every device of the member goes by the same.
type MailSpamChoiceSettings struct {
	// A message is asked about only this long after it came.
	LookbackTime time.Duration
	// Most messages in one look.
	AskMaxCount int
	// Most messages in 24 hours that a model off the device is asked about, over all of the person's devices.
	DayMaxCount int
	// How long one device alone asks a model off the device.
	LeaseTimeout time.Duration
	AskTimeout   time.Duration
	// Wait after an answer that didn't come, and before a device whose model can't answer looks again.
	RetryInterval      time.Duration
	ModelCheckInterval time.Duration
	// Most bytes of the message's text, and of one line of its head, that the model reads.
	TextMaxByteCount int
	LineMaxByteCount int
	// Most tokens of an answer: of this device's model, and of one that may think first.
	AnswerMaxTokenCount       int
	RemoteAnswerMaxTokenCount int
	// How long after "Spam" it is reported, so that Undo is in time, and how long after that it still may be.
	ReportDelay   time.Duration
	ReportTimeout time.Duration
	// Of the messages in Spam, those that came this long ago are looked at for a report.
	ReportLookbackTime time.Duration
	// Most bytes of a report: the route's own bound of one header block.
	ReportHeaderMaxByteCount int
	// Wait after URnetwork couldn't take a report.
	ReportRetryInterval time.Duration
	// Most reports in one look, and the wait before the next where there are more: the route takes 30 an hour.
	ReportMaxCount int
	// Most bytes of a message that goes to its sender's provider.
	ProviderMessageMaxByteCount int64
	ChoiceMaxByteCount          int
}

// Fresh settings.
func DefaultMailSpamChoiceSettings() *MailSpamChoiceSettings {
	return &MailSpamChoiceSettings{
		LookbackTime: 48 * time.Hour, AskMaxCount: 20, DayMaxCount: 500, LeaseTimeout: 10 * time.Minute, AskTimeout: 2 * time.Minute,
		RetryInterval: time.Minute, ModelCheckInterval: time.Hour, TextMaxByteCount: 2000, LineMaxByteCount: 200,
		AnswerMaxTokenCount: 16, RemoteAnswerMaxTokenCount: 512, ReportDelay: time.Minute, ReportTimeout: 7 * 24 * time.Hour,
		ReportLookbackTime: 30 * 24 * time.Hour, ReportHeaderMaxByteCount: 64 * 1024, ReportRetryInterval: 15 * time.Minute,
		ReportMaxCount: 10, ProviderMessageMaxByteCount: 10 * 1024 * 1024, ChoiceMaxByteCount: 4 * 1024,
	}
}

// The settings in force: the defaults where none are set.
func (self *MailVaultSettings) spamChoiceSettings() *MailSpamChoiceSettings {
	if self == nil || self.SpamChoice == nil {
		return DefaultMailSpamChoiceSettings()
	}
	return self.SpamChoice
}

// What vault/<h>/spam-choice holds, as JSON.
type mailSpamChoice struct {
	// "", MailSpamModelDevice or a name of the catalog, and when it was chosen, in Unix milliseconds: mail from before
	// is not read.
	Model string `json:"model,omitempty"`
	Since int64  `json:"since,omitempty"`
	// The one device that asks a model off the device now, and how many messages it was asked about since DayStart.
	LeaseDevice Id    `json:"lease_device,omitempty"`
	LeaseUntil  int64 `json:"lease_until,omitempty"`
	DayStart    int64 `json:"day_start,omitempty"`
	DayCount    int   `json:"day_count,omitempty"`
	// When the person read what a report sends and left reports on: 0 for never, and nothing is reported before.
	ReportsSince int64 `json:"reports_since,omitempty"`
	ReportsOff   bool  `json:"reports_off,omitempty"`
	// When they turned reports to the sender's provider on, 0 for off.
	ProviderSince int64 `json:"provider_since,omitempty"`

	version uint64
}

// Who says whether a message is spam: the chosen model, or a test's stand-in.
type mailSpamJudge interface {
	// Nil where model, a choice that isn't "", answers from this device now, else why it doesn't.
	ready(ctx context.Context, model string) error
	// Whether question, one message as mailSpamQuestion writes it, is spam, and the name of the model that said so. An
	// error is no answer, and the message is asked about again.
	spam(ctx context.Context, model string, question string) (bool, string, error)
}

// The client's parts of the spam model and the reports beside the choice. Safe for concurrent use.
type mailSpamParts struct {
	stateLock sync.Mutex
	// a test's judge, nil for the chosen model
	judge mailSpamJudge
	// why the last question got no answer, nil once one did
	failure error
	// messages that the fixed limits keep from the model, so their senders are looked up once
	limited map[Id]bool
	// when reports are looked for next, zero while nothing waits
	reportsDue time.Time
	// messages in Spam that weren't sent through URnetwork, or have nobody to tell, so they are read once
	unreported map[Id]bool
	// a mail to a sender's provider waits for the person's approval: one at a time
	providerAsking bool
}

// The path of the choice.
func mailSpamChoicePath() string { return mailShardedPath(mailVaultFamily, "spam-choice") }

// The choice as it stands, everything off where there is none.
func (self *MailVault) spamChoice(ctx context.Context) (*mailSpamChoice, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	content, version, err := self.store.Read(ctx, mailSpamChoicePath(), self.settings.spamChoiceSettings().ChoiceMaxByteCount)
	if errors.Is(err, ErrEvsPathAbsent) {
		return &mailSpamChoice{}, nil
	}
	if err != nil {
		return nil, err
	}
	choice := &mailSpamChoice{}
	if json.Unmarshal(content, choice) != nil {
		return nil, ErrMailSpamInvalid
	}
	choice.version = version
	return choice, nil
}

// Writes what change makes of the choice, over the newest one, and answers it. change's error writes nothing.
func (self *MailVault) changeSpamChoice(ctx context.Context, change func(choice *mailSpamChoice) error) (*mailSpamChoice, error) {
	for attempt := 0; ; attempt += 1 {
		choice, err := self.spamChoice(ctx)
		if err != nil {
			return nil, err
		}
		if err := change(choice); err != nil {
			return nil, err
		}
		content, err := json.Marshal(choice)
		if err != nil {
			return nil, err
		}
		versions, err := self.store.Write(ctx, []*mailStoreWrite{{Path: mailSpamChoicePath(), Content: content, IfVersion: choice.version}})
		if err == nil {
			choice.version = versions[0]
			return choice, nil
		}
		if !mailStoreConflictOn(err, mailSpamChoicePath()) {
			return nil, err
		}
		if self.settings.WriteRetryCount <= attempt {
			return nil, errors.Join(ErrMailSpamChanged, err)
		}
	}
}

// How many messages a model off the device was asked about in the 24 hours before now.
func (self *mailSpamChoice) askedToday(now time.Time) int {
	if now.UnixMilli()-self.DayStart < (24 * time.Hour).Milliseconds() {
		return self.DayCount
	}
	return 0
}

// The label of a message that model, as it is shown, said is spam: cut between characters where the name is long.
func mailSpamModelLabel(model string) string {
	end := min(len(model), MailFlagLabelMaxByteCount-len(mailLabelSpamModelPrefix))
	for 0 < end && end < len(model) && !utf8.RuneStart(model[end]) {
		end -= 1
	}
	return mailLabelSpamModelPrefix + model[:end]
}

// The model that said spam, by a message's labels: "" for none.
func mailSpamModelOf(labels []string) string {
	for _, label := range labels {
		if model, ok := strings.CutPrefix(label, mailLabelSpamModelPrefix); ok && model != "" {
			return model
		}
	}
	return ""
}

// Whether label is one of the spam model's or the reports'.
func mailLabelOfSpamChoice(label string) bool {
	return strings.HasPrefix(label, mailLabelSpamModelPrefix) || label == mailLabelSpamChecked || label == MailLabelSpamReported || label == mailLabelSpamProviderAsked
}

// labels as a person reads them, without those that only say what the model and the reports did.
func mailLabelsShown(labels []string) []string {
	return slices.DeleteFunc(append([]string{}, labels...), mailLabelOfSpamChoice)
}
