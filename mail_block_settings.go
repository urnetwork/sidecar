//go:build !ios_extension

// One member's Block Wizard settings. Devices sharing the mailbox use
// the same wire limits and worker schedule.
package sidecar

import "time"

// The owner, receiver and background jobs share these bounds.
type MailBlockSettings struct {
	// Number of cards approved together by Done.
	BatchSize int
	// Inbox and Spam lookback, counted in calendar days.
	ScanDays int
	// Time before an unblocked sender may be proposed again, in days.
	UnblockDays int
	// Distinct DMARC-aligned spam senders needed for a domain suggestion.
	DomainSenderMinCount int
	// Number of messages needed to suggest a sender or offer unsubscribe.
	MessageMinCount int
	// Subject previews per card.
	SubjectMaxCount int
	// Most message references retained per sender for training.
	ReferenceMaxCount int
	// Maximum encoded bytes in one mailbox choice.
	DecisionMaxByteCount int
	// Choices read at a time.
	DecisionReadCount int
	// Longest bracketed List-Id value, in bytes.
	ListIdMaxByteCount int
	// Most blocked identities the owner can publish.
	SenderMaxCount int
	// Smallest power-of-two padded tag set, including an inactive snapshot.
	TagMinCount int
	// Largest padded tag set a receiver accepts.
	TagMaxCount int
	// Maximum sealed snapshot size on the receiver repo.
	FileMaxByteCount int
	// Maximum bytes in a local monthly count record.
	CountsMaxByteCount int
	// Bytes and MIME parts read of a delivery notice in search of a returned reply.
	NoticeMaxByteCount int
	NoticePartMaxCount int
	// Holder's exclusive work claim before another device may take over.
	ClaimTimeout time.Duration
	// Deadline for one-click requests, measured from the first approved attempt.
	PostTimeout time.Duration
	// Deadline for an automatic reply, measured from Done.
	ReplyTimeout time.Duration
	// Recheck delay for an approval, sender or holder that is not ready.
	RetryInterval time.Duration
	// First wait of a receiver that could not follow a block set shared with it, twice as long each time to RetryInterval.
	LeaseRetryMinInterval time.Duration
	// Retry delays for transient POST failures. The last delay repeats.
	PostRetryIntervals []time.Duration
	// Most sessions to try in search of a different provider on a retry.
	ExitAttemptMaxCount int
	// The rules that unsubscribe for the person (mail_list_rule.go). Nil uses their defaults.
	Rule *MailListRuleSettings
	// How long a receiver waits for the block sets before it listens without them. The next pass reads them again.
	FirstLoadTimeout time.Duration
	// How long the person's choice waits, as she makes it, for this device to learn who receives her mail, and how
	// often it looks. Past it the next pass of any of her devices publishes the choice.
	ReceiverTimeout       time.Duration
	ReceiverCheckInterval time.Duration
}

// A fresh schedule per mailbox, including a private backoff slice.
func DefaultMailBlockSettings() *MailBlockSettings {
	return &MailBlockSettings{
		BatchSize: 12, ScanDays: 60, UnblockDays: 90, DomainSenderMinCount: 3, MessageMinCount: 3, SubjectMaxCount: 3, ReferenceMaxCount: 20,
		DecisionMaxByteCount: 256 * 1024, DecisionReadCount: 16, ListIdMaxByteCount: 255, SenderMaxCount: 5000, TagMinCount: 64, TagMaxCount: 8192,
		FileMaxByteCount: 4 * 1024 * 1024, CountsMaxByteCount: 1024, NoticeMaxByteCount: 256 * 1024, NoticePartMaxCount: 8,
		ClaimTimeout: 10 * time.Minute, PostTimeout: 48 * time.Hour,
		ReplyTimeout: 7 * 24 * time.Hour, RetryInterval: time.Minute, LeaseRetryMinInterval: time.Second, PostRetryIntervals: []time.Duration{time.Minute, 10 * time.Minute, time.Hour, 6 * time.Hour}, ExitAttemptMaxCount: 3,
		FirstLoadTimeout: 30 * time.Second, ReceiverTimeout: 20 * time.Second, ReceiverCheckInterval: 250 * time.Millisecond,
	}
}

// A vault constructed before the wizard existed still gets the defaults.
func (self *MailVaultSettings) blockSettings() *MailBlockSettings {
	if self == nil || self.Block == nil {
		return DefaultMailBlockSettings()
	}
	return self.Block
}

// Refuse a schedule incapable of advancing or a set that could never be decoded.
func (self *MailBlockSettings) valid() bool {
	if self == nil || self.BatchSize <= 0 || self.ScanDays <= 0 || self.UnblockDays < 0 || self.DomainSenderMinCount <= 0 || self.MessageMinCount <= 0 ||
		self.SubjectMaxCount < 0 || self.ReferenceMaxCount <= 0 || self.DecisionMaxByteCount <= 0 || self.DecisionReadCount <= 0 || self.ListIdMaxByteCount <= 0 || self.SenderMaxCount <= 0 ||
		self.TagMinCount <= 0 || self.TagMinCount&(self.TagMinCount-1) != 0 || self.TagMaxCount < self.TagMinCount || self.TagMaxCount&(self.TagMaxCount-1) != 0 ||
		self.SenderMaxCount > self.TagMaxCount || self.FileMaxByteCount <= 0 || self.TagMaxCount > self.FileMaxByteCount/mailBlockTagSize || self.CountsMaxByteCount <= 0 ||
		self.NoticeMaxByteCount <= 0 || self.NoticePartMaxCount <= 0 ||
		self.ClaimTimeout <= 0 || self.PostTimeout <= 0 || self.ReplyTimeout <= 0 || self.RetryInterval <= 0 || self.LeaseRetryMinInterval <= 0 || len(self.PostRetryIntervals) == 0 || self.ExitAttemptMaxCount <= 0 ||
		self.FirstLoadTimeout <= 0 || self.ReceiverTimeout <= 0 || self.ReceiverCheckInterval <= 0 ||
		self.Rule != nil && !self.Rule.valid() {
		return false
	}
	for _, wait := range self.PostRetryIntervals {
		if wait <= 0 {
			return false
		}
	}
	return true
}
