//go:build !ios_extension

// What the apps' inbox calls are held to (mail_inbox.go): on every leg MailSettings is, so its default stands on the page
// Worker's too, which runs no inbox call.

package sidecar

import (
	"time"
)

// What the apps' inbox calls are held to. Every count must be positive.
type MailInboxSettings struct {
	// The most entries a selected list reads through to fill a page, as AddressScanMaxCount bounds ListAddress: a
	// mailbox of other mail costs a bounded read, and the page's next cursor resumes where the scan stopped.
	SelectScanMaxCount int
	// The most entries of the Inbox folder Unread reads, newest first: 4,096, some months of a busy person's mail, so
	// a count costs a bounded read whatever the mailbox holds. Past it the counts are of the newest it read.
	UnreadScanMaxCount int
	// The entries of each view page a scan reads at a time: 256, so a scan of 4,096 takes 16 pages, each holding
	// its decoded entries for the page's while.
	ScanPageEntryCount int
	// The most messages one SetMessageFlags names: 1,024, two ops each at most, half an f/ segment's 4,096.
	FlagMessageMaxCount int
	// The most messages one SetMessageFlags names while it sets a verdict, each a read of its message and a write
	// of s/model to teach it: 32.
	VerdictMessageMaxCount int
	// The private s/inboxes format. An all-zero value takes the defaults for callers predating the file.
	PreferenceFormat MailInboxPreferenceFormatSettings
	// One-click unsubscribe's request (mail_unsubscribe.go). An all-zero value takes the defaults.
	Unsubscribe MailUnsubscribeSettings
	// "Done with this login" (mail_login_end.go). An all-zero value takes the defaults.
	LoginEnd MailLoginEndSettings
	// The list of sends and their outcomes (mail_send_list.go). An all-zero value takes the defaults.
	SendList MailSendListSettings
	// A person's spam reports (mail_spam_report.go). An all-zero value takes the defaults.
	SpamReport MailSpamReportSettings
}

// What ReportSpam is held to.
type MailSpamReportSettings struct {
	// The most bytes of headers one report sends URnetwork: 64 KiB, what POST /abuse/mail-report takes.
	HeaderMaxByteCount int `settings:"zero"`
	// The longest the report to URnetwork takes: 20 s, after which the person may report again.
	RequestTimeout time.Duration `settings:"zero"`
}

// The one default.
func DefaultMailSpamReportSettings() MailSpamReportSettings {
	return MailSpamReportSettings{
		HeaderMaxByteCount: 64 * 1024,
		RequestTimeout:     20 * time.Second,
	}
}

// The spam report settings in force: the defaults where none are set.
func (self *MailInboxSettings) spamReportSettings() *MailSpamReportSettings {
	settings := DefaultMailSpamReportSettings()
	if self != nil && self.SpamReport != (MailSpamReportSettings{}) {
		settings = self.SpamReport
	}
	return &settings
}

// What ListSends is held to.
type MailSendListSettings struct {
	// The most sends one page of the Sent folder's holds, each an or/ record read as it stands: 256.
	PageEntryMaxCount int `settings:"zero"`
	// The most open sends one answer holds, the newest kept: 256.
	OpenEntryMaxCount int `settings:"zero"`
	// The most entries of Sent, and of Trash, read to find the open sends' copies, newest first: 4,096, as
	// SelectScanMaxCount bounds a selected list.
	CopyScanMaxCount int `settings:"zero"`
}

// The one default.
func DefaultMailSendListSettings() MailSendListSettings {
	return MailSendListSettings{
		PageEntryMaxCount: 256,
		OpenEntryMaxCount: 256,
		CopyScanMaxCount:  4096,
	}
}

// The list of sends' settings in force: the defaults where none are set.
func (self *MailInboxSettings) sendListSettings() *MailSendListSettings {
	settings := DefaultMailSendListSettings()
	if self != nil && self.SendList != (MailSendListSettings{}) {
		settings = self.SendList
	}
	return &settings
}

// What one-click unsubscribe's request is held to (DESIGN.md §15.9's Mail tools item 1; 15.9.2's D-BW-8).
type MailUnsubscribeSettings struct {
	// The most bytes of the list's answer read before it is dropped: 64 KiB.
	ResponseMaxByteCount int `settings:"zero"`
	// The longest one request takes, from the session's opening to its answer read: 20 s.
	Timeout time.Duration `settings:"zero"`
	// The effect keys this process keeps the answer of, so a use retried after its POST went answers without
	// sending again: 1,024, the oldest going first.
	EffectEntryMaxCount int `settings:"zero"`
}

// The one default.
func DefaultMailUnsubscribeSettings() MailUnsubscribeSettings {
	return MailUnsubscribeSettings{
		ResponseMaxByteCount: 64 * 1024,
		Timeout:              20 * time.Second,
		EffectEntryMaxCount:  1024,
	}
}

// The unsubscribe settings in force: the defaults where none are set.
func (self *MailInboxSettings) unsubscribeSettings() *MailUnsubscribeSettings {
	settings := DefaultMailUnsubscribeSettings()
	if self != nil && self.Unsubscribe != (MailUnsubscribeSettings{}) {
		settings = self.Unsubscribe
	}
	return &settings
}

// What the end of a login is held to (UI-157).
type MailLoginEndSettings struct {
	// The most lists of the login's own site it leaves: 20, the newest first, more than one site sends to one address.
	ListMaxCount int `settings:"zero"`
	// The lists asked at one time: 4.
	ListConcurrentCount int `settings:"zero"`
	// How long all of the lists have, once: 45 s, so that the burn never waits for a site.
	UnsubscribeTimeout time.Duration `settings:"zero"`
	// How often it looks whether an unsubscribe by mail went: 1 s.
	SentInterval time.Duration `settings:"zero"`
	// The longest the whole act runs once it was confirmed: 3 min.
	Timeout time.Duration `settings:"zero"`
	// How long the login stays in Trash: 30 days.
	TrashPeriod time.Duration `settings:"zero"`
	// How often a device looks for logins whose time in Trash ended: 1 h.
	PurgeInterval time.Duration `settings:"zero"`
}

// The one default.
func DefaultMailLoginEndSettings() MailLoginEndSettings {
	return MailLoginEndSettings{
		ListMaxCount:        20,
		ListConcurrentCount: 4,
		UnsubscribeTimeout:  45 * time.Second,
		SentInterval:        time.Second,
		Timeout:             3 * time.Minute,
		TrashPeriod:         30 * 24 * time.Hour,
		PurgeInterval:       time.Hour,
	}
}

// The settings in force for a login's end: the defaults where none are set.
func (self *MailInboxSettings) loginEndSettings() *MailLoginEndSettings {
	settings := DefaultMailLoginEndSettings()
	if self != nil && self.LoginEnd != (MailLoginEndSettings{}) {
		settings = self.LoginEnd
	}
	return &settings
}

// Whether every value is in range.
func (self *MailLoginEndSettings) valid() bool {
	return 0 < self.ListMaxCount && 0 < self.ListConcurrentCount && 0 < self.UnsubscribeTimeout && 0 < self.SentInterval &&
		0 < self.Timeout && 0 < self.TrashPeriod && 0 < self.PurgeInterval
}

// What a reader or writer of the member's private inbox preferences accepts.
type MailInboxPreferenceFormatSettings struct {
	FileMaxByteCount        int `settings:"zero"`
	EntryMaxCount           int `settings:"zero"`
	DisplayNameMaxByteCount int `settings:"zero"`
}

// The one default.
func DefaultMailInboxSettings() *MailInboxSettings {
	return &MailInboxSettings{
		SelectScanMaxCount:     4096,
		UnreadScanMaxCount:     4096,
		ScanPageEntryCount:     256,
		FlagMessageMaxCount:    1024,
		VerdictMessageMaxCount: 32,
		PreferenceFormat: MailInboxPreferenceFormatSettings{
			FileMaxByteCount:        64 * 1024,
			EntryMaxCount:           512,
			DisplayNameMaxByteCount: 256,
		},
		Unsubscribe: DefaultMailUnsubscribeSettings(),
		LoginEnd:    DefaultMailLoginEndSettings(),
		SendList:    DefaultMailSendListSettings(),
		SpamReport:  DefaultMailSpamReportSettings(),
	}
}

// Whether every value is in range.
func (self *MailInboxSettings) valid() bool {
	return self != nil && 0 < self.SelectScanMaxCount && 0 < self.UnreadScanMaxCount && 0 < self.ScanPageEntryCount &&
		0 < self.FlagMessageMaxCount && 0 < self.VerdictMessageMaxCount &&
		(self.PreferenceFormat == (MailInboxPreferenceFormatSettings{}) ||
			0 < self.PreferenceFormat.FileMaxByteCount && 0 < self.PreferenceFormat.EntryMaxCount &&
				0 < self.PreferenceFormat.DisplayNameMaxByteCount) &&
		(self.Unsubscribe == (MailUnsubscribeSettings{}) ||
			0 < self.Unsubscribe.ResponseMaxByteCount && 0 < self.Unsubscribe.Timeout && 0 < self.Unsubscribe.EffectEntryMaxCount) &&
		(self.LoginEnd == (MailLoginEndSettings{}) || self.LoginEnd.valid()) &&
		(self.SendList == (MailSendListSettings{}) ||
			0 < self.SendList.PageEntryMaxCount && 0 < self.SendList.OpenEntryMaxCount && 0 < self.SendList.CopyScanMaxCount) &&
		(self.SpamReport == (MailSpamReportSettings{}) || 0 < self.SpamReport.HeaderMaxByteCount && 0 < self.SpamReport.RequestTimeout)
}
