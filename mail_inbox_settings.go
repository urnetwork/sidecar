//go:build !ios_extension

// What the apps' inbox calls are held to (mail_inbox.go): on every leg MailSettings is, so its default stands on the page
// Worker's too, which runs no inbox call.

package sidecar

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
	}
}

// Whether every value is in range.
func (self *MailInboxSettings) valid() bool {
	return self != nil && 0 < self.SelectScanMaxCount && 0 < self.UnreadScanMaxCount && 0 < self.ScanPageEntryCount &&
		0 < self.FlagMessageMaxCount && 0 < self.VerdictMessageMaxCount &&
		(self.PreferenceFormat == (MailInboxPreferenceFormatSettings{}) ||
			0 < self.PreferenceFormat.FileMaxByteCount && 0 < self.PreferenceFormat.EntryMaxCount &&
				0 < self.PreferenceFormat.DisplayNameMaxByteCount)
}
