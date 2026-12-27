//go:build !ios_extension

// What a person reads of the mail that waits in a read-only mailbox (mail_grace.go's waiting row; D-MAIL-21's
// "devices showing the waiting deposits from their own reads"). In a lapse the hosted store takes a message's deposit
// and refuses the push that would file it, so every list and read of the client's own mailbox looks at the standing
// deposits too:
//
//	list   List and ListAddress page the view's messages and the waiting ones as one list, newest first, a cursor
//	       resuming after either; ListSelected, the apps', names them beside its first page (MailInboxPage.Waiting).
//	       What was read is kept a minute (mail_grace_waiting.go). A waiting message is where ingest will file it: in
//	       Trash, labelled Blocked, where its sender is blocked (D-BW-6), else in Spam where its score puts it, else in
//	       the Inbox; each says it waits (MailViewEntry.Waiting, MailInboxMessage.Waiting)
//	read   Read and ReadMessage answer a message the view does not hold from its deposit, as ingest would file it
//
// A flag, a move or a deletion of one is a write the store refuses until the network pays or the mail repos move, when
// ingest files it under the same id. Outside a grace nothing here reads anything.

package sidecar

import (
	"cmp"
	"context"
	"slices"
)

// A view's pages with the waiting messages among them.
type mailListPages struct {
	view    *MailView
	waiting []*MailViewEntry
}

// The pages of view, the waiting messages read once for as many pages as one call takes. Where they cannot all be
// read, the pages hold what was, and the log says why.
func (self *MailClient) listPages(ctx context.Context, view *MailView) *mailListPages {
	pages := &mailListPages{view: view}
	pages.waiting, _ = self.waitingViewEntries(ctx)
	return pages
}

// The waiting mail as a list's entries, newest first and by the mailbox's own spam rule, and whether more waits than was
// read: none outside a grace that holds the mail repos.
func (self *MailClient) waitingViewEntries(ctx context.Context) ([]*MailViewEntry, bool) {
	list := self.waitingList(ctx)
	entries := MailWaitingViewEntries(list)
	for _, entry := range entries {
		entry.Spam = self.settings.Store.SpamScoreThreshold <= entry.Entry.GetSpamScore()
	}
	return entries, list != nil && list.More
}

// The list's order: negative where a comes before b, the newest first.
func mailListCompare(a *MailListCursor, b *MailListCursor) int {
	return -cmp.Or(cmp.Compare(a.Time, b.Time), mailIdCompare(a.Id, b.Id))
}

// An entry's place in the list.
func mailListCursorOf(entry *MailViewEntry) *MailListCursor {
	return &MailListCursor{Time: entry.Entry.GetTime(), Id: mailEntryId(entry.Entry)}
}

// See MailView.List.
func (self *mailListPages) List(ctx context.Context, args *MailListArgs) (*MailListPage, error) {
	page, err := self.view.List(ctx, args)
	if err != nil || len(self.waiting) == 0 {
		return page, err
	}
	limit := args.Limit
	if limit <= 0 {
		limit = max(1, self.view.args.Settings.PageEntryCount)
	}
	entries := slices.Clone(page.Entries)
	for _, waiting := range self.waiting {
		at := mailListCursorOf(waiting)
		switch {
		case !mailFolderHolds(args, waiting.Flags, waiting.Spam):
		case args.After != nil && mailListCompare(at, args.After) <= 0:
			// an earlier page's
		case page.Next != nil && mailListCompare(page.Next, at) < 0:
			// a later page's
		case slices.ContainsFunc(page.Entries, func(entry *MailViewEntry) bool { return mailEntryId(entry.Entry) == at.Id }):
			// filed since it was read
		default:
			entries = append(entries, waiting)
		}
	}
	slices.SortStableFunc(entries, func(a *MailViewEntry, b *MailViewEntry) int {
		return mailListCompare(mailListCursorOf(a), mailListCursorOf(b))
	})
	result := &MailListPage{Entries: entries, Next: page.Next, Unreadable: page.Unreadable}
	if limit < len(entries) {
		result.Entries = entries[:limit]
		result.Next = mailListCursorOf(result.Entries[limit-1])
	}
	return result, nil
}

// The message args names where it waits, read getting it and what its m/ file would hold, good until read returns:
// ErrMailViewEntryAbsent where it does not.
func (self *MailClient) readWaiting(ctx context.Context, args *MailReadArgs, read func(waiting *MailWaiting, content BlobSource) error) error {
	ingestor := self.waitingIngestor()
	if ingestor == nil || !self.mailWaits() {
		return ErrMailViewEntryAbsent
	}
	waits, err := ingestor.readWaiting(ctx, args.Month, args.Id, read)
	if err != nil {
		return err
	}
	if !waits {
		return ErrMailViewEntryAbsent
	}
	return nil
}

// The entry of the message args names where it waits: ErrMailViewEntryAbsent where it does not.
func (self *MailClient) waitingEntry(ctx context.Context, args *MailReadArgs) (*MailViewEntry, error) {
	var entry *MailViewEntry
	err := self.readWaiting(ctx, args, func(waiting *MailWaiting, _ BlobSource) error {
		entry = &MailViewEntry{
			RepoId: waiting.RepoId, Entry: waiting.Entry, Flags: waiting.Flags, Waiting: true,
			Spam: self.settings.Store.SpamScoreThreshold <= waiting.Entry.GetSpamScore(),
		}
		return nil
	})
	return entry, err
}
