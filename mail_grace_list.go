//go:build !ios_extension

// What a person reads of the mail that waits in a read-only mailbox (mail_grace.go's waiting row; D-MAIL-21's
// "devices showing the waiting deposits from their own reads"). In a lapse the hosted store takes a message's deposit
// and refuses the push that would file it, so every list and read of the client's own mailbox looks at the standing
// deposits too:
//
//	list   List, ListAddress and ListSelected page the view's messages and the waiting ones as one list, newest first,
//	       a cursor resuming after either. A waiting message is where ingest will file it: in Trash, labelled Blocked,
//	       where its sender is blocked (D-BW-6), else in Spam where its score puts it, else in the Inbox; each says it
//	       waits (MailViewEntry.Waiting, MailInboxMessage.Waiting)
//	read   Read and ReadMessage answer a message the view does not hold from its deposit, as ingest would file it
//
// A flag, a move or a deletion of one is a write the store refuses until the network pays or the mail repos move, when
// ingest files it under the same id. Outside a grace nothing here reads anything.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"io"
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
	ingestor := self.waitingIngestor()
	if ingestor == nil || !self.mailWaits() {
		return pages
	}
	list, err := ingestor.Waiting(ctx)
	if err != nil && !errors.Is(err, ErrMailNotIngester) {
		self.log.Warningf("[mail]not all waiting mail was read: %v", err)
	}
	pages.waiting = MailWaitingViewEntries(list)
	for _, entry := range pages.waiting {
		entry.Spam = self.settings.Store.SpamScoreThreshold <= entry.Entry.GetSpamScore()
	}
	return pages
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

// The message args names where it waits: ErrMailViewEntryAbsent where it does not.
func (self *MailClient) readWaitingMessage(ctx context.Context, binding *MailBinding, args *MailReadArgs) (*MailReadResult, error) {
	ingestor := self.waitingIngestor()
	if ingestor == nil || !self.mailWaits() {
		return nil, ErrMailViewEntryAbsent
	}
	var result *MailReadResult
	waits, err := ingestor.readWaiting(ctx, args.Month, args.Id, func(waiting *MailWaiting, content BlobSource) (err error) {
		entry := &MailViewEntry{
			RepoId: waiting.RepoId, Entry: waiting.Entry, Flags: waiting.Flags, Waiting: true,
			Spam: self.settings.Store.SpamScoreThreshold <= waiting.Entry.GetSpamScore(),
		}
		result, err = self.readResult(binding, entry, args, func() io.ReadCloser { return NewBlobReader(content) })
		return
	})
	if err != nil {
		return nil, err
	}
	if !waits {
		return nil, ErrMailViewEntryAbsent
	}
	return result, nil
}
