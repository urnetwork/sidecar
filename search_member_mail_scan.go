//go:build !ios_extension

// Mail in a search of a repo that has no index (§15.7, §16.10's excluded and coverage rows; search_no_index.go): the
// person's own mailbox and the group inboxes that it names, from the entries of their message lists (i/).
//
//	what      a message's sender, the address it came to, its subject and the start of its text. The rest is in no entry,
//	          so the scan always says that it was left out (SearchLeftOut)
//	whose     the messages of the join's table alone (mail_search.go), which are what the inbox itself lists for this
//	          person: an entry that the table doesn't hold in that repo, a group's message that their mailbox doesn't
//	          name, and an erased message are never documents. Spam and trash are left out as in an indexed search, by the
//	          engine's join on each hit
//	reads     every entry up to the bounds in one go and whatever is searched for, as the join's own sync reads them, so
//	          what a search asks shows evs nothing (I-19). They are kept in memory with the table and go with it
//	bounds    ScanMessageMaxCount messages of a repo and ScanTimeout, newest first. What is older than the scan got is
//	          said as a time
//
// Nothing here is logged (I-13).

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The version of a message's file, which is written once.
const mailMessageVersion = 1

// What a search without an index reads of one repo.
type mailSearchScan struct {
	// newest first
	documents []*SearchScanDocument
	leftOut   *SearchLeftOut
}

// The scan of a mailbox or a group inbox: nil where the table of the person's own mail doesn't stand or doesn't name the
// repo, so nobody else's mail is ever read here.
func (self *memberSearchSource) mailScan(ctx context.Context, repo Id, ref Id, key *EvsRefKey) (*SearchScanView, error) {
	main, err := EvsRefId(key, EvsMainRefName)
	if err != nil || main != ref {
		return nil, err
	}
	join, held := self.mailJoin(), self.heldMail(ctx, repo)
	if join == nil || held == nil {
		return nil, nil
	}
	scan, err := join.scan(ctx, repo, ref)
	switch {
	case err != nil && (ctx.Err() != nil || repo == join.reader.args.MailboxId):
		return nil, err
	case err != nil:
		// a group that can't be read now hides its own messages alone, as in the message list
		scan = &mailSearchScan{leftOut: &SearchLeftOut{Text: true, Unread: true}}
	}
	if !held() {
		return nil, nil
	}
	return &SearchScanView{Source: &memberFileSearchScan{repoId: repo, documents: scan.documents}, RefKey: key, valid: held, leftOut: scan.leftOut}, nil
}

// The repo's messages as the table stands, read once for it.
func (self *MailSearchJoin) scan(ctx context.Context, repo Id, ref Id) (*mailSearchScan, error) {
	self.syncLock.Lock()
	defer self.syncLock.Unlock()
	self.stateLock.Lock()
	kept, months, leftOutMonth, revision := self.scans[repo], self.months, self.leftOutMonth, self.revision
	self.stateLock.Unlock()
	if kept != nil {
		return kept, nil
	}
	scan, err := self.readScan(ctx, repo, ref, months, leftOutMonth)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.revision == revision {
		if self.scans == nil {
			self.scans = map[Id]*mailSearchScan{}
		}
		self.scans[repo] = scan
	}
	return scan, nil
}

// Reads the months' entries of the repo, newest first, up to the bounds. ctx's own end is an error, and the bounds' is
// said in what was left out.
func (self *MailSearchJoin) readScan(ctx context.Context, repo Id, ref Id, months map[MailYearMonth]*mailSearchJoinMonth, leftOutMonth MailYearMonth) (*mailSearchScan, error) {
	bounded, cancel := context.WithTimeout(ctx, self.settings.ScanTimeout)
	defer cancel()
	scan := &mailSearchScan{leftOut: &SearchLeftOut{Text: true}}
	names := slices.Sorted(maps.Keys(months))
	slices.Reverse(names)
	mask, err := self.reader.readErased(bounded, repo)
	for _, name := range names {
		month := months[name]
		source := slices.Index(month.sources, repo)
		if name < leftOutMonth || source < 0 {
			continue
		}
		var documents []*SearchScanDocument
		if err == nil {
			documents, err = self.readScanMonth(bounded, repo, ref, name, month, uint16(source), mask, scan.leftOut)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if bounded.Err() != nil {
			// a month read in part has no order yet, so none of it counts
			scan.leftOut.BeforeMillis = mailMonthEndMillis(name)
			return scan, nil
		}
		if err != nil {
			return nil, err
		}
		if room := self.settings.ScanMessageMaxCount - len(scan.documents); room < len(documents) {
			scan.leftOut.BeforeMillis = mailMonthEndMillis(name)
			if 0 < room {
				scan.leftOut.BeforeMillis = documents[room-1].TimeMs
			}
			scan.documents = append(scan.documents, documents[:room]...)
			return scan, nil
		}
		scan.documents = append(scan.documents, documents...)
	}
	if leftOutMonth != 0 {
		// the table itself stopped at its bound
		scan.leftOut.BeforeMillis = mailMonthEndMillis(leftOutMonth)
	}
	return scan, nil
}

// The month's documents, newest first: each entry of the repo that the table holds there, the first of an id.
func (self *MailSearchJoin) readScanMonth(ctx context.Context, repo Id, ref Id, name MailYearMonth, month *mailSearchJoinMonth, source uint16, mask *mailErasedView,
	leftOut *SearchLeftOut) ([]*SearchScanDocument, error) {
	store, err := self.reader.sourceStore(ctx, repo)
	if err != nil {
		return nil, err
	}
	numbers, err := mailListSegments(ctx, store, MailIndexDirectory(name))
	if err != nil {
		return nil, err
	}
	entries := map[Id]*protocol.IndexEntry{}
	for _, n := range numbers {
		segment, _, err := store.Read(ctx, MailIndexPath(name, n), mailIndexSegmentReadMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if errors.Is(err, ErrMailStoreTooLarge) {
			leftOut.Unread = true
			continue
		}
		if err != nil {
			return nil, err
		}
		if mailSegmentRecords(segment, func(index int, record []byte) error {
			id, millis, ok := mailIndexRecordKey(record)
			if !ok || MailYearMonthOf(millis) != name {
				leftOut.Unread = true
				return nil
			}
			row, listed := slices.BinarySearchFunc(month.rows, id, func(row mailSearchJoinRow, target Id) int { return mailIdCompare(row.id, target) })
			if !listed || month.rows[row].source != source || entries[id] != nil {
				return nil
			}
			entry := &protocol.IndexEntry{}
			if proto.Unmarshal(record, entry) != nil {
				leftOut.Unread = true
				return nil
			}
			entries[id] = entry
			return nil
		}) != nil {
			leftOut.Unread = true
		}
	}
	documents := make([]*SearchScanDocument, 0, len(entries))
	for id, entry := range entries {
		if mask != nil {
			if _, erased := mask.erased(id); erased {
				continue
			}
			if gone, err := self.reader.uncheckedGone(ctx, mask, repo, id); err != nil {
				return nil, err
			} else if gone {
				continue
			}
		}
		documents = append(documents, mailScanDocument(ref, name, id, entry))
	}
	slices.SortFunc(documents, func(a *SearchScanDocument, b *SearchScanDocument) int {
		return cmp.Or(cmp.Compare(b.TimeMs, a.TimeMs), cmp.Compare(string(a.Name), string(b.Name)))
	})
	return documents, nil
}

// A message as its entry gives it. A sent copy has no label, and the entry can't say that no tainted run sent it, so it
// counts as tainted, as the index's build takes one it can't tell (mail_index_build.go).
func mailScanDocument(ref Id, month MailYearMonth, id Id, entry *protocol.IndexEntry) *SearchScanDocument {
	return &SearchScanDocument{
		RefId: ref, Kind: IndexDocMail, Name: []byte(MailMessagePath(month, id)), Version: mailMessageVersion, TimeMs: int64(entry.GetTime()),
		Outside: MailEntryUntrusted(entry), Tainted: entry.GetTlsLabel() == protocol.MailTlsLabel_MAIL_TLS_LABEL_UNSPECIFIED,
		Display: &SearchScanDisplay{
			Subject: entry.GetSubject(), From: entry.GetFrom(), To: entry.GetAddress(), Address: entry.GetAddress(), Snippet: entry.GetSnippet(),
			OneTimeCode: entry.GetOneTimeCode(),
		},
	}
}

// The first moment after the month, ms since the epoch.
func mailMonthEndMillis(month MailYearMonth) int64 {
	return time.Date(month.Year(), month.Month()+1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
}
