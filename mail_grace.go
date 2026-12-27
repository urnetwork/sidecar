//go:build !ios_extension

// Mail's device side of a downgrade's grace (§20.7's downgrade row; §14's D-SMTP-24; §15.4's D-MAIL-20 and D-MAIL-21;
// owner decision 816's answers 13, 14 and 22; FS-136's mail clauses; STORAGE-814 T59). In a chosen downgrade's
// 30-day grace and a lapse's 90-day one, until the wizard moves the mail repos down, the hosted store keeps them
// read-only: evs refuses every push that adds payload, but for a lapse's mail deposits within the storage limit the
// network had while paying (evsservice's quota gate), and a chosen downgrade's mail waits on its senders' retries.
//
//	grace     MailGrace: the grace QuotaLimits names (StorageLimits: its kind, lapse where api names none yet, and
//	          its end) and whether the mail repos this device reaches are the hosted store's, which they are while its
//	          EvsClient reaches the hosted store and not a local one (EvsClient.ReachesHostedStore). ReadOnly is both
//	ingest    waits (MailIngestArgs.Waits): a pass writes, consumes and alarms nothing in either kind, since its m/ and
//	          i/ push adds payload the list refuses and a consume with no write would lose the message; the deposits
//	          stand, a lapse's still landing at evs, until the network pays or the repos move, and ingest then takes
//	          them in order as ever
//	waiting   MailIngestor.Waiting and MailClient.WaitingMail (mail_grace_waiting.go): the standing deposits read and built as ingest would
//	          write them, labels, scores and all, from this device's own read, written nowhere and consumed by no one,
//	          which a list shows beside the mailbox's own (MailWaitingViewEntries, MailViewEntry.Waiting), the apps' on its
//	          first page alone (MailInboxPage.Waiting); at most
//	          WaitingMaxCount, read in ingest's order, the list saying where more stand unread. The client's lists
//	          and reads take them in (mail_grace_list.go). A returned unsubscribe reply among them is listed as any
//	          other: the history is corrected when ingest files it (mail_block_bounce.go)
//	sends     the internet recipients of a send answer internet_waits, nothing kept, queued or gated for them, and no
//	          sent copy is kept, since the hosted outbox and sent copies take no writes (D-SMTP-24); a same-network
//	          recipient's deposit goes as in any send, a lapse's grace taking it within its room and a chosen
//	          downgrade's refusing it, answered failed. The outbox itself refuses any o/ write meanwhile
//	          (MailOutboxArgs.Waits), a forward's and a reply's among them
//	receiver  a chosen downgrade's receivers that still serve the hosted mail repos answer RCPT 452 4.2.2 from GET
//	          /mail/status's storage_full, which api reads true in that grace and past a lapse's paid limit (server's
//	          GetMailReceiverStatus); a Community receiver whose mail repos are in its own store reads that store's cap
//	          instead (MailSessionArgs.StoreOwnsFull), so api's grace never refuses mail a local store would take
//
//	unpaid    a network whose log is with us, and that neither a plan nor credit pays for, is in no grace and takes no
//	          mail either: evs refuses every deposit, so a sender's server is answered 451 and tries again, and what
//	          had come in and was not yet ingested waits and is shown as above. It reads as a chosen downgrade's with
//	          no end, and paying ends it
//
// The wizard's move of the mail repos, first of all repos (D-MAIL-21), lifts all of this on the device once its
// EvsClient reaches the store they moved to. Paying lifts the grace, which QuotaLimits then no longer names.
//
// Incomplete: no store routing on the device reaches the hosted store for the mail repos alone while the current store
// is a local one, so a device whose EvsClient moved to its island before the mail repos did reads them nowhere until
// they arrive: Hosted is then false, nothing waits and the reads fail. On every leg but the extension's.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A downgrade's grace as mail reads it.
type MailGrace struct {
	// StorageGraceKindLapse, StorageGraceKindChosen or StorageGraceKindChange.
	Kind string
	// When the hosted copies are deleted; zero where the network is in no grace and nothing pays.
	End time.Time
	// The mail repos this device reaches are the hosted store's, read-only for the grace.
	Hosted bool
}

// The grace limits names, for mail repos this device reaches in the hosted store or not: nil outside one, as for an
// end with no kind SidecarApi.Limits would have refused. Where nothing pays for what is with us (storageLimitsUnpaid) it
// is a chosen downgrade's without an end.
func MailGraceOf(limits *QuotaLimits, hosted bool) *MailGrace {
	kind, end, ok := storageGraceOf(limits)
	if !ok {
		if storageLimitsUnpaid(limits) {
			return &MailGrace{Kind: StorageGraceKindChosen, Hosted: hosted}
		}
		return nil
	}
	return &MailGrace{Kind: kind, End: end, Hosted: hosted}
}

// Whether the mail repos are read-only now: in a grace, and the hosted store's.
func (self *MailGrace) ReadOnly() bool {
	return self != nil && self.Hosted && (self.Kind == StorageGraceKindLapse || self.Kind == StorageGraceKindChosen || self.Kind == StorageGraceKindChange)
}

// A chosen downgrade's, whose hosted mail repos take no deposit at all (D-MAIL-20).
func (self *MailGrace) Chosen() bool {
	return self.ReadOnly() && self.Kind == StorageGraceKindChosen
}

// The grace the binding names now, nil with no binding, no grace or none bound.
func (self *MailClient) grace() *MailGrace {
	binding, _, err := self.bound()
	if err != nil || binding.Grace == nil {
		return nil
	}
	return binding.Grace()
}

// Whether the member's mail repos are read-only now (MailGrace.ReadOnly).
func (self *MailClient) mailWaits() bool {
	return self.grace().ReadOnly()
}

// One deposit that waits in a read-only repo, as ingest would write it.
type MailWaiting struct {
	RepoId      Id
	DepositorId Id
	Month       MailYearMonth
	// The row ingest would append: the message's id, which is its deposit's, its label, score and the rest.
	Entry *protocol.IndexEntry
	// Its label and what it rests on, nil for a merge's message, whose row carries its source's.
	Label *MailLabelResult
	// The flags ingest would set as it files the message: Trash and Blocked for a blocked sender's (D-BW-6), else none.
	Flags *MailFlags
	// Outside mail (MailEntryUntrusted).
	Untrusted bool
}

// What Waiting read.
type MailWaitingList struct {
	// By depositor, then oldest first: at most WaitingMaxCount.
	Waiting []*MailWaiting
	// More deposits stand past WaitingMaxCount, which were not read.
	More bool
}

// The repo's standing deposits, each read and built as Ingest would write it (the file header's waiting row), with
// nothing written, consumed or alarmed: what a device shows while the repo is read-only. A deposit ingest would leave
// standing or settle with no message, a receipt, one not judged yet, an erased one or one refused, is not shown; one that
// does not open is passed over. A blocked sender's is in Trash (MailWaiting.Flags). Safe beside a running pass, which it
// does not wait for.
func (self *MailIngestor) Waiting(ctx context.Context) (*MailWaitingList, error) {
	list := &MailWaitingList{Waiting: []*MailWaiting{}}
	more, err := self.eachWaiting(ctx, func(waiting *MailWaiting, _ BlobSource) error {
		list.Waiting = append(list.Waiting, waiting)
		return nil
	})
	list.More = more
	return list, err
}

// Reads one of the messages Waiting shows: read gets it and what its m/ file would hold, good until read returns.
// Whether it waits, and read's error.
func (self *MailIngestor) readWaiting(ctx context.Context, month MailYearMonth, id Id, read func(waiting *MailWaiting, content BlobSource) error) (bool, error) {
	errRead := errors.New("the waiting message was read")
	_, err := self.eachWaiting(ctx, func(waiting *MailWaiting, content BlobSource) error {
		if waiting.Month != month || mailEntryId(waiting.Entry) != id {
			return nil
		}
		if err := read(waiting, content); err != nil {
			return err
		}
		return errRead
	})
	if errors.Is(err, errRead) {
		return true, nil
	}
	return false, err
}

// See MailWaiting.Flags. No trash time is known yet: Trash's 30 days run from the filing.
func mailWaitingFlags(prepared *mailPreparedDeposit) *MailFlags {
	if prepared.blocked {
		return &MailFlags{Trash: true, Labels: []string{MailLabelBlocked}}
	}
	return &MailFlags{}
}

// Calls visit with each message Waiting shows, and what its m/ file would hold, until visit answers an error. Whether
// more stand past WaitingMaxCount.
func (self *MailIngestor) eachWaiting(ctx context.Context, visit func(waiting *MailWaiting, content BlobSource) error) (more bool, err error) {
	if self.authority == nil || !self.authority.Ingests(self.repoId, self.sidecarId) {
		return false, ErrMailNotIngester
	}
	// the view's own erasures, so a pass running beside it keeps its own
	erased := newMailErasedView()
	if _, err := erased.refresh(ctx, self.repo.Erasures); err != nil {
		return false, err
	}
	// what the filter learned since the last pass counts here too
	self.scorer.Refresh()
	// prepares only, which writes nothing: a store that refuses writes stops no read
	reader := &MailIngestor{
		repoId: self.repoId, sidecarId: self.sidecarId, root: self.root, repo: self.repo, index: self.index,
		scorer: self.scorer, erased: erased, authority: self.authority, operators: self.operators, args: self.args,
		clock: self.clock, log: self.log, settings: self.settings,
	}
	depositorIds, err := self.repo.Depositors(ctx)
	if err != nil {
		return false, err
	}
	// what settles or stands is no one's count here
	scratch := &MailIngestPass{}
	errFull := errors.New("waiting list full")
	count := 0
	for _, depositorId := range depositorIds {
		if self.authority.DepositorClass(self.repoId, depositorId, nil) == MailDepositorReceipts {
			continue
		}
		afterVersion := uint64(0)
		for {
			readErr := self.repo.ReadDeposits(ctx, depositorId, afterVersion, func(deposit *EvsDeposit, body BlobSource) error {
				if self.settings.WaitingMaxCount <= count {
					return errFull
				}
				afterVersion = max(afterVersion, deposit.Version)
				prepared, verdict, err := reader.prepareDeposit(ctx, depositorId, deposit, body, scratch, nil)
				if err != nil {
					return err
				}
				if verdict != mailDepositWrite {
					return nil
				}
				count += 1
				return visit(&MailWaiting{
					RepoId: self.repoId, DepositorId: depositorId, Month: prepared.month, Entry: prepared.entry,
					Label: prepared.label, Flags: mailWaitingFlags(prepared), Untrusted: MailEntryUntrusted(prepared.entry),
				}, prepared.content)
			})
			if errors.Is(readErr, errFull) {
				return true, nil
			}
			var openError *EvsDepositOpenError
			if errors.As(readErr, &openError) && openError.Deposit != nil && afterVersion < openError.Deposit.Version && ctx.Err() == nil {
				// one that does not open is passed over, as ingest's read goes on past it
				afterVersion = openError.Deposit.Version
				continue
			}
			if readErr != nil {
				return false, readErr
			}
			break
		}
	}
	return false, nil
}

// The waiting deposits as a list's entries, each marked Waiting, newest first as a list orders them: shown beside the
// mailbox's own, though nothing of them is written yet.
func MailWaitingViewEntries(list *MailWaitingList) []*MailViewEntry {
	entries := []*MailViewEntry{}
	if list == nil {
		return entries
	}
	for _, waiting := range list.Waiting {
		entries = append(entries, &MailViewEntry{RepoId: waiting.RepoId, Entry: waiting.Entry, Flags: waiting.Flags, Waiting: true})
	}
	slices.SortStableFunc(entries, func(a *MailViewEntry, b *MailViewEntry) int {
		if a.Entry.GetTime() != b.Entry.GetTime() {
			if a.Entry.GetTime() < b.Entry.GetTime() {
				return 1
			}
			return -1
		}
		aId, _ := IdFromBytes(a.Entry.GetId())
		bId, _ := IdFromBytes(b.Entry.GetId())
		return bId.Cmp(aId)
	})
	return entries
}

// A send while the member's mail repos are read-only (the file header's sends row): its internet recipients answer
// internet_waits and take no gate, and its members go on as a member-only send, with no sent copy kept (deliverSend
// reads the grace too). The result names every recipient in the send's own order.
func (self *MailClient) sendWaiting(ctx context.Context, plan *mailSendPlan, content *mailSendContent, action MailConfigActionArgs, replan func(context.Context) (*mailSendPlan, error)) (*MailSendResult, error) {
	members := mailSendMembersOnly(plan)
	result := &MailSendResult{}
	if 0 < len(members.recipients) {
		var err error
		result, err = self.sendPlanned(ctx, members, content, action, func(ctx context.Context) (*mailSendPlan, error) {
			replanned, err := replan(ctx)
			if err != nil {
				return nil, err
			}
			return mailSendMembersOnly(replanned), nil
		})
		if err != nil {
			return nil, err
		}
	}
	byAddress := map[string]*MailSendRecipient{}
	for _, recipient := range result.Recipients {
		byAddress[recipient.Address] = recipient
	}
	ordered := []*MailSendRecipient{}
	for _, address := range plan.recipients {
		if recipient, ok := byAddress[address]; ok {
			ordered = append(ordered, recipient)
			continue
		}
		ordered = append(ordered, &MailSendRecipient{Address: address, Outcome: MailSendInternetWaits})
	}
	result.Recipients = ordered
	return result, nil
}

// plan with its internet recipients left out.
func mailSendMembersOnly(plan *mailSendPlan) *mailSendPlan {
	members := *plan
	members.recipients = slices.DeleteFunc(slices.Clone(plan.recipients), func(address string) bool {
		_, own := mailSendOwnRecipient(plan.row, address)
		return !own
	})
	return &members
}
