//go:build !sidecar_http && !js && !ios_extension

// mail_inbox.go on the MailClient test world's in-memory stand-ins: selected lists by address, by a burner's label and
// as All inboxes, each message's landing, label, code and spam reason, a scan bound's short page and its cursor; the
// unread counts by address and burner, cut by their bound; a person's flags written to the member's own mailbox,
// winning over a group admin's op clocked ahead of this device's clock; a verdict taught to s/model once and its
// labels kept to one; the archive flag's move into Archive and back (QD-1477); refusals that write nothing; and a read
// with its stated label and reply address. Every name is synthetic.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A burner's name in the test network's zone.
const testMailInboxBurnerAddress = "shop@otter-4821.acme.root.example"

// One entry of the test month at offset ms past the receive time.
func testMailInboxEntry(n uint64, address string, offset uint64) *protocol.IndexEntry {
	return &protocol.IndexEntry{
		Id:       testMailId(n).Bytes(),
		Address:  address,
		Time:     testMailIngestReceiveMillis + offset,
		From:     "Ada <ada@sender.example>",
		Subject:  "message " + testMailId(n).String(),
		Snippet:  "a synthetic snippet",
		Size:     100 + n,
		TlsLabel: protocol.MailTlsLabel_MAIL_TLS_OPPORTUNISTIC,
	}
}

// The world's mailbox with mail on, bo@ an id of it, and entries appended to its i/.
func newTestMailInboxWorld(t *testing.T, entries ...*protocol.IndexEntry) (*mailClientTestWorld, Id) {
	t.Helper()
	world := newMailClientTestWorld(t)
	mailboxId := world.enable()
	if _, err := world.client.CreateAlias(context.Background(), &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	testMailAppend(t, world.ingest.store, entries...)
	return world, mailboxId
}

// The ids of a page's messages.
func testMailInboxIds(messages []*MailInboxMessage) []string {
	ids := []string{}
	for _, message := range messages {
		ids = append(ids, message.Id)
	}
	return ids
}

// The id a list names entry n by.
func testMailInboxIdOf(n uint64) string {
	return MailMessageRef{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: testMailId(n)}.String()
}

// All inboxes leaves the burner's mail out, a burner's label takes every name of it, an address takes its own any
// case; each message names where it landed, its label, code and trust, and a spam message why it is spam.
func TestMailInboxListsSelectionsWithWhereEachLanded(t *testing.T) {
	validated := testMailInboxEntry(1, testMailIngestRecipient, 10)
	validated.TlsLabel = protocol.MailTlsLabel_MAIL_TLS_VALIDATED
	validated.OneTimeCode = "482913"
	burner := testMailInboxEntry(2, testMailInboxBurnerAddress, 20)
	filtered := testMailInboxEntry(3, testMailIngestRecipient, 30)
	filtered.SpamScore = 900
	dmarc := testMailInboxEntry(4, testMailIngestRecipient, 40)
	dmarc.SpamScore = 1000
	dmarc.AuthResults = &protocol.MailAuthResults{Dmarc: protocol.DmarcVerdict_DMARC_FAIL}
	otherName := testMailInboxEntry(5, "news@otter-4821.acme.root.example", 50)
	world, mailboxId := newTestMailInboxWorld(t, validated, burner, filtered, dmarc, otherName)
	ctx := context.Background()

	inboxes, err := world.client.ListSelected(ctx, &MailInboxSelect{Inboxes: true}, &MailListArgs{Folder: MailFolderInbox})
	if err != nil {
		t.Fatal(err)
	}
	if ids := testMailInboxIds(inboxes.Messages); !slices.Equal(ids, []string{testMailInboxIdOf(1)}) || inboxes.NextCursor != "" {
		t.Fatalf("All inboxes %v, next %q", ids, inboxes.NextCursor)
	}
	message := inboxes.Messages[0]
	if message.Address != testMailIngestRecipient || message.AddressKind != "id" || message.BurnerLabel != "" || message.RepoId != mailboxId ||
		message.TlsLabel != "validated" || message.Trust != string(MailTrustUntrusted) || message.Code != "482913" || message.Spam || message.SpamReason != "" {
		t.Errorf("the id's message %+v", message)
	}

	category, err := world.client.ListSelected(ctx, &MailInboxSelect{BurnerLabels: []string{"otter-4821"}}, &MailListArgs{Folder: MailFolderInbox})
	if err != nil {
		t.Fatal(err)
	}
	if ids := testMailInboxIds(category.Messages); !slices.Equal(ids, []string{testMailInboxIdOf(5), testMailInboxIdOf(2)}) {
		t.Fatalf("the category %v", ids)
	}
	for _, message := range category.Messages {
		if message.BurnerLabel != "otter-4821" || message.AddressKind != string(MailAddressKindBurner) || message.TlsLabel != "opportunistic" {
			t.Errorf("a category message %+v", message)
		}
	}

	spam, err := world.client.ListSelected(ctx, &MailInboxSelect{Addresses: []string{strings.ToUpper(testMailIngestRecipient)}}, &MailListArgs{Folder: MailFolderSpam})
	if err != nil {
		t.Fatal(err)
	}
	if ids := testMailInboxIds(spam.Messages); !slices.Equal(ids, []string{testMailInboxIdOf(4), testMailInboxIdOf(3)}) {
		t.Fatalf("the spam folder %v", ids)
	}
	if spam.Messages[0].SpamReason != MailInboxSpamReasonSenderCheck || spam.Messages[1].SpamReason != MailInboxSpamReasonFilter ||
		spam.Messages[1].SpamScore != 900 || spam.Messages[0].Verdict != "" {
		t.Errorf("spam reasons %+v, %+v", spam.Messages[0], spam.Messages[1])
	}

	if _, err := world.client.ListSelected(ctx, &MailInboxSelect{Inboxes: true, Addresses: []string{testMailIngestRecipient}}, nil); !errors.Is(err, ErrMailClientInvalid) {
		t.Errorf("All inboxes with an address: %v", err)
	}
	if _, err := world.client.ListSelected(ctx, &MailInboxSelect{BurnerLabels: []string{"not a label"}}, nil); !errors.Is(err, ErrMailClientInvalid) {
		t.Errorf("a label that is no burner's: %v", err)
	}
}

// A selection whose messages are sparse reads at most SelectScanMaxCount entries a page: a short page and a cursor
// where the scan stopped, whose pages join to the whole selection with nothing repeated or skipped.
func TestMailInboxSelectedPagesStopAtTheScanBound(t *testing.T) {
	entries := []*protocol.IndexEntry{}
	for n := range uint64(9) {
		address := testMailInboxBurnerAddress
		if n%3 == 0 {
			address = testMailIngestRecipient
		}
		entries = append(entries, testMailInboxEntry(n+1, address, 10*(n+1)))
	}
	world, _ := newTestMailInboxWorld(t, entries...)
	world.client.settings.Inbox = &MailInboxSettings{SelectScanMaxCount: 2, UnreadScanMaxCount: 4096, ScanPageEntryCount: 2, FlagMessageMaxCount: 8, VerdictMessageMaxCount: 2}
	ctx := context.Background()
	joined := []string{}
	cursor := ""
	pages := 0
	for {
		args := &MailListArgs{Folder: MailFolderAll}
		if cursor != "" {
			after, err := ParseMailListCursor(cursor)
			if err != nil {
				t.Fatal(err)
			}
			args.After = after
		}
		page, err := world.client.ListSelected(ctx, &MailInboxSelect{Addresses: []string{testMailIngestRecipient}}, args)
		if err != nil {
			t.Fatal(err)
		}
		pages += 1
		if 1 < len(page.Messages) {
			t.Fatalf("a page past its scan bound holds %d", len(page.Messages))
		}
		joined = append(joined, testMailInboxIds(page.Messages)...)
		if page.NextCursor == "" || 20 < pages {
			break
		}
		cursor = page.NextCursor
	}
	if want := []string{testMailInboxIdOf(7), testMailInboxIdOf(4), testMailInboxIdOf(1)}; !slices.Equal(joined, want) || pages != 5 {
		t.Errorf("joined %v over %d pages", joined, pages)
	}
}

// Unread counts the Inbox folder's unseen messages by address, a burner's by label, and All inboxes without the
// categories; seen, sent and spam mail counts nowhere; and the scan's bound marks the counts incomplete.
func TestMailInboxUnreadCountsByAddressAndBurner(t *testing.T) {
	seen := testMailInboxEntry(1, testMailIngestRecipient, 10)
	unread := testMailInboxEntry(2, testMailIngestRecipient, 20)
	burner := testMailInboxEntry(3, testMailInboxBurnerAddress, 30)
	spam := testMailInboxEntry(4, testMailIngestRecipient, 40)
	spam.SpamScore = 1000
	newest := testMailInboxEntry(5, strings.ToUpper(testMailIngestRecipient), 50)
	world, mailboxId := newTestMailInboxWorld(t, seen, unread, burner, spam, newest)
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	testMailFlag(t, world.ingest.store, 9, &MailFlagChange{Month: month, MessageId: testMailId(1), Kind: protocol.MailFlagKind_MAIL_FLAG_SEEN, Set: true})
	world.client.invalidateMonth(mailboxId, month)
	ctx := context.Background()

	counts, err := world.client.Unread(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(counts.Addresses) != 1 || counts.Addresses[0].Unread != 2 || counts.Addresses[0].Kind != "id" || !strings.EqualFold(counts.Addresses[0].Address, testMailIngestRecipient) {
		t.Errorf("addresses %+v", counts.Addresses)
	}
	if len(counts.Burners) != 1 || counts.Burners[0].Label != "otter-4821" || counts.Burners[0].Unread != 1 {
		t.Errorf("burners %+v", counts.Burners)
	}
	if counts.Inboxes != 2 || !counts.Complete || counts.NewestId != testMailInboxIdOf(5) || counts.NewestTimeMillis != testMailIngestReceiveMillis+50 {
		t.Errorf("counts %+v", counts)
	}

	world.client.settings.Inbox = &MailInboxSettings{SelectScanMaxCount: 4096, UnreadScanMaxCount: 2, ScanPageEntryCount: 256, FlagMessageMaxCount: 8, VerdictMessageMaxCount: 2}
	cut, err := world.client.Unread(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// the newest two of the folder: 5 and the burner's 3
	if cut.Complete || cut.Inboxes != 1 || len(cut.Burners) != 1 {
		t.Errorf("a cut scan %+v", cut)
	}
}

// A member's flag on a group message goes to its own mailbox's f/, and a group admin's op clocked a day ahead of this
// device's clock does not outrank the person's later act: the act's clock passes every op the view read.
func TestMailInboxFlagsGoToTheMailboxAndWinOverOpsAhead(t *testing.T) {
	world, mailboxId := newTestMailInboxWorld(t, testMailInboxEntry(1, testMailIngestRecipient, 10))
	ctx := context.Background()
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	groupId := testMailId(0xc1)
	group := newMailIngestTestWorld(t)
	world.groups = map[Id]*mailIngestTestWorld{groupId: group}
	testMailAppend(t, group.store, testMailInboxEntry(2, testMailIngestGroupAddress, 20))
	reference, err := proto.Marshal(&protocol.MailGroupRef{RepoId: groupId.Bytes(), MessageId: testMailId(2).Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	world.ingest.store.put(MailGroupRefPath(month, testMailId(2)), reference)
	// a group admin's trash, clocked a day past the test world's clock
	ahead := &mailTestClock{now: time.Now().Add(24 * time.Hour)}
	if _, err := NewMailFlagWriter(group.store, NewMailHlc(ahead), testMailId(0xa1), DefaultMailStoreSettings()).Apply(ctx, []*MailFlagChange{
		{Month: month, MessageId: testMailId(2), Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true},
	}); err != nil {
		t.Fatal(err)
	}
	world.client.invalidateMonth(mailboxId, month)
	trash, err := world.client.ListSelected(ctx, nil, &MailListArgs{Folder: MailFolderTrash})
	if err != nil || !slices.Equal(testMailInboxIds(trash.Messages), []string{testMailInboxIdOf(2)}) || trash.Messages[0].RepoId != groupId {
		t.Fatalf("the group admin's trash %+v, %v", trash, err)
	}

	no, yes := false, true
	refs := []MailMessageRef{{Month: month, Id: testMailId(2)}, {Month: month, Id: testMailId(1)}}
	groupFlags := group.store.file(MailFlagPath(month, 0))
	if _, err := world.client.SetMessageFlags(ctx, refs, &MailInboxFlags{Trash: &no, Seen: &yes}); err != nil {
		t.Fatal(err)
	}
	if after := group.store.file(MailFlagPath(month, 0)); after == nil || after.version != groupFlags.version {
		t.Error("the member's flags reached the group repo's f/")
	}
	if world.ingest.store.file(MailFlagPath(month, 0)) == nil {
		t.Fatal("no op in the mailbox's f/")
	}
	inbox, err := world.client.ListSelected(ctx, nil, &MailListArgs{Folder: MailFolderInbox})
	if err != nil {
		t.Fatal(err)
	}
	if ids := testMailInboxIds(inbox.Messages); !slices.Equal(ids, []string{testMailInboxIdOf(2), testMailInboxIdOf(1)}) {
		t.Fatalf("the inbox after the act %v", ids)
	}
	for _, message := range inbox.Messages {
		if !message.Seen || message.Trash {
			t.Errorf("message %s seen %v trash %v", message.Id, message.Seen, message.Trash)
		}
	}
}

// A verdict sets one label and clears the other, is taught to s/model once, a message named twice included, and the
// same verdict again teaches nothing; Not spam brings a filtered message back to the Inbox folder; none clears both
// labels.
func TestMailInboxVerdictTeachesTheFilterOnce(t *testing.T) {
	filtered := testMailInboxEntry(1, testMailIngestRecipient, 10)
	filtered.SpamScore = 700
	world, _ := newTestMailInboxWorld(t, filtered)
	ctx := context.Background()
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	world.ingest.store.put(MailMessagePath(month, testMailId(1)), testMailIngestMessage("Prize", "You have been selected for a synthetic prize."))
	refs := []MailMessageRef{{Month: month, Id: testMailId(1)}}

	// the message named twice is taught once
	result, err := world.client.SetMessageFlags(ctx, append(refs, refs[0]), &MailInboxFlags{Verdict: MailInboxVerdictNotSpam})
	if err != nil || result.Taught != 1 || result.TeachFailed != 0 {
		t.Fatalf("not spam %+v, %v", result, err)
	}
	model := world.ingest.store.file(MailSpamModelPath)
	if model == nil {
		t.Fatal("not spam taught no s/model")
	}
	again, err := world.client.SetMessageFlags(ctx, refs, &MailInboxFlags{Verdict: MailInboxVerdictNotSpam})
	if err != nil || again.Taught != 0 || world.ingest.store.file(MailSpamModelPath).version != model.version {
		t.Fatalf("the same verdict again %+v, %v", again, err)
	}
	inbox, err := world.client.ListSelected(ctx, nil, &MailListArgs{Folder: MailFolderInbox})
	if err != nil || len(inbox.Messages) != 1 || inbox.Messages[0].Spam || inbox.Messages[0].Verdict != MailInboxVerdictNotSpam ||
		!slices.Equal(inbox.Messages[0].Labels, []string{MailLabelNotSpam}) {
		t.Fatalf("after not spam %+v, %v", inbox, err)
	}

	if result, err := world.client.SetMessageFlags(ctx, refs, &MailInboxFlags{Verdict: MailInboxVerdictSpam}); err != nil || result.Taught != 1 {
		t.Fatalf("spam %+v, %v", result, err)
	}
	spam, err := world.client.ListSelected(ctx, nil, &MailListArgs{Folder: MailFolderSpam})
	if err != nil || len(spam.Messages) != 1 || spam.Messages[0].SpamReason != MailInboxSpamReasonVerdict ||
		!slices.Equal(spam.Messages[0].Labels, []string{MailLabelSpam}) {
		t.Fatalf("after spam %+v, %v", spam, err)
	}

	if _, err := world.client.SetMessageFlags(ctx, refs, &MailInboxFlags{Verdict: MailInboxVerdictNone}); err != nil {
		t.Fatal(err)
	}
	all, err := world.client.ListSelected(ctx, nil, &MailListArgs{Folder: MailFolderAll})
	if err != nil || len(all.Messages) != 1 || len(all.Messages[0].Labels) != 0 || all.Messages[0].Verdict != "" || !all.Messages[0].Spam ||
		all.Messages[0].SpamReason != MailInboxSpamReasonFilter {
		t.Fatalf("after none %+v, %v", all, err)
	}
}

// A message no month holds, a change of nothing, an unknown verdict, and more messages than the bounds take each
// refuse with nothing written.
func TestMailInboxFlagRefusalsWriteNothing(t *testing.T) {
	world, _ := newTestMailInboxWorld(t, testMailInboxEntry(1, testMailIngestRecipient, 10))
	world.client.settings.Inbox = &MailInboxSettings{SelectScanMaxCount: 4096, UnreadScanMaxCount: 4096, ScanPageEntryCount: 256, FlagMessageMaxCount: 2, VerdictMessageMaxCount: 1}
	ctx := context.Background()
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	yes := true
	known := MailMessageRef{Month: month, Id: testMailId(1)}
	cases := []struct {
		refs  []MailMessageRef
		flags *MailInboxFlags
		want  error
	}{
		{refs: []MailMessageRef{known, {Month: month, Id: testMailId(2)}}, flags: &MailInboxFlags{Seen: &yes}, want: ErrMailViewEntryAbsent},
		{refs: []MailMessageRef{{Month: month + 1, Id: testMailId(1)}}, flags: &MailInboxFlags{Seen: &yes}, want: ErrMailViewEntryAbsent},
		{refs: []MailMessageRef{known}, flags: &MailInboxFlags{}, want: ErrMailClientInvalid},
		{refs: []MailMessageRef{known}, flags: nil, want: ErrMailClientInvalid},
		{refs: []MailMessageRef{known}, flags: &MailInboxFlags{Verdict: "junk"}, want: ErrMailClientInvalid},
		{refs: nil, flags: &MailInboxFlags{Seen: &yes}, want: ErrMailClientInvalid},
		{refs: []MailMessageRef{known, known, known}, flags: &MailInboxFlags{Seen: &yes}, want: ErrMailClientInvalid},
		{refs: []MailMessageRef{known, known}, flags: &MailInboxFlags{Verdict: MailInboxVerdictSpam}, want: ErrMailClientInvalid},
	}
	for _, c := range cases {
		if _, err := world.client.SetMessageFlags(ctx, c.refs, c.flags); !errors.Is(err, c.want) {
			t.Errorf("%v %+v: %v", c.refs, c.flags, err)
		}
	}
	if file := world.ingest.store.file(MailFlagPath(month, 0)); file != nil {
		t.Error("a refused change wrote an op")
	}
}

// A read states its label's basis, carries the code ingest found and the text, and names the address it landed at
// as the one a reply goes out from.
func TestMailInboxReadStatesTheLabelAndReplyFrom(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := context.Background()
	mailboxId := world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	world.ingest.depositMessage(testMailIngestMessage("Your code", "Your verification code is 482913."))
	world.ingestAll(mailboxId)
	page, err := world.client.ListSelected(ctx, &MailInboxSelect{Inboxes: true}, &MailListArgs{Folder: MailFolderInbox})
	if err != nil || len(page.Messages) != 1 {
		t.Fatalf("the list %+v, %v", page, err)
	}
	ref, err := ParseMailMessageRef(page.Messages[0].Id)
	if err != nil {
		t.Fatal(err)
	}
	read, err := world.client.ReadMessage(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read.Text, "482913") || read.TlsStatement == "" || read.TlsLabel != "opportunistic" || read.ReplyFrom != testMailIngestRecipient ||
		read.Trust != string(MailTrustUntrusted) || read.Subject != "Your code" || len(read.Headers) == 0 {
		t.Errorf("the read %+v", read)
	}
	if read.Code != page.Messages[0].Code {
		t.Errorf("the read's code %q, the list's %q", read.Code, page.Messages[0].Code)
	}
	if _, err := world.client.ReadMessage(ctx, MailMessageRef{Month: ref.Month, Id: testMailId(0x77)}); !errors.Is(err, ErrMailViewEntryAbsent) {
		t.Errorf("a read of no message: %v", err)
	}
}

// Each folder word names its folder, "" the Inbox folder, archive the Archive folder (QD-1477), and a label folder
// takes its label alone.
func TestMailInboxFolderWordsParse(t *testing.T) {
	for word, want := range map[string]MailFolder{
		"": MailFolderInbox, MailFolderWordInbox: MailFolderInbox, MailFolderWordSent: MailFolderSent, MailFolderWordSpam: MailFolderSpam,
		MailFolderWordTrash: MailFolderTrash, MailFolderWordAll: MailFolderAll, MailFolderWordArchive: MailFolderArchive,
	} {
		if folder, err := ParseMailFolder(word, ""); err != nil || folder != want {
			t.Errorf("%q: %v, %v", word, folder, err)
		}
	}
	if folder, err := ParseMailFolder(MailFolderWordLabel, "receipts"); err != nil || folder != MailFolderLabel {
		t.Errorf("a label folder: %v, %v", folder, err)
	}
	for _, c := range [][2]string{{"archived", ""}, {MailFolderWordArchive, "receipts"}, {MailFolderWordLabel, ""}, {MailFolderWordInbox, "receipts"}} {
		if _, err := ParseMailFolder(c[0], c[1]); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("%q %q: %v", c[0], c[1], err)
		}
	}
}

// The archive flag (QD-1477): set, a message leaves the Inbox folder and its unread count and lists in Archive as
// archived; in trash it leaves Archive too, and out of trash it is back there; cleared, it returns to the Inbox
// folder, the button's undo.
func TestMailInboxArchiveFlagMovesToArchiveAndBack(t *testing.T) {
	world, _ := newTestMailInboxWorld(t, testMailInboxEntry(1, testMailIngestRecipient, 10), testMailInboxEntry(2, testMailIngestRecipient, 20))
	ctx := context.Background()
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	refs := []MailMessageRef{{Month: month, Id: testMailId(1)}}
	list := func(folder MailFolder) []*MailInboxMessage {
		t.Helper()
		page, err := world.client.ListSelected(ctx, nil, &MailListArgs{Folder: folder})
		if err != nil {
			t.Fatal(err)
		}
		return page.Messages
	}
	set := func(flags *MailInboxFlags) {
		t.Helper()
		if _, err := world.client.SetMessageFlags(ctx, refs, flags); err != nil {
			t.Fatal(err)
		}
	}
	yes, no := true, false
	set(&MailInboxFlags{Archive: &yes})
	if ids := testMailInboxIds(list(MailFolderInbox)); !slices.Equal(ids, []string{testMailInboxIdOf(2)}) {
		t.Errorf("the inbox after archiving %v", ids)
	}
	archived := list(MailFolderArchive)
	if len(archived) != 1 || archived[0].Id != testMailInboxIdOf(1) || !archived[0].Archived || !slices.Equal(archived[0].Labels, []string{MailLabelArchive}) {
		t.Fatalf("the archive %+v", archived)
	}
	unread, err := world.client.Unread(ctx)
	if err != nil || unread.Inboxes != 1 || unread.NewestId != testMailInboxIdOf(2) {
		t.Errorf("unread after archiving %+v, %v", unread, err)
	}

	set(&MailInboxFlags{Trash: &yes})
	if archive, trash := list(MailFolderArchive), list(MailFolderTrash); len(archive) != 0 || len(trash) != 1 || !trash[0].Archived {
		t.Errorf("in trash: archive %v, trash %v", testMailInboxIds(archive), testMailInboxIds(trash))
	}
	set(&MailInboxFlags{Trash: &no})
	if archive := list(MailFolderArchive); !slices.Equal(testMailInboxIds(archive), []string{testMailInboxIdOf(1)}) {
		t.Errorf("out of trash: archive %v", testMailInboxIds(archive))
	}

	set(&MailInboxFlags{Archive: &no})
	inbox := list(MailFolderInbox)
	if ids := testMailInboxIds(inbox); !slices.Equal(ids, []string{testMailInboxIdOf(2), testMailInboxIdOf(1)}) || inbox[1].Archived || len(inbox[1].Labels) != 0 {
		t.Errorf("the inbox after the undo %v", ids)
	}
	if archive := list(MailFolderArchive); len(archive) != 0 {
		t.Errorf("the archive after the undo %v", testMailInboxIds(archive))
	}
}

// A message id and a cursor round trip, and anything else refuses.
func TestMailInboxIdsAndCursorsParse(t *testing.T) {
	ref := MailMessageRef{Month: 202611, Id: testMailId(3)}
	if parsed, err := ParseMailMessageRef(ref.String()); err != nil || parsed != ref {
		t.Errorf("%s parsed %+v, %v", ref, parsed, err)
	}
	for _, text := range []string{"", "202611", "202613/" + testMailId(3).String(), "202611/x", "202611/" + (Id{}).String()} {
		if _, err := ParseMailMessageRef(text); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("%q: %v", text, err)
		}
	}
	cursor := &MailListCursor{Time: 1794312000010, Id: testMailId(4)}
	if parsed, err := ParseMailListCursor(MailListCursorText(cursor)); err != nil || *parsed != *cursor {
		t.Errorf("cursor %+v, %v", parsed, err)
	}
	for _, text := range []string{"", "12", "x." + testMailId(4).String(), "12.y"} {
		if _, err := ParseMailListCursor(text); !errors.Is(err, ErrMailClientInvalid) {
			t.Errorf("cursor %q: %v", text, err)
		}
	}
}
