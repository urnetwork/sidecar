//go:build !ios_extension && !sidecar_http && !js

// The bounces of an automatic unsubscribe reply: which notices are read as
// one, and what one changes.
package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// A list server's own notice, whose third part returns the whole message or its header alone.
func testMailBlockNotice(action string, original string, messageId string) []byte {
	return []byte(strings.Join([]string{
		"From: MAILER-DAEMON@example.net (Mail Delivery System)",
		"To: bounces@b.acme.root.example",
		"Subject: Undelivered Mail Returned to Sender",
		"MIME-Version: 1.0",
		"Content-Type: multipart/report; report-type=delivery-status;",
		"\tboundary=\"notice/1.example.net\"",
		"",
		"This is a MIME-encapsulated message.",
		"",
		"--notice/1.example.net",
		"Content-Type: text/plain; charset=us-ascii",
		"",
		"The mail system could not deliver your message.",
		"",
		"--notice/1.example.net",
		"Content-Type: message/delivery-status",
		"",
		"Reporting-MTA: dns; mx.example.net",
		"Arrival-Date: Mon, 2 Nov 2026 10:00:00 +0000",
		"",
		"Final-Recipient: rfc822; remove@example.net",
		"Action: " + action,
		"Status: 5.1.1",
		"",
		"--notice/1.example.net",
		"Content-Type: " + original,
		"",
		"From: ann@acme.root.example",
		"Message-ID: <" + messageId + ">",
		"Subject: leave",
		"",
		"leave",
		"",
		"--notice/1.example.net--",
		"",
	}, "\r\n"))
}

// Only a report of a final failure that returns one of this network's sends names it.
func TestMailBlockReadsADeliveryNotice(t *testing.T) {
	sendId := newMailOutboxSendId()
	messageId := MailOutboxMessageId(sendId, "acme.root.example")
	settings := DefaultMailBlockSettings()
	for _, test := range []struct {
		name   string
		notice string
		want   Id
	}{
		{name: "the whole message", notice: string(testMailBlockNotice("failed", "message/rfc822", messageId)), want: sendId},
		{name: "its header", notice: string(testMailBlockNotice("Failed", "text/rfc822-headers", messageId)), want: sendId},
		{name: "a delay", notice: string(testMailBlockNotice("delayed", "message/rfc822", messageId))},
		{name: "a relay", notice: string(testMailBlockNotice("relayed", "message/rfc822", messageId))},
		{name: "a foreign id", notice: string(testMailBlockNotice("failed", "message/rfc822", "20261102100000.1@example.net"))},
		{name: "no original", notice: string(testMailBlockNotice("failed", "text/plain", messageId))},
		{name: "an ordinary message", notice: "From: a@example.net\r\nContent-Type: text/plain\r\nMessage-ID: <" + messageId + ">\r\n\r\nAction: failed\r\n"},
		{name: "no header", notice: "\r\n"},
	} {
		got, ok := mailBlockReturned(strings.NewReader(test.notice), settings)
		if ok != (test.want != Id{}) || (ok && got != test.want) {
			t.Errorf("%s: named %v (%t), not %v", test.name, got, ok, test.want)
		}
	}
	settings.NoticeMaxByteCount = 200
	if _, ok := mailBlockReturned(strings.NewReader(string(testMailBlockNotice("failed", "message/rfc822", messageId))), settings); ok {
		t.Error("read a notice past its bound")
	}
}

// A device that both sends mail and keeps Block Wizard's records, which the fixtures hold apart.
type testMailBlockBounceParts struct {
	*mailSendTestParts
	records *mailCodesTestParts
}

// The records' vault.
func (self *testMailBlockBounceParts) vault(mailboxId Id, ownerMemberId Id, args *MailVaultArgs) *MailVault {
	return self.records.vault(mailboxId, ownerMemberId, args)
}

// A reply the list's server took, in the client's history, received from now on at a clock the test sets: the reply's
// send, and the store of the records.
func newTestMailBlockSentReply(t *testing.T) (world *mailClientTestWorld, sendId Id, records *mailVaultTestStore) {
	t.Helper()
	world, sends, _ := newMailSendTestWorld(t)
	ctx, client := t.Context(), world.client
	now := time.UnixMilli(int64(testMailIngestReceiveMillis)).UTC()
	client.clock = &mailTestClock{now: now}
	records = newMailVaultTestStore()
	client.partsOverride = &testMailBlockBounceParts{mailSendTestParts: sends, records: &mailCodesTestParts{
		mailClientTestParts: sends.mailClientTestParts, vaultStore: records,
		authority: newMailVaultTestAuthority(world.device, world.member), clock: client.clock,
	}}
	sender := mailBlockSender{Kind: "list", Value: "news.example.net"}
	record := &mailBlockDecision{
		Batch: NewId(), Device: world.device, Inbox: testMailSendFrom, Sender: sender, Created: now.UnixMilli(), Finished: now.UnixMilli(), State: "pending",
		Card:   MailBlockCard{Key: sender.key(), Kind: "list", Unsubscribe: "mailto", Decision: "unsubscribe_block"},
		Target: "mailto:remove@example.net?subject=leave",
	}
	book, err := client.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.blockReply(ctx, record, now); err != nil || record.State != "queued" {
		t.Fatalf("the reply is %s: %v", record.State, err)
	}
	mailbox, _, err := client.sendMailbox()
	if err != nil {
		t.Fatal(err)
	}
	sent := []*SmtpDomainOutcome{{Domain: "example.net", Outcome: SmtpOutcomeSent, UpdateTime: now}}
	if err := mailbox.WriteOutcomes(ctx, record.effectKey(), sent); err != nil {
		t.Fatal(err)
	}
	if err := client.blockReply(ctx, record, now); err != nil || record.State != "sent" {
		t.Fatalf("the taken reply is %s: %v", record.State, err)
	}
	if err := book.save(ctx, []*mailBlockDecision{record}, false); err != nil {
		t.Fatal(err)
	}
	sendId, _, err = mailbox.ReadSendOutcomes(ctx, record.effectKey())
	if err != nil || sendId == (Id{}) {
		t.Fatalf("the reply has no send id: %v", err)
	}
	return world, sendId, records
}

// A notice of the send, received at receiveTime by the world's receiver.
func testMailBlockDepositNotice(t *testing.T, world *mailClientTestWorld, action string, sendId Id, receiveTime time.Time) *mailIngestTestDeposit {
	t.Helper()
	notice := testMailBlockNotice(action, "message/rfc822", MailOutboxMessageId(sendId, "acme.root.example"))
	trailer := testMailIngestTrailer(world.ingest.receiverId, notice)
	// a notice's reverse path is null
	trailer.MailFrom = nil
	trailer.Evidence.ReceiveTimeMillis = uint64(receiveTime.UnixMilli())
	return world.ingest.repo.deposit(world.ingest.receiverId, world.ingest.receiverId, testMailIngestPlaintext(t, notice, trailer))
}

// An ingestor of the mailbox whose block steps and wait are those the client's own component gives.
func testMailBlockIngestor(t *testing.T, world *mailClientTestWorld) *MailIngestor {
	t.Helper()
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	mailboxId, err := world.client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	own := world.client.ingestArgs(&mailComponentRun{ctx: t.Context()}, binding, mailboxId)
	return world.ingest.ingestor(func(args *MailIngestArgs) {
		args.blockDelivery, args.blockBounce, args.Waits = own.blockDelivery, own.blockBounce, own.Waits
	})
}

// The history's one entry.
func testMailBlockHistoryEntry(t *testing.T, client *MailClient) *MailBlockEntry {
	t.Helper()
	history, err := client.GetBlockHistory(t.Context())
	if err != nil || len(history.Entries) != 1 || history.Count != 1 {
		t.Fatalf("the history is %+v: %v", history, err)
	}
	return history.Entries[0]
}

// The list's server takes the reply and returns it later: the history says the list was not told, and the block holds.
// A notice that names another message, reports a delay or comes after the reply's window changes nothing.
func TestMailBlockBounceMarksTheReplyFailed(t *testing.T) {
	world, sendId, _ := newTestMailBlockSentReply(t)
	now := world.client.clock.Now()
	for _, test := range []struct {
		name   string
		action string
		sendId Id
		after  time.Duration
		state  string
	}{
		{name: "another message's", action: "failed", sendId: newMailOutboxSendId(), state: "unsubscribe_sent"},
		{name: "a delay's", action: "delayed", sendId: sendId, state: "unsubscribe_sent"},
		{name: "a late one", action: "failed", sendId: sendId, after: 7 * 24 * time.Hour, state: "unsubscribe_sent"},
		{name: "the reply's", action: "failed", sendId: sendId, state: "unsubscribe_failed"},
	} {
		testMailBlockDepositNotice(t, world, test.action, test.sendId, now.Add(test.after))
		pass := world.ingest.ingest(testMailBlockIngestor(t, world))
		if pass.Ingested != 1 || pass.Consumed != 1 {
			t.Fatalf("%s notice was not filed: %+v", test.name, pass)
		}
		entry := testMailBlockHistoryEntry(t, world.client)
		if entry.State != test.state || (entry.Failure == "bounce") != (test.state == "unsubscribe_failed") {
			t.Fatalf("after %s notice the history holds %+v", test.name, entry)
		}
	}
}

// A decision or an outcomes record that does not decode holds back no mail. Ingest would end at the message that asks
// for it, and at the same one in every pass after, with all the mail behind it unlisted. It decides nothing, and a
// decision that does read still counts.
func TestMailBlockRecordThatDoesNotDecodeHoldsNoMail(t *testing.T) {
	anothers, err := json.Marshal(&mailBlockDecision{Sender: mailBlockSender{Kind: "address", Value: "bea@sender.example"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		// The file of the sender's decision, nil for none.
		decision []byte
		// The file of the returned reply's outcomes, nil for the one that was written.
		outcomes []byte
		// Whether the decision's file has no key to open it by.
		unopened bool
	}{
		{name: "a decision cut short", decision: []byte(`{"sender":`)},
		{name: "another sender's decision", decision: anothers},
		{name: "a decision past its bound", decision: bytes.Repeat([]byte(" "), DefaultMailBlockSettings().DecisionMaxByteCount+1)},
		{name: "a decision that does not open", decision: anothers, unopened: true},
		{name: "outcomes cut short", outcomes: []byte{0xff}},
	} {
		world, sendId, records := newTestMailBlockSentReply(t)
		client := world.client
		now := client.clock.Now()
		path := mailBlockSender{Kind: "address", Value: "ada@sender.example"}.path()
		switch {
		case test.unopened:
			if _, err := records.Write(t.Context(), []*mailStoreWrite{{Path: path, Content: test.decision}}); err != nil {
				t.Fatal(err)
			}
			for _, slotId := range records.slotIdsOf(path) {
				delete(records.heldSlotIds, slotId)
			}
			if _, _, err := records.Read(t.Context(), path, len(test.decision)); !errors.Is(err, ErrEvsEntryRefused) {
				t.Fatalf("the decision opens: %v", err)
			}
		case test.decision != nil:
			records.put(path, test.decision)
		}
		if test.outcomes != nil {
			book, err := client.blockBook(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			reply := book.decisions[mailBlockSender{Kind: "list", Value: "news.example.net"}.key()]
			path, err := MailOutcomePath(reply.effectKey())
			if err != nil {
				t.Fatal(err)
			}
			world.ingest.store.put(path, test.outcomes)
		}
		announced := len(world.ingest.messages)
		world.ingest.depositMessage(testMailIngestMessage("Rehearsal", "at seven, bring the score"))
		testMailBlockDepositNotice(t, world, "failed", sendId, now)
		world.ingest.depositMessage(testMailIngestMessage("Tickets", "two are left"))
		ingestor := testMailBlockIngestor(t, world)
		pass, err := ingestor.Ingest(t.Context())
		if err != nil || pass.Ingested != 3 || pass.Consumed != 3 || len(world.ingest.messages) != announced+3 {
			t.Fatalf("%s: the pass %+v announced %d: %v", test.name, pass, len(world.ingest.messages)-announced, err)
		}

		domain := mailBlockSender{Kind: "domain", Value: "sender.example"}
		blocked, err := json.Marshal(&mailBlockDecision{
			Card: MailBlockCard{Key: domain.key(), Name: domain.Value, Kind: "other", Decision: "block"}, Sender: domain,
			Batch: NewId(), Device: world.device, Created: now.UnixMilli(), Finished: now.UnixMilli(), State: "blocked",
		})
		if err != nil {
			t.Fatal(err)
		}
		records.put(domain.path(), blocked)
		world.ingest.depositMessage(testMailIngestMessage("Late", "one is left"))
		if pass, err = ingestor.Ingest(t.Context()); err != nil || pass.Ingested != 1 || len(world.ingest.messages) != announced+3 {
			t.Fatalf("%s: a blocked domain's pass %+v announced %d: %v", test.name, pass, len(world.ingest.messages)-announced, err)
		}
	}
}

// In a lapse's grace the store takes no write, so a list of the waiting mail leaves the history as it is: the notice
// and the mail after it are both listed and open. The history is corrected once ingest files the notice, by when it
// was received, however long the grace lasted.
func TestMailBlockBounceWaitsOutTheGrace(t *testing.T) {
	world, sendId, records := newTestMailBlockSentReply(t)
	ctx, client := t.Context(), world.client
	now := client.clock.Now()
	noticeId := testMailBlockDepositNotice(t, world, "failed", sendId, now.Add(time.Hour)).id
	laterId := world.ingest.depositMessage(testMailIngestMessage("Rehearsal", "at seven, bring the score")).id
	grace := &MailGrace{Kind: StorageGraceKindLapse, End: now.Add(90 * 24 * time.Hour), Hosted: true}
	client.stateLock.Lock()
	client.binding.Grace = func() *MailGrace { return grace }
	client.stateLock.Unlock()
	ingestor := testMailBlockIngestor(t, world)
	client.stateLock.Lock()
	client.componentRun = &mailComponentRun{ctx: ctx, cancel: func() {}, ingestor: ingestor}
	client.stateLock.Unlock()

	refused := errors.New("the hosted store is read-only")
	stores := []*mailTestStore{records.mailTestStore, world.ingest.store}
	writeCounts := []int{}
	for _, store := range stores {
		store.failWrite = refused
		writeCounts = append(writeCounts, store.writeCount)
	}
	page, err := client.List(ctx, &MailListArgs{Folder: MailFolderAll})
	if err != nil {
		t.Fatal(err)
	}
	waiting := map[Id]MailMessageRef{}
	for _, entry := range page.Entries {
		if entry.Waiting {
			id := mailEntryId(entry.Entry)
			waiting[id] = MailMessageRef{Month: MailYearMonthOf(entry.Entry.GetTime()), Id: id}
		}
	}
	if len(waiting) != 2 || waiting[noticeId] == (MailMessageRef{}) || waiting[laterId] == (MailMessageRef{}) {
		t.Fatalf("the list shows %v waiting, not %s and %s", waiting, noticeId, laterId)
	}
	read, err := client.ReadMessage(ctx, waiting[laterId])
	if err != nil || read.Subject != "Rehearsal" || !read.Waiting {
		t.Fatalf("the mail after the notice reads %+v: %v", read, err)
	}
	for index, store := range stores {
		if store.writeCount != writeCounts[index] {
			t.Fatalf("a list and a read of waiting mail tried %d writes", store.writeCount-writeCounts[index])
		}
		store.failWrite = nil
	}
	if entry := testMailBlockHistoryEntry(t, client); entry.State != "unsubscribe_sent" {
		t.Fatalf("a list of waiting mail changed the history to %+v", entry)
	}

	client.clock = &mailTestClock{now: grace.End}
	grace = nil
	if pass := world.ingest.ingest(ingestor); pass.Ingested != 2 || pass.Consumed != 2 {
		t.Fatalf("after the grace: %+v", pass)
	}
	if entry := testMailBlockHistoryEntry(t, client); entry.State != "unsubscribe_failed" || entry.Failure != "bounce" {
		t.Fatalf("after the grace the history holds %+v", entry)
	}
}
