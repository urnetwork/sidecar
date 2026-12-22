//go:build !ios_extension && !sidecar_http && !js

// The bounces of an automatic unsubscribe reply: which notices are read as
// one, and what one changes.
package sidecar

import (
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

// The list's server takes the reply and returns it later: the history says the list was not told, and the block holds.
// A notice that names another message, reports a delay or comes after the reply's window changes nothing.
func TestMailBlockBounceMarksTheReplyFailed(t *testing.T) {
	world, sends, _ := newMailSendTestWorld(t)
	ctx, client := t.Context(), world.client
	client.partsOverride = &testMailBlockBounceParts{mailSendTestParts: sends, records: &mailCodesTestParts{
		mailClientTestParts: sends.mailClientTestParts, vaultStore: newMailVaultTestStore(),
		authority: newMailVaultTestAuthority(world.device, world.member), clock: client.clock,
	}}
	now := client.clock.Now().Truncate(time.Millisecond)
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
	sendId, _, err := mailbox.ReadSendOutcomes(ctx, record.effectKey())
	if err != nil || sendId == (Id{}) {
		t.Fatalf("the reply has no send id: %v", err)
	}
	held := client.clock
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
		client.clock = &mailTestClock{now: now.Add(test.after)}
		notice := testMailBlockNotice(test.action, "message/rfc822", MailOutboxMessageId(test.sendId, "acme.root.example"))
		trailer := testMailIngestTrailer(world.ingest.receiverId, notice)
		// a notice's reverse path is null
		trailer.MailFrom = nil
		world.ingest.repo.deposit(world.ingest.receiverId, world.ingest.receiverId, testMailIngestPlaintext(t, notice, trailer))
		pass := world.ingest.ingest(world.ingest.ingestor(func(args *MailIngestArgs) { args.blockDelivery = client.mailBlockIngest }))
		if pass.Ingested != 1 || pass.Consumed != 1 {
			t.Fatalf("%s notice was not filed: %+v", test.name, pass)
		}
		history, err := client.GetBlockHistory(ctx)
		if err != nil || len(history.Entries) != 1 || history.Count != 1 || history.Entries[0].State != test.state {
			t.Fatalf("after %s notice the history is %+v: %v", test.name, history, err)
		}
		if failure := history.Entries[0].Failure; (failure == "bounce") != (test.state == "unsubscribe_failed") {
			t.Fatalf("after %s notice the failure is %q", test.name, failure)
		}
	}
	client.clock = held
}
