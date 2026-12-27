//go:build !ios_extension && !sidecar_http && !js

// Exercise retry ownership, consent and delivery outcomes across mail blocking devices.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Check when a retry remains eligible and which exit it uses.
func TestMailBlockRetryWindowAndExit(t *testing.T) {
	now := time.Unix(1700000000, 0)
	job := mailBlockDecision{Card: MailBlockCard{Unsubscribe: "post"}, Finished: now.Add(-7 * 24 * time.Hour).UnixMilli(), State: "approval"}
	job.next(now, time.Minute)
	if !job.deadline().IsZero() || job.State != "approval" {
		t.Fatal("approval started retry window")
	}
	job.FirstAttempt = now.UnixMilli()
	at := now
	for i, delay := range []time.Duration{time.Minute, 10 * time.Minute, time.Hour, 6 * time.Hour, 6 * time.Hour} {
		job.postResult(at, []int{0, 408, 429, 503, 500}[i])
		at = at.Add(delay)
		if job.State != "pending" || job.NextTry != at.UnixMilli() {
			t.Fatalf("attempt %d, %+v", i, job)
		}
	}
	for _, status := range []int{301, 302, 307, 400, 403, 404, 410} {
		job.postResult(at, status)
		if job.State != "failed" || job.NextTry != 0 {
			t.Fatalf("status %d", status)
		}
	}
	job.postResult(at, 204)
	if job.State != "unsubscribed" || job.NextTry != 0 {
		t.Fatal("success")
	}
	job.postResult(now.Add(47*time.Hour), 503)
	if job.NextTry != now.Add(48*time.Hour).UnixMilli() {
		t.Fatal("deadline cap")
	}
	job.postResult(now.Add(48*time.Hour), 503)
	if job.State != "failed" || job.NextTry != 0 {
		t.Fatal("deadline")
	}
	first, second := NewId(), NewId()
	job.LastExit = first
	count := 0
	open := func(context.Context) (FetchSession, error) {
		count++
		if count < 3 {
			return &testBlockExit{id: first}, nil
		}
		return &testBlockExit{id: second}, nil
	}
	session, err := job.differentExit(open)(t.Context())
	if err != nil || count != 3 || job.LastExit != second {
		t.Fatalf("another exit %d %v", count, err)
	}
	session.Close()
	if _, err := job.differentExit(open)(t.Context()); !errors.Is(err, ErrMailUnsubscribeEgress) {
		t.Fatal("reused an exit")
	}
}

// Give the synthetic unsubscribe session a selectable exit identity.
type testBlockExit struct {
	testMailUnsubscribeSession
	id Id
}

// Report the fixture's selected exit with a fixed country.
func (self *testBlockExit) Exit() (Id, string) { return self.id, "US" }

// Only the device holding a claim may let it lapse.
func TestMailBlockClaimLapsesOnlyAtHolder(t *testing.T) {
	ctx := t.Context()
	store := newMailVaultTestStore()
	first := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	second := newMailVaultTestDevice(t, store, testMailVaultOtherId, nil)
	now := first.clock.Now()
	book, err := first.vault.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := book.start(ctx, mailBlockCandidates(DefaultMailBlockSettings(), now, testBlockMessages(now, 1), nil, nil, ""))
	if err != nil {
		t.Fatal(err)
	}
	key := batch.Cards[0].Key
	if err := book.decide(ctx, key, "unsubscribe_block"); err != nil {
		t.Fatal(err)
	}
	if _, err := book.finish(ctx, now); err != nil {
		t.Fatal(err)
	}
	stale, err := second.vault.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	current, err := book.claim(ctx, book.decisions[key], now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stale.claim(ctx, stale.decisions[key], now); err == nil {
		t.Fatal("stale claim succeeded")
	}
	next, err := second.vault.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if next.decisions[key].due(second.vault.sidecarId, now.Add(10*time.Minute-time.Millisecond)) {
		t.Fatal("claim expired early")
	}
	takeover, err := next.claim(ctx, next.decisions[key], now.Add(10*time.Minute))
	if err != nil || !bytes.Equal(current.effectKey(), takeover.effectKey()) || takeover.Claim != testMailVaultOtherId {
		t.Fatalf("takeover %v", err)
	}
	current.State = "unsubscribed"
	if err := book.save(ctx, []*mailBlockDecision{current}, true); err == nil {
		t.Fatal("stale owner wrote")
	}
}

// Handle a message that arrived during a block change and suppress subsequent delivery.
func TestMailBlockSlippedDeliveryAndSuppression(t *testing.T) {
	ctx := t.Context()
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	now := device.clock.Now()
	book, err := device.vault.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := book.start(ctx, mailBlockCandidates(DefaultMailBlockSettings(), now, testBlockMessages(now, 1), nil, nil, ""))
	if err != nil {
		t.Fatal(err)
	}
	key := batch.Cards[0].Key
	header := textproto.MIMEHeader{}
	header.Set("From", "other@example.org")
	header.Set("List-Id", "<Letters0.example>")
	if err := book.decide(ctx, key, "block"); err != nil {
		t.Fatal(err)
	}
	if result, err := device.vault.blockDelivery(ctx, nil, header); err != nil || result.blocked {
		t.Fatal("blocked before Done", err)
	}
	if _, err := book.finish(ctx, now); err != nil {
		t.Fatal(err)
	}
	if result, err := device.vault.blockDelivery(ctx, nil, header); err != nil || !result.blocked {
		t.Fatal("missed blocked list", err)
	}
	if err := book.unblock(ctx, key); err != nil {
		t.Fatal(err)
	}
	if result, err := device.vault.blockDelivery(ctx, nil, header); err != nil || result.blocked {
		t.Fatal("still blocked", err)
	}
	if !book.covered(now.AddDate(0, 0, 89))[key] || book.covered(now.AddDate(0, 0, 90))[key] {
		t.Fatal("90-day suppression")
	}
}

// Retry an approved unsubscribe once without creating a second user action.
func TestMailUnsubscribeRetriesApprovedActionOnce(t *testing.T) {
	world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	now := world.client.clock.Now()
	clock := &mailTestClock{now: now}
	world.client.clock = clock
	list.answer(503)
	result, err := world.client.Unsubscribe(t.Context(), ref, &MailUnsubscribeArgs{Confirmed: true})
	if err != nil || result.State != MailUnsubscribeStateQueued || len(list.taken()) != 1 {
		t.Fatalf("first attempt %v %+v", err, result)
	}
	book, err := world.client.blockBook(t.Context())
	if err != nil || len(book.decisions) != 1 {
		t.Fatalf("retry job %v", err)
	}
	for _, job := range book.decisions {
		if job.blocked() || len(job.ApprovedHash) != 32 || job.FirstAttempt != now.UnixMilli() || job.due(world.client.sidecarId, now) {
			t.Fatalf("incorrect standalone job %+v", job)
		}
		list.answer(200)
		clock.now = now.Add(time.Minute)
		if err := world.client.blockWork(t.Context(), book, job, clock.now); err != nil {
			t.Fatal(err)
		}
		if len(list.taken()) != 2 || book.decisions[job.Card.Key].State != "unsubscribed" {
			t.Fatalf("retry %+v", book.decisions[job.Card.Key])
		}
	}
}

// The log says why an unsubscribe waits and names nobody: an error's own text may hold a list's server.
func TestMailBlockReasonNamesNobody(t *testing.T) {
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "letters.example"}}
	err := errors.Join(ErrMailUnsubscribeEgress, fmt.Errorf("ask letters.example: %w", dial),
		fmt.Errorf("letters.example said no"), &ApprovalPendingError{})
	if reason := mailBlockReason(err); reason != "mail_unsubscribe_egress_unavailable, *net.DNSError, *errors.errorString, *sidecar.ApprovalPendingError" {
		t.Errorf("the log reads %q", reason)
	}
}

// The next job's wake-up counts from the pass's start, though the pass may take as long as a slow server does. One that
// asked the person for her yes and ended a minute later slept a second minute on it.
func TestMailBlockWaitTakesOffWhatThePassTook(t *testing.T) {
	began := time.Unix(1700000000, 0)
	for _, c := range []struct{ wait, took, want time.Duration }{
		{wait: 0, took: time.Minute, want: 0},
		{wait: time.Minute, took: 0, want: time.Minute},
		{wait: time.Minute, took: 20 * time.Second, want: 40 * time.Second},
		{wait: time.Minute, took: time.Minute, want: time.Millisecond},
		{wait: time.Minute, took: time.Hour, want: time.Millisecond},
	} {
		if wait := mailBlockWait(c.wait, began, began.Add(c.took)); wait != c.want {
			t.Errorf("a pass of %s that asked for %s waits %s, not %s", c.took, c.wait, wait, c.want)
		}
	}
}

// A job is due from the person's Done and no sooner, by the clock of the device that looks: a laptop an hour behind the
// phone took it up at once, the phone took it back as the claim read as lapsed there, and each asked for a yes.
func TestMailBlockJobIsDueFromDone(t *testing.T) {
	done := time.Unix(1700000000, 0)
	job := &mailBlockDecision{Card: MailBlockCard{Decision: "unsubscribe_block", Unsubscribe: "post"}, Finished: done.UnixMilli(), State: "pending"}
	device := NewId()
	if job.due(device, done.Add(-time.Hour)) || job.due(device, done.Add(-time.Millisecond)) || !job.due(device, done) {
		t.Errorf("a job done at %s is due from %d", done, job.freeOn(device))
	}
}

// Use the signed mail link for a message unsubscribe without also blocking the sender.
func TestMailBlockMessageUnsubscribeUsesSignedMailtoWithoutBlocking(t *testing.T) {
	shape := testMailUnsubscribeDefault()
	shape.noPost = true
	shape.list = "<mailto:remove@example.net?subject=leave&cc=other@example.net>"
	shape.signatures[0].headers = "from:to:subject:list-unsubscribe"
	world, list, ref := newTestMailUnsubscribeWorld(t, shape)
	for range 2 {
		result, err := world.client.Unsubscribe(t.Context(), ref, &MailUnsubscribeArgs{Confirmed: true})
		if err != nil || result.State != MailUnsubscribeStateQueued {
			t.Fatalf("mail reply %+v %v", result, err)
		}
	}
	book, err := world.client.blockBook(t.Context())
	if err != nil || len(book.decisions) != 1 || len(book.blocks()) != 0 || list.dialCount() != 0 {
		t.Fatalf("one message, no block or HTTP %v", err)
	}
	for _, record := range book.decisions {
		if record.Inbox != testMailIngestRecipient || record.Card.Unsubscribe != "mailto" || record.deadline().Sub(time.UnixMilli(record.Finished)) != 7*24*time.Hour {
			t.Fatalf("wrong job %+v", record)
		}
	}
}

// Keep the monthly counts local to the device that recorded them.
func TestMailBlockMonthlyCountsStayOnDevice(t *testing.T) {
	now := time.Unix(1700000000, 0)
	world := newMailClientTestWorld(t)
	mailbox := world.enable()
	for range 4 {
		world.client.blockCounts(mailbox, now, 1, 0)
	}
	counts := world.client.blockCounts(mailbox, now, 0, 2)
	if counts.Wrong != 4 || counts.Missed != 2 {
		t.Fatalf("counts %+v", counts)
	}
	if world.client.blockCounts(NewId(), now, 0, 0) != (mailBlockCounts{}) || world.client.blockCounts(mailbox, now.AddDate(0, 1, 0), 0, 0) != (mailBlockCounts{}) {
		t.Fatal("crossed month or mailbox")
	}
	var spam []*mailBlockCandidate
	for range 12 {
		spam = append(spam, &mailBlockCandidate{card: MailBlockCard{Kind: "spam"}})
	}
	if fewer := counts.reduceSpam(DefaultMailBlockSettings(), spam); len(fewer) != 8 {
		t.Fatalf("spam cards %d", len(fewer))
	}
}

// Defer history changes until the reviewed batch is complete.
func TestMailBlockHistoryChangeWaitsForDone(t *testing.T) {
	device := newMailVaultTestDevice(t, newMailVaultTestStore(), testMailVaultDeviceId, nil)
	ctx, now := t.Context(), device.clock.Now()
	book, err := device.vault.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := book.start(ctx, mailBlockCandidates(DefaultMailBlockSettings(), now, testBlockMessages(now, 1), nil, nil, ""))
	if err != nil {
		t.Fatal(err)
	}
	key := batch.Cards[0].Key
	if err := book.decide(ctx, key, "block"); err != nil {
		t.Fatal(err)
	}
	if _, err := book.finish(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := book.decide(ctx, key, "keep"); err != nil {
		t.Fatal(err)
	}
	if len(book.blocks()) != 1 || book.history().Entries[0].State != "blocked" {
		t.Fatal("changed before Done")
	}
	resumed, err := device.vault.blockBook(ctx)
	if err != nil || len(resumed.open()) != 1 || resumed.open()[0].Card.Decision != "keep" {
		t.Fatalf("resumed change %v", err)
	}
	if _, err := resumed.finish(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(resumed.blocks()) != 0 || resumed.history().Entries[0].State != "kept" {
		t.Fatal("change missing")
	}
}

// Distinguish a final refusal from a deferral and require a signed resubscription link.
func TestMailBlockLateBounceAndSignedLink(t *testing.T) {
	if mailBlockBounced([]*SmtpDomainOutcome{{Outcome: SmtpOutcomeDeferred}, {Outcome: SmtpOutcomeSent}}) {
		t.Fatal("delivery or deferral became a failure")
	}
	if !mailBlockBounced([]*SmtpDomainOutcome{{Outcome: SmtpOutcomeRefused}}) {
		t.Fatal("missed permanent delivery refusal")
	}
	header := textproto.MIMEHeader{}
	header.Set("List-Subscribe", "<https://example.org/subscribe>")
	item := &mailBlockMessage{}
	item.method(t.Context(), header, nil, nil, false)
	if item.subscribe != "https://example.org/subscribe" || item.unsubscribe != "" {
		t.Fatal("list link missing from block-only choice")
	}
}

// A pending unsubscribe approval must leave the block in effect.
func TestMailBlockApprovalWaitsWithoutDelayingTheBlock(t *testing.T) {
	world, list, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	ctx, client := t.Context(), world.client
	clock := client.clock.(*mailTestClock)
	mailbox, err := client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 || batch.Cards[0].Unsubscribe != "post" {
		t.Fatalf("batch %+v, %v", batch, err)
	}
	key := batch.Cards[0].Key
	if err := client.DecideBlock(ctx, key, "unsubscribe_block"); err != nil {
		t.Fatal(err)
	}
	book, err := client.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sender := book.decisions[key].Sender
	blocked := func() bool {
		return client.blocks.active(mailbox).contains(sender.Kind, sender.Value)
	}
	if blocked() {
		t.Fatal("staged card changed the receiver")
	}
	world.gate.pending = true
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	if !blocked() || len(list.taken()) != 0 {
		t.Fatal("Done must activate the block without a network request")
	}
	advance := func() *mailBlockDecision {
		t.Helper()
		book, err := client.blockBook(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.blockWork(ctx, book, book.decisions[key], clock.Now()); err != nil {
			t.Fatal(err)
		}
		return book.decisions[key]
	}
	asked := advance()
	if asked.State != "approval" || asked.FirstAttempt != 0 || len(list.taken()) != 0 {
		t.Fatalf("waiting %+v", asked)
	}
	// Her yes will be to this device's request, so her other device leaves the job to it, and asks her itself only once
	// this one has been gone for a claim's time.
	settings, other := client.settings.Vault.blockSettings(), NewId()
	retry, lapse := clock.Now().Add(settings.RetryInterval), clock.Now().Add(settings.ClaimTimeout)
	if !asked.due(client.sidecarId, retry) || asked.due(other, retry) || asked.due(other, lapse.Add(-time.Millisecond)) || !asked.due(other, lapse) {
		t.Fatalf("the job that waits for her yes is not its own device's: %+v", asked)
	}
	clock.now = clock.now.Add(time.Minute)
	if job := advance(); job.State != "approval" || len(list.taken()) != 0 {
		t.Fatalf("still waiting %+v", job)
	}
	// Her yes stands in the request's log, which the gate has not read yet: the next try asks it, and leaves on it.
	world.gate.answered = true
	clock.now = clock.now.Add(time.Minute)
	if job := advance(); job.State != "unsubscribed" || job.FirstAttempt != clock.Now().UnixMilli() || len(list.taken()) != 1 || !blocked() {
		t.Fatalf("approved %+v", job)
	}
	if err := client.Unblock(ctx, key); err != nil || blocked() {
		t.Fatalf("unblock %v", err)
	}
}

// Deliver the reply using a single approved envelope.
func TestMailBlockReplyUsesOneApprovedEnvelope(t *testing.T) {
	world, _, _ := newMailSendTestWorld(t)
	ctx, client := t.Context(), world.client
	signer := newTestMailOutboxSigner(world.device)
	testMailSendBindOutbox(world, signer, testMailOutboxStanding(AbuseStandingStandard, true))
	now := client.clock.Now().Truncate(time.Millisecond)
	record := &mailBlockDecision{
		Batch: NewId(), Inbox: testMailSendFrom, Finished: now.UnixMilli(),
		Card:   MailBlockCard{Key: "list:news.example.net", Unsubscribe: "mailto", Decision: "unsubscribe_block"},
		Target: "mailto:remove@example.net?subject=leave&cc=other@example.net",
	}
	for range 2 {
		record.State = "pending"
		if err := client.blockReply(ctx, record, now); err != nil || record.State != "queued" {
			t.Fatalf("reply %s %v", record.State, err)
		}
	}
	files := testMailSendOutbox(t, world)
	file := files[string(record.effectKey())]
	if len(files) != 1 || file == nil {
		t.Fatalf("queued %d replies", len(files))
	}
	defer file.Close()
	verified, err := VerifySmtpOutboxEntry(file, func(sidecarId Id) []byte {
		if sidecarId == world.device {
			return signer.publicKey()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	message := verified.Message
	if len(message.Recipients) != 1 || message.Recipients[0] != "remove@example.net" || !message.ApprovalNotAfter.Equal(now.Add(7*24*time.Hour)) || !message.SendBefore.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("recipients %v until %v, sent before %v", message.Recipients, message.ApprovalNotAfter, message.SendBefore)
	}
	if testMailSendRead(t, world, MailFolderSent, "leave") != nil {
		t.Fatal("automatic reply started a thread")
	}
	if client.ApprovedRecipients().ApprovedAll(ctx, testMailSendFrom, message.Recipients) {
		t.Fatal("reply approved future mail")
	}
}

// Keep a denied job blocked without retrying its rejected action.
func TestMailBlockDeniedApprovalIsFinal(t *testing.T) {
	world, list, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	ctx, client := t.Context(), world.client
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 {
		t.Fatalf("batch %+v %v", batch, err)
	}
	key := batch.Cards[0].Key
	if err := client.DecideBlock(ctx, key, "unsubscribe_block"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	book, err := client.blockBook(ctx)
	if err != nil {
		t.Fatal(err)
	}
	world.gate.refusal = ErrApprovalDenied
	now := client.clock.Now()
	if err := client.blockWork(ctx, book, book.decisions[key], now); err != nil {
		t.Fatal(err)
	}
	job := book.decisions[key]
	if job.State != "failed" || book.history().Entries[0].Failure != "approval" || !job.blocked() || job.FirstAttempt != 0 || job.due(client.sidecarId, now.Add(time.Hour)) || len(list.taken()) != 0 {
		t.Fatalf("denied job %+v", job)
	}
}

// An older receiver may file the message only in trash.
func TestMailBlockOldReceiverFilesOnlyInTrash(t *testing.T) {
	shape := testMailUnsubscribeDefault()
	world, list, _ := newTestMailUnsubscribeWorld(t, shape)
	ctx, client := t.Context(), world.client
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 {
		t.Fatalf("batch %+v, %v", batch, err)
	}
	if err := client.DecideBlock(ctx, batch.Cards[0].Key, "block"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	old := world.ingest
	announced := len(old.messages)
	deposit := old.depositMessage(shape.raw("Late arrival"))
	pass := old.ingest(old.ingestor(func(args *MailIngestArgs) {
		args.blockDelivery = client.mailBlockIngest
	}))
	if pass.Ingested != 1 || pass.Consumed != 1 || len(old.messages) != announced || len(list.taken()) != 0 {
		t.Fatalf("old receiver %+v notifications %d", pass, len(old.messages)-announced)
	}
	view := NewMailView(&MailViewArgs{MailboxId: old.repoId, Mailbox: old.store, Settings: DefaultMailStoreSettings()})
	trash, err := view.List(ctx, &MailListArgs{Folder: MailFolderTrash})
	if err != nil || len(trash.Entries) != 1 {
		t.Fatalf("trash %+v, %v", trash, err)
	}
	entry := trash.Entries[0]
	if mailEntryId(entry.Entry) != deposit.id || entry.Flags == nil || entry.Flags.Seen || !entry.Flags.HasLabel(MailLabelBlocked) {
		t.Fatal("missing blocked, unread message")
	}
	inbox, err := view.List(ctx, &MailListArgs{Folder: MailFolderInbox})
	if err != nil || len(inbox.Entries) != 3 {
		t.Fatalf("inbox %+v, %v", inbox, err)
	}
	notice := testMailIngestTrailer(old.receiverId, nil)
	notice.MailFrom = nil
	if delivery, err := client.mailBlockIngest(ctx, old.repoId, notice, nil); err != nil || delivery.blocked {
		t.Fatalf("blocked a delivery notice %v", err)
	}
}

// A blocked sender's message that slipped past the receivers before a
// lapse waits unfiled in its grace. The person finds it in Trash there too,
// never in the Inbox, and it stays there once it is filed.
func TestMailBlockWaitingMailIsInTrash(t *testing.T) {
	shape := testMailUnsubscribeDefault()
	world, _, _ := newTestMailUnsubscribeWorld(t, shape)
	ctx, client := t.Context(), world.client
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 {
		t.Fatalf("batch %+v, %v", batch, err)
	}
	if err := client.DecideBlock(ctx, batch.Cards[0].Key, "block"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.FinishBlockBatch(ctx); err != nil {
		t.Fatal(err)
	}
	blockedId := world.ingest.depositMessage(shape.raw("Late arrival")).id
	other := []byte(strings.ReplaceAll(string(testMailIngestMessage("Rehearsal", "at seven")), "sender.example", "choir.example"))
	trailer := testMailIngestTrailer(world.ingest.receiverId, other)
	trailer.MailFrom = []byte("bounce@choir.example")
	trailer.Evidence.Spf.Domain, trailer.Evidence.Dkim[0].Domain = "choir.example", "choir.example"
	otherId := world.ingest.repo.deposit(world.ingest.receiverId, world.ingest.receiverId, testMailIngestPlaintext(t, other, trailer)).id
	grace := &MailGrace{Kind: StorageGraceKindLapse, End: client.clock.Now().Add(90 * 24 * time.Hour), Hosted: true}
	ingestor := testMailBlockIngestor(t, world)
	client.stateLock.Lock()
	client.binding.Grace = func() *MailGrace { return grace }
	client.componentRun = &mailComponentRun{ctx: ctx, cancel: func() {}, ingestor: ingestor}
	client.stateLock.Unlock()

	for _, waits := range []bool{true, false} {
		if !waits {
			grace = nil
			if pass := world.ingest.ingest(ingestor); pass.Ingested != 2 {
				t.Fatalf("after the grace: %+v", pass)
			}
			client.invalidateMonth(world.ingest.repoId, MailYearMonthOf(testMailIngestReceiveMillis))
		}
		for folder, ids := range map[MailFolder][2]bool{MailFolderTrash: {true, false}, MailFolderInbox: {false, true}, MailFolderAll: {false, true}} {
			page, err := client.List(ctx, &MailListArgs{Folder: folder})
			if err != nil {
				t.Fatal(err)
			}
			found := [2]bool{}
			for _, entry := range page.Entries {
				id := mailEntryId(entry.Entry)
				found[0], found[1] = found[0] || id == blockedId, found[1] || id == otherId
				if (id == blockedId || id == otherId) && (entry.Waiting != waits || entry.Flags.Seen || entry.Flags.HasLabel(MailLabelBlocked) != (id == blockedId)) {
					t.Fatalf("waiting %t, folder %v holds %+v with flags %+v", waits, folder, entry, entry.Flags)
				}
			}
			if found != ids {
				t.Fatalf("waiting %t, folder %v holds the blocked and the other message: %v, want %v", waits, folder, found, ids)
			}
		}
		read, err := client.Read(ctx, &MailReadArgs{Month: MailYearMonthOf(testMailIngestReceiveMillis), Id: blockedId})
		if err != nil || read.Waiting != waits || !read.Flags.Trash || !read.Flags.HasLabel(MailLabelBlocked) {
			t.Fatalf("waiting %t, the blocked message reads %+v: %v", waits, read, err)
		}
	}
}

// B26 lets the person refuse the sender of a received message. A message
// outside the batch cannot authorize an unsubscribe or train the filter.
func TestMailBlockSenderOutsideBatch(t *testing.T) {
	for _, location := range []string{"archive", "trash", "old"} {
		t.Logf("Case %s", location)
		world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
		client, ctx := world.client, t.Context()
		if location == "old" {
			client.clock = &mailTestClock{now: client.clock.Now().AddDate(0, 0, 61)}
		} else {
			yes := true
			flags := &MailInboxFlags{Archive: &yes}
			if location == "trash" {
				flags = &MailInboxFlags{Trash: &yes}
			}
			if _, err := client.SetMessageFlags(ctx, []MailMessageRef{ref}, flags); err != nil {
				t.Fatal(err)
			}
		}
		batch, err := client.GetBlockBatch(ctx)
		if err != nil || len(batch.Cards) != 0 {
			t.Fatalf("outside message offered in batch %+v %v", batch, err)
		}
		preview, err := client.BlockRequest(ctx, &MailBlockRequest{Action: "preview_sender", MessageId: &ref.Id})
		if err != nil || preview.Batch == nil || len(preview.Batch.Cards) != 1 {
			t.Fatalf("preview failed %v", err)
		}
		if book, err := client.blockBook(ctx); err != nil || len(book.decisions) != 0 || list.dialCount() != 0 {
			t.Fatalf("cancelling the preview left a choice or contacted the list %v", err)
		}
		selected, err := client.BlockSender(ctx, ref.Id)
		if err != nil || len(selected.Cards) != 1 {
			t.Fatalf("explicit sender %+v %v", selected, err)
		}
		card := selected.Cards[0]
		if card.Unsubscribe != "none" || card.Messages != 1 || list.dialCount() != 0 {
			t.Fatalf("outside message prompted a request %+v", card)
		}
		book, err := client.blockBook(ctx)
		if err != nil {
			t.Fatal(err)
		}
		decision := book.decisions[card.Key]
		if decision == nil || len(decision.Refs) != 0 || decision.Target != "" {
			t.Fatalf("outside message offered to worker %+v", decision)
		}
		if err := client.DecideBlock(ctx, card.Key, "unsubscribe_block"); !errors.Is(err, ErrMailBlockChoice) {
			t.Fatalf("accepted unsubscribe %v", err)
		}
		if err := client.DecideBlock(ctx, card.Key, "block"); err != nil {
			t.Fatal(err)
		}
	}
}

// Neither a paired approval nor a queued reply may extend the other's lifetime.
func TestMailBlockEarlierReplyOrPairedDeadline(t *testing.T) {
	early := time.Unix(1700000000, 0)
	late := early.Add(time.Hour)
	for _, test := range []struct {
		approval time.Time
		reply    time.Time
	}{
		{approval: early},
		{reply: early},
		{approval: early, reply: late},
		{approval: late, reply: early},
	} {
		act := &mailRemoteAct{kind: SidecarActionMail, notAfter: test.approval}
		content := mailSendContent{replyDeadline: test.reply}
		if got := content.notAfter(withMailRemoteAct(t.Context(), act)); !got.Equal(early) {
			t.Errorf("approval %v reply %v: got %v, want %v", test.approval, test.reply, got, early)
		}
	}
}

// The mailbox owns the wire bounds, batch size and schedule. A change
// applies to newly loaded decisions without changing another mailbox.
func TestMailBlockSettingsIsolation(t *testing.T) {
	first := DefaultMailVaultSettings()
	second := DefaultMailVaultSettings()
	settings := first.Block
	settings.PostRetryIntervals[0] = 4 * time.Second
	settings.PostTimeout = 9 * time.Second
	settings.ClaimTimeout = 2 * time.Second
	settings.BatchSize = 1
	settings.ReferenceMaxCount = 1
	settings.SubjectMaxCount = 1
	settings.TagMinCount = 2
	settings.SenderMaxCount = 1
	if !settings.valid() || second.Block.PostRetryIntervals[0] != time.Minute || second.Block.BatchSize != 12 {
		t.Fatal("shared defaults")
	}
	store := newMailVaultTestStore()
	device := newMailVaultTestDevice(t, store, testMailVaultDeviceId, nil)
	device.vault.settings = first
	now := device.clock.Now()
	book, err := device.vault.blockBook(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cards := mailBlockCandidates(settings, now, testBlockMessages(now, 2), nil, nil, "")
	batch, err := book.start(t.Context(), cards)
	if err != nil || len(batch.Cards) != 1 || len(batch.Cards[0].Subjects) != 1 || batch.Left != 1 {
		t.Fatalf("batch %+v %v", batch, err)
	}
	key := batch.Cards[0].Key
	if err := book.decide(t.Context(), key, "unsubscribe_block"); err != nil {
		t.Fatal(err)
	}
	if _, err := book.finish(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	loaded, err := device.vault.blockBook(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	job, err := loaded.claim(t.Context(), loaded.decisions[key], now)
	if err != nil || job.ClaimUntil != now.Add(settings.ClaimTimeout).UnixMilli() || len(job.Refs) != 1 {
		t.Fatalf("claim %+v %v", job, err)
	}
	job.FirstAttempt = now.UnixMilli()
	job.postResult(now, 503)
	if job.NextTry != now.Add(4*time.Second).UnixMilli() || !job.deadline().Equal(time.UnixMilli(now.UnixMilli()).Add(9*time.Second)) {
		t.Fatal("ignored schedule")
	}
	senders := []mailBlockSender{{Kind: "address", Value: "first@example.org"}, {Kind: "address", Value: "second@example.org"}}
	secret := bytes.Repeat([]byte{42}, mailBlockKeySize)
	set, err := newMailBlockSet(settings, NewId(), secret, 1, senders[:1])
	if err != nil || !set.valid() || len(set.Tags) != 2*mailBlockTagSize {
		t.Fatalf("padded set %+v %v", set, err)
	}
	if _, err := newMailBlockSet(settings, NewId(), secret, 1, senders); !errors.Is(err, ErrMailBlockFull) {
		t.Fatal("ignored sender limit")
	}
	settings.TagMinCount = 3
	if settings.valid() {
		t.Fatal("accepted an unreadable padded set")
	}
	settings.TagMinCount = 2
	settings.PostRetryIntervals = nil
	if settings.valid() {
		t.Fatal("accepted no backoff")
	}
}

// Merely visiting the tools is not consent to start a wizard or send a request.
func TestMailBlockPreviewAndSpamSelection(t *testing.T) {
	world, list, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	client, ctx := world.client, t.Context()
	answer, err := client.BlockRequest(ctx, &MailBlockRequest{Action: "count"})
	if err != nil || answer.Count == nil || *answer.Count != 1 || answer.Batch != nil || answer.History != nil {
		t.Fatal("count exposed or missed a card", err)
	}
	book, err := client.blockBook(ctx)
	if err != nil || len(book.open()) != 0 || list.dialCount() != 0 {
		t.Fatal("count created a batch or request")
	}
	spam, err := client.BlockRequest(ctx, &MailBlockRequest{Action: "spam"})
	if err != nil || spam.Batch == nil || len(spam.Batch.Cards) != 0 {
		t.Fatal("Spam offered a non-spam list", err)
	}
	batch, err := client.GetBlockBatch(ctx)
	if err != nil || len(batch.Cards) != 1 || batch.Resumed {
		t.Fatal("normal batch did not open", err)
	}
	resumed, err := client.GetSpamBlockBatch(ctx)
	if err != nil || !resumed.Resumed || len(resumed.Cards) != 1 || resumed.Cards[0].Key != batch.Cards[0].Key || list.dialCount() != 0 {
		t.Fatal("Spam displaced an unfinished batch", err)
	}
	if resumed.Review == "" || resumed.Review != batch.Review {
		t.Fatal("review changed on read")
	}
	if err := client.DecideBlock(ctx, batch.Cards[0].Key, "keep"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.BlockRequest(ctx, &MailBlockRequest{Action: "finish_reviewed", Review: batch.Review}); !errors.Is(err, ErrMailBlockChoice) {
		t.Fatal("stale summary committed", err)
	}
	current, err := client.GetBlockBatch(ctx)
	if err != nil || !current.Resumed || current.Review == batch.Review {
		t.Fatal("summary did not advance", err)
	}
	committed, err := client.BlockRequest(ctx, &MailBlockRequest{Action: "finish_reviewed", Review: current.Review})
	if err != nil || committed.Batch == nil || !committed.Batch.Done || committed.Batch.Review != "" || list.dialCount() != 0 {
		t.Fatal("current summary failed", err)
	}
}

// A sender in the person's contacts makes no card while the app may read them, and the other rules alone decide once it
// may not.
func TestMailBlockContactsMakeNoCard(t *testing.T) {
	world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	client, ctx := world.client, t.Context()
	messages, _, _, err := client.scanBlockMessages(ctx, Id{})
	if err != nil || len(messages) == 0 {
		t.Fatalf("no messages to protect: %d, %v", len(messages), err)
	}
	for _, test := range []struct {
		contacts []string
		want     int32
	}{
		{want: 1},
		{contacts: []string{"someone-else@example.net"}, want: 1},
		{contacts: []string{"someone-else@example.net", strings.ToUpper(messages[0].address)}, want: 0},
		{contacts: nil, want: 1},
	} {
		if _, err := client.BlockRequest(ctx, &MailBlockRequest{Action: "contacts", Contacts: test.contacts}); err != nil {
			t.Fatal(err)
		}
		if count, err := client.BlockPreviewCount(ctx); err != nil || count != test.want {
			t.Fatalf("with contacts %q the wizard offers %d senders, not %d: %v", test.contacts, count, test.want, err)
		}
	}
	if _, err := client.BlockRequest(ctx, &MailBlockRequest{Action: "count", Contacts: []string{messages[0].address}}); !errors.Is(err, ErrMailBlockChoice) {
		t.Fatalf("another action took contacts: %v", err)
	}
}

// Mail another member signed makes no card, whatever address they write from, where an outside sender's list like it does.
func TestMailBlockMembersMakeNoCard(t *testing.T) {
	world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	client, ctx := world.client, t.Context()
	member := world.repos.fixture.device(world.member)
	const from, list, outsideList = "ana@workshop.example", "rota.workshop.example", "offers.outside.example"
	world.ingest.authority.maySend[member.String()+" "+from] = true
	letter := func(from string, list string, number int) []byte {
		return fmt.Appendf(nil, "From: <%s>\r\nTo: %s\r\nSubject: Letter %d\r\nList-Id: <%s>\r\nMessage-ID: <%d@%s>\r\n\r\nHello.\r\n",
			from, testMailIngestRecipient, number, list, number, list)
	}
	for number := range 3 {
		world.ingest.repo.deposit(member, member, testMailIngestPlaintext(t, letter(from, list, number), &protocol.MailDeposit{
			Version: mailFormatVersion, MailFrom: []byte(from), Recipients: []string{testMailIngestRecipient},
		}))
		world.ingest.depositMessage(letter("news@outside.example", outsideList, number))
	}
	mailboxId, err := client.mailboxId()
	if err != nil {
		t.Fatal(err)
	}
	world.ingestAll(mailboxId)
	messages, _, _, err := client.scanBlockMessages(ctx, Id{})
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, message := range messages {
		counts[fmt.Sprintf("%s %t", message.list, message.protected)]++
	}
	if counts[list+" true"] != 3 || counts[outsideList+" false"] != 3 {
		t.Fatalf("the messages of each list, and whether the wizard protects them: %v", counts)
	}
	batch, err := client.beginBlockBatch(ctx, Id{}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	offered := []string{}
	for _, card := range batch.Cards {
		offered = append(offered, card.Key)
	}
	if !slices.Contains(offered, "list:"+outsideList) || slices.Contains(offered, "list:"+list) {
		t.Fatalf("the wizard offers %q", offered)
	}
}

// One sender's mail as its receiver sealed it, and the card the wizard makes of it, if any.
type testMailBlockWords struct {
	from    string
	list    string
	subject string
	text    string
	count   int
	// DMARC's result, and its policy where it fails. A receiver that made no checks seals no evidence.
	dmarc     protocol.DmarcVerdict
	policy    string
	unchecked bool
}

// Deposits the sender's messages as their receiver took them.
func (self *testMailBlockWords) deposit(t *testing.T, world *mailIngestTestWorld) {
	t.Helper()
	_, domain, _ := strings.Cut(self.from, "@")
	for number := range self.count {
		list := ""
		if self.list != "" {
			list = "List-Id: <" + self.list + ">\r\n"
		}
		message := fmt.Appendf(nil, "From: \"Harbor Bank\" <%s>\r\nTo: %s\r\nSubject: %s\r\n%sMessage-ID: <%s@%s>\r\n\r\n%s\r\n",
			self.from, testMailIngestRecipient, self.subject, list, NewId(), domain, self.text)
		trailer := testMailIngestTrailer(world.receiverId, message)
		trailer.Evidence.Dkim[0].Domain, trailer.Evidence.Spf.Domain = domain, domain
		trailer.Evidence.Dmarc = &protocol.DmarcResult{Result: self.dmarc, P: self.policy}
		if self.dmarc != protocol.DmarcVerdict_DMARC_PASS {
			trailer.Evidence.Dkim[0].Result, trailer.Evidence.Spf.Result = protocol.DkimVerdict_DKIM_FAIL, protocol.SpfVerdict_SPF_FAIL
		}
		if self.unchecked {
			trailer.Evidence = nil
		}
		if world.repo.deposit(world.receiverId, world.receiverId, testMailIngestPlaintext(t, message, trailer)) == nil {
			t.Fatalf("message %d of %s was not taken", number, self.from)
		}
	}
}

// The words of a bill, an alert or a code keep a sender off the cards only where the mail passed the sender checks
// (D-BW-12): a forger writes the same words, and checks nobody made vouch for none. A forger never turns a checked
// sender's own address or list into a card, whose block would refuse that sender, nor hides a list of his own behind it.
func TestMailBlockWordsSpareOnlyCheckedSenders(t *testing.T) {
	const pass, fail = protocol.DmarcVerdict_DMARC_PASS, protocol.DmarcVerdict_DMARC_FAIL
	const bank, bankList = "billing@bank.example", "letters.bank.example"
	const invoice, alert, code = "Your invoice", "Security alert", "Your verification code is 482913"
	checked := &testMailBlockWords{from: bank, list: bankList, subject: invoice, text: "Please keep it.", count: 3, dmarc: pass}
	imitator := &testMailBlockWords{from: "billing@collect.example", list: "letters.collect.example", subject: invoice, text: "Pay today.", count: 3, dmarc: fail, policy: "none"}
	forged := &testMailBlockWords{from: bank, subject: alert, text: "Open the page.", count: 3, dmarc: fail, policy: "reject"}
	borrowed := &testMailBlockWords{from: bank, list: "prizes.collect.example", subject: invoice, text: "Pay today.", count: 3, dmarc: fail, policy: "none"}
	unchecked := &testMailBlockWords{from: "billing@archive.example", list: "letters.archive.example", subject: invoice, text: "From long ago.", count: 3, unchecked: true}
	for _, test := range []struct {
		what    string
		senders []*testMailBlockWords
		want    []string
	}{
		{what: "a checked invoice", senders: []*testMailBlockWords{checked}},
		{what: "a forged invoice", senders: []*testMailBlockWords{imitator}, want: []string{"list:letters.collect.example"}},
		{what: "an alert in the name of a bank that never wrote", senders: []*testMailBlockWords{forged}, want: []string{"address:" + bank}},
		{what: "invoices nobody could check", senders: []*testMailBlockWords{
			unchecked,
			{from: "billing@plain.example", list: "letters.plain.example", subject: invoice, count: 3, dmarc: protocol.DmarcVerdict_DMARC_NONE},
			{from: "billing@slow.example", list: "letters.slow.example", subject: invoice, count: 3, dmarc: protocol.DmarcVerdict_DMARC_TEMPERROR},
		}, want: []string{"list:letters.archive.example", "list:letters.plain.example", "list:letters.slow.example"}},
		{what: "a checked code and a forged one", senders: []*testMailBlockWords{
			{from: "codes@lantern.example", list: "codes.lantern.example", subject: "Lantern", text: code, count: 3, dmarc: pass},
			{from: "codes@lamp.example", list: "codes.lamp.example", subject: "Lamp", text: code, count: 3, dmarc: fail, policy: "none"},
		}, want: []string{"list:codes.lamp.example"}},
		{what: "a newsletter and one forged invoice in its name", senders: []*testMailBlockWords{
			{from: "news@sky.example", list: "news.sky.example", subject: "Night sky weekly", text: "Clear until Friday.", count: 3, dmarc: pass},
			{from: "news@sky.example", list: "news.sky.example", subject: invoice, text: "Pay today.", count: 1, dmarc: fail, policy: "none"},
		}, want: []string{"list:news.sky.example"}},
		{what: "all in one batch", senders: []*testMailBlockWords{checked, imitator, forged, borrowed, unchecked},
			want: []string{"list:letters.archive.example", "list:letters.collect.example", "list:prizes.collect.example"}},
	} {
		world, _, _ := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
		ctx := t.Context()
		// the world's own list, which no words protect
		offered := func() []string {
			batch, err := world.client.beginBlockBatch(ctx, Id{}, false, true)
			if err != nil {
				t.Fatalf("%s: %v", test.what, err)
			}
			keys := []string{}
			for _, card := range batch.Cards {
				keys = append(keys, card.Key)
			}
			return keys
		}
		before := offered()
		for _, sender := range test.senders {
			sender.deposit(t, world.ingest)
		}
		mailboxId, err := world.client.mailboxId()
		if err != nil {
			t.Fatal(err)
		}
		world.ingestAll(mailboxId)
		shown := slices.DeleteFunc(offered(), func(key string) bool { return slices.Contains(before, key) })
		slices.Sort(shown)
		if len(before) != 1 || !slices.Equal(shown, test.want) {
			t.Errorf("%s: beside %q the wizard offers %q, not %q", test.what, before, shown, test.want)
		}
	}
}

// B19 receives only a display hint. An authorized read must never subscribe or expose the list target.
func TestMailBlockReadShowsListControlWithoutItsTarget(t *testing.T) {
	world, list, ref := newTestMailUnsubscribeWorld(t, testMailUnsubscribeDefault())
	read, err := world.client.ReadMessage(t.Context(), ref)
	if err != nil || !read.ListMail || list.dialCount() != 0 {
		t.Fatal("list hint missing or read contacted the list", err)
	}
	for _, header := range read.Headers {
		if header.Name == "List-Unsubscribe" || header.Name == "List-Id" {
			t.Fatal("list header reached display")
		}
	}
}
