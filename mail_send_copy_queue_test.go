//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// QD-1897 and QD-2010 over the send world's synthetic addresses and the EVS queue world's in-memory holder.
// No SMTP sender runs. The tests stop at the signed mailbox entry and the initial outcomes.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Use EVS for this member's mailbox and the send world's policy, gate and deposit fixtures elsewhere.
type mailSentHolderParts struct {
	*mailSendTestParts
	mailboxId Id
	writer    *evsQueueTestWriter
}

// A restart replaces the writer's repo, so each lookup uses its current client.
func (self *mailSentHolderParts) store(repoId Id) mailStore {
	if repoId == self.mailboxId {
		return newMailEvsStore(self.writer.repo, nil, nil)
	}
	return self.mailSendTestParts.store(repoId)
}

// A sending desktop and a store held by a second device.
type mailSentHolderWorld struct {
	*mailSendResultTestWorld
	holderParts *mailSentHolderParts
	writer      *evsQueueTestWriter
	month       MailYearMonth
	at          uint64
}

// Seed a verified listing and a verified tail of each segment at the same head. The gate grants a
// standing use, so nothing here spends an I-8 decision while the holder is away.
func newMailSentHolderWorld(t *testing.T) *mailSentHolderWorld {
	t.Helper()
	mail := newMailSendResultTestWorld(t)
	writer := newEvsQueueTestWriter(t)
	// Reading m/ verifies the mailbox's independent erasure ref, initially empty.
	writer.world.autoRefs = true
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_MAILBOX
	parts := &mailSentHolderParts{mailSendTestParts: mail.parts, mailboxId: mail.mailboxId, writer: writer}
	mail.client.stateLock.Lock()
	mail.client.partsOverride = parts
	mail.client.clock = &mailTestClock{now: time.Date(2026, time.November, 10, 9, 0, 0, 0, time.UTC)}
	mail.client.stateLock.Unlock()
	mail.gate.standing = true
	at := uint64(mail.client.clock.Now().UnixMilli())
	month := MailYearMonthOf(at)
	writer.commit(t, MailIndexPath(month, 0), testMailSegment(t, 1, 1, at))
	writer.commit(t, MailFlagPath(month, 0), mailSegmentAppend(nil, nil))
	store := mailOutboxStore(parts.store(mail.mailboxId))
	for _, directory := range []string{MailIndexDirectory(month), MailFlagDirectory(month)} {
		if names, err := store.List(t.Context(), directory); err != nil || len(names) != 1 {
			t.Fatalf("seed listing %s: %v, %v", directory, names, err)
		}
	}
	for _, path := range []string{MailIndexPath(month, 0), MailFlagPath(month, 0)} {
		if _, _, err := store.Read(t.Context(), path, mailIndexSegmentReadMaxByteCount); err != nil {
			t.Fatal(err)
		}
	}
	return &mailSentHolderWorld{mailSendResultTestWorld: mail, holderParts: parts, writer: writer, month: month, at: at}
}

// A fresh MailClient over the same sealed state. It receives no copy of the original draft.
func (self *mailSentHolderWorld) restart() {
	self.t.Helper()
	self.client.Close()
	self.writer.restart(self.t)
	self.client = self.newClient()
	self.client.stateLock.Lock()
	self.client.partsOverride = self.holderParts
	self.client.stateLock.Unlock()
	testMailSendBindOutbox(self.mailClientTestWorld, self.signer, testMailOutboxStanding(AbuseStandingStandard, true))
}

// A queued outcome with no prover heartbeat.
func (self *mailSentHolderWorld) requireQueued(result *MailSendResult) {
	self.t.Helper()
	queued, err := self.client.SendResult(self.t.Context(), result.SendId)
	if err != nil || !bytes.Equal(queued.EffectKey, result.EffectKey) || len(queued.Domains) != 1 ||
		queued.Domains[0].Domain != "outside.example" || queued.Domains[0].Outcome != SmtpOutcomeQueued ||
		!queued.Domains[0].UpdateTime.IsZero() {
		self.t.Fatalf("waiting for the copy: %+v, %v", queued, err)
	}
}

// The member's signed entry. Its message must not include the copy's Bcc.
func (self *mailSentHolderWorld) envelope(result *MailSendResult) []byte {
	self.t.Helper()
	mailbox := newMailSmtpMailbox(mailOutboxStore(self.holderParts.store(self.mailboxId)), nil, nil, nil, nil)
	file, err := mailbox.ReadOutbox(self.t.Context(), result.EffectKey)
	if err != nil {
		self.t.Fatal(err)
	}
	defer file.Close()
	verified, err := VerifySmtpOutboxEntry(file, func(Id) []byte { return self.signer.publicKey() })
	if err != nil || verified.SignerId != self.device || verified.Message.SendId != result.SendId ||
		!slices.Contains(verified.Message.Recipients, "copy@outside.example") ||
		bytes.Contains(testSmtpOutboxMessage(self.t, file), []byte("Bcc:")) {
		self.t.Fatalf("wrong signed entry: %v", err)
	}
	return bytes.Clone(file.Signed)
}

// Submit through the public interface. A queued copy must never be one of the desktop's runnable entries.
func (self *mailSentHolderWorld) queue() (*MailSendResult, Id, []byte) {
	self.t.Helper()
	ctx := self.t.Context()
	self.writer.holder.goAway()
	before := self.writer.postedStatementCount()
	result, err := self.client.Send(ctx, &MailSendArgs{
		From: testMailSendFrom, To: []string{"friend@outside.example"}, Bcc: []string{"copy@outside.example"},
		Subject: "Dinner", Text: "Eight works.",
	})
	if err != nil || !result.SentCopy || len(result.Recipients) != 2 || result.Recipients[0].Outcome != MailSendQueued ||
		result.Recipients[1].Outcome != MailSendQueued || self.writer.postedStatementCount() != before {
		self.t.Fatalf("send with verified segments away from the holder: %+v, %v", result, err)
	}
	changes, err := self.writer.test.client.QueueWaiting(false)
	if err != nil || len(changes) != 1 {
		self.t.Fatalf("want one change: %v, %v", changes, err)
	}
	outbox, _ := MailOutboxPath(result.EffectKey)
	outcome, _ := MailOutcomePath(result.EffectKey)
	paths := []string{MailMessagePath(self.month, result.SendId), MailFlagPath(self.month, 0), MailIndexPath(self.month, 0), outbox, outcome}
	self.writer.server.know(paths...)
	slices.Sort(paths)
	slices.Sort(changes[0].Paths)
	if !slices.Equal(changes[0].Paths, paths) {
		self.t.Fatalf("change has %v, want %v", changes[0].Paths, paths)
	}
	mailbox := newMailSmtpMailbox(mailOutboxStore(self.holderParts.store(self.mailboxId)), nil, nil, nil, nil)
	if runnable, err := mailbox.ListQueuedOutbox(ctx); err != nil || len(runnable) != 0 {
		self.t.Fatalf("an uncommitted copy released an entry: %x, %v", runnable, err)
	}
	if _, err := mailbox.ListOutbox(ctx); !SmtpMailboxHolderAway(err) {
		self.t.Fatalf("takeover read away from holder: %v", err)
	}
	self.requireQueued(result)
	return result, changes[0].QueueId, self.envelope(result)
}

// A fully committed draft preserves its signature and keeps the blind recipient out of the message.
func (self *mailSentHolderWorld) requireDelivered(result *MailSendResult, signed []byte, previous ...Id) {
	self.t.Helper()
	ctx := self.t.Context()
	store := self.holderParts.store(self.mailboxId)
	segment, _, err := store.Read(ctx, MailIndexPath(self.month, 0), mailIndexSegmentReadMaxByteCount)
	if err != nil || !slices.Equal(testMailSegmentIds(self.t, segment), append(previous, result.SendId)) {
		self.t.Fatalf("the holder's index lost or duplicated an entry: %v", err)
	}
	body, _, err := store.Read(ctx, MailMessagePath(self.month, result.SendId), self.client.sendSettings().MessageMaxByteCount)
	if err != nil || !bytes.Contains(body, []byte("Eight works.")) || bytes.Contains(body, []byte("copy@outside.example")) ||
		!bytes.Equal(self.envelope(result), signed) {
		self.t.Fatalf("copy or signature changed: %v", err)
	}
	self.requireQueued(result)
	if files, err := self.store.List("send-copies/"); err != nil || len(files) != 0 {
		self.t.Fatalf("a retry survived acceptance: %v, %v", files, err)
	}
}

// The person's Sent shows a message that waits for the holder, beside what the desktop had verified, and opens it.
func TestMailSentShowsACopyThatWaits(t *testing.T) {
	world := newMailSentHolderWorld(t)
	sent := &MailListArgs{Folder: MailFolderSent}
	// the desktop's mail is open while the holder is there, which also reads what was erased
	for args, count := range map[*MailListArgs]int{{Folder: MailFolderInbox}: 1, sent: 0} {
		if page, err := world.client.List(t.Context(), args); err != nil || len(page.Entries) != count {
			t.Fatalf("folder %v with the holder there: %+v, %v", args.Folder, page, err)
		}
	}
	result, _, _ := world.queue()
	page, err := world.client.List(t.Context(), sent)
	if err != nil || len(page.Entries) != 1 || !bytes.Equal(page.Entries[0].Entry.GetId(), result.SendId.Bytes()) {
		t.Fatalf("Sent away from the holder: %+v, %v", page, err)
	}
	message, err := world.client.ReadMessage(t.Context(), MailMessageRef{Month: world.month, Id: result.SendId})
	if err != nil || !strings.Contains(message.Text, "Eight works.") {
		t.Fatalf("the waiting message opened: %+v, %v", message, err)
	}
}

// A clean delivery takes one push and the next watch pass drops the sealed retry.
func TestMailSentCopyAndEnvelopeReachHolderTogether(t *testing.T) {
	world := newMailSentHolderWorld(t)
	result, queueId, signed := world.queue()
	world.restart()
	world.requireQueued(result)
	before := world.writer.holder.pushCount()
	world.writer.holder.comeBack()
	world.writer.deliverAll(t, 1, false)
	world.writer.requireCommitted(t, queueId)
	if _, err := world.client.passSendWatch(t.Context()); err != nil {
		t.Fatal(err)
	}
	if world.writer.holder.pushCount() != before+1 {
		t.Fatal("a clean delivery took more than one push")
	}
	world.requireDelivered(result, signed, testMailId(1))
}

// A receiver appends while the desktop is away. No envelope reaches the holder until a restarted watch
// replans the segments. A second restart cannot send another copy or change the approved envelope.
func TestMailSentCopyConflictReplaysAfterRestart(t *testing.T) {
	testMailSentCopyConflict(t, false)
}

// A lost answer leaves the replay file on disk. After a restart, the committed outcome proves the holder
// accepted that exact send. The watch has to retire the retry without issuing another push.
func TestMailSentCopyConflictLosesAnswer(t *testing.T) {
	testMailSentCopyConflict(t, true)
}

// Exercise the same conflicting delivery with or without an acknowledgement from the holder.
func testMailSentCopyConflict(t *testing.T, loseAnswer bool) {
	t.Helper()
	world := newMailSentHolderWorld(t)
	phone := world.writer.otherWriter(t, "phone")
	result, queueId, signed := world.queue()
	index := MailIndexPath(world.month, 0)
	phone.server.know(index)
	if _, err := phone.write(t, index, testMailSegment(t, 1, 2, world.at)); err != nil {
		t.Fatal(err)
	}
	world.writer.holder.comeBack()
	world.writer.deliverAll(t, 1, false)
	if entry := world.writer.entry(t, queueId); entry.State != EvsQueueConflict || entry.Code != "PATH_CONFLICT" {
		t.Fatalf("want conflict: %+v", entry)
	}
	mailbox := newMailSmtpMailbox(world.holderParts.store(world.mailboxId), nil, nil, nil, nil)
	if keys, err := mailbox.ListOutbox(t.Context()); err != nil || len(keys) != 0 {
		t.Fatalf("conflicted entry reached the holder: %x, %v", keys, err)
	}
	world.restart()
	world.requireQueued(result)
	before := world.writer.holder.pushCount()
	world.writer.holder.goAway()
	if _, err := world.client.passSendWatch(t.Context()); !SmtpMailboxHolderAway(err) {
		t.Fatalf("replay while holder left again: %v", err)
	}
	world.requireQueued(result)
	world.writer.holder.comeBack()
	if loseAnswer {
		world.writer.holder.dropAfterApplying(1)
		if _, err := world.client.passSendWatch(t.Context()); err == nil {
			t.Fatal("the holder lost its answer but the watch claimed success")
		}
		if files, err := world.store.List("send-copies/"); err != nil || len(files) != 1 {
			t.Fatalf("no retry after losing the answer: %v, %v", files, err)
		}
		world.restart()
		world.writer.holder.comeBack()
	}
	for range 2 {
		if _, err := world.client.passSendWatch(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.restart()
	}
	if world.writer.holder.pushCount() != before+1 {
		t.Fatal("a conflict did not produce exactly one replacement push")
	}
	world.requireDelivered(result, signed, testMailId(1), testMailId(2))
}

// Mixed sends must not queue independent deposits against a copy that may still conflict.
func TestMailSentCopyPrecedesSeparateDeposits(t *testing.T) {
	world := newMailSentHolderWorld(t)
	world.writer.holder.goAway()
	_, err := world.client.Send(t.Context(), &MailSendArgs{
		From: testMailSendFrom, To: []string{testMailIngestRecipient, "friend@outside.example"}, Subject: "Dinner", Text: "Eight works.",
	})
	if !errors.Is(err, ErrMailSendCopyFailed) || world.writer.test.client.QueueCount() != 0 || len(world.parts.snapshot()) != 0 {
		t.Fatalf("a separate deposit escaped its copy: %v", err)
	}
}

// The holder disappears between planning and committing an independent copy. A listing guard alone
// would let the write fall back to the queue and release separate deposits before acceptance.
func TestMailSentCopyHolderLeavesAfterListing(t *testing.T) {
	world := newMailSentHolderWorld(t)
	store := &mailStoreListedAtHolder{mailStore: mailOutboxStore(world.holderParts.store(world.mailboxId))}
	ctx := t.Context()
	if _, err := store.List(ctx, MailFlagDirectory(world.month)); err != nil {
		t.Fatal(err)
	}
	path := MailFlagPath(world.month, 0)
	segment, version, err := store.Read(ctx, path, mailFlagSegmentReadMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	world.writer.holder.goAway()
	_, err = store.Write(ctx, []*mailStoreWrite{{Path: path, IfVersion: version, Content: mailSegmentAppend(segment, nil)}})
	if !SmtpMailboxHolderAway(err) || world.writer.test.client.QueueCount() != 0 {
		t.Fatalf("independent copy escaped the holder after listing: %v", err)
	}
}

// Under a deliberately narrow seal limit ordinary writes may split. A copy's segments must either
// commit together or remain absent, including when the conflict watcher writes online.
func TestMailSentCopyRefusesSplitPush(t *testing.T) {
	world := newMailSentHolderWorld(t)
	writer := world.writer
	maxSlot := 0
	writer.world.stateLock.Lock()
	for _, body := range writer.world.slots {
		maxSlot = max(maxSlot, len(body)+4)
	}
	writer.world.stateLock.Unlock()
	if maxSlot == 0 {
		t.Fatal("the mailbox fixture did not create slots")
	}
	writer.test.client.settings.PushSlotBodiesByteCount = maxSlot
	index, flags := MailIndexPath(world.month, 1), MailFlagPath(world.month, 1)
	writer.server.know(index, flags)
	before := writer.holder.pushCount()
	store := world.holderParts.store(world.mailboxId)
	writes := []*mailStoreWrite{
		{Path: index, Content: testMailSegment(t, 3, 1, world.at)},
		{Path: flags, Content: mailSegmentAppend(nil, nil)},
	}
	if _, err := store.Write(t.Context(), writes); !errors.Is(err, ErrEvsSlotBodiesTooLarge) || writer.holder.pushCount() != before {
		t.Fatalf("oversized mail change posted %d pushes: %v", writer.holder.pushCount()-before, err)
	}
	ordinary := &EvsWritePathsArgs{Writes: []*EvsPathWrite{{Path: index, Content: writes[0].content()}, {Path: flags, Content: writes[1].content()}}}
	if _, err := writer.repo.WritePaths(t.Context(), ordinary); err != nil || writer.holder.pushCount() != before+2 {
		t.Fatalf("ordinary write posted %d pushes: %v", writer.holder.pushCount()-before, err)
	}
}

// A raw submission can have a Bcc in its original bytes, and gains its send's Message-ID. A conflict on f/
// preserves that copy byte for byte and keeps the Bcc out of the signed message after restart.
func TestMailSentCopyRawFlagConflict(t *testing.T) {
	world := newMailSentHolderWorld(t)
	phone := world.writer.otherWriter(t, "phone")
	world.writer.holder.goAway()
	message := []byte("From: " + testMailSendFrom + "\r\nTo: friend@outside.example\r\nBcc: copy@outside.example\r\n" +
		"Subject: Dinner\r\nMessage-ID: <plans@outside.example>\r\n\r\nEight works.\r\n")
	result, err := world.client.SubmitMessage(t.Context(), &MailSubmitArgs{
		Message: message, Recipients: []string{"friend@outside.example", "copy@outside.example"},
	})
	if err != nil || !result.SentCopy || result.SendId == (Id{}) {
		t.Fatalf("raw submission: %+v, %v", result, err)
	}
	_, domain, _ := strings.Cut(testMailSendFrom, "@")
	message = bytes.Replace(message, []byte("plans@outside.example"), []byte(MailOutboxMessageId(result.SendId, domain)), 1)
	waiting, err := world.writer.test.client.QueueWaiting(false)
	if err != nil || len(waiting) != 1 {
		t.Fatalf("waiting for one change: %v, %v", waiting, err)
	}
	var bodyPath string
	for _, path := range waiting[0].Paths {
		if strings.HasPrefix(path, mailMessageFamily+"/") {
			bodyPath = path
		}
	}
	world.writer.server.know(waiting[0].Paths...)
	flags := MailFlagPath(world.month, 0)
	if _, err := phone.write(t, flags, mailSegmentAppend(mailSegmentAppend(nil, nil), nil)); err != nil {
		t.Fatal(err)
	}
	world.writer.holder.comeBack()
	world.writer.deliverAll(t, 1, false)
	if entry := world.writer.entry(t, waiting[0].QueueId); entry.State != EvsQueueConflict {
		t.Fatalf("stale f/ was not refused: %+v", entry)
	}
	world.restart()
	if _, err := world.client.passSendWatch(t.Context()); err != nil {
		t.Fatal(err)
	}
	store := world.holderParts.store(world.mailboxId)
	held, _, err := store.Read(t.Context(), bodyPath, len(message))
	if err != nil || !bytes.Equal(held, message) {
		t.Fatalf("the raw message changed: %v", err)
	}
	mailbox := newMailSmtpMailbox(store, nil, nil, nil, nil)
	file, err := mailbox.ReadOutbox(t.Context(), result.EffectKey)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := VerifySmtpOutboxEntry(file, func(Id) []byte { return world.signer.publicKey() }); err != nil ||
		bytes.Contains(testSmtpOutboxMessage(t, file), []byte("copy@outside.example")) {
		t.Fatalf("wrong signed bytes after replay: %v", err)
	}
	if named, _, err := mailbox.ReadSendOutcomes(t.Context(), result.EffectKey); err != nil || named != result.SendId {
		t.Fatalf("the raw send's outcome names %s, not its send: %v", named, err)
	}
}
