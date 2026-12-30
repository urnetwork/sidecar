//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// mail_send_copy_refused.go over the send world whose mailbox another device holds: a send the person saw queued never
// goes without a word.

package sidecar

import (
	"bytes"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Sets the mail client's clock past the moment the world's sends are made at.
func (self *mailSentHolderWorld) clockPast(past time.Duration) {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	self.client.clock = &mailTestClock{now: time.UnixMilli(int64(self.at)).Add(past)}
}

// SendResult and the open sends both tell the send as failed, needing the person.
func (self *mailSentHolderWorld) requireFailed(what string, result *MailSendResult) {
	self.t.Helper()
	told, err := self.client.SendResult(self.t.Context(), result.SendId)
	if err != nil || !bytes.Equal(told.EffectKey, result.EffectKey) || len(told.Domains) != 1 || told.Domains[0].Domain != "outside.example" ||
		told.Domains[0].Outcome != SmtpOutcomeFailed || told.Domains[0].UpdateTime.IsZero() {
		self.t.Fatalf("%s the send is told as %+v, %v", what, told, err)
	}
	open, err := self.client.ListSends(self.t.Context(), &MailSendListArgs{Open: true})
	if err != nil || len(open.Sends) != 1 || *open.Sends[0].SendId != result.SendId || open.Sends[0].State != MailSendStateAttention {
		self.t.Fatalf("%s the open sends are %+v, %v", what, open, err)
	}
}

// The holder refuses the queued change for good. The send is told as failed at once, and the message stays for its person to
// send again or give up, with nothing raised meanwhile. Given up, it is raised once, across a restart, and told for as long as
// the mailbox's own records are kept.
func TestMailSentCopyTheHolderRefusesIsToldAsFailed(t *testing.T) {
	world := newMailSentHolderWorld(t)
	result, queueId, _ := world.queue()
	world.writer.server.stateLock.Lock()
	world.writer.server.pushRefusals = append(world.writer.server.pushRefusals, &evsTestRefusal{
		status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED},
	})
	world.writer.server.stateLock.Unlock()
	world.writer.holder.comeBack()
	if err := world.writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entry := world.writer.entry(t, queueId); entry.State != EvsQueueRefused || !entry.Kept {
		t.Fatalf("the change was not refused and kept: %+v", entry)
	}
	world.requireFailed("before the watch's pass", result)
	before := len(world.mailSends())
	for range 2 {
		if _, err := world.client.passSendWatch(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.requireFailed("while the person decides", result)
	}
	if files, err := world.store.List(mailSentChangePrefix); err != nil || len(files) != 1 || len(world.mailSends()) != before {
		t.Fatalf("while the person decides: %v kept, %v, raised for %v", files, err, world.mailSends()[before:])
	}
	if kept := world.writer.kept(t, 1)[0]; kept.QueueId != queueId || kept.Kind != EvsUnsettledKindMail {
		t.Fatalf("the queue keeps %+v", kept)
	}
	if _, err := world.writer.test.client.SettleChange(t.Context(), queueId, EvsConflictDelete, nil); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := world.client.passSendWatch(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.requireFailed("after the watch's pass", result)
	}
	if sends := world.mailSends()[before:]; len(sends) != 1 || sends[0] != result.SendId {
		t.Fatalf("raised for %v", sends)
	}
	if files, err := world.store.List(mailSentChangePrefix); err != nil || len(files) != 0 {
		t.Fatalf("the refused message is still kept: %v, %v", files, err)
	}
	world.restart()
	world.clockPast(world.client.outboxSettings().OutcomeKeepDuration - time.Hour)
	if _, err := world.client.passSendWatch(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.requireFailed("after a restart", result)
	world.clockPast(world.client.outboxSettings().OutcomeKeepDuration + time.Hour)
	if _, err := world.client.passSendWatch(t.Context()); err != nil {
		t.Fatal(err)
	}
	if told, err := world.client.SendResult(t.Context(), result.SendId); !errors.Is(err, ErrMailSendUnknown) {
		t.Fatalf("past or/'s days the send is told as %+v, %v", told, err)
	}
}

// A conflict that no pass could plan again, the holder away, until the queue forgot the change: the send is kept until
// the holder answers whether it has it, then told as failed.
func TestMailSentCopyTheQueueForgotIsToldAsFailed(t *testing.T) {
	world := newMailSentHolderWorld(t)
	world.writer.test.client.settings.QueueOutcomeKeep = time.Minute
	phone := world.writer.otherWriter(t, "phone")
	result, queueId, _ := world.queue()
	index := MailIndexPath(world.month, 0)
	phone.server.know(index)
	if _, err := phone.write(t, index, testMailSegment(t, 1, 2, world.at)); err != nil {
		t.Fatal(err)
	}
	world.writer.holder.comeBack()
	world.writer.deliverAll(t, 1, false)
	if entry := world.writer.entry(t, queueId); entry.State != EvsQueueConflict {
		t.Fatalf("want a conflict: %+v", entry)
	}
	world.writer.holder.goAway()
	world.writer.test.clock.advance(time.Minute + time.Second)
	world.restart()
	world.clockPast(time.Minute + time.Second)
	if _, ok, err := world.writer.test.client.QueueEntry(queueId); err != nil || ok {
		t.Fatalf("the queue still keeps the change: %v, %v", ok, err)
	}
	if _, err := world.client.passSendWatch(t.Context()); !SmtpMailboxHolderAway(err) {
		t.Fatalf("a pass away from the holder: %v", err)
	}
	if files, err := world.store.List(mailSentChangePrefix); err != nil || len(files) != 1 {
		t.Fatalf("the send was dropped before the holder could answer: %v, %v", files, err)
	}
	world.writer.holder.comeBack()
	before := world.writer.holder.pushCount()
	if _, err := world.client.passSendWatch(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.requireFailed("once the holder answers", result)
	if world.writer.holder.pushCount() != before {
		t.Error("a send the queue forgot was sent again")
	}
}
