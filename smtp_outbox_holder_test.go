//go:build !sidecar_http && !ios_extension && !js

// D-SMTP-24's hand-off and a desktop's own sends on Community (STORAGE-814 T76; owner decision 816), on
// testSenderWorld's MX world, the member's mailbox a store another device holds (sidecartest.FakeSmtpMailbox's holder
// model):
//
//	holder   a host whose cache shows no record leaves an entry another host sent, its claim at the holder seeing that
//	         record; with the holder away no host takes over, however stale the claim its cache shows; back, a claim
//	         past OutboxTakeoverTimeout is taken over at the holder, once
//	away     with the holder away a desktop that proves sends the entry it queued itself, its or/ writes kept as the
//	         write queue keeps them, and leaves a phone's, which goes once the holder is back, claimed there
//
// Names are .example and addresses RFC 5737's.

package sidecar_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A message to testTlsDomain whose key the rendezvous hash gives picked among the hosts.
func (self *testSenderWorld) messagePicked(picked *testOutboxHost, hosts ...*testOutboxHost) *sidecar.SmtpOutboundMessage {
	self.t.Helper()
	sidecarIds := []sidecar.Id{}
	for _, host := range hosts {
		sidecarIds = append(sidecarIds, host.device.sidecarId)
	}
	for {
		message := self.message([]string{"bob@" + testTlsDomain}, nil, "body\r\n")
		if testRendezvousPick(message.EffectKey, sidecarIds...) == picked.device.sidecarId {
			return message
		}
	}
}

// The holder row of the file header.
func TestSmtpOutboxTakesOverOnlyAfterHolderCommit(t *testing.T) {
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true, memberDevice: func(sidecarId sidecar.Id) bool { return member.key(sidecarId) != nil }})
	ctx := context.Background()
	phone := newTestOutboxDevice()
	member.admit(phone)
	first := world.addHost(member, 1024*1024, nil)
	// the second host's cache, read before anything was sent
	cache := world.mailbox.Cache()
	second := world.addHostOver(member, 1024*1024, nil, cache)

	message := world.messagePicked(first, first, second)
	world.queue(phone, message)
	if pass := world.runOnce(first); pass.Sent != 1 || world.mailbox.OpCount("WriteOutcomesAtHolder") != 1 {
		t.Fatalf("the picked host: %+v, %d claims", pass, world.mailbox.OpCount("WriteOutcomesAtHolder"))
	}
	// past the takeover timeout the second host's cache still shows no record, so from the cache it would take the
	// entry over; its claim at the holder sees the first host's outcome and leaves it
	world.tls.clock.Advance(world.settings.OutboxTakeoverTimeout)
	if pass := world.runOnce(second); pass.Sent != 0 || pass.Left != 1 {
		t.Errorf("the second host over a stale cache: %+v", pass)
	}
	if transactions := len(world.mx.Transactions()); transactions != 1 {
		t.Fatalf("%d transactions", transactions)
	}

	// an entry the first host claimed at the holder and then stopped on, as a crash leaves it
	stalled := world.messagePicked(first, first, second)
	world.queue(phone, stalled)
	claim := []*sidecar.SmtpDomainOutcome{{Domain: testTlsDomain, Outcome: sidecar.SmtpOutcomeQueued, UpdateTime: world.tls.clock.Now()}}
	if err := world.mailbox.WriteOutcomesAtHolder(ctx, stalled.EffectKey, claim, nil); err != nil {
		t.Fatal(err)
	}
	world.tls.clock.Advance(world.settings.OutboxTakeoverTimeout)
	cache.Refresh()
	// the holder away: the claim is past its timeout in the cache, and still no host takes it over
	world.mailbox.SetHolderAway(true, world.tls.clock.Now())
	if pass := world.runOnce(second); !pass.Away || pass.Sent != 0 {
		t.Errorf("the second host with the holder away: %+v", pass)
	}
	if transactions := len(world.mx.Transactions()); transactions != 1 {
		t.Fatalf("%d transactions with the holder away", transactions)
	}
	// back: taken over once, at the holder
	world.mailbox.SetHolderAway(false, time.Time{})
	if pass := world.runOnce(second); pass.Sent != 1 {
		t.Errorf("the second host with the holder back: %+v", pass)
	}
	if pass := world.runOnce(first); pass.Sent != 0 {
		t.Errorf("the first host after the takeover: %+v", pass)
	}
	if transactions := len(world.mx.Transactions()); transactions != 2 {
		t.Fatalf("%d transactions after the takeover", transactions)
	}
	outcomes, err := world.mailbox.ReadOutcomes(ctx, stalled.EffectKey)
	if err != nil || len(outcomes) != 1 || outcomes[0].Outcome != sidecar.SmtpOutcomeSent {
		t.Errorf("or/ after the takeover: %+v, %v", outcomes, err)
	}
}

// The away row of the file header.
func TestSmtpOutboxDesktopSendsItsOwnWhileHolderAway(t *testing.T) {
	member := &testOutboxMember{devices: map[sidecar.Id][]byte{}}
	world := newTestSenderWorld(t, &testSenderOptions{noProver: true, memberDevice: func(sidecarId sidecar.Id) bool { return member.key(sidecarId) != nil }})
	ctx := context.Background()
	phone := newTestOutboxDevice()
	member.admit(phone)
	desktop := world.addHost(member, 1024*1024, nil)
	// the phone's entry reached the holder before it went away
	phoneMessage := world.message([]string{"bob@" + testTlsDomain}, nil, "from the phone\r\n")
	world.queue(phone, phoneMessage)

	world.mailbox.SetHolderAway(true, world.tls.clock.Now())
	own := world.message([]string{"bob@" + testTlsDomain}, nil, "from the desktop\r\n")
	world.queue(desktop.device, own)
	if pass := world.runOnce(desktop); !pass.Away || pass.Sent != 1 {
		t.Fatalf("the desktop with the holder away: %+v", pass)
	}
	if transactions := len(world.mx.Transactions()); transactions != 1 {
		t.Fatalf("%d transactions with the holder away", transactions)
	}
	if outcomes, err := world.mailbox.ReadOutcomes(ctx, own.EffectKey); err != nil || len(outcomes) != 1 || outcomes[0].Outcome != sidecar.SmtpOutcomeSent {
		t.Errorf("the desktop's or/: %+v, %v", outcomes, err)
	}
	if _, err := world.mailbox.ReadOutcomes(ctx, phoneMessage.EffectKey); !errors.Is(err, sidecar.ErrSmtpMailboxNotFound) {
		t.Errorf("the phone's entry was started: %v", err)
	}
	// the entry and its outcomes kept as the write queue keeps them; nothing claimed at the holder
	if world.mailbox.QueuedWriteCount() < 3 || world.mailbox.OpCount("WriteOutcomesAtHolder") != 0 {
		t.Errorf("%d queued writes, %d claims", world.mailbox.QueuedWriteCount(), world.mailbox.OpCount("WriteOutcomesAtHolder"))
	}
	// a second pass away sends nothing twice
	if pass := world.runOnce(desktop); pass.Sent != 0 || len(world.mx.Transactions()) != 1 {
		t.Errorf("a second pass with the holder away: %+v", pass)
	}

	// back: the phone's entry is claimed at the holder and sent
	world.mailbox.SetHolderAway(false, time.Time{})
	if pass := world.runOnce(desktop); pass.Away || pass.Sent != 1 {
		t.Errorf("the desktop with the holder back: %+v", pass)
	}
	if transactions := len(world.mx.Transactions()); transactions != 2 || world.mailbox.OpCount("WriteOutcomesAtHolder") != 1 {
		t.Errorf("%d transactions, %d claims", transactions, world.mailbox.OpCount("WriteOutcomesAtHolder"))
	}
}
