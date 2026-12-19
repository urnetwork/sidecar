//go:build !sidecar_http && !sidecar_page && !ios_extension

// The paired wake's public contract with controlled admissions, sends and clock changes.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One send the wake made.
type mailRemoteWakeTestSend struct {
	sidecarIds []sidecar.Id
	topic      string
	version    uint64
}

// What one test runs on: a receiver's wake over paired devices the test lists, recording each send.
type mailRemoteWakeTestWorld struct {
	clock   *sidecartest.FakeClock
	start   time.Time
	own     sidecar.Id
	mailbox sidecar.Id
	wake    *sidecar.MailRemoteWake

	stateLock sync.Mutex
	peers     []sidecar.Id
	sends     []mailRemoteWakeTestSend
	// what the next sends answer, nil for success
	sendErr error
}

// A wake on settings, its paired devices peers.
func mailRemoteWakeTestNew(t *testing.T, settings *sidecar.MailRemoteWakeSettings, peers ...sidecar.Id) *mailRemoteWakeTestWorld {
	t.Helper()
	start := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	world := &mailRemoteWakeTestWorld{
		clock:   sidecartest.NewFakeClock(start),
		start:   start,
		own:     sidecar.NewId(),
		mailbox: sidecar.NewId(),
		peers:   peers,
	}
	wake, err := sidecar.NewMailRemoteWake(t.Context(), &sidecar.MailRemoteWakeArgs{
		Peers:        world.listPeers,
		Send:         world.send,
		OwnSidecarId: world.own,
		Settings:     settings,
		Clock:        world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wake.Close)
	world.wake = wake
	return world
}

// Gives the worker a stable copy of the current admissions.
func (self *mailRemoteWakeTestWorld) listPeers() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.peers)
}

// Replaces the admissions for the next wake pass.
func (self *mailRemoteWakeTestWorld) setPeers(peers ...sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.peers = peers
}

// Records each attempted delivery, including refused ones.
func (self *mailRemoteWakeTestWorld) send(ctx context.Context, sidecarIds []sidecar.Id, topic string, version uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sends = append(self.sends, mailRemoteWakeTestSend{sidecarIds: slices.Clone(sidecarIds), topic: topic, version: version})
	return self.sendErr
}

// Selects the outcome of subsequent sends.
func (self *mailRemoteWakeTestWorld) setSendErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sendErr = err
}

// Takes a stable snapshot of the recorded attempts.
func (self *mailRemoteWakeTestWorld) sendList() []mailRemoteWakeTestSend {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.sends)
}

// Files new mail and waits for the pass it starts, its sends returned.
func (self *mailRemoteWakeTestWorld) filed(t *testing.T) {
	t.Helper()
	stats, _ := self.wake.Stats()
	self.wake.MailFiled(self.mailbox)
	mailRemoteWakeTestAwait(t, self.wake, "the filing's pass", func(next sidecar.MailRemoteWakeStats) bool {
		return stats.PassCount < next.PassCount && stats.FiledCount < next.FiledCount
	})
}

// Moves the clock to at once the wake's timer for it is set, and waits for the pass it starts.
func (self *mailRemoteWakeTestWorld) passAt(t *testing.T, at time.Time) {
	t.Helper()
	mailRemoteWakeTestArmed(t, self.clock, at)
	stats, _ := self.wake.Stats()
	self.clock.AdvanceTo(at)
	mailRemoteWakeTestAwait(t, self.wake, "the timer's pass", func(next sidecar.MailRemoteWakeStats) bool {
		return stats.PassCount < next.PassCount
	})
}

// Waits until the wake's stats satisfy done, failing after 30 s, which no outcome depends on.
func mailRemoteWakeTestAwait(t *testing.T, wake *sidecar.MailRemoteWake, what string, done func(stats sidecar.MailRemoteWakeStats) bool) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		stats, changed := wake.Stats()
		if done(stats) {
			return
		}
		select {
		case <-changed:
		case <-timeout:
			t.Fatalf("no %s: %+v", what, stats)
		}
	}
}

// Waits until a timer for at is pending, failing after 30 s, which no outcome depends on.
func mailRemoteWakeTestArmed(t *testing.T, clock *sidecartest.FakeClock, at time.Time) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		pending, added := clock.WatchTimers()
		if slices.ContainsFunc(pending, at.Equal) {
			return
		}
		select {
		case <-added:
		case <-timeout:
			t.Fatalf("no timer at %s: %v", at, pending)
		}
	}
}

// ids in the wake's byte order.
func mailRemoteWakeTestSorted(ids ...sidecar.Id) []sidecar.Id {
	return slices.SortedFunc(slices.Values(ids), func(a sidecar.Id, b sidecar.Id) int { return bytes.Compare(a[:], b[:]) })
}

// Several messages for a sleeping device share the next wake.
func TestMailRemoteWakeWakesAClosedPairedDeviceOncePerInterval(t *testing.T) {
	phone := sidecar.NewId()
	tablet := sidecar.NewId()
	world := mailRemoteWakeTestNew(t, nil, phone, tablet)
	topic := sidecar.PushTopicEvs(world.mailbox)

	world.filed(t)
	sends := world.sendList()
	if len(sends) != 1 {
		t.Fatalf("%d sends", len(sends))
	}
	if !slices.Equal(sends[0].sidecarIds, mailRemoteWakeTestSorted(phone, tablet)) || sends[0].topic != topic {
		t.Fatalf("the first mail woke %v on %q", sends[0].sidecarIds, sends[0].topic)
	}
	if want := uint64(world.start.UnixMicro()) * 1000; sends[0].version != want {
		t.Fatalf("version %d, want the clock's µs × 1,000, %d", sends[0].version, want)
	}

	// more mail within the interval waits, folded into one wake at its end
	world.clock.Advance(time.Minute)
	world.filed(t)
	world.filed(t)
	if sends := world.sendList(); len(sends) != 1 {
		t.Fatalf("mail within the interval sent %d", len(sends))
	}
	stats, _ := world.wake.Stats()
	if stats.WakeCount != 2 || stats.PendingCount != 2 || stats.FoldedCount != 2 {
		t.Fatalf("within the interval: %+v", stats)
	}

	world.passAt(t, world.start.Add(5*time.Minute))
	sends = world.sendList()
	if len(sends) != 2 || !slices.Equal(sends[1].sidecarIds, mailRemoteWakeTestSorted(phone, tablet)) || sends[1].topic != topic {
		t.Fatalf("the interval's end sent %+v", sends)
	}
	if sends[1].version <= sends[0].version {
		t.Fatalf("version %d after %d", sends[1].version, sends[0].version)
	}
	stats, _ = world.wake.Stats()
	if stats.WakeCount != 4 || stats.PendingCount != 0 {
		t.Fatalf("after the interval: %+v", stats)
	}

	// nothing waits, so no timer is left for the wake
	world.clock.Advance(time.Hour)
	if sends := world.sendList(); len(sends) != 2 {
		t.Fatalf("an hour later %d sends", len(sends))
	}
}

// A live view silences its own wake without delaying a sleeping sibling.
func TestMailRemoteWakeWaitsWhileTheViewPolls(t *testing.T) {
	phone := sidecar.NewId()
	tablet := sidecar.NewId()
	world := mailRemoteWakeTestNew(t, nil, phone, tablet)

	// the phone's view is open: its call came before the mail, so it is woken once its calls stop
	world.wake.NotePoll(phone)
	world.filed(t)
	sends := world.sendList()
	if len(sends) != 1 || !slices.Equal(sends[0].sidecarIds, []sidecar.Id{tablet}) {
		t.Fatalf("with the phone's view open: %+v", sends)
	}
	world.passAt(t, world.start.Add(time.Minute))
	sends = world.sendList()
	if len(sends) != 2 || !slices.Equal(sends[1].sidecarIds, []sidecar.Id{phone}) {
		t.Fatalf("once the phone's calls stopped: %+v", sends)
	}

	// a call after the mail read it: no wake
	world.clock.Advance(10 * time.Minute)
	world.wake.NotePoll(phone)
	world.filed(t)
	world.wake.NotePoll(phone)
	world.passAt(t, world.clock.Now().Add(time.Minute))
	sends = world.sendList()
	if len(sends) != 3 || !slices.Equal(sends[2].sidecarIds, []sidecar.Id{tablet}) {
		t.Fatalf("after the phone read the mail: %+v", sends)
	}
	stats, _ := world.wake.Stats()
	if stats.SeenCount != 1 || stats.PendingCount != 0 {
		t.Fatalf("after the phone read the mail: %+v", stats)
	}
}

// Recheck admissions after a wait and exclude the receiver itself.
func TestMailRemoteWakeLeavesOutAnUnpairedAndItsOwnDevice(t *testing.T) {
	phone := sidecar.NewId()
	tablet := sidecar.NewId()
	world := mailRemoteWakeTestNew(t, nil)
	world.setPeers(world.own, phone, sidecar.Id{}, tablet)
	world.wake.NotePoll(world.own)

	world.filed(t)
	sends := world.sendList()
	if len(sends) != 1 || !slices.Equal(sends[0].sidecarIds, mailRemoteWakeTestSorted(phone, tablet)) {
		t.Fatalf("the first mail woke %+v", sends)
	}

	// the phone unpaired while its wake waited: only the tablet is woken
	world.filed(t)
	world.setPeers(tablet)
	world.passAt(t, world.start.Add(5*time.Minute))
	sends = world.sendList()
	if len(sends) != 2 || !slices.Equal(sends[1].sidecarIds, []sidecar.Id{tablet}) {
		t.Fatalf("after the phone unpaired: %+v", sends)
	}
	stats, _ := world.wake.Stats()
	if stats.UnpairedCount != 1 || stats.PendingCount != 0 {
		t.Fatalf("after the phone unpaired: %+v", stats)
	}

	// while this device holds no island it lists no peers, and nothing is woken
	world.setPeers()
	world.clock.Advance(time.Hour)
	world.filed(t)
	if sends := world.sendList(); len(sends) != 2 {
		t.Fatalf("with no island %d sends", len(sends))
	}
}

// Only the existing repo change form reaches the hint sender.
func TestMailRemoteWakeHintCarriesNothingOfTheMail(t *testing.T) {
	mailbox := sidecar.NewId()
	topic := sidecar.PushTopicEvs(mailbox)
	hint := sidecar.MailRemoteWakeHint(topic, 7)
	if hint.Topic != topic || !sidecar.ValidSidecarHintTopic(hint.Topic) || hint.Version != 7 ||
		hint.Kind != uint32(protocol.MessageType_EVS_HEAD_CHANGED) || len(hint.Body) != 0 || hint.Forced {
		t.Fatalf("the hint %+v", hint)
	}

	// through a held island's Push: a paired device with no open hints stream is asked of api as one item that names
	// it, the mailbox's topic, the version and EVS_HEAD_CHANGED alone
	api := &storageWakeTestApi{}
	island := storageWakeTestNew(t, api, nil)
	phone := sidecar.NewId()
	wake, err := sidecar.NewMailRemoteWake(t.Context(), &sidecar.MailRemoteWakeArgs{
		Peers: func() []sidecar.Id { return []sidecar.Id{phone} },
		Send: func(ctx context.Context, sidecarIds []sidecar.Id, topic string, version uint64) error {
			ids := make([]connect.Id, 0, len(sidecarIds))
			for _, sidecarId := range sidecarIds {
				ids = append(ids, connect.Id(sidecarId))
			}
			return island.push.HintSidecars(ctx, ids, sidecar.MailRemoteWakeHint(topic, version))
		},
		Clock: island.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wake.Close)
	wake.MailFiled(mailbox)
	mailRemoteWakeTestAwait(t, wake, "the wake", func(stats sidecar.MailRemoteWakeStats) bool { return stats.WakeCount == 1 })
	island.sendBatch(t, 1)
	items := api.call(t, 0)
	if len(items) != 1 {
		t.Fatalf("%d items", len(items))
	}
	version := uint64(island.clock.Now().Add(-time.Second).UnixMicro()) * 1000
	want := sidecar.SidecarHintItem{SidecarId: phone, Topic: topic, Version: strconv.FormatUint(version, 10), Kind: "EVS_HEAD_CHANGED"}
	if *items[0] != want {
		t.Fatalf("api was asked %+v, want %+v", *items[0], want)
	}
}

// A failed send still consumes the interval.
func TestMailRemoteWakeCountsAFailedSendAndTriesAgainAtTheNextMail(t *testing.T) {
	phone := sidecar.NewId()
	world := mailRemoteWakeTestNew(t, nil, phone)
	world.setSendErr(sidecar.ErrMailRemoteWakeNoIsland)
	world.filed(t)
	stats, _ := world.wake.Stats()
	if stats.FailedCount != 1 || stats.WakeCount != 0 || stats.PendingCount != 0 {
		t.Fatalf("after a failed send: %+v", stats)
	}

	world.setSendErr(nil)
	world.clock.Advance(5 * time.Minute)
	world.filed(t)
	stats, _ = world.wake.Stats()
	if stats.WakeCount != 1 || len(world.sendList()) != 2 {
		t.Fatalf("at the next mail: %+v", stats)
	}
}

// Evict the least recently named device once the table fills.
func TestMailRemoteWakeKeepsAtMostItsDevices(t *testing.T) {
	settings := sidecar.DefaultMailRemoteWakeSettings()
	settings.DeviceMaxCount = 2
	ids := mailRemoteWakeTestSorted(sidecar.NewId(), sidecar.NewId(), sidecar.NewId())
	world := mailRemoteWakeTestNew(t, settings, ids[0], ids[1])
	world.filed(t)

	// a third device's call goes past the bound: the device named longest ago is forgotten
	world.wake.NotePoll(ids[2])
	stats, _ := world.wake.Stats()
	if stats.ForgottenCount != 1 {
		t.Fatalf("past the bound: %+v", stats)
	}

	// with all three listed, the two named last are kept and woken, the first forgotten with its wait
	world.setPeers(ids...)
	world.clock.Advance(5 * time.Minute)
	world.filed(t)
	sends := world.sendList()
	if len(sends) != 2 || !slices.Equal(sends[1].sidecarIds, ids[1:]) {
		t.Fatalf("three devices past a bound of two: %+v", sends)
	}
	stats, _ = world.wake.Stats()
	if stats.ForgottenCount < 2 || stats.PendingCount != 0 || stats.WakeCount != 4 {
		t.Fatalf("three devices past a bound of two: %+v", stats)
	}
}

// Missing callbacks and invalid limits prevent startup.
func TestMailRemoteWakeRefusesAWakeItCannotRun(t *testing.T) {
	send := func(ctx context.Context, sidecarIds []sidecar.Id, topic string, version uint64) error { return nil }
	peers := func() []sidecar.Id { return nil }
	for name, args := range map[string]*sidecar.MailRemoteWakeArgs{
		"no args":  nil,
		"no peers": {Send: send},
		"no send":  {Peers: peers},
		"zero interval": {Peers: peers, Send: send, Settings: &sidecar.MailRemoteWakeSettings{
			PollQuietInterval: time.Minute, DeviceMaxCount: 1}},
		"zero quiet": {Peers: peers, Send: send, Settings: &sidecar.MailRemoteWakeSettings{
			Interval: time.Minute, DeviceMaxCount: 1}},
		"zero devices": {Peers: peers, Send: send, Settings: &sidecar.MailRemoteWakeSettings{
			Interval: time.Minute, PollQuietInterval: time.Minute}},
	} {
		if _, err := sidecar.NewMailRemoteWake(t.Context(), args); !errors.Is(err, sidecar.ErrMailRemoteWakeInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	settings := sidecar.DefaultMailSettings()
	if settings.RemoteWake == nil || settings.RemoteWake.Interval != 5*time.Minute ||
		settings.RemoteWake.PollQuietInterval != time.Minute || settings.RemoteWake.DeviceMaxCount != 64 {
		t.Fatalf("the defaults %+v", settings.RemoteWake)
	}
}

// Repeated teardown and late filings are harmless.
func TestMailRemoteWakeClosedWakesNoOne(t *testing.T) {
	phone := sidecar.NewId()
	world := mailRemoteWakeTestNew(t, nil, phone)
	world.wake.Close()
	world.wake.MailFiled(world.mailbox)
	world.wake.NotePoll(phone)
	world.wake.Close()
	stats, _ := world.wake.Stats()
	if stats.FiledCount != 0 || stats.PassCount != 0 || len(world.sendList()) != 0 {
		t.Fatalf("a closed wake: %+v", stats)
	}
	var none *sidecar.MailRemoteWake
	none.MailFiled(world.mailbox)
	none.NotePoll(phone)
	none.Close()
}

// A new filing queued behind a blocked send must not keep the worker alive after cancellation.
func TestMailRemoteWakeCloseDropsAFilingBehindASend(t *testing.T) {
	phone := sidecar.NewId()
	sending := make(chan struct{})
	wake, err := sidecar.NewMailRemoteWake(t.Context(), &sidecar.MailRemoteWakeArgs{
		Peers: func() []sidecar.Id { return []sidecar.Id{phone} },
		Send: func(ctx context.Context, _ []sidecar.Id, _ string, _ uint64) error {
			close(sending)
			<-ctx.Done()
			return ctx.Err()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mailbox := sidecar.NewId()
	wake.MailFiled(mailbox)
	select {
	case <-sending:
	case <-time.After(30 * time.Second):
		t.Fatal("the first send did not start")
	}
	wake.MailFiled(mailbox)
	ended := make(chan struct{})
	go func() {
		wake.Close()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(30 * time.Second):
		t.Fatal("the worker did not stop after cancellation")
	}
	stats, _ := wake.Stats()
	if stats.FiledCount != 2 || stats.FailedCount != 1 || stats.PendingCount != 0 || stats.PassCount != 1 {
		t.Fatalf("after close: %+v", stats)
	}
}

// More paired devices than available slots must not defeat the quiet period or the wake interval.
func TestMailRemoteWakeEvictionPreservesTheWait(t *testing.T) {
	settings := sidecar.DefaultMailRemoteWakeSettings()
	settings.DeviceMaxCount = 1
	ids := mailRemoteWakeTestSorted(sidecar.NewId(), sidecar.NewId())
	world := mailRemoteWakeTestNew(t, settings, ids...)
	world.wake.NotePoll(ids[1])
	world.filed(t)
	if sends := world.sendList(); len(sends) != 0 {
		t.Fatalf("while polling: %+v", sends)
	}
	world.passAt(t, world.start.Add(settings.PollQuietInterval))
	world.filed(t)
	if sends := world.sendList(); len(sends) != 1 || !slices.Equal(sends[0].sidecarIds, ids[1:]) {
		t.Fatalf("within one interval: %+v", sends)
	}
	world.passAt(t, world.start.Add(settings.PollQuietInterval+settings.Interval))
	if sends := world.sendList(); len(sends) != 2 {
		t.Fatalf("after the interval: %+v", sends)
	}
}
