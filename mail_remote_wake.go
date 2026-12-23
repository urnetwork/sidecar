//go:build !sidecar_http && !ios_extension

// The receiver's wake for a paired device's closed app (§15.4's paired mail, D-MAIL-22; QD-1684, which moved
// mail-paired-wakes from Later into v1; STORAGE-814.md T83): the receiver, filing new mail for its member, asks api
// to wake each of that member's bit-5 paired devices that is not reading its mail, so the woken app runs its paired
// mail view's change poll once and composes its own notification from what it reads.
//
//	filed    the mail component's ingest calls MailFiled at each message it writes, the member's mailbox or a group's
//	         (mail_component.go), and goes on: the wake lists the paired devices and sends on its own goroutine
//	devices  the member's bit-5 paired devices as Peers lists them at each pass (Sidecar.PairedPeers, where this device
//	         holds an island), never this device's own sidecar: a device unpaired between the mail and its wake is
//	         not woken (§7.9's unpairing ends remote mail at once)
//	polls    NotePoll marks each successful remote mail call at its start. A device that called within
//	         PollQuietInterval has its view open and is not woken, and a call that arrived after the newest mail it
//	         waits for read that mail, so the wake is dropped. The receiver's route, mail_remote_server.go, calls
//	         beginPoll before serving it and records it on success, so a refused call marks nothing
//	woken    the paired device's side (MailClient.WakeRemote): the app's push handler, for a wake of the evs class,
//	         has the core ask the receiver for changes once, as its mail view's poll does, dropping the remote cache's
//	         views where the revision moved; the sdk's SidecarMailInbox.Wake then reads the inbox's state, from which
//	         the app composes its own notification
//	interval a device is woken at most once an Interval: the first new mail after it wakes the device at once, and
//	         mail within it is folded into one wake at its end
//	hint     an EVS_HEAD_CHANGED hint on the member's mailbox topic, evs:<mailbox repo>, as the owner decided on
//	         2026-12-08 (question storage-mail-paired-wake-kind, which dropped T83's MAIL_RECEIVED kind): no sender,
//	         subject, count or message id, so api learns only that the mailbox moved. Its version is §11.10's clock
//	         form, the clock's µs × 1,000, kept above every version this wake sent before, so it stays above its
//	         earlier values across restarts as §6.8 asks of a holder. Send hands it to the island's Push
//	         (storage_backend_wake.go), whose hint reaches a device whose hints stream is open and wakes one whose
//	         stream is closed through POST /sidecar/hint, with that route's per-item refusals and rate
//	bound    DeviceMaxCount devices are kept, the one named longest ago forgotten past it. Its wait still applies
//	         to new entries, so turning over a full table cannot wake a device again within its interval.
//
// Every bound is a MailRemoteWakeSettings field (QD-702). The barriers mail_remote_wake.send.before and .after sit
// around each send. Nothing here logs a sidecar id, a topic or a version (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"
)

// §11.10's push sequence form: the clock's µs times this. A format value.
const mailRemoteWakeVersionMicroScale = 1000

var (
	// A wake with no Peers or Send, or settings out of range.
	ErrMailRemoteWakeInvalid = errors.New("mail remote wake invalid")
	// This device holds no island to wake its paired devices from: none, or the network store, where every device
	// reads the mail itself (§15.4).
	ErrMailRemoteWakeNoIsland = errors.New("mail remote wake: no island held")
)

// Sends one content-free wake to sidecarIds: an EVS_HEAD_CHANGED hint on topic at version, through the island's
// Push. The receiver's own is MailClient.mailRemoteWakeSend.
type MailRemoteWakeSend func(ctx context.Context, sidecarIds []Id, topic string, version uint64) error

// What NewMailRemoteWake takes.
type MailRemoteWakeArgs struct {
	// The member's paired devices now, a refused one left out; nil or empty while this device holds no island.
	Peers func() []Id
	// Sends each wake. Required.
	Send MailRemoteWakeSend
	// This device's own sidecar, never woken.
	OwnSidecarId Id
	// Nil takes DefaultMailRemoteWakeSettings.
	Settings *MailRemoteWakeSettings
	// Nil is real time.
	Clock Clock
}

// What a wake has counted.
type MailRemoteWakeStats struct {
	// The passes the wake's goroutine has made over what it waits for.
	PassCount uint64
	// New mail filed.
	FiledCount uint64
	// Devices sent a wake.
	WakeCount uint64
	// New mail for a device that already waited for a wake, folded into that one.
	FoldedCount uint64
	// Waits dropped because the device's call after the mail read it.
	SeenCount uint64
	// Waits dropped because the device was no longer paired at its wake.
	UnpairedCount uint64
	// Devices forgotten past DeviceMaxCount, with any wait they had.
	ForgottenCount uint64
	// Devices whose wake's send failed; the next mail after its interval tries again.
	FailedCount uint64
	// Devices waiting for a wake now.
	PendingCount int
}

// One paired device: when it was last woken and last called, and the newest mail it waits for.
type mailRemoteWakeDevice struct {
	// its element of MailRemoteWake.named
	element   *list.Element
	wakeAfter time.Time
	// The last wake still eligible for a send through the holder's batch. A poll clears it.
	wakeVersion uint64
	lastPollAt  time.Time
	// the wake's sequence at its last call, which a filing's sequence is compared with
	pollSeq uint64
	// whether new mail waits for a wake, the sequence of the newest filing it waits for and that filing's topic
	pending  bool
	filedSeq uint64
	topic    string
}

// See the file header.
type MailRemoteWake struct {
	peers        func() []Id
	send         MailRemoteWakeSend
	ownSidecarId Id
	settings     *MailRemoteWakeSettings
	clock        Clock
	ctx          context.Context
	cancel       context.CancelFunc
	// closed when run returns
	done chan struct{}
	// one waiting signal for run: new mail filed
	filedSignal chan struct{}

	stateLock sync.Mutex
	closed    bool
	// rises at each filing and each call, ordering the two
	seq uint64
	// new mail filed since run's last pass: the newest filing's sequence and topic
	filed      bool
	filedSeq   uint64
	filedTopic string
	devices    map[Id]*mailRemoteWakeDevice
	// the devices by when they were last named, the front the newest
	named *list.List
	// The latest deadline evicted from the bounded table.
	forgottenUntil time.Time
	// the version the last wake carried
	version uint64
	stats   MailRemoteWakeStats
	// closed and replaced at each change of stats
	changed chan struct{}
}

// A wake running until ctx ends or Close.
func NewMailRemoteWake(ctx context.Context, args *MailRemoteWakeArgs) (*MailRemoteWake, error) {
	if args == nil || args.Peers == nil || args.Send == nil {
		return nil, fmt.Errorf("%w: a wake needs its peers and its send", ErrMailRemoteWakeInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultMailRemoteWakeSettings()
	}
	if !settings.valid() {
		return nil, fmt.Errorf("%w: settings out of range", ErrMailRemoteWakeInvalid)
	}
	runCtx, cancel := context.WithCancel(ctx)
	wake := &MailRemoteWake{
		peers:        args.Peers,
		send:         args.Send,
		ownSidecarId: args.OwnSidecarId,
		settings:     settings,
		clock:        clockOrReal(args.Clock),
		ctx:          runCtx,
		cancel:       cancel,
		done:         make(chan struct{}),
		filedSignal:  make(chan struct{}, 1),
		devices:      map[Id]*mailRemoteWakeDevice{},
		named:        list.New(),
		changed:      make(chan struct{}),
	}
	go wake.run()
	return wake, nil
}

// Ends the wake and waits for its goroutine, a send in flight cancelled; what waits is dropped. A nil wake, and one
// closed already, has nothing to end.
func (self *MailRemoteWake) Close() {
	if self == nil {
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
	}()
	self.cancel()
	<-self.done
}

// What the wake has counted, and a channel closed at its next change.
func (self *MailRemoteWake) Stats() (MailRemoteWakeStats, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	stats := self.stats
	for _, device := range self.devices {
		if device.pending {
			stats.PendingCount += 1
		}
	}
	return stats, self.changed
}

// Wakes everything waiting on Stats' channel.
func (self *MailRemoteWake) changeWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// New mail filed in the member's mailbox mailboxId: each paired device not reading its mail is woken, as the file
// header says. Returns at once; the zero id is ignored.
func (self *MailRemoteWake) MailFiled(mailboxId Id) {
	if self == nil || mailboxId == (Id{}) {
		return
	}
	topic := PushTopicEvs(mailboxId)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		self.seq += 1
		self.filed = true
		self.filedSeq = self.seq
		self.filedTopic = topic
		self.stats.FiledCount += 1
		self.changeWithLock()
	}()
	select {
	case self.filedSignal <- struct{}{}:
	default:
	}
}

// Records a successful poll. The zero id and this device's own are ignored.
func (self *MailRemoteWake) NotePoll(sidecarId Id) {
	self.beginPoll(sidecarId)()
}

// Captures a call's position before it reads the mailbox. Invoke the result on success only.
// A call finishing late cannot cover mail filed after it started or move a newer poll back.
func (self *MailRemoteWake) beginPoll(sidecarId Id) func() {
	if self == nil || sidecarId == (Id{}) || sidecarId == self.ownSidecarId {
		return func() {}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.seq += 1
	seq := self.seq
	at := self.clock.Now()
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		device := self.deviceWithLock(sidecarId)
		if seq > device.pollSeq {
			device.lastPollAt = at
			device.pollSeq = seq
			if device.filedSeq < seq {
				device.wakeVersion = 0
			}
			self.changeWithLock()
		}
	}
}

// The device sidecarId, kept or made and named now; past DeviceMaxCount the one named longest ago is forgotten.
func (self *MailRemoteWake) deviceWithLock(sidecarId Id) *mailRemoteWakeDevice {
	if device, ok := self.devices[sidecarId]; ok {
		self.named.MoveToFront(device.element)
		return device
	}
	for self.settings.DeviceMaxCount <= len(self.devices) {
		back := self.named.Back()
		if back == nil {
			break
		}
		self.named.Remove(back)
		if due := self.dueWithLock(self.devices[back.Value.(Id)]); self.forgottenUntil.Before(due) {
			self.forgottenUntil = due
		}
		delete(self.devices, back.Value.(Id))
		self.stats.ForgottenCount += 1
	}
	device := &mailRemoteWakeDevice{wakeAfter: self.forgottenUntil}
	device.element = self.named.PushFront(sidecarId)
	self.devices[sidecarId] = device
	return device
}

// When device may be woken: an Interval after its last wake and PollQuietInterval after its last call.
func (self *MailRemoteWake) dueWithLock(device *mailRemoteWakeDevice) time.Time {
	due := device.wakeAfter
	if !device.lastPollAt.IsZero() {
		if quiet := device.lastPollAt.Add(self.settings.PollQuietInterval); due.Before(quiet) {
			due = quiet
		}
	}
	return due
}

// Whether a pass is due now, else when the next one is: the zero time when nothing waits.
func (self *MailRemoteWake) nextPass() (bool, time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.filed {
		return true, time.Time{}
	}
	now := self.clock.Now()
	next := time.Time{}
	for _, device := range self.devices {
		if !device.pending {
			continue
		}
		due := self.dueWithLock(device)
		if !now.Before(due) {
			return true, time.Time{}
		}
		if next.IsZero() || due.Before(next) {
			next = due
		}
	}
	return false, next
}

// The file header's filed and interval: a pass whenever mail is filed or a device's wait is due, the next due one's
// time on the clock between them.
func (self *MailRemoteWake) run() {
	defer close(self.done)
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		self.filed = false
		clear(self.devices)
		self.named.Init()
		self.changeWithLock()
	}()
	var timer <-chan time.Time
	timerAt := time.Time{}
	// A filing can arrive while a send waits. Check cancellation even on the immediate-pass path.
	for self.ctx.Err() == nil {
		passNow, next := self.nextPass()
		if passNow {
			self.pass()
			continue
		}
		if next.IsZero() {
			timer, timerAt = nil, time.Time{}
		} else if timer == nil || !next.Equal(timerAt) {
			timer, timerAt = self.clock.After(next.Sub(self.clock.Now())), next
		}
		select {
		case <-self.ctx.Done():
			return
		case <-self.filedSignal:
		case <-timer:
			timer, timerAt = nil, time.Time{}
		}
	}
}

// One send: the devices woken on one topic.
type mailRemoteWakeGroup struct {
	topic      string
	sidecarIds []Id
}

// Lists the paired devices, marks those new mail waits for, and sends each wake that is due; the pass is counted once
// its sends have returned.
func (self *MailRemoteWake) pass() {
	peers := self.peers()
	groups, version := self.take(peers)
	for _, group := range groups {
		testHookBarrier("mail_remote_wake.send.before", "")
		err := self.send(self.ctx, group.sidecarIds, group.topic, version)
		testHookBarrier("mail_remote_wake.send.after", "")
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if err != nil {
				self.stats.FailedCount += uint64(len(group.sidecarIds))
			} else {
				self.stats.WakeCount += uint64(len(group.sidecarIds))
			}
		}()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stats.PassCount += 1
	self.changeWithLock()
}

// Under the lock: marks the listed devices for the newest filing, drops the waits the file header's devices and polls
// end, and takes each wake that is due, grouped by topic, with the version they carry.
func (self *MailRemoteWake) take(peers []Id) ([]*mailRemoteWakeGroup, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.ctx.Err() != nil {
		return nil, 0
	}
	now := self.clock.Now()
	listed := map[Id]bool{}
	for _, sidecarId := range peers {
		if sidecarId == (Id{}) || sidecarId == self.ownSidecarId {
			continue
		}
		listed[sidecarId] = true
	}
	if self.filed {
		self.filed = false
		for _, sidecarId := range sortedMailRemoteWakeIds(listed) {
			device := self.deviceWithLock(sidecarId)
			if device.pending {
				self.stats.FoldedCount += 1
			}
			device.pending = true
			device.filedSeq = self.filedSeq
			device.topic = self.filedTopic
		}
	}
	topicIds := map[string][]Id{}
	for sidecarId, device := range self.devices {
		if !device.pending {
			continue
		}
		switch {
		case !listed[sidecarId]:
			device.pending = false
			self.stats.UnpairedCount += 1
		case device.filedSeq < device.pollSeq:
			device.pending = false
			self.stats.SeenCount += 1
		case !now.Before(self.dueWithLock(device)):
			device.pending = false
			device.wakeAfter = now.Add(self.settings.Interval)
			topicIds[device.topic] = append(topicIds[device.topic], sidecarId)
		}
	}
	self.changeWithLock()
	if len(topicIds) == 0 {
		return nil, 0
	}
	version := uint64(0)
	if micros := now.UnixMicro(); 0 < micros {
		version = uint64(micros) * mailRemoteWakeVersionMicroScale
	}
	if version <= self.version {
		version = self.version + 1
	}
	self.version = version
	groups := []*mailRemoteWakeGroup{}
	for _, topic := range slices.Sorted(maps.Keys(topicIds)) {
		sidecarIds := topicIds[topic]
		for _, id := range sidecarIds {
			self.devices[id].wakeVersion = version
		}
		slices.SortFunc(sidecarIds, func(a Id, b Id) int { return bytes.Compare(a[:], b[:]) })
		groups = append(groups, &mailRemoteWakeGroup{topic: topic, sidecarIds: sidecarIds})
	}
	return groups, version
}

// The ids in byte order, so a pass names devices alike from run to run.
func sortedMailRemoteWakeIds(ids map[Id]bool) []Id {
	return slices.SortedFunc(maps.Keys(ids), func(a Id, b Id) int { return bytes.Compare(a[:], b[:]) })
}

// The ingest's new mail, for the paired wake: the member's mailbox moved. Where this client was bound from no Sidecar,
// or its member has no mailbox yet, nothing is woken.
func (self *MailClient) notePairedMail() {
	wake := self.pairedMailWake()
	if wake == nil {
		return
	}
	mailboxId, err := self.mailboxId()
	if err != nil {
		return
	}
	wake.MailFiled(mailboxId)
}

// Checks each queued send and retry against current membership, the latest poll and the client's lifetime.
func (self *MailRemoteWake) stillNeeded(sidecarId Id, version uint64) bool {
	if self.ctx.Err() != nil || !slices.Contains(self.peers(), sidecarId) {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	device := self.devices[sidecarId]
	return !self.closed && device != nil && device.wakeVersion == version
}

// What a paired device's wake found (MailClient.WakeRemote).
type MailRemoteWakeRead struct {
	// The mail is on a receiver this device is paired with, which answered: false with a local place, which asks
	// nothing.
	Remote bool
	// The receiver's mailbox moved since this client last asked, the remote cache's views dropped, so the next reads
	// are fresh; false at a client's first ask, which has nothing to compare, as after the app's process restarted.
	Moved bool
}

// The paired device's side of the receiver's wake (the file header's woken row): asks the receiver for changes once,
// as the mail view's poll does every MailRemoteSettings.PollInterval, within ctx and the remote CallTimeout. A local
// place asks nothing and reads Remote false. An unpaired place answers *MailOnReceiverError, and a receiver away
// *EvsHolderOfflineError naming it, so the app composes nothing from a cache it could not refresh. A push may open the
// app itself, so a client not bound yet is waited for, within ctx and EnableBindTimeout; one that stays so answers
// ErrMailUnbound.
func (self *MailClient) WakeRemote(ctx context.Context) (*MailRemoteWakeRead, error) {
	if err := self.awaitBound(ctx); errors.Is(err, ErrMailUnbound) {
		return nil, err
	}
	// a client bound all along waits for nothing, also once the push's time is up
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_, moved, remote, err := self.askRemoteChanges(ctx)
	if err != nil {
		return nil, err
	}
	return &MailRemoteWakeRead{Remote: remote, Moved: moved}, nil
}

// The client's paired wake, made at first use over its Sidecar's island and closed with the client; nil for a client
// a host binds itself, which makes none (a test sets its own in pairedWake), and once closed.
func (self *MailClient) pairedMailWake() *MailRemoteWake {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil
	}
	if wake, ok := self.pairedWake.(*MailRemoteWake); ok {
		return wake
	}
	if self.sidecar == nil {
		return nil
	}
	// it ends with the Sidecar, as the island's StorageWake does
	ctx := self.sidecar.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	wake, err := NewMailRemoteWake(ctx, &MailRemoteWakeArgs{
		Peers:        self.sidecar.mailRemoteWakePeers,
		Send:         self.mailRemoteWakeSend,
		OwnSidecarId: self.sidecarId,
		Settings:     self.settings.RemoteWake,
		Clock:        self.clock,
	})
	if err != nil {
		// the settings were checked with the client's (MailSettings.valid), and the Sidecar's peers and send are set
		return nil
	}
	self.pairedWake = wake
	return wake
}

// Ends the paired wake, at the client's Close.
func (self *MailClient) closePairedMailWake() {
	wake := func() *MailRemoteWake {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		wake, _ := self.pairedWake.(*MailRemoteWake)
		self.pairedWake = nil
		return wake
	}()
	wake.Close()
}
