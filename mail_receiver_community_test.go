//go:build !sidecar_http && !js && !ios_extension

// STORAGE-814 T58's one receiver on Community (§15.4, D-MAIL-17, D-MAIL-18; owner decision 816's answer 23; FS-137's
// one-receiver case) on MAIL-M7-13's receiver world, its devices sharing one listeners list as sockets would list
// them: a device refuses to listen while another of the network is listed, and lists only once it holds the store
// holding the mail repos; two that registered at once leave the lower sidecar_id; a newcomer withdraws before a
// serving receiver whatever its id; a serving receiver never yields and alarms at its hourly re-list; a withdrawal
// holds across a restart; on MAIL-M7-17's client world, Enable makes no mail repos in a store that holds none while
// mail is enabled elsewhere, and only the person's choice does, once the old receiver is gone; a same-network deposit
// the write queue keeps answers queued, waiting for the holder; a receiver's deposit never queues and never answers
// 250 for one that did; and a reader alarms on internet mail another than its store's holder received.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A listeners list the test's devices share: each registration as sockets lists it, its serving as its receiver sets
// it, gone at its close. A lister's first answers may be scripted, as when two devices both read no listener.
type mailCommunityTestList struct {
	stateLock  sync.Mutex
	entries    []*SocketListenerInfo
	scripted   map[Id][]*SocketListeners
	incomplete bool
	// raised at each change of entries
	changes *MonitorValue[int]
}

func newMailCommunityTestList() *mailCommunityTestList {
	return &mailCommunityTestList{scripted: map[Id][]*SocketListeners{}, changes: NewMonitorValue(0)}
}

// The list as lister reads it: its scripted answers first, then the live list.
func (self *mailCommunityTestList) listFor(lister Id) func(ctx context.Context, address string) (*SocketListeners, error) {
	return func(ctx context.Context, address string) (*SocketListeners, error) {
		if address != "smtp/25/mx" {
			return nil, errors.New("a list of another name")
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if scripted := self.scripted[lister]; 0 < len(scripted) {
			self.scripted[lister] = scripted[1:]
			return scripted[0], nil
		}
		listeners := []*SocketListenerInfo{}
		for _, entry := range self.entries {
			copied := *entry
			listeners = append(listeners, &copied)
		}
		return &SocketListeners{Listeners: listeners, Complete: !self.incomplete}, nil
	}
}

// lister's next answer reads no listener.
func (self *mailCommunityTestList) scriptEmpty(lister Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.scripted[lister] = append(self.scripted[lister], &SocketListeners{Listeners: []*SocketListenerInfo{}, Complete: true})
}

func (self *mailCommunityTestList) setIncomplete(incomplete bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.incomplete = incomplete
}

func (self *mailCommunityTestList) change(update func()) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		update()
	}()
	self.changes.Update(func(count int) int { return count + 1 })
}

func (self *mailCommunityTestList) add(sidecarId Id, serving bool) {
	self.change(func() {
		self.entries = append(self.entries, &SocketListenerInfo{SidecarId: sidecarId, ListenId: NewId(), Protocol: "smtp-starttls", Serving: serving})
	})
}

func (self *mailCommunityTestList) setServing(sidecarId Id, serving bool) {
	self.change(func() {
		for _, entry := range self.entries {
			if entry.SidecarId == sidecarId {
				entry.Serving = serving
			}
		}
	})
}

func (self *mailCommunityTestList) remove(sidecarId Id) {
	self.change(func() {
		self.entries = slices.DeleteFunc(self.entries, func(entry *SocketListenerInfo) bool { return entry.SidecarId == sidecarId })
	})
}

// Whether sidecarId is listed, and whether it serves.
func (self *mailCommunityTestList) listed(sidecarId Id) (bool, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range self.entries {
		if entry.SidecarId == sidecarId {
			return true, entry.Serving
		}
	}
	return false, false
}

// Blocks until sidecarId's listing reads listed.
func (self *mailCommunityTestList) awaitListed(sidecarId Id, listed bool) {
	for {
		_, notify := self.changes.Get()
		if now, _ := self.listed(sidecarId); now == listed {
			return
		}
		<-notify
	}
}

// Until sidecarId is listed as serving. Its listener serves a moment before the list has it.
func (self *mailCommunityTestList) awaitServing(sidecarId Id) {
	for {
		_, notify := self.changes.Get()
		if listed, serving := self.listed(sidecarId); listed && serving {
			return
		}
		<-notify
	}
}

// A registration on the shared list: the world's listener, listed while open.
type mailCommunityTestListener struct {
	*mailReceiverTestListener
	list      *mailCommunityTestList
	sidecarId Id
}

func (self *mailCommunityTestListener) SetServing(serving bool) {
	self.mailReceiverTestListener.SetServing(serving)
	self.list.setServing(self.sidecarId, serving)
}

func (self *mailCommunityTestListener) Close() error {
	self.list.remove(self.sidecarId)
	return self.mailReceiverTestListener.Close()
}

// One device of the network: the receiver world with Community's rule over the shared list, holding an island whose
// store holds the mail repos unless the test says otherwise.
type mailCommunityTestDevice struct {
	world     *mailReceiverTestWorld
	sidecarId Id
	list      *mailCommunityTestList

	stateLock sync.Mutex
	storage   *SidecarStorageState
	store     *MailCommunityStore
	alarmed   []Id
	alarms    *MonitorValue[int]
}

// A sidecar_id whose first byte is first, which §15.4's order compares bytewise.
func testMailCommunityId(first byte) Id {
	var id Id
	for i := range id {
		id[i] = 0x11
	}
	id[0] = first
	return id
}

func newMailCommunityTestDevice(t *testing.T, list *mailCommunityTestList, sidecarId Id, store *testMemoryStore, key string) *mailCommunityTestDevice {
	t.Helper()
	world := newMailReceiverTestWorld(t, store)
	holderId := sidecarId
	device := &mailCommunityTestDevice{
		world:     world,
		sidecarId: sidecarId,
		list:      list,
		storage:   &SidecarStorageState{Mode: string(StorageModeIsland), Holder: "this", HolderId: &holderId, HolderThis: true},
		store:     &MailCommunityStore{HoldsMail: true, Key: key},
		alarms:    NewMonitorValue(0),
	}
	world.newReceiver(func(args *MailReceiverArgs) {
		listen := args.Listen
		args.Listen = func(ctx context.Context, address string, settings *SocketListenSettings) (MailReceiverListener, error) {
			if _, err := listen(ctx, address, settings); err != nil {
				return nil, err
			}
			list.add(sidecarId, false)
			return &mailCommunityTestListener{mailReceiverTestListener: world.listener, list: list, sidecarId: sidecarId}, nil
		}
		args.Community = &MailReceiverCommunity{
			SidecarId:     sidecarId,
			ListListeners: list.listFor(sidecarId),
			Holder: func() *SidecarStorageState {
				device.stateLock.Lock()
				defer device.stateLock.Unlock()
				return device.storage.clone()
			},
			Store: func(ctx context.Context) (*MailCommunityStore, error) {
				device.stateLock.Lock()
				defer device.stateLock.Unlock()
				store := *device.store
				return &store, nil
			},
			Alarm: func(reason SidecarMailReceiverAlarm, other Id) {
				if reason != SidecarMailReceiverAlarmListed {
					t.Errorf("an alarm %s", reason)
				}
				func() {
					device.stateLock.Lock()
					defer device.stateLock.Unlock()
					device.alarmed = append(device.alarmed, other)
				}()
				device.alarms.Update(func(count int) int { return count + 1 })
			},
		}
	})
	return device
}

func (self *mailCommunityTestDevice) setStorage(update func(storage *SidecarStorageState, store *MailCommunityStore)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	update(self.storage, self.store)
}

// Blocks until the receiver's Problem holds part.
func (self *mailCommunityTestDevice) awaitProblem(t *testing.T, part string) {
	t.Helper()
	for {
		_, notify := self.world.clock.waitCount.Get()
		if strings.Contains(self.world.receiver.Status().Problem, part) {
			return
		}
		<-notify
	}
}

// The receiver's Community record as its store keeps it.
func testMailCommunityRecord(t *testing.T, store *testMemoryStore) *mailReceiverCommunityFile {
	t.Helper()
	reader, err := store.Open(mailReceiverCommunityFileName)
	if err != nil {
		t.Fatalf("no Community record: %v", err)
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	record := &mailReceiverCommunityFile{}
	if err := json.Unmarshal(data, record); err != nil {
		t.Fatal(err)
	}
	return record
}

// E turns mail on while D listens on smtp/25/mx: E's list finds D and E never registers, its status saying why, and
// it lists again hourly rather than at every retry; once D is gone E listens.
func TestMailReceiverCommunityRefusesWhileAnotherIsListed(t *testing.T) {
	list := newMailCommunityTestList()
	d := testMailCommunityId(0x10)
	list.add(d, true)
	e := newMailCommunityTestDevice(t, list, testMailCommunityId(0x20), nil, "genesis:ee")
	start := e.world.clock.Now()
	if err := e.world.start(); !errors.Is(err, ErrMailReceiverCommunity) {
		t.Fatalf("the start: %v", err)
	}
	if calls := e.world.listenCalls.Value(); calls != 0 {
		t.Fatalf("%d listens while another device is listed", calls)
	}
	if problem := e.world.receiver.Status().Problem; !strings.Contains(problem, "another device of the network listens") {
		t.Fatalf("the problem %q", problem)
	}
	e.world.clock.awaitWaitAt(start.Add(DefaultMailCommunitySettings().RelistInterval))
	list.remove(d)
	e.world.clock.Advance(DefaultMailCommunitySettings().RelistInterval)
	list.awaitListed(e.sidecarId, true)
}

// The rule asks no listen of a device that does not hold its store, nor of one whose store holds no mail repos, nor
// on a list that did not read whole; on Pro and Team, hosted, it holds nobody back.
func TestMailReceiverCommunityAdmitsOnlyTheHolderOfTheMailRepos(t *testing.T) {
	list := newMailCommunityTestList()
	device := newMailCommunityTestDevice(t, list, testMailCommunityId(0x20), nil, "genesis:aa")
	device.setStorage(func(storage *SidecarStorageState, store *MailCommunityStore) { storage.HolderThis = false })
	if err := device.world.start(); !errors.Is(err, ErrMailReceiverCommunity) {
		t.Fatalf("a device that does not hold its store: %v", err)
	}
	device.awaitProblem(t, "does not hold the network's store")
	retry := DefaultMailReceiverSettings().ListenRetryInterval
	// the next listen, once the loop waits for it
	next := func() {
		t.Helper()
		device.world.clock.awaitWaitAt(device.world.clock.Now().Add(retry))
		device.world.clock.Advance(retry)
	}
	step := func(part string) {
		t.Helper()
		next()
		device.awaitProblem(t, part)
	}
	device.setStorage(func(storage *SidecarStorageState, store *MailCommunityStore) {
		storage.HolderThis = true
		store.HoldsMail = false
	})
	step("holds no mail repos")
	device.setStorage(func(storage *SidecarStorageState, store *MailCommunityStore) { store.HoldsMail = true })
	list.setIncomplete(true)
	step("could not be read")
	if calls := device.world.listenCalls.Value(); calls != 0 {
		t.Fatalf("%d listens while the rule refused", calls)
	}
	list.setIncomplete(false)
	next()
	list.awaitListed(device.sidecarId, true)

	hosted := newMailCommunityTestDevice(t, list, testMailCommunityId(0x30), nil, "genesis:bb")
	hosted.setStorage(func(storage *SidecarStorageState, store *MailCommunityStore) {
		*storage = SidecarStorageState{Mode: string(StorageModeHosted)}
		store.HoldsMail = false
	})
	if err := hosted.world.start(); err != nil {
		t.Fatalf("a hosted network's receiver: %v", err)
	}
	list.awaitListed(hosted.sidecarId, true)
}

// Two devices that both read no listener register at once: each lists again once registered, and the higher
// sidecar_id withdraws, keeping its withdrawal, while the lower serves once its key is live.
func TestMailReceiverCommunityHigherIdWithdraws(t *testing.T) {
	list := newMailCommunityTestList()
	a := newMailCommunityTestDevice(t, list, testMailCommunityId(0x10), nil, "genesis:aa")
	b := newMailCommunityTestDevice(t, list, testMailCommunityId(0x20), nil, "genesis:bb")
	list.scriptEmpty(a.sidecarId)
	list.scriptEmpty(b.sidecarId)
	start := a.world.clock.Now()
	if err := a.world.start(); err != nil {
		t.Fatal(err)
	}
	list.awaitListed(a.sidecarId, true)
	if err := b.world.start(); err != nil {
		t.Fatal(err)
	}
	if calls := b.world.listenCalls.Value(); calls != 1 {
		t.Fatalf("b registered %d times", calls)
	}
	list.awaitListed(b.sidecarId, false)
	if record := testMailCommunityRecord(t, b.world.store); !slices.Equal(record.Withdrawn, []string{"genesis:bb"}) {
		t.Fatalf("b's record %+v", record)
	}
	if serving := b.world.listener.serving.Value(); serving {
		t.Fatal("the withdrawn device served")
	}
	a.world.clock.awaitWaitAt(start.Add(600 * time.Second))
	a.world.clock.Advance(600 * time.Second)
	list.awaitServing(a.sidecarId)
}

// A newcomer that read no listener but finds a serving receiver once registered withdraws before its own key goes
// live, though its sidecar_id is the lower.
func TestMailReceiverCommunityNewcomerWithdrawsForAServer(t *testing.T) {
	list := newMailCommunityTestList()
	server := testMailCommunityId(0x30)
	list.add(server, true)
	newcomer := newMailCommunityTestDevice(t, list, testMailCommunityId(0x10), nil, "genesis:nn")
	list.scriptEmpty(newcomer.sidecarId)
	if err := newcomer.world.start(); err != nil {
		t.Fatal(err)
	}
	list.awaitListed(newcomer.sidecarId, false)
	if record := testMailCommunityRecord(t, newcomer.world.store); !slices.Equal(record.Withdrawn, []string{"genesis:nn"}) {
		t.Fatalf("the newcomer's record %+v", record)
	}
	if serving := newcomer.world.listener.serving.Value(); serving {
		t.Fatal("the newcomer served")
	}
	if listed, serving := list.listed(server); !listed || !serving {
		t.Fatal("the serving receiver lost its listing")
	}
}

// A serving receiver never yields: a modified client with a lower sidecar_id that registers after it and serves takes
// nothing from it, and at its hourly re-list it raises mail_receiver_alarm{listed} naming that client.
func TestMailReceiverCommunityServingNeverYieldsAndAlarms(t *testing.T) {
	list := newMailCommunityTestList()
	receiver := newMailCommunityTestDevice(t, list, testMailCommunityId(0x20), nil, "genesis:rr")
	receiver.world.startServing()
	rogue := testMailCommunityId(0x05)
	list.add(rogue, true)
	settings := DefaultMailCommunitySettings()
	// the settle loop may still be on its way to its next wait, which it would then set from after the move
	receiver.world.clock.awaitWaitOf("runCommunity")
	receiver.world.clock.Advance(settings.RelistInterval + settings.SettleInterval)
	for {
		count, notify := receiver.alarms.Get()
		if 0 < count {
			break
		}
		<-notify
	}
	receiver.stateLock.Lock()
	alarmed := slices.Clone(receiver.alarmed)
	receiver.stateLock.Unlock()
	if !slices.Contains(alarmed, rogue) || slices.Contains(alarmed, receiver.sidecarId) {
		t.Fatalf("alarmed %v", alarmed)
	}
	if listed, serving := list.listed(receiver.sidecarId); !listed || !serving || !receiver.world.receiver.Status().Serving {
		t.Fatalf("the serving receiver yielded: listed %v, serving %v", listed, serving)
	}
}

// A withdrawal is kept: the device restarted over the same store lists nothing and never registers from that store
// again, while a store of another key, as a network store's designation brings, is not held back.
func TestMailReceiverCommunityWithdrawalPersists(t *testing.T) {
	list := newMailCommunityTestList()
	server := testMailCommunityId(0x01)
	list.add(server, true)
	store := newTestMemoryStore()
	first := newMailCommunityTestDevice(t, list, testMailCommunityId(0x20), store, "genesis:ww")
	list.scriptEmpty(first.sidecarId)
	if err := first.world.start(); err != nil {
		t.Fatal(err)
	}
	list.awaitListed(first.sidecarId, false)
	first.world.cancel()
	<-first.world.receiver.done

	list.remove(server)
	restarted := newMailCommunityTestDevice(t, list, first.sidecarId, store, "genesis:ww")
	if err := restarted.world.start(); !errors.Is(err, ErrMailReceiverCommunity) {
		t.Fatalf("the restart: %v", err)
	}
	if problem := restarted.world.receiver.Status().Problem; !strings.Contains(problem, "withdrew") {
		t.Fatalf("the problem %q", problem)
	}
	if calls := restarted.world.listenCalls.Value(); calls != 0 {
		t.Fatalf("%d listens after the withdrawal", calls)
	}
	restarted.setStorage(func(storage *SidecarStorageState, store *MailCommunityStore) { store.Key = "genesis:ns" })
	retry := DefaultMailReceiverSettings().ListenRetryInterval
	restarted.world.clock.awaitWaitAt(restarted.world.clock.Now().Add(retry))
	restarted.world.clock.Advance(retry)
	list.awaitListed(restarted.sidecarId, true)
}

// On Community, Enable makes no mail repos in a store that holds none while GET /mail/status reads mail enabled: the
// mailbox is on the receiver's island. ChooseReceiverHere is refused but as the person's confirmed act, and while the
// list shows another device on smtp/25/mx; once that receiver is gone it makes them here.
func TestMailEnableCommunityCreatesNothingElsewhere(t *testing.T) {
	world := newMailClientTestWorld(t)
	ctx := context.Background()
	world.api.status = &MailNetworkStatus{Enabled: true}
	holderId := world.device
	world.client.stateLock.Lock()
	world.client.storageStateOverride = func() *SidecarStorageState {
		return &SidecarStorageState{Mode: string(StorageModeIsland), Holder: "this", HolderId: &holderId, HolderThis: true}
	}
	world.client.stateLock.Unlock()
	list := newMailCommunityTestList()
	world.client.communityParts().list = list.listFor(world.device)
	configStands := func() bool {
		repos, _, err := world.client.mailRepos()
		if err != nil {
			t.Fatal(err)
		}
		_, ok := repos.MailConfigRepo()
		return ok
	}

	if _, err := world.client.Enable(ctx); !errors.Is(err, ErrMailOnReceiver) {
		t.Fatalf("Enable while mail is on elsewhere: %v", err)
	}
	if _, err := world.client.ChooseReceiverHere(ctx, SidecarActMcp); !errors.Is(err, ErrMailReceiverChoice) {
		t.Fatalf("an MCP tool's choice: %v", err)
	}
	other := testMailCommunityId(0x10)
	list.add(other, true)
	if _, err := world.client.ChooseReceiverHere(ctx, SidecarActConfirmed); !errors.Is(err, ErrMailReceiverChoice) {
		t.Fatalf("a choice while another receives: %v", err)
	}
	list.remove(other)
	list.setIncomplete(true)
	if _, err := world.client.ChooseReceiverHere(ctx, SidecarActConfirmed); !errors.Is(err, ErrMailReceiverChoice) {
		t.Fatalf("a choice on a list that did not read: %v", err)
	}
	if configStands() || world.api.enableCount != 0 {
		t.Fatal("a mail repo was made in a store that holds none while mail is on elsewhere")
	}
	list.setIncomplete(false)
	if _, err := world.client.ChooseReceiverHere(ctx, SidecarActConfirmed); err != nil {
		t.Fatalf("the person's choice: %v", err)
	}
	if !configStands() || world.api.enableCount != 1 {
		t.Fatal("the person's choice made no mail repos here")
	}
}

// A same-network deposit whose holder is away: the write queue keeps it, and the recipient's outcome reads queued,
// waiting for the holder by name, the sent copy kept, rather than delivered or failed (D-MAIL-18).
func TestMailSameNetworkDepositWaitsForTheHolder(t *testing.T) {
	world, parts, mailboxId := newMailSendTestWorld(t)
	holderId := testMailCommunityId(0x40)
	world.client.stateLock.Lock()
	world.client.storageStateOverride = func() *SidecarStorageState {
		return &SidecarStorageState{Mode: string(StorageModeIsland), Holder: "Laptop", HolderId: &holderId}
	}
	world.client.partsOverride = &mailCommunityTestSendParts{mailSendTestParts: parts, queued: mailboxId}
	world.client.stateLock.Unlock()
	result, err := world.client.Send(context.Background(), &MailSendArgs{
		From: testMailSendFrom, To: []string{testMailIngestRecipient}, Subject: "Later", Text: "When you are back.",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendQueued || result.Recipients[0].WaitingFor != "Laptop" || !result.SentCopy {
		t.Fatalf("the result %+v, sent copy %v", result.Recipients[0], result.SentCopy)
	}
	if len(result.Delivered()) != 0 {
		t.Fatal("a queued deposit read as delivered")
	}
}

// The send world's parts with one repo whose deposit the write queue keeps.
type mailCommunityTestSendParts struct {
	*mailSendTestParts
	queued Id
}

func (self *mailCommunityTestSendParts) depositRepo(repoId Id) mailSendDepositRepo {
	if repoId == self.queued {
		return &mailCommunityTestQueuedRepo{}
	}
	return self.mailSendTestParts.depositRepo(repoId)
}

// A repo whose deposits the write queue keeps while the holder is away.
type mailCommunityTestQueuedRepo struct{}

func (self *mailCommunityTestQueuedRepo) Deposit(ctx context.Context, args *EvsDepositArgs) (*EvsDepositResult, error) {
	if _, err := io.Copy(io.Discard, args.Body); err != nil {
		return nil, err
	}
	return &EvsDepositResult{Queued: &EvsQueued{QueueId: NewId(), Count: 1}}, nil
}

// A receiver's deposit asks RequireHolder, so it never queues; a result that came back queued all the same fails the
// message, never a 250; and a refusal for the repo's move tells the receiver (D-MAIL-18).
func TestMailReceiverDepositRequiresTheHolder(t *testing.T) {
	repo := &mailCommunityTestDepositRepo{}
	moved := []Id{}
	depositor := newMailDepositor(func(repoId Id) mailDepositRepo { return repo }, &MailDepositorArgs{
		ReceiverSidecarId: testMailSessionReceiverId,
		Moved:             func(repoId Id, err error) { moved = append(moved, repoId) },
	})
	target := NewId()
	input := func() *MailDepositInput {
		return &MailDepositInput{
			Spool:   newMailDepositTestSpool(t, testMailSessionMessage("held")),
			Targets: []*MailDepositTarget{{RepoId: target, Recipients: []string{testMailSessionAlice}}},
		}
	}
	if err := depositor.Deposit(context.Background(), input()); err != nil {
		t.Fatal(err)
	}
	if !repo.requiredHolder {
		t.Fatal("the receiver's deposit did not ask RequireHolder")
	}
	repo.queued = true
	if err := depositor.Deposit(context.Background(), input()); !errors.Is(err, ErrMailDepositFailed) || !errors.Is(err, ErrEvsNotHolder) {
		t.Fatalf("a queued result answered %v", err)
	}
	repo.queued = false
	repo.err = &EvsError{Status: 409, Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING}
	if err := depositor.Deposit(context.Background(), input()); !errors.Is(err, ErrMailDepositFailed) {
		t.Fatalf("a refusal for the move answered %v", err)
	}
	if !slices.Equal(moved, []Id{target}) {
		t.Fatalf("the move told %v", moved)
	}
}

// A repo that records whether a deposit asked RequireHolder, and answers queued or an error where the test says.
type mailCommunityTestDepositRepo struct {
	requiredHolder bool
	queued         bool
	err            error
}

func (self *mailCommunityTestDepositRepo) Deposit(ctx context.Context, args *EvsDepositArgs) (*EvsDepositResult, error) {
	if _, err := io.Copy(io.Discard, args.Body); err != nil {
		return nil, err
	}
	self.requiredHolder = args.RequireHolder
	if self.err != nil {
		return nil, self.err
	}
	if self.queued {
		return &EvsDepositResult{Queued: &EvsQueued{QueueId: NewId(), Count: 1}}, nil
	}
	return &EvsDepositResult{EntryId: NewEvsRandomToken(), Version: 1}, nil
}

// A reader on Community alarms on internet mail a sidecar other than its store's holder received, and lists
// smtp/25/mx as mail arrives, at most once a RelistInterval, alarming on each device while more than one is listed.
func TestMailReaderCommunityAlarmsOnAnotherReceiver(t *testing.T) {
	world := newMailClientTestWorld(t)
	holderId := testMailCommunityId(0x10)
	other := testMailCommunityId(0x20)
	events := []SidecarEvent{}
	world.client.stateLock.Lock()
	world.client.storageStateOverride = func() *SidecarStorageState {
		return &SidecarStorageState{Mode: string(StorageModeIsland), Holder: "Laptop", HolderId: &holderId}
	}
	world.client.binding.Event = func(event SidecarEvent) { events = append(events, event) }
	world.client.stateLock.Unlock()
	list := newMailCommunityTestList()
	list.add(holderId, true)
	list.add(other, false)
	world.client.communityParts().list = list.listFor(world.device)
	binding, _, err := world.client.bound()
	if err != nil {
		t.Fatal(err)
	}
	repoId := NewId()
	world.client.judgeReceiver(binding, &MailMessage{ReceiverDeposit: true, DepositorId: other, RepoId: repoId})
	world.client.judgeReceiver(binding, &MailMessage{ReceiverDeposit: true, DepositorId: holderId, RepoId: repoId})
	kinds := []string{}
	for _, event := range events {
		kinds = append(kinds, string(event.MailReceiverAlarm)+" "+event.SidecarId.String())
	}
	want := []string{
		string(SidecarMailReceiverAlarmNotHolder) + " " + other.String(),
		string(SidecarMailReceiverAlarmListed) + " " + holderId.String(),
		string(SidecarMailReceiverAlarmListed) + " " + other.String(),
	}
	if !slices.Equal(kinds, want) {
		t.Fatalf("alarms %v, wanted %v", kinds, want)
	}
	if events[1].RepoId != nil {
		t.Fatal("a listed alarm named a repo")
	}
}
