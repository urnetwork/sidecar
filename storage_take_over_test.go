//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A full copy takes the lost holder's place (storage_take_over.go): only by an Owner's yes to what the copy holds, with all of the
// log that either device read, and to the same end wherever it is cut off.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network whose storage was at the world's holder, and a device of its Owner's that keeps a full copy of it. The copy ends
// at copiedThrough, and the device itself read the log through readThrough.
type storageTakeTestCopy struct {
	t             *testing.T
	world         *storageJoinTestWorld
	keeper        testConfigDevice
	device        *storageJoinTestDevice
	copiedThrough uint64
	readThrough   uint64
	answer        *storageCopyAnswer
}

func newStorageTakeTestCopy(t *testing.T, readsPastCopy bool) *storageTakeTestCopy {
	t.Helper()
	return newStorageTakeTestCopyAt(t, readsPastCopy, bridge.MemberRole_MEMBER_ROLE_OWNER)
}

// The same on a device whose person has role by now.
func newStorageTakeTestCopyAt(t *testing.T, readsPastCopy bool, role bridge.MemberRole) *storageTakeTestCopy {
	t.Helper()
	world := newStorageJoinTestWorld(t)
	log := world.net
	memberId := log.ownerMemberId
	if role != bridge.MemberRole_MEMBER_ROLE_OWNER {
		memberId = testConfigId("a person who keeps a copy")
		log.admitMember(log.owner, memberId, role)
	}
	keeper := log.device("keeper of a copy", memberId)
	log.admitDevice(log.owner, keeper, 0)
	copiedThrough := uint64(len(log.entries))
	if readsPastCopy {
		log.admitDevice(log.owner, log.device("a device after the copy", log.ownerMemberId), 0)
	}
	world.store.publish(log)
	return newStorageTakeTestCopyOf(t, world, keeper, copiedThrough)
}

// Two devices of the Owner's, each with a copy of the same storage, that reach each other.
func newStorageTakeTestCopies(t *testing.T) []*storageTakeTestCopy {
	t.Helper()
	world := newStorageJoinTestWorld(t)
	log := world.net
	keepers := []testConfigDevice{log.device("keeper of a copy", log.ownerMemberId), log.device("keeper of another copy", log.ownerMemberId)}
	for _, keeper := range keepers {
		log.admitDevice(log.owner, keeper, 0)
	}
	world.store.publish(log)
	takes := []*storageTakeTestCopy{}
	for _, keeper := range keepers {
		take := newStorageTakeTestCopyOf(t, world, keeper, uint64(len(log.entries)))
		take.designate(keepers[0].sidecarId, keepers[1].sidecarId)
		takes = append(takes, take)
	}
	for i, take := range takes {
		take.reaches(takes[1-i])
	}
	return takes
}

// What this copy's device asks is answered by other's, the only one that it reaches.
func (self *storageTakeTestCopy) reaches(other *storageTakeTestCopy) {
	self.device.sidecar.storageCopies().ask = func(ctx context.Context, sidecarId Id, ask *storageCopyAsk) (*storageCopyAnswer, error) {
		if sidecarId != other.keeper.sidecarId {
			return nil, errors.New("away")
		}
		return other.device.sidecar.answerStorageCopy(ctx, self.keeper.sidecarId, ask)
	}
}

// A device whose log reads as far as the world's does now, and its copy, which ends at copiedThrough.
func newStorageTakeTestCopyOf(t *testing.T, world *storageJoinTestWorld, keeper testConfigDevice, copiedThrough uint64) *storageTakeTestCopy {
	t.Helper()
	log := world.net
	take := &storageTakeTestCopy{t: t, world: world, keeper: keeper, copiedThrough: copiedThrough, readThrough: uint64(len(log.entries))}
	take.device = newStorageJoinTestDevice(t, log.networkId, take.keeper)
	// what the net signs is of its own time
	take.device.sidecar.clock = &storageTakeTestClock{ahead: time.UnixMilli(log.timeMs).Add(time.Minute).Sub(time.Now())}
	take.device.ownIsland(log)
	take.device.holders.serve(world.holder.sidecarId, world.store)
	take.device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(log)))
	if status := take.device.pass(); status.Joined == nil || status.Joined.HolderId != world.holder.sidecarId {
		t.Fatalf("the copy's device does not use the network's storage: %+v", status)
	}
	// the clients of the storage that it joined follow its log, as the ones before did
	take.device.ownIsland(log)
	sidecar := take.device.sidecar
	// what comes into the network's log later is not read here, unlike in the net's own log, which goes on
	sidecar.ConfigFollower().Client().configLog.Store(take.read())
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{newTestStorageComponent(t, sidecar, false)}}

	directory := sha256.Sum256([]byte("the copy's directory"))
	own := &storageCopyOwn{Directory: directory[:], GenesisSha256: storageJoinTestGenesis(log), BegunMs: 1}
	if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error { record.Own = own; return nil }); err != nil {
		t.Fatal(err)
	}
	copies := sidecar.storageCopies()
	copies.settings.Copy.FreeMinByteCount = 0
	copied, err := sidecar.openOwnStorageCopy(t.Context(), own)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := copied.pass(t.Context(), take.source(), storageCopyTestStands, nil); err != nil {
		t.Fatal(err)
	}
	if take.answer, err = sidecar.readOwnStorageCopy(t.Context(), copied); err != nil {
		t.Fatal(err)
	}
	if err := copied.Close(); err != nil {
		t.Fatal(err)
	}
	copies.setOwn(take.answer)
	take.designate(take.keeper.sidecarId)
	take.holderIsSilent(copies.settings.SilentTime)
	return take
}

// The clock of a device in a network whose time is not the test's.
type storageTakeTestClock struct {
	RealClock
	ahead time.Duration
}

func (self *storageTakeTestClock) Now() time.Time { return self.RealClock.Now().Add(self.ahead) }

// The network's log as this copy's device read it.
func (self *storageTakeTestCopy) read() *ConfigLog {
	self.t.Helper()
	net := self.world.net
	log, err := NewConfigLog(testConfigLogSettings(), net.signedGenesis)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, entry := range net.entries[:self.readThrough] {
		if _, err := log.Apply(entry, net.source); err != nil {
			self.t.Fatal(err)
		}
	}
	return log
}

// The holder's store as it was when it was copied: its log alone.
func (self *storageTakeTestCopy) source() *storageCopyTestSource {
	log := self.world.net
	contents := map[string]string{ConfigEntryKey(log.networkId, 0): string(log.signedGenesis)}
	for i, entry := range log.entries[:self.copiedThrough] {
		contents[ConfigEntryKey(log.networkId, uint64(i)+1)] = string(entry)
	}
	for digest, rows := range log.source.rows {
		contents[ConfigRowsKey(log.networkId, digest[:])] = string(rows)
	}
	source := newStorageCopyTestSource(contents)
	source.networkId, source.genesis, source.tip = log.networkId, storageJoinTestGenesis(log), log.statesAt[self.copiedThrough].Pin()
	return source
}

// The services of a designation are sealed under the config key, which this device's fixture has not: what they open to is said here.
func (self *storageTakeTestCopy) designate(sidecarIds ...Id) {
	self.t.Helper()
	// the first read of what is kept of copies forgets who is named
	self.record()
	state, err := self.device.sidecar.verifiedConfigState()
	if err != nil {
		self.t.Fatal(err)
	}
	copies, pin := self.device.sidecar.storageCopies(), state.Pin()
	copies.stateLock.Lock()
	defer copies.stateLock.Unlock()
	copies.designated, copies.designatedKnown, copies.designatedAt = sidecarIds, true, pin.GetVersion()
	copy(copies.designatedChain[:], pin.GetChain())
}

// Nothing listens at the holder, and it answered nothing for that long.
func (self *storageTakeTestCopy) holderIsSilent(silent time.Duration) {
	self.t.Helper()
	self.device.holders.switchOff(self.world.holder.sidecarId)
	remote := self.device.sidecar.storageRemoteInUse()
	if remote == nil {
		self.t.Fatal("no remote store is in use")
	}
	// an answer to what it was still asked would be its last word
	awaitTestState(self.t, "nothing more is asked of the holder", func() bool {
		remote.stateLock.Lock()
		defer remote.stateLock.Unlock()
		return !remote.report.reading
	})
	remote.stateLock.Lock()
	defer remote.stateLock.Unlock()
	remote.answered, remote.offlineSince = false, remote.clock.Now().Add(-silent)
}

// The Owner's signatures over the log as it ends now: the copy's device holds the network's storage, and the lost one does no more.
func (self *storageTakeTestCopy) statements(signer testConfigDevice) [][]byte {
	log := self.world.net
	return [][]byte{
		log.sign(signer, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(self.keeper)),
		log.sign(signer, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
			Header: log.header(), SidecarId: self.world.holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
		}),
	}
}

func (self *storageTakeTestCopy) ask() *storageTakeAsk {
	return &storageTakeAsk{
		TakeOverId: NewId(), HolderId: self.world.holder.sidecarId, GenesisSha256: storageJoinTestGenesis(self.world.net),
		ContentSha256: bytes.Clone(self.answer.ContentSha256), Statements: self.statements(self.world.net.owner), HolderEnded: true,
	}
}

func (self *storageTakeTestCopy) record() *storageCopiesRecord {
	self.t.Helper()
	record, err := self.device.sidecar.storageCopiesRecord()
	if err != nil {
		self.t.Fatal(err)
	}
	return record
}

// The log that the copy's directory holds now.
func (self *storageTakeTestCopy) log() *ConfigState {
	self.t.Helper()
	copied, err := self.device.sidecar.openOwnStorageCopy(self.t.Context(), &storageCopyOwn{Directory: self.record().Take.Directory})
	if err != nil {
		self.t.Fatal(err)
	}
	defer copied.Close()
	cluster, err := copied.backend.BlobStore().FirstCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	settings := DefaultConfigSequencerSettings()
	settings.Control = copied.backend
	state, err := NewConfigSequencer(cluster, settings, nil).State(self.t.Context(), self.world.net.networkId)
	if err != nil {
		self.t.Fatal(err)
	}
	return state
}

// The copy's device believes nothing of a yes: who asks, that the holder is lost, and which copy it is about are its own to know.
func TestACopyTakesOverOnlyByAnOwnersYesToWhatItHolds(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar, log := take.device.sidecar, take.world.net
	asker := log.owner.sidecarId
	refused := func(what string, askerId Id, ask *storageTakeAsk, want error) {
		t.Helper()
		if err := sidecar.takeStorageOver(t.Context(), askerId, ask); !errors.Is(err, want) || want == nil && err != nil {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
		if take.record().Take != nil {
			t.Fatalf("%s: the copy is taking over", what)
		}
	}
	changed := func(change func(ask *storageTakeAsk)) *storageTakeAsk {
		ask := take.ask()
		change(ask)
		return ask
	}
	other := sha256.Sum256([]byte("another"))
	refused("a device of nobody's", NewId(), take.ask(), errStorageCopiesOwner)
	refused("another log", asker, changed(func(ask *storageTakeAsk) { ask.GenesisSha256 = other[:] }), errStorageTakeChanged)
	refused("another holder", asker, changed(func(ask *storageTakeAsk) { ask.HolderId = NewId() }), errStorageTakeChanged)
	refused("another copy than was shown", asker, changed(func(ask *storageTakeAsk) { ask.ContentSha256 = other[:] }), errStorageTakeChanged)
	refused("signatures of another device's", asker, changed(func(ask *storageTakeAsk) { ask.Statements = take.statements(take.keeper) }), errStorageTakeUnsigned)
	refused("a signature of another kind", asker, changed(func(ask *storageTakeAsk) {
		ask.Statements = append(ask.Statements, log.sign(log.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Subject: asker.Bytes()}))
	}), errStorageTakeUnsigned)
	refused("no signature", asker, changed(func(ask *storageTakeAsk) { ask.Statements = nil }), ErrStorageChoice)
	// while the holder is signed in the copy's device only says whether it could
	signedIn := func(ask *storageTakeAsk) { ask.HolderEnded = false }

	take.designate()
	refused("a copy that nobody named", asker, take.ask(), errStorageCopyNone)
	take.designate(take.keeper.sidecarId)
	take.holderIsSilent(sidecar.storageCopies().settings.SilentTime)
	take.device.holders.serve(take.world.holder.sidecarId, take.world.store)
	refused("a holder that is back", asker, changed(signedIn), errStorageHolderStands)
	take.holderIsSilent(sidecar.storageCopies().settings.SilentTime)
	take.device.holders.serve(take.world.holder.sidecarId, take.world.store)
	refused("a holder that answers though its sign-in ended", asker, take.ask(), errStorageHolderEnds)
	take.holderIsSilent(sidecar.storageCopies().settings.SilentTime)
	refused("a copy that could", asker, changed(signedIn), nil)

	ask := take.ask()
	for range 2 {
		// the same yes once more is the same taking over
		if err := sidecar.takeStorageOver(t.Context(), asker, ask); err != nil {
			t.Fatal(err)
		}
		if kept := take.record().Take; kept == nil || kept.Stage != storageTakeAsked || kept.Ask.TakeOverId != ask.TakeOverId || kept.AskerId != asker {
			t.Fatalf("the yes was not kept: %+v", kept)
		}
	}
	if err := sidecar.takeStorageOver(t.Context(), asker, take.ask()); !errors.Is(err, errStorageTakeOverRuns) {
		t.Errorf("a second taking over beside the first: %v", err)
	}
	if err := sidecar.ActOnStorageCopies(t.Context(), &StorageCopiesAct{Act: StorageCopiesActRemove, SidecarId: &take.keeper.sidecarId}, SidecarActConfirmed, nil); err == nil {
		t.Error("a copy that takes the storage over was removed")
	}
}

// The copy's device gives the holder up by what it knows itself, and can have missed it for a shorter time than the person's device: it
// was off, or has asked the holder nothing since it went. It refuses then and says how long it still waits. It doesn't say that the holder
// answers, which nobody would take over from, and the first question is where its wait begins.
func TestACopyWhoseDeviceMissedTheHolderBrieflySaysHowLongItWaits(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar, log := take.device.sidecar, take.world.net
	settings, asker := sidecar.storageCopies().settings, log.owner.sidecarId
	yes := func() error {
		ask := take.ask()
		ask.HolderEnded = false
		return sidecar.takeStorageOver(t.Context(), asker, ask)
	}
	briefly := func(what string) {
		t.Helper()
		refusal := (*StorageRefusalError)(nil)
		if err := yes(); !errors.As(err, &refusal) || refusal.Code != StorageRefusalRefused ||
			!strings.Contains(refusal.Message, "doesn't answer, but the device with that copy hasn't missed it for long enough yet, so nothing changed: try again in ") {
			t.Errorf("%s: %v", what, err)
		}
		if take.record().Take != nil {
			t.Fatalf("%s: the copy is taking over", what)
		}
	}
	// the holder went, and this device has its last answer
	went := func() {
		take.holderIsSilent(settings.SilentTime)
		remote := sidecar.storageRemoteInUse()
		remote.stateLock.Lock()
		defer remote.stateLock.Unlock()
		remote.answered, remote.offlineSince = true, time.Time{}
	}
	went()
	briefly("a holder that answered the last time it was asked")
	if _, silentFor := sidecar.silentNetworkStore(); silentFor == nil {
		t.Error("the wait doesn't begin with the question")
	}
	take.holderIsSilent(settings.SilentTime / 2)
	briefly("a holder missed for half of the time")
	take.holderIsSilent(settings.SilentTime)
	if err := yes(); err != nil {
		t.Errorf("a holder missed for all of the time: %v", err)
	}
	// one that was removed from the network needs no wait
	went()
	log.revokeLost(log.owner, take.world.holder.sidecarId)
	if err := sidecar.checkStorageHolderLost(t.Context(), log.log.State(), take.world.holder.sidecarId, "this device"); err != nil {
		t.Errorf("a holder that was removed, and answered the last time it was asked: %v", err)
	}

	for left, words := range map[time.Duration]string{time.Second: "1 minute", time.Minute: "1 minute", time.Minute + time.Second: "2 minutes", 5 * time.Minute: "5 minutes"} {
		if message := storageHolderMissedBrieflyRefusal("this device", left).Message; !strings.HasSuffix(message, "but this device hasn't missed it for long enough yet, so nothing changed: try again in "+words) {
			t.Errorf("%s left: %q", left, message)
		}
	}
}

// The copy's log goes on with everything its device read, then names its device, and is the store this device opens. Each step runs
// again from the record after a kill, to the same end.
func TestACopyTakesTheLostDevicesPlaceAcrossKills(t *testing.T) {
	take := newStorageTakeTestCopy(t, true)
	sidecar, log := take.device.sidecar, take.world.net
	if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, take.ask()); err != nil {
		t.Fatal(err)
	}
	head := (*storageStatePin)(nil)
	for _, killed := range []bool{true, false} {
		if err := sidecar.extendStorageCopy(t.Context(), take.record().Take); err != nil {
			t.Fatalf("killed %t: %v", killed, err)
		}
		kept := take.record().Take
		if kept.Stage != storageTakeSwitch || kept.Head == nil || kept.Head.Version <= take.readThrough {
			t.Fatalf("the log did not take the signatures: %+v", kept)
		}
		if head != nil && (kept.Head.Version != head.Version || !bytes.Equal(kept.Head.Chain, head.Chain)) {
			t.Fatalf("a second run ends at %+v in place of %+v", kept.Head, head)
		}
		if head = kept.Head; killed {
			// the log had all of it, and the record nothing
			if err := sidecar.changeStorageTake(kept, func(record *storageCopiesRecord) { record.Take.Stage, record.Take.Head = storageTakeLog, nil }); err != nil {
				t.Fatal(err)
			}
		}
	}
	state := take.log()
	if indexer, named := state.StoreIndexer(); !named || indexer.SidecarId != take.keeper.sidecarId {
		t.Fatalf("the log names %+v", indexer)
	}
	if !state.OnChain(log.log.Pin()) || !equalConfigAdoptionPin(state.Pin(), head.pin()) {
		t.Fatal("what the device read after the copy is not in its log")
	}

	for _, killed := range []bool{true, false} {
		if err := sidecar.placeStorageCopy(t.Context(), take.record().Take); err != nil {
			t.Fatal(err)
		}
		record := take.record()
		if record.Own != nil || !record.Take.Placed {
			t.Fatalf("the copy is still one: %+v", record)
		}
		stored, err := sidecar.storageStateRecord()
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, own := range stored.StoresOwn {
			if bytes.Equal(own.Directory, record.Take.Directory) {
				count += 1
			}
		}
		if count != 1 || !bytes.Equal(stored.StoresOwn[0].Directory, record.Take.Directory) || !bytes.Equal(stored.StoresOwn[0].GenesisSha256, storageJoinTestGenesis(log)) {
			t.Fatalf("this device's stores: %+v", stored.StoresOwn)
		}
		if killed {
			if err := sidecar.changeStorageTake(record.Take, func(record *storageCopiesRecord) { record.Take.Placed = false }); err != nil {
				t.Fatal(err)
			}
		}
	}
	if state := take.log(); !equalConfigAdoptionPin(state.Pin(), head.pin()) {
		t.Fatal("placing the copy changed its log")
	}
}

// The device whose copy took over lists the network's storage in the pass after its change of stores, whose last wake is that its
// new clients stand: the other devices find it nowhere else, and go on asking the lost one until then.
func TestACopyThatTookOverIsListedAtOnce(t *testing.T) {
	world, signer := newStorageJoinTestWorld(t), newTestSocketSigner("listener")
	log := world.net
	keeper := testConfigDevice{sidecarId: signer.sidecarId, memberId: log.ownerMemberId, key: signer.privateKey}
	log.admitDevice(log.owner, keeper, 0)
	world.store.publish(log)
	take := newStorageTakeTestCopyOf(t, world, keeper, uint64(len(log.entries)))
	sidecar, socket := take.device.sidecar, newTestListenFixtureIn(t, log.networkId)
	component, join := sidecar.storageComponent(), sidecar.storageJoin()
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component, socket.component}}
	component.Opened(&SidecarStoreEnv{NetworkId: log.networkId})
	if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, take.ask()); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.extendStorageCopy(t.Context(), take.record().Take); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.placeStorageCopy(t.Context(), take.record().Take); err != nil {
		t.Fatal(err)
	}
	// the new clients start, and read the log for a while
	sidecar.ConfigFollower().args.PrepareStoreJoin = func() (func() error, error) {
		return func() error {
			take.device.installFollower(sidecar)
			return nil
		}, nil
	}
	// the join's loop: each wake is taken and has its pass, then the wait of the last
	passes := func() (wait time.Duration) {
		for {
			select {
			case <-join.wake:
				wait = sidecar.storageJoinPass(t.Context())
			default:
				return wait
			}
		}
	}
	join.signal(false)
	passes()
	service := component.Service()
	if service == nil || !sidecar.StorageJoinRebinding() || join.networkListener != nil {
		t.Fatalf("the change to the copy's store is not under way: the store %v, a listener %v", service, join.networkListener)
	}

	follower := sidecar.ConfigFollower()
	client := &ConfigClient{cancel: follower.cancel, position: NewMonitorValue(uint64(0)), settings: DefaultConfigClientSettings()}
	if err := service.ConfigSequencer().WithNetwork(t.Context(), log.networkId, func(log *ConfigLog) error {
		client.configLog.Store(log)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	gate := &storageAuthTestStates{}
	gate.install(t, client.State())
	source := AclContractStateSource(gate)
	service.states.source.Store(&source)
	follower.client, follower.storeSelection = client, sidecar.CurrentStore().selection
	sidecar.InstallAuthority(&storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: client.State()})
	follower.moveTo(SidecarConfigFollowerStanding, "")
	storageJoinFollowerStanding(sidecar)
	wait := passes()
	if sidecar.StorageJoinRebinding() || sidecar.storageTakenOver(take.record().Take) == nil {
		t.Fatal("the change to the copy's store did not end")
	}
	if join.networkListener == nil {
		t.Fatalf("the network's storage is here, no other device finds it (%q), and the next look is %s away", join.listenReason, wait)
	}
	page := testSocketAwait(t, socket.service.pages, "the network's storage at the copy's device")
	if len(page.Registrations) != 1 || page.Registrations[0].Name != SocketStoreName || page.Registrations[0].AppMode != SocketStoreAppModeNetwork ||
		!bytes.Equal(page.Registrations[0].StoreGenesis, storageJoinTestGenesis(log)) {
		t.Fatalf("listed as %+v", page.Registrations)
	}
}

// A store that was a full copy opens with its re-seed gate on while the devices may still bring what the copy lacked, so none of
// its jobs runs without it, after each close too. Any other store opens with it off, and so does this one after BringTime. The
// store is raw with no end from before the gate goes on until just before it goes off, and the gate stays on where that can't
// be written.
func TestAStoreThatWasACopyOpensWithItsGateOn(t *testing.T) {
	take := newStorageTakeTestCopy(t, true)
	sidecar, ask := take.device.sidecar, take.ask()
	if err := sidecar.takeStorageOver(t.Context(), take.world.net.owner.sidecarId, ask); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.extendStorageCopy(t.Context(), take.record().Take); err != nil {
		t.Fatal(err)
	}
	takeOverAt := func(directory []byte) Id {
		t.Helper()
		stored, err := sidecar.storageStateRecord()
		if err != nil {
			t.Fatal(err)
		}
		takeOverId, err := sidecar.storageTakeOverAt(stored, directory)
		if err != nil {
			t.Fatal(err)
		}
		return takeOverId
	}
	directory := bytes.Clone(take.record().Take.Directory)
	if takeOverAt(directory) != (Id{}) {
		t.Error("a copy that is no store yet has a gate")
	}
	if err := sidecar.placeStorageCopy(t.Context(), take.record().Take); err != nil {
		t.Fatal(err)
	}
	other := sha256.Sum256([]byte("another store's directory"))
	if takeOverAt(directory) != ask.TakeOverId || takeOverAt(other[:]) != (Id{}) || takeOverAt(nil) != (Id{}) {
		t.Fatalf("the gate is for %s, %s and %s", takeOverAt(directory), takeOverAt(other[:]), takeOverAt(nil))
	}
	rawPath, err := storageControlPath(storageRawName, DefaultStorageBackendSettings().Format)
	if err != nil {
		t.Fatal(err)
	}
	open := func(takeOverId Id) *StorageService {
		t.Helper()
		held, err := sidecar.storageComponent().keeper().OpenHeld(t.Context(), &StorageHeldArgs{
			NetworkId: take.world.net.networkId, GenesisSha256: directory, Settings: sidecar.storageSettings(), Network: true,
			TakeOverId: takeOverId, Host: storageHeldHost{sidecar: sidecar},
		})
		if err != nil {
			t.Fatal(err)
		}
		return held.(*StorageService)
	}
	// whether the store is raw with no end
	going := func(service *StorageService) bool {
		t.Helper()
		until, err := service.Backend().RawUntil(t.Context())
		if err != nil || until.IsZero() {
			t.Fatalf("the store is raw until %s, %v", until, err)
		}
		return until.UnixMilli() == storageRawGoing
	}
	set := func(service *StorageService, takeOverId Id) {
		t.Helper()
		if err := service.setTakeOver(t.Context(), takeOverId); err != nil {
			t.Fatal(err)
		}
	}
	for round := range 2 {
		service := open(takeOverAt(directory))
		if !going(service) {
			t.Error("what the devices bring would be judged by its date")
		}
		if !service.gates.Reseed() || !slices.Equal(service.gates.InboundMigrations(), []Id{ask.TakeOverId}) {
			t.Errorf("the store opened with its gate on for %v", service.gates.InboundMigrations())
		}
		// the keeper holds the same one on, and ends it once
		set(service, ask.TakeOverId)
		if round == 0 {
			storageFs, err := sidecar.storageComponent().storesFs()
			if err != nil {
				t.Fatal(err)
			}
			root, err := storageFs.OpenStorageRoot(StorageStoreDirectoryName(take.world.net.networkId, directory))
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			// a directory in the mark's place lets nothing be written there
			if err := errors.Join(root.Remove(rawPath), root.MakeDirectory(rawPath)); err != nil {
				t.Fatal(err)
			}
			if err := service.setTakeOver(t.Context(), Id{}); err == nil || !service.gates.Reseed() {
				t.Fatalf("the gate went off before the mark had its end: %v", err)
			}
			if err := root.RemoveDirectory(rawPath); err != nil {
				t.Fatal(err)
			}
		}
		set(service, Id{})
		set(service, Id{})
		if service.gates.Reseed() || going(service) {
			t.Error("the gate is on after its end, or the store raw")
		}
		if err := service.Close(); err != nil {
			t.Fatal(err)
		}
	}
	// it was off when the time to bring the rest ended: the keeper's first look gives the mark its end
	service := open(ask.TakeOverId)
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	service = open(Id{})
	if service.gates.Reseed() || !going(service) {
		t.Error("a store that opens late")
	}
	set(service, Id{})
	if going(service) {
		t.Error("the store stays raw for good")
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	opened := func(before time.Duration) {
		t.Helper()
		if err := sidecar.changeStorageTake(take.record().Take, func(record *storageCopiesRecord) {
			record.Take.Stage, record.Take.OpenedMs = storageTakeOpen, sidecar.clock.Now().Add(-before).UnixMilli()
		}); err != nil {
			t.Fatal(err)
		}
	}
	opened(0)
	if takeOverAt(directory) != ask.TakeOverId {
		t.Error("no gate while the devices bring their part")
	}
	opened(sidecar.storageCopies().settings.BringTime)
	if takeOverAt(directory) != (Id{}) {
		t.Error("a gate after the time to bring it")
	}
}

// A copy whose log is short of what the signer read refuses, says why, and stays what it was; with what the signer read beside the yes it
// takes the storage over.
func TestACopyShortOfTheSignersLogRefuses(t *testing.T) {
	testACopyShortOfTheSignersLog(t, false)
}

// The same where the copy's device read further than the copy: the refused yes had put what the device read into the copy's
// log, and the next yes finds the log as it was.
func TestACopyShortOfTheSignersLogRefusesWhereItsDeviceReadFurther(t *testing.T) {
	testACopyShortOfTheSignersLog(t, true)
}

func testACopyShortOfTheSignersLog(t *testing.T, readsPastCopy bool) {
	take := newStorageTakeTestCopy(t, readsPastCopy)
	sidecar, log := take.device.sidecar, take.world.net
	log.admitDevice(log.owner, log.device("a device only the signer knows", log.ownerMemberId), 0)
	step := func(ask *storageTakeAsk) *storageTake {
		t.Helper()
		if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, ask); err != nil {
			t.Fatal(err)
		}
		if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
			t.Fatal(err)
		}
		return take.record().Take
	}
	short := take.ask()
	if kept := step(short); kept.Stage != storageTakeRefused || kept.RefusalMessage != errStorageTakeShort.Message {
		t.Fatalf("a log short of the signer's: %+v", kept)
	}
	if take.record().Own == nil {
		t.Fatal("the refused copy is gone")
	}
	if state := take.log(); !equalConfigAdoptionPin(state.Pin(), log.statesAt[take.copiedThrough].Pin()) {
		t.Fatalf("a refusal left the copy's log at %d", state.Pin().GetVersion())
	}
	if err := sidecar.takeStorageOver(t.Context(), log.owner.sidecarId, short); err == nil {
		t.Error("the refused yes is taken when it is sent again")
	}

	whole := take.ask()
	for _, entry := range log.entries[take.readThrough:] {
		whole.Entries = append(whole.Entries, bytes.Clone(entry))
	}
	if kept := step(whole); kept.Stage != storageTakeSwitch {
		t.Fatalf("with the signer's entries: %+v", kept)
	}
	if !take.log().OnChain(log.log.Pin()) {
		t.Fatal("the signer's entries are not in the log")
	}
}

// Two devices' lists are one log only where they say the same of each position, and what follows a gap is no part of it.
func TestStorageTakeEntries(t *testing.T) {
	world, fork := newStorageJoinTestWorld(t), newStorageJoinTestWorld(t)
	log := world.net
	for _, label := range []string{"one more", "another one more"} {
		log.admitDevice(log.owner, log.device(label, log.ownerMemberId), 0)
	}
	fork.net.admitDevice(fork.net.owner, fork.net.device("one that the other log never had", fork.net.ownerMemberId), 0)
	all, through := log.entries, uint64(len(log.entries))
	after := through - 3
	for name, lists := range map[string][][][]byte{
		"one list": {all}, "two halves": {all[:through-1], all[through-1:]}, "the same twice": {all, all}, "only what follows": {nil, all[after:]},
	} {
		entries, _, err := storageTakeEntries(log.networkId, after, lists...)
		if err != nil || len(entries) != 3 || !bytes.Equal(entries[0], all[after]) || !bytes.Equal(entries[2], all[through-1]) {
			t.Errorf("%s: %d entries, %v", name, len(entries), err)
		}
	}
	if entries, _, err := storageTakeEntries(log.networkId, after, all[after+1:]); err != nil || len(entries) != 0 {
		t.Errorf("after a gap: %d entries, %v", len(entries), err)
	}
	if _, _, err := storageTakeEntries(log.networkId, 0, all, fork.net.entries); !errors.Is(err, errStorageTakeForked) {
		t.Errorf("two logs: %v", err)
	}
	if _, _, err := storageTakeEntries(log.networkId, 0, [][]byte{[]byte("no entry")}); err == nil {
		t.Error("what is no entry was taken for one")
	}
	// a base's rows go along, and no others
	entries, _, err := storageTakeEntries(log.networkId, 0, all)
	if err != nil {
		t.Fatal(err)
	}
	rows := [][]byte{[]byte("rows of no base")}
	for _, content := range log.source.rows {
		rows = append(rows, content)
	}
	if kept := storageTakeRows(log.networkId, entries, rows); len(kept) == 0 || slices.ContainsFunc(kept, func(each []byte) bool { return bytes.Equal(each, rows[0]) }) {
		t.Errorf("%d of %d rows", len(kept), len(rows))
	}
}

// The device that took the storage over starts again, and its keychain isn't read yet or stays locked: the taking over it still holds waits
// until the device knows who it is, and nothing is judged as somebody else's meanwhile.
func TestAnOpenTakingOverWaitsWhileTheDeviceKnowsNoIdentity(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar := take.device.sidecar
	// the storage went on to another device long ago, so the first look that this device makes as itself ends the record
	if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		record.Take = &storageTake{
			Ask: take.ask(), AskerId: take.world.net.owner.sidecarId, Directory: bytes.Clone(record.Own.Directory), Stage: storageTakeOpen,
			Head: newStorageStatePin(take.world.net.log.Pin()), OpenedMs: sidecar.clock.Now().Add(-storageTakeDoneTime).UnixMilli(),
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	setIdentity := func(identity *SidecarIdentity) {
		sidecar.stateLock.Lock()
		defer sidecar.stateLock.Unlock()
		sidecar.identity = identity
	}
	identity := sidecar.currentIdentity()
	setIdentity(nil)
	if wait, busy := sidecar.storageTakeOverPass(t.Context()); wait != sidecar.storageCopies().settings.LookInterval || !busy {
		t.Errorf("a pass with no identity: the next in %s, busy %t", wait, busy)
	}
	// signed out between the pass's own look and its step
	if _, err := sidecar.stepStorageTake(t.Context(), take.record().Take); err != nil {
		t.Errorf("a step with no identity: %v", err)
	}
	if answer := sidecar.takePartAnswer(); answer.TakeOverId != nil {
		t.Errorf("a device that doesn't know who it is says that it took the storage over: %+v", answer)
	}
	if take.record().Take == nil {
		t.Fatal("the taking over was judged by nobody")
	}
	setIdentity(identity)
	if sidecar.storageTakeOverPass(t.Context()); take.record().Take != nil {
		t.Error("the first look as itself didn't end the taking over")
	}
}

// Who may ask a copy's device what: an Owner's device all of it, another member's only where the taking over stands, without the
// repositories that came short, and nobody else anything.
func TestWhoAsksAFullCopy(t *testing.T) {
	take := newStorageTakeTestCopy(t, false)
	sidecar, log := take.device.sidecar, take.world.net
	memberId := NewId()
	log.admitMember(log.owner, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	member := log.device("a member's device", memberId)
	log.admitDevice(log.owner, member, 0)
	take.device.ownIsland(log)
	take.designate(take.keeper.sidecarId)
	repoId := NewId()
	if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		record.Take = &storageTake{
			Ask: take.ask(), AskerId: log.owner.sidecarId, Directory: bytes.Clone(record.Own.Directory), Stage: storageTakeOpen,
			Head: newStorageStatePin(log.log.Pin()), OpenedMs: sidecar.clock.Now().UnixMilli(), LowerRepoIds: repoId.Bytes(),
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// open is said only once this device's own clients use the storage here
	tracker := sidecar.storeTracker()
	func() {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		tracker.inUse.HolderId = &take.keeper.sidecarId
	}()
	takeOverId := take.record().Take.Ask.TakeOverId
	for _, c := range []struct {
		who     string
		askerId Id
		ask     *storageCopyAsk
		allowed bool
	}{
		{who: "an Owner's", askerId: log.owner.sidecarId, ask: &storageCopyAsk{Ask: storageCopyAskState}, allowed: true},
		{who: "a member's", askerId: member.sidecarId, ask: &storageCopyAsk{Ask: storageCopyAskState}, allowed: false},
		{who: "a member's", askerId: member.sidecarId, ask: &storageCopyAsk{Ask: storageCopyAskTakeOver, TakeOver: take.ask()}, allowed: false},
		{who: "nobody's", askerId: NewId(), ask: &storageCopyAsk{Ask: storageCopyAskPart}, allowed: false},
		{who: "an Owner's", askerId: log.owner.sidecarId, ask: &storageCopyAsk{Ask: "something else"}, allowed: false},
		{who: "a member's", askerId: member.sidecarId, ask: &storageCopyAsk{Ask: storageCopyAskBrought}, allowed: false},
		{who: "a member's", askerId: member.sidecarId, ask: &storageCopyAsk{Ask: storageCopyAskBrought, TakeOverId: &takeOverId, LowerRepoIds: []byte{1}}, allowed: false},
		{who: "a member's", askerId: member.sidecarId, ask: &storageCopyAsk{Ask: storageCopyAskBrought, TakeOverId: &takeOverId, HeldRepoIds: []byte{1}}, allowed: false},
		{who: "a member's", askerId: member.sidecarId, ask: &storageCopyAsk{Ask: storageCopyAskSigned, TakeOverId: &takeOverId, LowerRepoIds: repoId.Bytes()}, allowed: false},
		{who: "an Owner's", askerId: log.owner.sidecarId, ask: &storageCopyAsk{Ask: storageCopyAskSigned, LowerRepoIds: repoId.Bytes()}, allowed: false},
	} {
		if _, err := sidecar.answerStorageCopy(t.Context(), c.askerId, c.ask); (err == nil) != c.allowed {
			t.Errorf("%s device asked %q: %v", c.who, c.ask.Ask, err)
		}
	}
	for askerId, sees := range map[Id]bool{log.owner.sidecarId: true, member.sidecarId: false} {
		answer, err := sidecar.answerStorageCopy(t.Context(), askerId, &storageCopyAsk{Ask: storageCopyAskPart})
		if err != nil || !answer.TakeOverOpen || answer.AllBrought || (len(answer.LowerRepoIds) != 0) != sees {
			t.Errorf("an Owner's %t: %+v, %v", sees, answer, err)
		}
	}

	// a device that couldn't bring all it holds hasn't brought its part, and an Owner's device hears of which repos it holds more
	lowerId, heldId := NewId(), NewId()
	if _, err := sidecar.answerStorageCopy(t.Context(), member.sidecarId, &storageCopyAsk{Ask: storageCopyAskBrought, TakeOverId: &takeOverId, HeldRepoIds: heldId.Bytes()}); err != nil {
		t.Fatal(err)
	}
	if kept := take.record().Take; len(kept.BroughtIds) != 0 || !slices.Contains(sidecar.storageTakeAwaited(log.log.State(), kept), member.sidecarId) {
		t.Errorf("a device that holds more has brought its part: %+v", kept)
	}
	for askerId, sees := range map[Id][]byte{log.owner.sidecarId: heldId.Bytes(), member.sidecarId: nil} {
		if answer, err := sidecar.answerStorageCopy(t.Context(), askerId, &storageCopyAsk{Ask: storageCopyAskPart}); err != nil || !bytes.Equal(answer.HeldRepoIds, sees) {
			t.Errorf("%s hears of what a device holds: %+v, %v", askerId, answer, err)
		}
	}

	// each device but the lost one brings its part once
	for range 2 {
		if _, err := sidecar.answerStorageCopy(t.Context(), member.sidecarId, &storageCopyAsk{Ask: storageCopyAskBrought, TakeOverId: &takeOverId, LowerRepoIds: lowerId.Bytes()}); err != nil {
			t.Fatal(err)
		}
	}
	kept := take.record().Take
	if !slices.Equal(kept.BroughtIds, []Id{member.sidecarId}) || !bytes.Equal(kept.LowerRepoIds, joinRepoIds(repoId.Bytes(), lowerId.Bytes())) {
		t.Errorf("what was brought: %+v", kept)
	}
	if len(kept.Held) != 0 {
		t.Errorf("a device that brought the rest still holds more: %+v", kept.Held)
	}
	awaited := sidecar.storageTakeAwaited(log.log.State(), kept)
	if slices.Contains(awaited, take.world.holder.sidecarId) || slices.Contains(awaited, member.sidecarId) || !slices.Contains(awaited, log.owner.sidecarId) {
		t.Errorf("still awaited: %v", awaited)
	}

	// what an Owner's device signed waits no longer
	if _, err := sidecar.answerStorageCopy(t.Context(), log.owner.sidecarId, &storageCopyAsk{Ask: storageCopyAskSigned, TakeOverId: &takeOverId, LowerRepoIds: repoId.Bytes()}); err != nil {
		t.Fatal(err)
	}
	if kept := take.record().Take; !bytes.Equal(kept.LowerRepoIds, lowerId.Bytes()) {
		t.Errorf("what is still to be signed: %x", kept.LowerRepoIds)
	}
}

// A network whose storage was at the world's holder, the device of its Owner's that gives the yes, and another that keeps a copy.
func newStorageTakeTestPerson(t *testing.T) *storageTakeTestCopy {
	t.Helper()
	world := newStorageJoinTestWorld(t)
	log := world.net
	keeper := log.device("keeper of a copy", log.ownerMemberId)
	log.admitDevice(log.owner, keeper, 0)
	world.store.publish(log)
	device := newStorageJoinTestDevice(t, log.networkId, log.owner)
	device.ownIsland(log)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(log)))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the person's device does not use the network's storage: %+v", status)
	}
	// its clients follow the log of the storage that it joined
	device.ownIsland(log)
	return &storageTakeTestCopy{t: t, world: world, keeper: keeper, device: device}
}

// The copy's device looks first, then our servers end the lost holder's sign-in and take that device as the one that goes on, and
// only then the yes goes to it. Whatever is refused before the last of them leaves nothing begun, and an answer of our servers
// that got lost is asked for again.
func TestAYesToACopySignsTheLostHolderOutOnceTheCopyCouldGoOn(t *testing.T) {
	take := newStorageTakeTestPerson(t)
	sidecar, holderId, keeperId, firstId := take.device.sidecar, take.world.holder.sidecarId, take.keeper.sidecarId, NewId()
	take.holderIsSilent(sidecar.storageCopies().settings.SilentTime)
	copies, state, content := sidecar.storageCopies(), take.world.net.log.State(), sha256.Sum256([]byte("what the copy holds"))
	said := func(refusal *StorageRefusalError) *storageCopyAnswer {
		return &storageCopyAnswer{RefusalCode: refusal.Code, RefusalMessage: refusal.Message}
	}
	for _, one := range []struct {
		name string
		// the copy's device before the sign-out, nil for one that could go on, and what our servers say
		ready    *storageCopyAnswer
		readyErr error
		endErr   error
		want     error
		happened []string
		// how the yes stands afterwards, "" for none
		stage string
	}{
		{name: "the copy's device heard the holder a minute ago", ready: said(errStorageHolderStands), want: errStorageHolderStands, happened: []string{"looked"}},
		{name: "the copy's log ends too early", ready: said(errStorageTakeShort), want: errStorageTakeShort, happened: []string{"looked"}},
		{name: "the copy's device is away", readyErr: errors.New("away"), want: errStorageTakeSilent, happened: []string{"looked"}},
		{name: "our servers refuse", endErr: errEnclaveClientStands, want: errStorageHolderSignedIn, happened: []string{"looked", "signed out"}},
		{name: "another copy's device was first", endErr: &storageSuccessorError{SuccessorId: firstId}, want: errStorageTakenAlready, happened: []string{"looked", "signed out"}},
		{name: "our servers' answer is lost", endErr: errors.New("lost"), happened: []string{"looked", "signed out"}, stage: storageDriveEnds},
		{name: "a copy that goes on", happened: []string{"looked", "signed out", "asked"}, stage: storageDriveAsked},
	} {
		if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error { record.Drive = nil; return nil }); err != nil {
			t.Fatal(err)
		}
		happened, endErr := []string{}, one.endErr
		copies.endSignIns = func(ctx context.Context, signInIds []Id, succession *storageSuccession) error {
			if !slices.Equal(signInIds, []Id{holderId}) || succession == nil || succession.HolderId != holderId || succession.SuccessorId != keeperId {
				t.Errorf("%s: signed out %v with %+v", one.name, signInIds, succession)
			}
			if drive := take.record().Drive; drive == nil || drive.Stage != storageDriveEnds || drive.Ask.HolderEnded {
				t.Errorf("%s: our servers are asked and the yes is not kept: %+v", one.name, drive)
			}
			happened = append(happened, "signed out")
			return endErr
		}
		copies.ask = func(ctx context.Context, sidecarId Id, ask *storageCopyAsk) (*storageCopyAnswer, error) {
			if sidecarId != keeperId || ask.Ask != storageCopyAskTakeOver {
				t.Errorf("%s: %s was asked %+v", one.name, sidecarId, ask)
			}
			if ask.TakeOver.HolderEnded {
				happened = append(happened, "asked")
				return &storageCopyAnswer{TakeOverId: &ask.TakeOver.TakeOverId, TakeOverSwitched: true}, nil
			}
			happened = append(happened, "looked")
			if one.ready != nil || one.readyErr != nil {
				return one.ready, one.readyErr
			}
			return &storageCopyAnswer{TakeOverId: &ask.TakeOver.TakeOverId, TakeOverReady: true}, nil
		}
		ask := take.askOver(content[:])
		ask.HolderEnded = false
		err := sidecar.beginStorageTake(t.Context(), state, keeperId, ask, nil)
		refusal := (*StorageRefusalError)(nil)
		if one.want == nil && err != nil || one.want != nil && (!errors.As(err, &refusal) ||
			!errors.Is(err, one.want) && refusal.Message != one.want.(*StorageRefusalError).Message) {
			t.Errorf("%s: %v, want %v", one.name, err, one.want)
		}
		drive := take.record().Drive
		if !slices.Equal(happened, one.happened) || (drive == nil) != (one.stage == "") || drive != nil && drive.Stage != one.stage {
			t.Fatalf("%s: %v, kept %+v", one.name, happened, drive)
		}
		if one.stage != storageDriveEnds {
			continue
		}
		endErr = nil
		if _, err := sidecar.stepStorageDrive(t.Context(), drive); err != nil {
			t.Fatal(err)
		}
		if drive := take.record().Drive; drive == nil || drive.Stage != storageDriveAsked || !drive.Ask.HolderEnded || len(drive.EndIds)+len(drive.Ends) != 0 {
			t.Errorf("%s, and comes later: %+v", one.name, drive)
		}
	}
	// a holder that answers before our servers did was never signed out
	take.device.holders.serve(holderId, take.world.store)
	if err := sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
		record.Drive.Stage, record.Drive.EndIds = storageDriveEnds, []Id{holderId}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	copies.endSignIns = func(context.Context, []Id, *storageSuccession) error {
		t.Error("a holder that is back was signed out")
		return nil
	}
	if _, err := sidecar.stepStorageDrive(t.Context(), take.record().Drive); err != nil || take.record().Drive != nil {
		t.Errorf("a holder that is back: %+v, %v", take.record().Drive, err)
	}
}

// The person's device keeps the yes until the copy's device took it: silence is asked again, and a refusal ends it and is the answer.
func TestAYesIsHeldUntilTheCopysDeviceTookIt(t *testing.T) {
	take := newStorageTakeTestPerson(t)
	sidecar, log, keeper := take.device.sidecar, take.world.net, take.keeper
	copies, content := sidecar.storageCopies(), sha256.Sum256([]byte("what the copy holds"))
	answer := &storageCopyAnswer{
		State: StorageCopyCurrent, Keeps: true, CurrentAtMs: 1, ReposNamed: true, GenesisSha256: storageJoinTestGenesis(log), ContentSha256: content[:],
	}
	said, saidErr, asked := answer, error(nil), []string{}
	copies.ask = func(ctx context.Context, sidecarId Id, ask *storageCopyAsk) (*storageCopyAnswer, error) {
		if ask.Ask == storageCopyAskPart {
			// whether the storage went on elsewhere
			return &storageCopyAnswer{}, nil
		}
		if sidecarId != keeper.sidecarId {
			t.Errorf("asked %s", sidecarId)
		}
		asked = append(asked, ask.Ask)
		return said, saidErr
	}
	act := func(mark string) error {
		return sidecar.ActOnStorageCopies(t.Context(), &StorageCopiesAct{Act: StorageCopiesActTakeOver, SidecarId: &keeper.sidecarId, MissingMark: mark}, SidecarActConfirmed, nil)
	}
	take.designate(keeper.sidecarId)
	if err := act("anything"); !errors.Is(err, errStorageHolderStands) {
		t.Errorf("while the holder answers: %v", err)
	}
	take.holderIsSilent(copies.settings.SilentTime)
	if err := act("what an older page showed"); !errors.Is(err, errStorageTakeChanged) {
		t.Errorf("a yes to another copy: %v", err)
	}
	saidErr = errors.New("away")
	if err := act("anything"); !errors.Is(err, errStorageTakeUnknown) {
		t.Errorf("a copy whose device says nothing: %v", err)
	}
	if record := take.record(); record.Drive != nil || !slices.Equal(asked, []string{storageCopyAskState, storageCopyAskState}) {
		t.Fatalf("asked %q, kept %+v", asked, record.Drive)
	}

	ask := take.askOver(content[:])
	hold := func(record *storageCopiesRecord) error {
		record.Drive = &storageTakeDrive{CopyId: keeper.sidecarId, Ask: ask, Stage: storageDriveAsked, AtMs: sidecar.clock.Now().UnixMilli()}
		return nil
	}
	if err := sidecar.updateStorageCopiesRecord(hold); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.askStorageTake(t.Context(), 0); err != nil || take.record().Drive == nil {
		t.Errorf("silence ended the yes: %v", err)
	}
	said, saidErr = &storageCopyAnswer{TakeOverId: &ask.TakeOverId, TakeOverSwitched: true}, nil
	if err := sidecar.askStorageTake(t.Context(), time.Hour); err != nil || take.record().Drive == nil {
		t.Errorf("a copy that took over: %v", err)
	}
	said = &storageCopyAnswer{RefusalCode: errStorageTakeForked.Code, RefusalMessage: errStorageTakeForked.Message}
	refusal := (*StorageRefusalError)(nil)
	if err := sidecar.askStorageTake(t.Context(), time.Hour); !errors.As(err, &refusal) || refusal.Message != errStorageTakeForked.Message || take.record().Drive != nil {
		t.Errorf("a refusal: %v", err)
	}
}

// A yes over content, whatever copy holds it.
func (self *storageTakeTestCopy) askOver(contentSha256 []byte) *storageTakeAsk {
	self.answer = &storageCopyAnswer{ContentSha256: contentSha256}
	return self.ask()
}

// What the page says of a taking over, on each device that knows of it.
func TestThePageSaysWhereATakingOverStands(t *testing.T) {
	thisId, copyId := NewId(), NewId()
	now := time.UnixMilli(1_800_000_000_000)
	drive := func(stage string) *storageTakeDrive { return &storageTakeDrive{CopyId: copyId, Stage: stage} }
	take := func(stage string, opened time.Time) *storageTake {
		return &storageTake{Stage: stage, OpenedMs: opened.UnixMilli()}
	}
	for _, c := range []struct {
		name   string
		record *storageCopiesRecord
		want   string
		wantId *Id
	}{
		{name: "nothing", record: &storageCopiesRecord{}, want: "", wantId: nil},
		{name: "our servers are to answer", record: &storageCopiesRecord{Drive: drive(storageDriveEnds)}, want: StorageTakeOverRunning, wantId: &copyId},
		{name: "asked here", record: &storageCopiesRecord{Drive: drive(storageDriveAsked)}, want: StorageTakeOverRunning, wantId: &copyId},
		{name: "the lost device goes", record: &storageCopiesRecord{Drive: drive(storageDriveRemove)}, want: StorageTakeOverRunning, wantId: &copyId},
		{name: "the lost device's removal needs a key", record: &storageCopiesRecord{Drive: drive(storageDriveWaits)}, want: StorageTakeOverWaits, wantId: &copyId},
		{name: "in use", record: &storageCopiesRecord{Drive: drive(storageDriveSign)}, want: StorageTakeOverDone, wantId: &copyId},
		{name: "in use for long, with something still to sign", record: &storageCopiesRecord{Drive: &storageTakeDrive{CopyId: copyId, Stage: storageDriveSign, NextMs: 1}}, want: "", wantId: nil},
		{name: "this device's copy", record: &storageCopiesRecord{Take: take(storageTakeLog, now)}, want: StorageTakeOverRunning, wantId: &thisId},
		{name: "a refused one", record: &storageCopiesRecord{Take: take(storageTakeRefused, now)}, want: "", wantId: nil},
		{name: "open today", record: &storageCopiesRecord{Take: take(storageTakeOpen, now.Add(-time.Hour))}, want: StorageTakeOverDone, wantId: &thisId},
		{name: "open long ago", record: &storageCopiesRecord{Take: take(storageTakeOpen, now.Add(-48*time.Hour))}, want: "", wantId: nil},
		{name: "another device went over", record: &storageCopiesRecord{Part: &storageTakePart{HolderId: copyId}}, want: StorageTakeOverDone, wantId: &copyId},
		{name: "one that couldn't bring all today", record: &storageCopiesRecord{Part: &storageTakePart{HolderId: copyId, TryCount: 3, AtMs: now.Add(-time.Hour).UnixMilli()}}, want: StorageTakeOverDone, wantId: &copyId},
		{name: "one that couldn't bring all long ago", record: &storageCopiesRecord{Part: &storageTakePart{HolderId: copyId, TryCount: 3, AtMs: now.Add(-48 * time.Hour).UnixMilli()}}, want: "", wantId: nil},
	} {
		page := &StorageCopies{}
		c.record.fillTakeOver(page, now, thisId)
		if page.TakeOver != c.want || (page.TakeOverId == nil) != (c.wantId == nil) || c.wantId != nil && *page.TakeOverId != *c.wantId {
			t.Errorf("%s: %q %v", c.name, page.TakeOver, page.TakeOverId)
		}
	}
	first, second := NewId(), NewId()
	joined := joinRepoIds(slices.Concat(first[:], second[:]), slices.Concat(second[:], []byte{1, 2}))
	if len(joined) != 2*len(Id{}) || !bytes.Contains(joined, first[:]) || !bytes.Contains(joined, second[:]) {
		t.Errorf("two lists of repos: %x", joined)
	}
}

// The questions that have a lost device removed say what that does to its app, whoever's device it is.
func TestTheQuestionsAboutALostDeviceSayWhatTheySignOut(t *testing.T) {
	world, api, state := newSignOutTestWorld(t)
	api.say(false, true, true)
	if signOut := world.sidecar.takenOverSignOut(t.Context(), state, world.otherId); signOut != DeviceSignOutEnds {
		t.Errorf("the member's own lost holder: %q", signOut)
	}
	moves := &StorageMoves{sidecar: world.sidecar}
	for _, one := range []struct {
		name string
		move *StorageServedMove
		want string
	}{
		{name: "no move"},
		{name: "a move whose device answers", move: &StorageServedMove{SidecarId: world.otherId}},
		{name: "a move whose device is lost", move: &StorageServedMove{SidecarId: world.otherId, Lost: true}, want: DeviceSignOutEnds},
		{name: "one whose device our servers don't name", move: &StorageServedMove{Lost: true}, want: DeviceSignOutUnless},
	} {
		if signOut := moves.LostSignOut(t.Context(), one.move); signOut != one.want {
			t.Errorf("%s: %q", one.name, signOut)
		}
	}
	otherMemberId := NewId()
	state.sidecars[world.otherId].MemberId = otherMemberId.Bytes()
	if signOut := world.sidecar.takenOverSignOut(t.Context(), state, world.otherId); signOut != DeviceSignOutEnds {
		t.Errorf("another member's lost holder: %q", signOut)
	}
}

// All that a copy brought came in raw, and it is a store only with a mark that has no end while the devices bring the rest,
// wherever the taking over was cut off and went on later: the first night of the storage would delete the contents that no
// pidx/ entry seems to be older than, and a segment that a device sent days ago.
func TestACopyIsAStoreOnlyWithItsRawMark(t *testing.T) {
	rawPath, err := storageControlPath(storageRawName, DefaultStorageBackendSettings().Format)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []struct {
		name string
		// what the attempt before left behind
		leaves func(take *storageTakeTestCopy, own *storageCopyOwn, copied *storageCopy) error
	}{
		{name: "before the mark", leaves: func(*storageTakeTestCopy, *storageCopyOwn, *storageCopy) error { return nil }},
		{name: "after the mark", leaves: func(_ *storageTakeTestCopy, _ *storageCopyOwn, copied *storageCopy) error {
			return copied.backend.MarkRaw(t.Context(), false)
		}},
		{name: "once it was a copy no more", leaves: func(_ *storageTakeTestCopy, _ *storageCopyOwn, copied *storageCopy) error {
			return errors.Join(copied.backend.MarkRaw(t.Context(), false), copied.clear(t.Context()))
		}},
		{name: "and objects came in again", leaves: func(_ *storageTakeTestCopy, _ *storageCopyOwn, copied *storageCopy) error {
			return errors.Join(copied.backend.MarkRaw(t.Context(), false), copied.backend.MarkRaw(t.Context(), true))
		}},
		{name: "as the mark couldn't be written", leaves: nil},
		{name: "once it was a store", leaves: func(take *storageTakeTestCopy, own *storageCopyOwn, copied *storageCopy) error {
			sidecar := take.device.sidecar
			return errors.Join(copied.Close(), sidecar.placeStorageCopy(t.Context(), take.record().Take), sidecar.updateStorageCopiesRecord(func(record *storageCopiesRecord) error {
				record.Own, record.Take.Placed = own, false
				return nil
			}))
		}},
	} {
		t.Log(cut.name)
		func() {
			take := newStorageTakeTestCopy(t, true)
			sidecar := take.device.sidecar
			if err := sidecar.takeStorageOver(t.Context(), take.world.net.owner.sidecarId, take.ask()); err != nil {
				t.Fatal(err)
			}
			if err := sidecar.extendStorageCopy(t.Context(), take.record().Take); err != nil {
				t.Fatal(err)
			}
			own := take.record().Own
			// until when the store at the copy's directory is raw, and whether this device has it as a store of its own
			looks := func() (time.Time, bool) {
				t.Helper()
				copied, err := sidecar.openOwnStorageCopy(t.Context(), own)
				if err != nil {
					t.Fatal(err)
				}
				defer copied.Close()
				until, err := copied.backend.RawUntil(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				stored, err := sidecar.storageStateRecord()
				if err != nil {
					t.Fatal(err)
				}
				return until, slices.ContainsFunc(stored.StoresOwn, func(store storageStateOwnStore) bool { return bytes.Equal(store.Directory, own.Directory) })
			}
			if until, store := looks(); until.UnixMilli() != storageRawGoing || store {
				t.Fatalf("while it is a copy: raw until %s, a store %t", until, store)
			}
			if cut.leaves != nil {
				copied, err := sidecar.openOwnStorageCopy(t.Context(), own)
				if err != nil {
					t.Fatal(err)
				}
				if err := cut.leaves(take, own, copied); err != nil {
					t.Fatal(err)
				}
				copied.Close()
			} else {
				storageFs, err := sidecar.storageComponent().storesFs()
				if err != nil {
					t.Fatal(err)
				}
				root, err := storageFs.OpenStorageRoot(StorageStoreDirectoryName(take.world.net.networkId, own.Directory))
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				// a directory in the mark's place lets nothing be written there
				if err := errors.Join(root.Remove(rawPath), root.MakeDirectory(rawPath)); err != nil {
					t.Fatal(err)
				}
				if err := sidecar.placeStorageCopy(t.Context(), take.record().Take); err == nil {
					t.Fatal("a copy without its mark is a store")
				}
				if record := take.record(); record.Own == nil || record.Take.Placed {
					t.Fatalf("it takes the holder's place: %+v", record)
				}
				if err := root.RemoveDirectory(rawPath); err != nil {
					t.Fatal(err)
				}
			}
			if until, store := looks(); store && until.UnixMilli() != storageRawGoing {
				t.Fatalf("cut off, it is a store that is raw until %s", until)
			}
			if err := sidecar.placeStorageCopy(t.Context(), take.record().Take); err != nil {
				t.Fatal(err)
			}
			if until, store := looks(); !store || until.UnixMilli() != storageRawGoing {
				t.Errorf("in the holder's place: raw until %s, a store %t", until, store)
			}
		}()
	}
}
