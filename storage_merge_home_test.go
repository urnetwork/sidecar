//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A person's phone, whose log the hosted store has, and their laptop, with a store and a log of its own that is paired
// with the phone. The hosted store's log designates the laptop.
type storageMergeHomeWorld struct {
	t      *testing.T
	hosted *testConfigNet
	home   *testConfigNet
	laptop testConfigDevice
	moveId Id
	// what the hosted store serves of its log
	served *storageMergeTestSource
	// what becomes of an entry that is posted, and the last one posted
	land   func(signed []byte) error
	posted []byte
}

// The hosted store's log with the keys that its entries named, all but the ones that it doesn't answer.
type storageMergeTestSource struct {
	*testConfigProjection
	world  *storageMergeHomeWorld
	missed atomic.Pointer[[bridge.SigningKeyHashSize]byte]
}

// The hosted store answers no more for device's key, and for every key again with nil.
func (self *storageMergeTestSource) miss(device *testConfigDevice) {
	if device == nil {
		self.missed.Store(nil)
		return
	}
	keyHash := bridge.SigningKeyHash(device.publicKey())
	self.missed.Store(&keyHash)
}

// See SigningKeyFetcher.
func (self *storageMergeTestSource) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	if missed := self.missed.Load(); missed != nil && *missed == keyHash {
		return nil, context.DeadlineExceeded
	}
	if publicKey := self.world.hosted.log.State().signingKey(keyHash[:]); publicKey != nil {
		return publicKey, nil
	}
	return nil, ErrSigningKeyUnknown
}

func newStorageMergeHomeWorld(t *testing.T) *storageMergeHomeWorld {
	t.Helper()
	self := &storageMergeHomeWorld{
		t: t, hosted: newStorageJoinTestNet(t, "merge network", "phone"), home: newStorageJoinTestNet(t, "merge network", "laptop"),
		moveId: testConfigId("the laptop's move"),
	}
	self.laptop = self.hosted.device("laptop", self.hosted.ownerMemberId)
	self.home.admitDevice(self.home.owner, self.hosted.owner, configCapabilityPaired)
	self.hosted.admitDevice(self.hosted.owner, self.laptop, 0)
	self.designate()
	self.served = &storageMergeTestSource{testConfigProjection: newTestConfigProjection(self.hosted), world: self}
	self.land = self.append
	return self
}

// The laptop is designated in the hosted store's log.
func (self *storageMergeHomeWorld) designate() {
	self.t.Helper()
	self.hosted.mustPost(self.hosted.owner, bridge.SignedType_SIGNED_INDEXER_SET, self.hosted.hostedIndexerSet(self.laptop, false))
	self.publish()
}

// The laptop's designation ends, by the phone.
func (self *storageMergeHomeWorld) retire() {
	self.t.Helper()
	set := self.hosted.hostedIndexerSet(self.laptop, true)
	if _, given := self.hosted.log.State().HostedStoreMerge(self.laptop.sidecarId); given {
		set.Merge = &protocol.HostedMerge{MigrationId: self.moveId.Bytes()}
	}
	self.hosted.mustPost(self.hosted.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
	self.publish()
}

// The hosted store serves its log as it is now.
func (self *storageMergeHomeWorld) publish() {
	if self.served != nil {
		self.served.publish(self.hosted)
	}
}

// The merge entry of the laptop's store at the log's tip, filed by signer for the device named.
func (self *storageMergeHomeWorld) file(signer testConfigDevice, device testConfigDevice) {
	self.t.Helper()
	set := self.hosted.hostedIndexerSet(device, false)
	set.Merge = &protocol.HostedMerge{SourceGenesisSha256: self.home.chain0(), MigrationId: self.moveId.Bytes()}
	self.hosted.mustPost(signer, bridge.SignedType_SIGNED_INDEXER_SET, set)
	self.publish()
}

// The mark that the laptop's disk has once it wrote "sent" at the log's tip.
func (self *storageMergeHomeWorld) sent() *storageMergeMark {
	self.t.Helper()
	state := self.hosted.log.State()
	designation, standing := state.hostedStorageSourceOf(self.laptop.sidecarId)
	if !standing {
		self.t.Fatal("no designation")
	}
	mark := &storageMergeMark{
		SourceGenesisSha256: self.home.chain0(), HostedGenesisSha256: self.hosted.chain0(), Trusted: true,
		MigrationId: self.moveId, DesignatedAt: designation.At, Sent: true,
	}
	mark.see(state)
	if !mark.valid() {
		self.t.Fatal("a mark this build would not read")
	}
	return mark
}

// Judges the laptop's store by state and fails unless it is want. The answer is the mark kept.
func (self *storageMergeHomeWorld) judge(when string, mark *storageMergeMark, state *ConfigState, want storageMergeHome) *storageMergeMark {
	self.t.Helper()
	before := storageMergeMark{}
	if mark != nil {
		before = *mark.clone()
	}
	home, next := judgeStorageMergeHome(mark, self.laptop.sidecarId, self.laptop.publicKey(), [sha256.Size]byte(self.home.chain0()), state)
	if home != want {
		self.t.Fatalf("%s: home is %d, want %d", when, home, want)
	}
	if next != nil && (!next.valid() || next.home() != home) {
		self.t.Fatalf("%s: the mark %+v says %d", when, next, next.home())
	}
	if mark != nil && (mark.Sent != before.Sent || mark.GivenAt != before.GivenAt || mark.EndedAt != before.EndedAt || mark.SeenAt != before.SeenAt) {
		self.t.Fatalf("%s: the judgement changed the mark it was given", when)
	}
	return next
}

// Each line of the table: what the log says decides, with the device's own disk and with one from a backup that knows
// nothing of the merge.
func TestStorageMergeDiskFromABackup(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	sent, backup := world.sent(), (*storageMergeMark)(nil)

	// no entry, and the designation stands
	world.judge("its own disk, before the entry", sent, world.hosted.log.State(), storageMergeHomeWaits)
	world.judge("a backup, before the entry", backup, world.hosted.log.State(), storageMergeHomeInUse)
	world.judge("its own disk, no answer", sent, nil, storageMergeHomeWaits)
	world.judge("a backup, no answer", backup, nil, storageMergeHomeInUse)

	// the entry stands
	world.file(world.laptop, world.laptop)
	given := world.judge("its own disk", sent, world.hosted.log.State(), storageMergeHomeGiven)
	fromBackup := world.judge("a backup", backup, world.hosted.log.State(), storageMergeHomeGiven)
	if fromBackup.Trusted || !given.Trusted || fromBackup.MigrationId != world.moveId {
		t.Fatalf("the marks %+v and %+v", given, fromBackup)
	}
	for _, mark := range []*storageMergeMark{given, fromBackup} {
		world.judge("the entry seen, no answer", mark, nil, storageMergeHomeGiven)
	}

	// its designation ended
	world.retire()
	for when, mark := range map[string]*storageMergeMark{"its own disk": given, "with sent alone": sent, "a backup": backup} {
		aside := world.judge(when, mark, world.hosted.log.State(), storageMergeHomeSetAside)
		world.judge(when+", no answer", aside, nil, storageMergeHomeSetAside)
	}
}

// "Sent" and no entry: home opens again only by a log that is past the entry's pin and has the designation no more.
func TestStorageMergeEntryLandsAfterTheLook(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	before := world.hosted.log.State()
	sent := world.sent()
	world.judge("the look before it lands", sent, world.hosted.log.State(), storageMergeHomeWaits)
	world.file(world.laptop, world.laptop)
	world.judge("an answer from before the entry", sent, before, storageMergeHomeWaits)
	given := world.judge("the next look", sent, world.hosted.log.State(), storageMergeHomeGiven)
	// an older answer after that takes nothing back
	world.judge("an old answer", given, before, storageMergeHomeGiven)
}

// An entry that still waits when its designation ends never lands on a later designation, so home may open.
func TestStorageMergeWaitingEntryLandsAfterTheLook(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	early := world.hosted.statesAt[world.hosted.n-1]
	sent := world.sent()
	waiting := world.hosted.hostedIndexerSet(world.laptop, false)
	waiting.Merge = &protocol.HostedMerge{SourceGenesisSha256: world.home.chain0(), MigrationId: world.moveId.Bytes()}

	// a log from before the designation has none either, and is no answer
	world.judge("a log from before the designation", sent, early, storageMergeHomeWaits)
	world.retire()
	back := world.judge("the designation ended", sent, world.hosted.log.State(), storageMergeHomeInUse)
	if back.Sent || back.SeenAt != world.hosted.n {
		t.Fatalf("the mark %+v", back)
	}
	world.designate()
	world.hosted.mustRefuse(world.laptop, bridge.SignedType_SIGNED_INDEXER_SET, waiting, ErrConfigRule)
	world.judge("under the next designation", back, world.hosted.log.State(), storageMergeHomeInUse)

	// and a "sent" on the first designation doesn't hold home under the second
	world.judge("the first designation's sent", sent, world.hosted.log.State(), storageMergeHomeInUse)
}

// The answer was lost, and the device asks again eight days later, past two bases that folded the entry away.
func TestStorageMergeAnswerLostForEightDays(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	sent := world.sent()
	world.file(world.laptop, world.laptop)
	at := world.hosted.n
	world.hosted.timeMs += (8 * 24 * time.Hour).Milliseconds()
	world.hosted.foldPast(at)
	restored, gate := world.hosted.startedReaders()
	for when, log := range map[string]*ConfigLog{"a new device": restored, "a gate": gate} {
		given := world.judge(when, sent, log.State(), storageMergeHomeGiven)
		if given.GivenAt != at {
			t.Fatalf("%s: the entry %d, want %d", when, given.GivenAt, at)
		}
	}
	world.judge("a backup", nil, gate.State(), storageMergeHomeGiven)

	// the same with a designation that is long gone
	ended := newStorageMergeHomeWorld(t)
	sent = ended.sent()
	ended.retire()
	ended.hosted.foldPast(ended.hosted.n)
	_, gate = ended.hosted.startedReaders()
	ended.judge("the designation gone", sent, gate.State(), storageMergeHomeInUse)
}

// Another device's entry for this store closes it and does no more. A log of another network's Genesis is no answer to a
// device that trusts one, and one it never trusted closes home only for as long as it says so.
func TestStorageMergeForeignWord(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	tablet := world.hosted.device("tablet", world.hosted.ownerMemberId)
	world.hosted.admitDevice(world.hosted.owner, tablet, 0)
	world.retire()
	world.hosted.mustPost(world.hosted.owner, bridge.SignedType_SIGNED_INDEXER_SET, world.hosted.hostedIndexerSet(tablet, false))
	world.file(tablet, tablet)
	foreign := world.judge("another device's entry", nil, world.hosted.log.State(), storageMergeHomeForeign)
	if foreign.FiledBy == nil || *foreign.FiledBy != tablet.sidecarId || foreign.keepsHomeOpen() {
		t.Fatalf("the mark %+v", foreign)
	}

	other := newStorageJoinTestNet(t, "merge network", "somebody else")
	world.judge("another log, not trusted before", foreign, other.log.State(), storageMergeHomeInUse)
	trusted := foreign.clone()
	trusted.Trusted = true
	world.judge("another log, one trusted before", trusted, other.log.State(), storageMergeHomeForeign)

	// this store's own log at the hosted store is the whole move, and no merge
	world.judge("its own log", nil, world.home.log.State(), storageMergeHomeInUse)
}

// The laptop's component with its own log in its store, reading the hosted store's log from the world, and what a client
// of the store may write.
type storageMergeTestHome struct {
	*storageMergeHomeWorld
	sidecar   *Sidecar
	component *storageComponent
}

func (self *storageMergeHomeWorld) atHome() *storageMergeTestHome {
	self.t.Helper()
	device := newStorageJoinTestDevice(self.t, self.home.networkId, self.laptop)
	clock := newIdentityTestClock()
	clock.current = time.UnixMilli(self.hosted.timeMs)
	device.sidecar.clock = clock
	component := newTestStorageComponent(self.t, device.sidecar, false)
	home := &storageMergeTestHome{storageMergeHomeWorld: self, sidecar: device.sidecar, component: component}
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{component}}
	component.merge.source = self.served
	component.merge.sign = func(body []byte) ([]byte, error) {
		set := &protocol.IndexerSet{}
		if err := proto.Unmarshal(body, set); err != nil {
			return nil, err
		}
		return self.hosted.sign(self.laptop, bridge.SignedType_SIGNED_INDEXER_SET, set), nil
	}
	component.Opened(&SidecarStoreEnv{NetworkId: self.home.networkId})
	sequencer := home.service().ConfigSequencer()
	put := func(key string, body []byte) {
		self.t.Helper()
		if err := sequencer.putImmutable(self.t.Context(), self.home.networkId, key, body); err != nil {
			self.t.Fatal(err)
		}
	}
	put(ConfigEntryKey(self.home.networkId, 0), self.home.signedGenesis)
	for digest, rows := range self.home.source.rows {
		put(ConfigRowsKey(self.home.networkId, digest[:]), rows)
	}
	for i, entry := range self.home.entries {
		put(ConfigEntryKey(self.home.networkId, uint64(i)+1), entry)
	}
	return home
}

func (self *storageMergeTestHome) service() *StorageService {
	self.t.Helper()
	service := self.component.Service()
	if service == nil {
		self.t.Fatal("the store at home is not open")
	}
	return service
}

// The store opens again as after a restart, reading the hosted store's log from its beginning.
func (self *storageMergeTestHome) reopen() {
	self.t.Helper()
	self.reopenOn(self.component.merge.source)
}

// reopen with the hosted store's log as source serves it.
func (self *storageMergeTestHome) reopenOn(source ConfigProjectionReader) {
	self.t.Helper()
	self.component.Locked()
	// nothing follows the merge while the store is closed
	self.component.merge.source = source
	self.component.merge.log.log, self.component.merge.log.keys = nil, nil
	self.component.Opened(&SidecarStoreEnv{NetworkId: self.home.networkId})
}

// The mark on the disk, nil for none.
func (self *storageMergeTestHome) mark() *storageMergeMark {
	self.t.Helper()
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		self.t.Fatal(err)
	}
	return record.StoreMerge
}

func (self *storageMergeTestHome) setMark(mark *storageMergeMark) {
	self.t.Helper()
	if err := self.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreMerge = mark }); err != nil {
		self.t.Fatal(err)
	}
}

// The plan made the hosted store current, so the hosted store's log is asked.
func (self *storageMergeTestHome) hostedPlan() {
	hosted := true
	self.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted})
}

// The judgement as of now.
func (self *storageMergeTestHome) look() storageMergeHome {
	self.t.Helper()
	self.component.merge.judgeLock.Lock()
	defer self.component.merge.judgeLock.Unlock()
	home, err := self.component.judgeMergeWithLock(self.t.Context(), self.service(), false)
	if err != nil && home == storageMergeHomeInUse {
		self.t.Fatal(err)
	}
	return home
}

// Fails unless the store takes writes, and appends to its log, as wanted. It is always read.
func (self *storageMergeTestHome) takes(when string, writes bool) {
	self.t.Helper()
	client := &http.Client{Transport: self.service().Transport(&StoragePeer{
		NetworkId: self.home.networkId, ClientId: NewId(), SidecarId: self.laptop.sidecarId, InProcess: true,
	})}
	ask := func(method string, path string) int {
		self.t.Helper()
		request, err := http.NewRequestWithContext(self.t.Context(), method, StorageServiceUrl+path, http.NoBody)
		if err != nil {
			self.t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			self.t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	repo := "/evs/v1/repos/" + evsUrlId(testConfigId("a repo"))
	for _, read := range []int{ask(http.MethodGet, repo), ask(http.MethodPost, repo+"/read")} {
		if read == http.StatusServiceUnavailable {
			self.t.Fatalf("%s: the store at home is not read", when)
		}
	}
	for _, path := range []string{repo + "/push", repo + "/move", "/gkm/groups"} {
		if refused := ask(http.MethodPost, path) == http.StatusServiceUnavailable; refused == writes {
			self.t.Fatalf("%s: %s refused is %v", when, path, refused)
		}
	}
	if _, stopped, err := self.service().HostedLogMove(self.t.Context()); err != nil || stopped && writes {
		self.t.Fatalf("%s: the log stopped is %v, %v", when, stopped, err)
	}
}

// Closes the store and stops its log, as the change-over does, and files the entry. The judgement is the caller's while
// that lasts.
func (self *storageMergeTestHome) give() error {
	self.t.Helper()
	ctx, service := self.t.Context(), self.service()
	self.component.merge.judgeLock.Lock()
	defer self.component.merge.judgeLock.Unlock()
	open, err := service.writes.close(ctx)
	if err != nil {
		return err
	}
	defer open()
	if err := self.component.stopMergedLog(ctx, service, false, self.moveId); err != nil {
		return err
	}
	return self.component.giveStoreOver(ctx, service, self, false, self.moveId, nil, nil)
}

// See configDeltaPoster: the entry lands, or doesn't, as the world has it.
func (self *storageMergeHomeWorld) PostConfigDelta(_ context.Context, signed []byte) (*bridge.AuthPin, error) {
	self.posted = slices.Clone(signed)
	if err := self.land(signed); err != nil {
		return nil, err
	}
	return self.hosted.log.Pin(), nil
}

// Appends a statement to the hosted store's log.
func (self *storageMergeHomeWorld) append(signed []byte) error {
	verdict := self.hosted.push(self.hosted.makeEntry(bridge.AuthEntryKindStatement, signed))
	self.publish()
	return verdict.Refusal
}

// At no moment do both stores take writes: home closes before "sent" is written and opens again only where the entry can't
// land any more, past every cut and every answer that is lost.
func TestStorageMergeNeverTwoPlacesThatTakeWrites(t *testing.T) {
	lost := errors.New("the answer is lost")
	for _, cut := range []struct {
		name  string
		land  func(world *storageMergeHomeWorld) func([]byte) error
		after storageMergeHome
	}{
		{name: "it lands", land: func(world *storageMergeHomeWorld) func([]byte) error { return world.append }, after: storageMergeHomeGiven},
		{name: "it lands and the answer is lost", land: func(world *storageMergeHomeWorld) func([]byte) error {
			return func(signed []byte) error { return errors.Join(world.append(signed), lost) }
		}, after: storageMergeHomeGiven},
		{name: "it is held up", land: func(*storageMergeHomeWorld) func([]byte) error { return func([]byte) error { return lost } }, after: storageMergeHomeWaits},
	} {
		t.Log(cut.name)
		func() {
			world := newStorageMergeHomeWorld(t)
			home := world.atHome()
			if home.look() != storageMergeHomeInUse {
				t.Fatal("home is closed before anything began")
			}
			home.takes("before", true)
			world.land = cut.land(world)
			err := home.give()
			if (err == nil) != (cut.after == storageMergeHomeGiven) || err != nil && !errors.Is(err, ErrStorageMergeWaits) {
				t.Fatalf("the entry: %v", err)
			}
			home.takes("after the entry", false)
			home.reopen()
			home.takes("opened again", false)
			if cut.after == storageMergeHomeGiven {
				return
			}

			// it lands after the look, and once more under another run
			if home.look() != storageMergeHomeWaits {
				t.Fatal("home does not wait for its entry")
			}
			if err := world.append(world.posted); err != nil {
				t.Fatal(err)
			}
			if home.look() != storageMergeHomeGiven {
				t.Fatal("home does not see its entry")
			}
			home.takes("after it landed late", false)
			if err := home.give(); err != nil {
				t.Fatalf("the same again: %v", err)
			}
		}()
	}
}

// A cut between the log's stop and "sent" leaves a home in use, whose log goes on at the next opening.
func TestStorageMergeCutBeforeSentOpensHome(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	home := world.atHome()
	if err := home.component.stopMergedLog(t.Context(), home.service(), false, world.moveId); err != nil {
		t.Fatal(err)
	}
	if _, stopped, err := home.service().HostedLogMove(t.Context()); err != nil || !stopped {
		t.Fatalf("the log stopped is %v, %v", stopped, err)
	}
	home.reopenOn(&testConfigProjection{withheldFrom: 1})
	home.takes("after the cut, with no answer", true)
}

// Home opens again where the designation ended before the entry landed, its log going on, and the entry lands nowhere
// afterwards. An entry that never could stand leaves home in use.
func TestStorageMergeHomeOpensAgain(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	home := world.atHome()
	world.land = func([]byte) error { return errors.New("held up") }
	if err := home.give(); !errors.Is(err, ErrStorageMergeWaits) {
		t.Fatalf("the entry: %v", err)
	}
	world.retire()
	if home.look() != storageMergeHomeInUse {
		t.Fatal("home stays closed though its designation ended")
	}
	home.takes("after the end", true)
	world.designate()
	if err := world.append(world.posted); !errors.Is(err, ErrConfigRule) {
		t.Fatalf("the old entry under the next designation: %v", err)
	}
	if home.look() != storageMergeHomeInUse {
		t.Fatal("the old entry closed home")
	}
	home.takes("under the next designation", true)

	world.retire()
	world.posted = nil
	if err := home.give(); !errors.Is(err, ErrStorageMergeNotDesignated) || world.posted != nil {
		t.Fatalf("an entry with no designation: %v", err)
	}
	if home.look() != storageMergeHomeInUse {
		t.Fatal("a refused entry closed home")
	}
	home.takes("after a refused entry", true)
}

// A disk from a backup, taken before "sent": home opens, and closes at the first contact, its log with it.
func TestStorageMergeBackupClosesAtTheFirstContact(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	home := world.atHome()
	world.file(world.laptop, world.laptop)
	home.hostedPlan()
	if home.look() != storageMergeHomeGiven {
		t.Fatal("home stays open under its entry")
	}
	home.takes("after the first contact", false)
	if moveId, stopped, err := home.service().HostedLogMove(t.Context()); err != nil || !stopped || moveId != world.moveId {
		t.Fatalf("the log stopped is %v for %s, %v", stopped, moveId, err)
	}
	home.reopenOn(&testConfigProjection{withheldFrom: 1})
	home.takes("opened again with no answer", false)
}

// The device trusts the hosted store's log by the pairing in its own, by the Genesis or by the designation, and by
// nothing the server says.
func TestStorageMergeTakesOnlyALogOfAPairedDevice(t *testing.T) {
	read := func(world *storageMergeHomeWorld) *storageMergeLog {
		t.Helper()
		log := &storageMergeLog{}
		if _, err := log.read(t.Context(), testConfigLogSettings(), world.hosted.networkId, 8, world.served, nil); err != nil {
			t.Fatal(err)
		}
		return log
	}
	now := time.UnixMilli(testConfigStartMs)
	world := newStorageMergeHomeWorld(t)
	log := read(world)
	if !log.trusted(world.home.log.State(), world.laptop.sidecarId, now) {
		t.Fatal("the paired phone's log is not trusted")
	}
	stranger := newStorageJoinTestNet(t, "merge network", "laptop")
	if log.trusted(stranger.log.State(), world.laptop.sidecarId, now) {
		t.Fatal("a log of a device that is not paired is trusted")
	}
	world.home.mustPost(world.home.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		world.home.revocation(world.hosted.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if log.trusted(world.home.log.State(), world.laptop.sidecarId, now) {
		t.Fatal("a pairing that ended is trusted")
	}

	// the log is another device's, and the paired phone signed the designation there
	desktop := newStorageMergeHomeWorld(t)
	desktop.hosted = newStorageJoinTestNet(t, "merge network", "desktop")
	phone := desktop.hosted.device("phone", desktop.hosted.ownerMemberId)
	desktop.hosted.admitDevice(desktop.hosted.owner, phone, 0)
	desktop.hosted.admitDevice(desktop.hosted.owner, desktop.laptop, 0)
	desktop.hosted.mustPost(phone, bridge.SignedType_SIGNED_INDEXER_SET, desktop.hosted.hostedIndexerSet(desktop.laptop, false))
	at := desktop.hosted.n
	desktop.publish()
	if !read(desktop).trusted(desktop.home.log.State(), desktop.laptop.sidecarId, now) {
		t.Fatal("a designation that the paired phone signed is not trusted")
	}
	desktop.hosted.foldPast(at)
	desktop.publish()
	desktop.served.retainedFrom = at + 1
	if read(desktop).trusted(desktop.home.log.State(), desktop.laptop.sidecarId, now) {
		t.Fatal("a designation that only a base's rows name is trusted")
	}
}

// The log is read on from where it was, page by page, whole again where the hosted store no longer keeps the next entry,
// and never from a store that shows less than was seen.
func TestStorageMergeLogReadsOn(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	log := &storageMergeLog{}
	world.served.pageCount = 2
	read := func(seen *bridge.AuthPin) (*ConfigState, error) {
		return log.read(t.Context(), testConfigLogSettings(), world.hosted.networkId, 8, world.served, seen)
	}
	expect := func(when string) {
		t.Helper()
		state, err := read(nil)
		if err != nil || !proto.Equal(state.Pin(), world.hosted.log.Pin()) {
			t.Fatalf("%s: %v, %v", when, state.Pin(), err)
		}
	}
	expect("the first read")
	world.file(world.laptop, world.laptop)
	expect("the next")
	world.retire()
	world.hosted.foldPast(world.hosted.n)
	kept := world.hosted.n
	world.hosted.foldPast(world.hosted.n)
	world.publish()
	world.served.retainedFrom = kept
	expect("past what the store keeps")
	if entry, given := log.log.State().HostedStoreMergeOf([sha256.Size]byte(world.home.chain0())); !given || entry.EndedAt == 0 {
		t.Fatalf("the merge entry is lost past two bases: %+v", entry)
	}

	tip := world.hosted.log.Pin()
	world.served.withhold(tip.GetVersion())
	log = &storageMergeLog{}
	if _, err := read(tip); err == nil {
		t.Fatal("a log that ends below what was seen was taken")
	}
	world.served.withhold(0)
	expect("whole again")
}

// A key that the hosted store doesn't answer hides the entries it signed, so what was read without it says nothing of the
// merge: home stays as its mark says, whether the log is read whole or on, and the next reading judges.
func TestStorageMergeAMissedKeyIsNoAnswer(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	tablet := world.hosted.device("tablet", world.hosted.ownerMemberId)
	world.hosted.admitDevice(world.hosted.owner, tablet, 0)
	world.retire()
	world.hosted.foldPast(world.hosted.n)
	base := world.hosted.n
	beforeDesignation := world.hosted.log.Pin()
	world.hosted.mustPost(tablet, bridge.SignedType_SIGNED_INDEXER_SET, world.hosted.hostedIndexerSet(world.laptop, false))
	world.publish()
	sent := world.sent()
	world.file(world.laptop, world.laptop)
	world.served.retainedFrom = base
	read := func(log *storageMergeLog) (*ConfigState, error) {
		return log.read(t.Context(), testConfigLogSettings(), world.hosted.networkId, 8, world.served, nil)
	}
	for _, missed := range []testConfigDevice{tablet, world.laptop} {
		for _, readsOn := range []bool{false, true} {
			log := &storageMergeLog{}
			if readsOn {
				world.served.withhold(beforeDesignation.GetVersion() + 1)
				if state, err := read(log); err != nil || state.n != beforeDesignation.GetVersion() {
					t.Fatalf("up to the designation: %v", err)
				}
				world.served.withhold(0)
			}
			world.served.miss(&missed)
			state, err := read(log)
			if state != nil || err == nil {
				t.Fatalf("read on is %v: a log that missed a key is an answer", readsOn)
			}
			world.judge("a key missed", sent, state, storageMergeHomeWaits)
			world.served.miss(nil)
			if state, err = read(log); err != nil {
				t.Fatalf("read on is %v, with every key: %v", readsOn, err)
			}
			world.judge("with every key", sent, state, storageMergeHomeGiven)
		}
	}

	// the same after a restart, the answer to the entry lost
	home := world.atHome()
	home.setMark(sent)
	world.served.miss(&tablet)
	home.reopen()
	if home.look() != storageMergeHomeWaits {
		t.Fatal("a missed key opened a store that was given over")
	}
	home.takes("with a key missed", false)
	world.served.miss(nil)
	if home.look() != storageMergeHomeGiven {
		t.Fatal("home does not see its entry")
	}
	home.takes("with every key", false)
}

// The word of a log that nobody here trusts closes the store to writes and does no more: its own log isn't stopped, and
// once that log is gone the store is in use again, at the next opening too.
func TestStorageMergeAnUntrustedLogIsUndoneWhole(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	// a laptop that isn't paired with the phone
	world.home = newStorageJoinTestNet(t, "merge network", "laptop")
	world.file(world.laptop, world.laptop)
	home := world.atHome()
	home.hostedPlan()
	if home.look() != storageMergeHomeGiven {
		t.Fatal("home stays open under an entry that names it")
	}
	home.takes("by a log that isn't trusted", false)
	if mark := home.mark(); mark == nil || mark.Trusted {
		t.Fatalf("the mark %+v", mark)
	}
	if _, stopped, err := home.service().HostedLogMove(t.Context()); err != nil || stopped {
		t.Fatalf("the store's own log stopped is %v, %v", stopped, err)
	}

	home.reopenOn(newTestConfigProjection(newStorageJoinTestNet(t, "merge network", "somebody else")))
	if home.look() != storageMergeHomeInUse || home.mark() != nil {
		t.Fatalf("the mark outlasts its log: %+v", home.mark())
	}
	home.takes("another log", true)
	home.reopenOn(&testConfigProjection{withheldFrom: 1})
	home.takes("opened again with no answer", true)
}

// A log that nobody here trusts can name any move's id. What another move stopped stays stopped once that log is gone.
func TestStorageMergeAnUntrustedLogTakesNoOtherStopBack(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	// a laptop that isn't paired with the phone
	world.home = newStorageJoinTestNet(t, "merge network", "laptop")
	world.file(world.laptop, world.laptop)
	home := world.atHome()
	home.hostedPlan()
	if home.look() != storageMergeHomeGiven {
		t.Fatal("home stays open under an entry that names it")
	}
	if err := home.service().StopLogForMerge(t.Context(), world.moveId, world.home.log.Pin()); err != nil {
		t.Fatal(err)
	}

	home.reopenOn(newTestConfigProjection(newStorageJoinTestNet(t, "merge network", "somebody else")))
	if home.look() != storageMergeHomeInUse || home.mark() != nil {
		t.Fatalf("the mark outlasts its log: %+v", home.mark())
	}
	if moveId, stopped, err := home.service().HostedLogMove(t.Context()); err != nil || !stopped || moveId != world.moveId {
		t.Fatalf("the other move's stop is %v for %s, %v", stopped, moveId, err)
	}
}

// A laptop that nothing ties to the hosted log enters nothing there until its person compared the number, on this device.
func TestStorageMergeAComparedNumberIsTrust(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	// a laptop that isn't paired with the phone
	world.home = newStorageJoinTestNet(t, "merge network", "laptop")
	home := world.atHome()
	if err := home.give(); !errors.Is(err, ErrStorageMergeNotTrusted) {
		t.Fatalf("given over to a log that nobody here trusts: %v", err)
	}
	home.takes("after the refusal", true)

	number, err := home.sidecar.StorageMergeNumber(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if want, err := SafetyNumber(world.hosted.chain0(), bridge.SigningKeyHash(world.laptop.publicKey())); err != nil || number != want {
		t.Fatalf("the number is %q, want %q, %v", number, want, err)
	}
	if err := home.sidecar.ConfirmStorageMergeNumber(t.Context(), number, SidecarActMcp); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("an agent compared the number: %v", err)
	}
	other, err := SafetyNumber(world.home.chain0(), bridge.SigningKeyHash(world.laptop.publicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if err := home.sidecar.ConfirmStorageMergeNumber(t.Context(), other, SidecarActConfirmed); !errors.Is(err, ErrStorageJoinMismatch) || home.mark() != nil {
		t.Fatalf("another number: %v, the mark %+v", err, home.mark())
	}

	if err := home.sidecar.ConfirmStorageMergeNumber(t.Context(), FormatSafetyNumber(number), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if mark := home.mark(); mark == nil || !mark.Trusted || !mark.valid() || mark.home() != storageMergeHomeInUse {
		t.Fatalf("the mark %+v", mark)
	}
	home.reopen()
	home.takes("after the number", true)
	if number, err := home.sidecar.StorageMergeNumber(t.Context()); err != nil || number != "" {
		t.Fatalf("the number is asked again: %q, %v", number, err)
	}
	if err := home.give(); err != nil {
		t.Fatal(err)
	}
	home.takes("given over", false)
}

// An entry under this device's id and another key isn't this device's word.
func TestStorageMergeAnotherKeyOfThisDeviceIsForeign(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	world.hosted = newStorageJoinTestNet(t, "merge network", "somebody else")
	madeUp := testConfigDevice{sidecarId: world.laptop.sidecarId, memberId: world.laptop.memberId, key: testConfigDeviceKey("another key")}
	world.hosted.admitDevice(world.hosted.owner, madeUp, 0)
	world.hosted.mustPost(world.hosted.owner, bridge.SignedType_SIGNED_INDEXER_SET, world.hosted.hostedIndexerSet(madeUp, false))
	world.file(madeUp, madeUp)
	world.judge("another key's entry", nil, world.hosted.log.State(), storageMergeHomeForeign)
}

// A store that was given over and whose log can't be stopped opens and can be read. It takes no writes.
func TestStorageMergeAStoreWhoseLogCannotStopIsRead(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	home := world.atHome()
	sent := world.sent()
	world.file(world.laptop, world.laptop)
	given := world.judge("the entry stands", sent, world.hosted.log.State(), storageMergeHomeGiven)
	floor := &bridge.AuthPin{Version: world.home.n + 1, Chain: slices.Repeat([]byte{1}, sha256.Size)}
	if err := home.service().ConfigSequencer().RequireRestore(t.Context(), world.home.networkId, floor); err != nil {
		t.Fatal(err)
	}
	home.setMark(given)
	home.reopen()
	home.takes("with a restore due", false)
	if home.look() != storageMergeHomeGiven {
		t.Fatal("a log that can't be stopped opened the store")
	}
	home.takes("after the next look", false)
}

// Once the store at home is given over, the device follows the network's log, by the anchor that the merge's mark holds and
// over a restart, and says and signs with that log's Genesis. What followed its own log is replaced once, also where
// that fails at first, and nothing seals for the store that was given over meanwhile.
func TestADeviceThatGaveItsStoreOverFollowsTheNetworksLog(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	device := newStorageJoinTestDevice(t, world.home.networkId, world.laptop)
	own, network := storageJoinTestGenesis(world.home), storageJoinTestGenesis(world.hosted)
	if err := persistSidecarAnchor(device.sidecar.currentCoreSecrets(), &SidecarAnchor{Source: SidecarAnchorFirstUse, GenesisSha256: own}); err != nil {
		t.Fatal(err)
	}
	device.sidecar.SetCurrentStoreGenesis(own)
	mark := world.sent()
	mark.GivenAt = mark.SeenAt
	keep := func(mark *storageMergeMark) {
		t.Helper()
		if err := device.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreMerge = mark }); err != nil {
			t.Fatal(err)
		}
	}
	keep(mark)
	anchored := func(when string, source SidecarAnchorSource, genesisSha256 []byte) {
		t.Helper()
		follower := &SidecarConfigFollower{sidecar: device.sidecar, settings: DefaultSidecarConfigFollowerSettings()}
		anchor, err := follower.anchor(world.home.networkId)
		if err != nil || anchor.Source != source || !slices.Equal(anchor.GenesisSha256, genesisSha256) ||
			source == SidecarAnchorStoreMerge && !proto.Equal(anchor.Head, mark.seen()) {
			t.Fatalf("%s: the anchor %+v, %v", when, anchor, err)
		}
	}
	anchored("while its own store is in use", SidecarAnchorFirstUse, own)
	hosted := true
	device.limits = &QuotaLimits{Tier: storageTierPro, StorageHosted: &hosted}
	device.sidecar.setStorageLimits(device.limits)
	if _, err := device.sidecar.CompleteStoreMoveTo(StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: network}); err != nil {
		t.Fatal(err)
	}
	anchored("once it was given over", SidecarAnchorStoreMerge, network)
	untrusted := mark.clone()
	untrusted.Trusted, untrusted.Sent = false, false
	keep(untrusted)
	anchored("a log that nobody here trusts", SidecarAnchorFirstUse, own)
	keep(mark)
	device.restart()
	anchored("after a restart", SidecarAnchorStoreMerge, network)
	if genesisSha256, err := device.sidecar.followedGenesis(); err != nil || !slices.Equal(genesisSha256, network) {
		t.Fatalf("the device names the log %x, %v", genesisSha256, err)
	}

	sidecar := device.sidecar
	follow := func(genesisSha256 []byte) *SidecarConfigFollower {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		follower := &SidecarConfigFollower{sidecar: sidecar, ctx: ctx, cancel: cancel, state: NewMonitorValue(SidecarConfigFollowerStanding),
			projection: &sidecarConfigFollowerProjection{genesisChain: [sha256.Size]byte(genesisSha256)}}
		sidecar.configFollower.Store(follower)
		return follower
	}
	paused := func() bool {
		statuses := &sidecar.headCheckStatuses
		statuses.stateLock.Lock()
		defer statuses.stateLock.Unlock()
		return statuses.sealPaused
	}
	mover := &storageTeamMover{sidecar: sidecar}
	failed, starts := errors.New("no client yet"), 0
	previous := follow(own)
	var replacement *SidecarConfigFollower
	previous.args = &SidecarConfigFollowerArgs{PrepareStoreJoin: func() (func() error, error) {
		if !previous.isClosed() || !sidecar.StorageJoinRebinding() || !paused() {
			t.Error("the clients of the store that was given over are replaced while they still work")
		}
		return func() error {
			if starts++; starts == 1 {
				return failed
			}
			replacement = follow(network)
			return nil
		}, nil
	}}
	if err := mover.changeFollower(t.Context(), network); !errors.Is(err, failed) || sidecar.StorageJoinRebinding() || !paused() {
		t.Fatalf("a start that failed: %v, switching %t, sealing paused %t", err, sidecar.StorageJoinRebinding(), paused())
	}
	for range 2 {
		if err := mover.changeFollower(t.Context(), network); err != nil {
			t.Fatal(err)
		}
	}
	if starts != 2 || replacement == nil || sidecar.ConfigFollower() != replacement || !paused() {
		t.Fatalf("%d starts, sealing paused %t", starts, paused())
	}
	mover.followerChanged()
	if err := mover.changeFollower(t.Context(), network); err != nil || starts != 2 || replacement.isClosed() || paused() {
		t.Fatalf("a follower of the network's log was replaced: %v, %d starts, sealing paused %t", err, starts, paused())
	}
}
