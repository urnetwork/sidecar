//go:build !ios_extension && !sidecar_http

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The member id the host goldens hash: bytes 0 to 15.
func testCommunityMemberId(t *testing.T) sidecar.Id {
	t.Helper()
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = byte(i)
	}
	id, err := sidecar.IdFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The host is programs- and the first 8 characters of lowercase, unpadded base32 SHA-256 over the member's 16 bytes
// (QD-1514), and on an island 26 over those bytes and the island's Genesis's SHA-256 (D-PROG-11, QD-1984), which a
// device of the member chooses. The goldens were
// computed apart from this code.
func TestProgramCommunityShareHostGolden(t *testing.T) {
	memberId := testCommunityMemberId(t)
	genesis := sha256.Sum256([]byte("island genesis"))
	otherGenesis := sha256.Sum256([]byte("other island genesis"))
	holderId := sidecar.NewId()
	for _, row := range []struct {
		ref  sidecar.StorageStoreRef
		host string
	}{
		{ref: sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}, host: "programs-xzc4wjqf"},
		// a network store's host is the member's alone, as hosted's, so a store indexer's gathered shares answer there
		{ref: sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork, HolderId: &holderId, GenesisSha256: genesis[:]}, host: "programs-xzc4wjqf"},
		{ref: sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId, GenesisSha256: genesis[:]}, host: "programs-vcuv4wxkisxwrjl67ezadrtdee"},
		{ref: sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId, GenesisSha256: otherGenesis[:]}, host: "programs-ndifnkumaw2zd44ioizgehulrt"},
	} {
		host, err := sidecar.ProgramCommunityShareHost(memberId, row.ref, nil)
		if err != nil || host != row.host {
			t.Errorf("%s store: %q, %v, want %q", row.ref.Mode, host, err, row.host)
		}
	}
	// an island whose Genesis this device has not read makes no host
	unread := sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId}
	if host, err := sidecar.ProgramCommunityShareHost(memberId, unread, nil); host != "" || !errors.Is(err, sidecar.ErrProgramCommunityGenesisUnread) {
		t.Errorf("an unread island's host: %q, %v", host, err)
	}
	settings := sidecar.DefaultProgramSettings()
	settings.HostHashCharCount = 12
	if host, err := sidecar.ProgramCommunityShareHost(memberId, sidecar.StorageStoreRef{}, settings); host != "programs-xzc4wjqfx43l" || err != nil {
		t.Errorf("a 12-character hash: %q, %v", host, err)
	}
	settings.IslandHostHashCharCount = 0
	if host, err := sidecar.ProgramCommunityShareHost(memberId, sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, GenesisSha256: genesis[:]}, settings); host != "" || err == nil {
		t.Errorf("an island's hash of no characters: %q, %v", host, err)
	}
	for _, count := range []int{0, 53} {
		settings.HostHashCharCount = count
		if host, err := sidecar.ProgramCommunityShareHost(memberId, sidecar.StorageStoreRef{}, settings); host != "" || err == nil {
			t.Errorf("a %d-character hash: %q, %v", count, host, err)
		}
	}
	if host, err := sidecar.ProgramCommunityShareHost(sidecar.Id{}, sidecar.StorageStoreRef{}, nil); host != "" || err == nil {
		t.Errorf("no member's host: %q, %v", host, err)
	}
}

// One device of the reader tests: its row and whether it runs ur daemon.
type testCommunityDevice struct {
	id     sidecar.Id
	row    *bridge.SidecarRow
	daemon bool
}

// The rows and daemons of a member's network in which every kind of device stands: the holder, a second desktop, a
// phone, an enclave the holder admitted, an enclave the desktop admitted, a tagged runner, ur.io's page, a paired
// device of another island, a revoked desktop, a parked desktop, and another member's desktop.
type testCommunityNetwork struct {
	memberId sidecar.Id
	holder   testCommunityDevice
	desktop  testCommunityDevice
	phone    testCommunityDevice
	enclave  testCommunityDevice
	// admitted by the desktop, not the holder
	desktopEnclave testCommunityDevice
	tagged         testCommunityDevice
	page           testCommunityDevice
	paired         testCommunityDevice
	revoked        testCommunityDevice
	parked         testCommunityDevice
	stranger       testCommunityDevice
}

func newTestCommunityNetwork() *testCommunityNetwork {
	memberId := sidecar.NewId()
	device := func(daemon bool, change func(row *bridge.SidecarRow)) testCommunityDevice {
		id := sidecar.NewId()
		row := &bridge.SidecarRow{SidecarId: id.Bytes(), MemberId: memberId.Bytes()}
		if change != nil {
			change(row)
		}
		return testCommunityDevice{id: id, row: row, daemon: daemon}
	}
	network := &testCommunityNetwork{memberId: memberId}
	network.holder = device(true, nil)
	network.desktop = device(true, nil)
	network.phone = device(false, nil)
	network.enclave = device(false, func(row *bridge.SidecarRow) {
		// one in the person's own cloud has a disk that outlives it beside the enclave's bit (D-ENC-19)
		row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE | bridge.SidecarCapability_SIDECAR_CAPABILITY_PERSISTENT_DISK)
		row.TagIds = [][]byte{sidecar.EnclaveTagAtom().Bytes(), sidecar.EnclaveIdTagAtom(sidecar.NewId()).Bytes()}
		row.Sponsor = network.memberId.Bytes()
		row.AdmissionSigners = [][]byte{network.holder.id.Bytes()}
	})
	network.desktopEnclave = device(false, func(row *bridge.SidecarRow) {
		row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE)
		row.TagIds = [][]byte{sidecar.EnclaveTagAtom().Bytes(), sidecar.EnclaveIdTagAtom(sidecar.NewId()).Bytes()}
		row.Sponsor = network.memberId.Bytes()
		row.AdmissionSigners = [][]byte{network.desktop.id.Bytes()}
	})
	network.tagged = device(true, func(row *bridge.SidecarRow) {
		row.MemberId = nil
		row.TagIds = [][]byte{sidecar.NewId().Bytes()}
	})
	network.page = device(true, func(row *bridge.SidecarRow) {
		row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	})
	network.paired = device(true, func(row *bridge.SidecarRow) {
		row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
	})
	network.revoked = device(true, func(row *bridge.SidecarRow) { row.RevokedAt = 7 })
	network.parked = device(true, func(row *bridge.SidecarRow) { row.ParkedAt = 7 })
	network.stranger = device(true, func(row *bridge.SidecarRow) { row.MemberId = sidecar.NewId().Bytes() })
	return network
}

func (self *testCommunityNetwork) all() []testCommunityDevice {
	return []testCommunityDevice{
		self.holder, self.desktop, self.phone, self.enclave, self.desktopEnclave, self.tagged, self.page, self.paired,
		self.revoked, self.parked, self.stranger,
	}
}

// The devices of mode's store, its holder the holder.
func (self *testCommunityNetwork) devices(mode sidecar.StorageMode, members ...testCommunityDevice) *sidecar.ProgramCommunityDevices {
	if len(members) == 0 {
		members = self.all()
	}
	genesis := sha256.Sum256([]byte("genesis"))
	ref := sidecar.StorageStoreRef{Mode: mode, GenesisSha256: genesis[:]}
	if mode != sidecar.StorageModeHosted {
		holderId := self.holder.id
		ref.HolderId = &holderId
	}
	daemons := map[sidecar.Id]bool{}
	rows := []*bridge.SidecarRow{}
	for _, device := range members {
		rows = append(rows, device.row)
		daemons[device.id] = device.daemon
	}
	return &sidecar.ProgramCommunityDevices{
		EnclaveVault: func(id sidecar.Id, member sidecar.Id) bool {
			return member == self.memberId && (id == self.enclave.id || id == self.desktopEnclave.id)
		},
		Ref: ref, MemberId: self.memberId, Rows: rows, Daemon: func(sidecarId sidecar.Id) bool { return daemons[sidecarId] },
	}
}

// The ids of readers, sorted.
func testCommunityReaderIds(readers []*sidecar.ProgramCommunityReader) []sidecar.Id {
	ids := []sidecar.Id{}
	for _, reader := range readers {
		ids = append(ids, reader.SidecarId)
	}
	slices.SortFunc(ids, func(a sidecar.Id, b sidecar.Id) int { return a.Cmp(b) })
	return ids
}

func testCommunitySortedIds(ids ...sidecar.Id) []sidecar.Id {
	slices.SortFunc(ids, func(a sidecar.Id, b sidecar.Id) int { return a.Cmp(b) })
	return ids
}

// With a network store, and on hosted, a schedule's runner and a share's server are any of the member's devices
// running ur daemon and their agents' enclaves; never a phone, ur.io's page, a tagged sidecar, a paired device of
// another island, a revoked or parked device, or another member's.
func TestProgramCommunityReadersOfANetworkStore(t *testing.T) {
	network := newTestCommunityNetwork()
	want := testCommunitySortedIds(network.holder.id, network.desktop.id, network.enclave.id, network.desktopEnclave.id)
	for _, mode := range []sidecar.StorageMode{sidecar.StorageModeNetwork, sidecar.StorageModeHosted} {
		readers := sidecar.ProgramCommunityReaders(network.devices(mode))
		if got := testCommunityReaderIds(readers); !slices.Equal(got, want) {
			t.Fatalf("%s store's readers: %v, want %v", mode, got, want)
		}
		for _, reader := range readers {
			enclave := reader.SidecarId == network.enclave.id || reader.SidecarId == network.desktopEnclave.id
			switch {
			case enclave && (reader.Kind != sidecar.ProgramCommunityReaderEnclave || !reader.AlwaysOn):
				t.Errorf("%s store: the enclave %+v", mode, reader)
			case !enclave && (reader.Kind != sidecar.ProgramCommunityReaderDaemon || reader.AlwaysOn):
				t.Errorf("%s store: the desktop %+v", mode, reader)
			case reader.Holder != (mode == sidecar.StorageModeNetwork && reader.SidecarId == network.holder.id):
				t.Errorf("%s store: %+v names the holder wrongly", mode, reader)
			}
		}
	}
	// a device that does not say it runs ur daemon is no reader, and nil names none
	devices := network.devices(sidecar.StorageModeNetwork)
	devices.Daemon = nil
	if got := testCommunityReaderIds(sidecar.ProgramCommunityReaders(devices)); !slices.Equal(got, testCommunitySortedIds(network.enclave.id, network.desktopEnclave.id)) {
		t.Errorf("readers with no daemon named: %v", got)
	}
	if readers := sidecar.ProgramCommunityReaders(nil); len(readers) != 0 {
		t.Errorf("readers of nothing: %v", readers)
	}
}

// On an island only its own device, where it runs ur daemon, and the enclaves it admitted read the island's store; a
// phone's island has only its enclaves, and an island no device holds has none.
func TestProgramCommunityReadersOfAnIsland(t *testing.T) {
	network := newTestCommunityNetwork()
	readers := sidecar.ProgramCommunityReaders(network.devices(sidecar.StorageModeIsland))
	if got, want := testCommunityReaderIds(readers), testCommunitySortedIds(network.holder.id, network.enclave.id); !slices.Equal(got, want) {
		t.Fatalf("the island's readers: %v, want %v", got, want)
	}
	for _, reader := range readers {
		if reader.SidecarId == network.holder.id && !reader.Holder {
			t.Errorf("the island's own device does not read as its holder: %+v", reader)
		}
	}
	// a phone's island: no daemon there, so only the enclave it admitted
	phone := network.devices(sidecar.StorageModeIsland)
	holderDaemon := phone.Daemon
	phone.Daemon = func(sidecarId sidecar.Id) bool { return sidecarId != network.holder.id && holderDaemon(sidecarId) }
	if got := testCommunityReaderIds(sidecar.ProgramCommunityReaders(phone)); !slices.Equal(got, []sidecar.Id{network.enclave.id}) {
		t.Errorf("a phone's island's readers: %v", got)
	}
	unheld := network.devices(sidecar.StorageModeIsland)
	unheld.Ref.HolderId = nil
	if readers := sidecar.ProgramCommunityReaders(unheld); len(readers) != 0 {
		t.Errorf("an island no device holds has readers: %v", readers)
	}
}

// A schedule naming a device that does not read the store is never armed there: another island's device, a phone,
// a tagged sidecar, a revoked runner.
func TestProgramCommunityMayRunRefusesNonReaders(t *testing.T) {
	network := newTestCommunityNetwork()
	island := network.devices(sidecar.StorageModeIsland)
	if err := sidecar.ProgramCommunityMayRun(island, network.holder.id); err != nil {
		t.Errorf("the island's own device: %v", err)
	}
	if err := sidecar.ProgramCommunityMayRun(island, network.enclave.id); err != nil {
		t.Errorf("the island's enclave: %v", err)
	}
	for name, device := range map[string]testCommunityDevice{
		"another desktop on an island": network.desktop, "an enclave another device admitted": network.desktopEnclave,
		"a phone": network.phone, "a tagged sidecar": network.tagged, "ur.io's page": network.page,
		"a paired device": network.paired, "a revoked runner": network.revoked, "another member's device": network.stranger,
	} {
		if err := sidecar.ProgramCommunityMayRun(island, device.id); !errors.Is(err, sidecar.ErrProgramCommunityNotReader) {
			t.Errorf("%s ran: %v", name, err)
		}
	}
	if err := sidecar.ProgramCommunityMayRun(network.devices(sidecar.StorageModeNetwork), network.desktop.id); err != nil {
		t.Errorf("a second desktop on a network store: %v", err)
	}
	if err := sidecar.ProgramCommunityMayRun(network.devices(sidecar.StorageModeNetwork), network.phone.id); !errors.Is(err, sidecar.ErrProgramCommunityNotReader) {
		t.Errorf("a phone on a network store ran: %v", err)
	}
}

// The share sheet names the devices that serve a share, an enclave first, and warns where none is always on, or where
// none serves it at all, an island's until a store indexer gathers it.
func TestProgramCommunityServingDevices(t *testing.T) {
	network := newTestCommunityNetwork()
	serving := sidecar.ProgramCommunityServingDevices(network.devices(sidecar.StorageModeIsland))
	if serving.Warning != "" || len(serving.Readers) != 2 || serving.Readers[0].SidecarId != network.enclave.id {
		t.Errorf("an island with an enclave: %+v", serving)
	}
	desktops := sidecar.ProgramCommunityServingDevices(network.devices(sidecar.StorageModeNetwork, network.holder, network.desktop, network.phone))
	if desktops.Warning != sidecar.ProgramCommunityServingNoneAlwaysOn || len(desktops.Readers) != 2 || desktops.UntilIndexer {
		t.Errorf("desktops alone: %+v", desktops)
	}
	phoneIsland := network.devices(sidecar.StorageModeIsland, network.holder, network.desktop)
	phoneIsland.Daemon = func(sidecarId sidecar.Id) bool { return false }
	none := sidecar.ProgramCommunityServingDevices(phoneIsland)
	if none.Warning != sidecar.ProgramCommunityServingNone || len(none.Readers) != 0 || !none.UntilIndexer {
		t.Errorf("a phone's island: %+v", none)
	}
	nobody := sidecar.ProgramCommunityServingDevices(network.devices(sidecar.StorageModeNetwork, network.phone, network.tagged))
	if nobody.Warning != sidecar.ProgramCommunityServingNone || nobody.UntilIndexer {
		t.Errorf("a network store with no reader: %+v", nobody)
	}
}

// On a phone the sheet names another device of the member's that answers on their share host now. What isn't known,
// a listener that takes no visitor, and a device that is not the member's own standing one never become "it answers".
func TestProgramCommunityServingByAnotherDevice(t *testing.T) {
	network := newTestCommunityNetwork()
	serving := func(listeners ...*sidecar.SocketListenerInfo) *sidecar.ProgramCommunityServing {
		listening := sidecar.ProgramShareListeningForTest(&sidecar.SocketListeners{Listeners: listeners})
		devices := network.devices(sidecar.StorageModeNetwork, network.holder, network.desktop, network.phone, network.page, network.revoked, network.parked, network.stranger)
		devices.Daemon = func(sidecarId sidecar.Id) bool { return listening[sidecarId] }
		return sidecar.ProgramCommunityServingDevices(devices)
	}
	for name, listeners := range map[string][]*sidecar.SocketListenerInfo{
		"none":           nil,
		"not serving":    {{SidecarId: network.desktop.id}},
		"draining":       {{SidecarId: network.desktop.id, Serving: true, Draining: true}},
		"revoked":        {{SidecarId: network.revoked.id, Serving: true}},
		"parked":         {{SidecarId: network.parked.id, Serving: true}},
		"another member": {{SidecarId: network.stranger.id, Serving: true}},
		"not listed":     {{SidecarId: sidecar.NewId(), Serving: true}},
	} {
		if got := serving(listeners...); got.Warning != sidecar.ProgramCommunityServingNone || len(got.Readers) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	got := serving(&sidecar.SocketListenerInfo{SidecarId: network.stranger.id, Serving: true}, &sidecar.SocketListenerInfo{SidecarId: network.desktop.id, Serving: true})
	if got.Warning != sidecar.ProgramCommunityServingNoneAlwaysOn || len(got.Readers) != 1 || got.Readers[0].SidecarId != network.desktop.id {
		t.Errorf("a desktop that answers: %+v", got)
	}
}

// The streams of a store whose holder may be away: every read answers EVS_HOLDER_OFFLINE while it is.
type testCommunityAwayStreams struct {
	sidecar.RecordStreams
	holderId sidecar.Id
	away     atomic.Bool
}

// The dial's own error under EVS_HOLDER_OFFLINE.
var errTestCommunityHolderDial = errors.New("the holder's socket did not answer")

func (self *testCommunityAwayStreams) offline() error {
	return &sidecar.EvsHolderOfflineError{HolderId: self.holderId, Since: time.Unix(0, 0), Err: errTestCommunityHolderDial}
}

func (self *testCommunityAwayStreams) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	if self.away.Load() {
		return nil, self.offline()
	}
	return self.RecordStreams.Streams(ctx, repoId)
}

func (self *testCommunityAwayStreams) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	if self.away.Load() {
		return nil, self.offline()
	}
	return self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
}

// The standing world's streams behind a holder that can go away.
func testCommunityAway(world *testStandingWorld) *testCommunityAwayStreams {
	away := &testCommunityAwayStreams{RecordStreams: world.device.tap.RecordStreams, holderId: sidecar.NewId()}
	world.device.tap.RecordStreams = away
	return away
}

// A runner reads the schedules naming it from the store, and while the store's holder is away from what it last
// verified, so a schedule runs from the cache; a schedule naming another runner is not its, and a runner that read
// nothing of the vault before the holder went away is refused rather than told it has none.
func TestProgramCommunityScheduleRunsFromTheCache(t *testing.T) {
	world := newTestStandingWorld(t)
	away := testCommunityAway(world)
	filed := world.approve(world.review(world.request()))
	if filed == nil {
		t.Fatal("no schedule filed")
	}
	runner := world.device.sidecarId
	read, err := world.store.CommunityRunnerSchedules(t.Context(), runner)
	if err != nil || read.FromCache || len(read.Schedules) != 1 {
		t.Fatalf("the runner's read from the store: %+v, %v", read, err)
	}
	schedule := read.Schedules[0]
	if schedule.ProgramId != world.program.Id || schedule.Body.GetTrigger() != "weekly mon,tue,wed,thu,fri 07:00" ||
		schedule.Body.GetZone() != "Europe/Lisbon" {
		t.Errorf("the schedule read: %+v", schedule.Body)
	}
	trigger, err := sidecar.ParseProgramTrigger(schedule.Body.GetTrigger(), schedule.Body.GetZone(), nil)
	if err != nil {
		t.Fatal(err)
	}
	away.away.Store(true)
	cached, err := world.store.CommunityRunnerSchedules(t.Context(), runner)
	if err != nil || !cached.FromCache || len(cached.Schedules) != 1 || cached.Schedules[0].ScheduleId != schedule.ScheduleId ||
		cached.Schedules[0].EntryId != schedule.EntryId {
		t.Fatalf("the runner's read while the holder is away: %+v, %v", cached, err)
	}
	// the cached schedule's next fire is the store's
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	next, ok := trigger.Next(now)
	cachedTrigger, err := sidecar.ParseProgramTrigger(cached.Schedules[0].Body.GetTrigger(), cached.Schedules[0].Body.GetZone(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cachedNext, cachedOk := cachedTrigger.Next(now); !ok || !cachedOk || !cachedNext.Equal(next) {
		t.Errorf("the cached schedule fires at %v, the store's at %v", cachedNext, next)
	}
	// another runner's read finds nothing of this schedule
	if other, err := world.store.CommunityRunnerSchedules(t.Context(), sidecar.NewId()); err != nil || len(other.Schedules) != 0 {
		t.Errorf("another runner's read: %+v, %v", other, err)
	}
	// a schedule write never takes the cache: its limit check needs the holder
	request := world.request()
	request.ScheduleId = sidecar.Id{}
	if review, err := world.standing.Review(t.Context(), request); err == nil {
		world.gate.approved = true
		if _, err := world.standing.File(t.Context(), review); err == nil {
			t.Error("a schedule was filed while the holder was away")
		}
	}
	// a new life of the daemon, the holder still away: nothing verified, nothing cached
	fresh := testOpenProgramStore(t, world.device.cold())
	if _, err := fresh.CommunityRunnerSchedules(t.Context(), runner); !errors.Is(err, sidecar.ErrProgramCommunityNothingCached) ||
		!errors.Is(err, sidecar.ErrEvsHolderOffline) {
		t.Errorf("a runner with nothing cached: %v", err)
	}
	// another failure is no reason to read the cache
	away.away.Store(false)
	world.device.tap.setDown(true)
	if _, err := world.store.CommunityRunnerSchedules(t.Context(), runner); err == nil || errors.Is(err, sidecar.ErrProgramCommunityNothingCached) {
		t.Errorf("a runner's read with evs down: %v", err)
	}
	world.device.tap.setDown(false)
	back, err := world.store.CommunityRunnerSchedules(t.Context(), runner)
	if err != nil || back.FromCache || len(back.Schedules) != 1 {
		t.Errorf("the runner's read once the holder is back: %+v, %v", back, err)
	}
}

// A kind-60 version written straight to the vault, as PROG-M13-15's effect will write it, and landed.
func testCommunityPutShare(t *testing.T, world *testStandingWorld, body *protocol.ProgramShareBody) sidecar.Id {
	t.Helper()
	actionId := make([]byte, 32)
	if _, err := rand.Read(actionId); err != nil {
		t.Fatal(err)
	}
	vaultId := world.records.vaultId
	refs, err := world.record.Writer().Append(&sidecar.RecordDraft{
		Kind: sidecar.RecordKindProgramShare, Source: sidecar.RecordSourceApprover, NoSession: true, Body: body,
		LogId: &vaultId, ActionId: actionId,
	})
	if err != nil || len(refs) != 1 {
		t.Fatalf("write a share: %v, %v", refs, err)
	}
	if err := world.record.Land(t.Context(), refs); err != nil {
		t.Fatal(err)
	}
	return refs[0].EntryId
}

// A serving device registers every host its readable active shares name, an island's host among them, from the
// store or, while the holder is away, from its cache; a revoked share, a share whose line forks into two that say
// different things and one that changes host register nothing. Two devices that narrow a share apart leave it served, to
// the members.
func TestProgramCommunityShareHostsFromTheCache(t *testing.T) {
	world := newTestStandingWorld(t)
	away := testCommunityAway(world)
	memberId := world.records.memberId
	genesis := sha256.Sum256([]byte("an island's genesis"))
	islandHost, err := sidecar.ProgramCommunityShareHost(memberId, sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, GenesisSha256: genesis[:]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	networkHost, err := sidecar.ProgramCommunityShareHost(memberId, sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork}, nil)
	if err != nil || islandHost == networkHost {
		t.Fatalf("hosts %q and %q, %v", islandHost, networkHost, err)
	}
	put := func(host string, replaces *sidecar.Id, shareId []byte, change func(body *protocol.ProgramShareBody)) sidecar.Id {
		body := &protocol.ProgramShareBody{
			ShareId: shareId, ProgramId: world.program.Id.Bytes(), Host: host, Piece: 1, CreatedMillis: 1,
		}
		if replaces != nil {
			body.Replaces = replaces.Bytes()
		}
		change(body)
		return testCommunityPutShare(t, world, body)
	}
	share := func(host string, replaces *sidecar.Id, shareId []byte, revoked int64) sidecar.Id {
		return put(host, replaces, shareId, func(body *protocol.ProgramShareBody) { body.RevokedMillis = revoked })
	}
	audience := func(audience uint32) func(body *protocol.ProgramShareBody) {
		return func(body *protocol.ProgramShareBody) { body.Audience = audience }
	}
	newShareId := func() []byte { return sidecar.NewId().Bytes() }
	// an island's share, gathered into the network's store, and a share made there: both answer
	share(islandHost, nil, newShareId(), 0)
	madeHere := newShareId()
	first := share(networkHost, nil, madeHere, 0)
	share(networkHost, &first, madeHere, 0)
	// a revoked share: its first version, and its revocation
	revokedId := newShareId()
	revokedFirst := share("programs-revoked", nil, revokedId, 0)
	share("programs-revoked", &revokedFirst, revokedId, 2)
	// a share whose line forks: two versions replace its first and do not say the same share
	forkedId := newShareId()
	forkedFirst := share("programs-forked1", nil, forkedId, 0)
	share("programs-forked1", &forkedFirst, forkedId, 0)
	put("programs-forked1", &forkedFirst, forkedId, func(body *protocol.ProgramShareBody) { body.Description = "Another." })
	// a share with any URnetwork account that two devices narrowed apart, and one nothing narrowed
	narrowedId, wideId := newShareId(), newShareId()
	narrowedFirst := put("programs-narrow01", nil, narrowedId, audience(sidecar.ProgramShareAudienceAnyone))
	put("programs-narrow01", &narrowedFirst, narrowedId, audience(sidecar.ProgramShareAudienceTeam))
	put("programs-narrow01", &narrowedFirst, narrowedId, audience(sidecar.ProgramShareAudienceTeam))
	put("programs-wide0001", nil, wideId, audience(sidecar.ProgramShareAudienceAnyone))
	// a share whose later version names another host
	movedId := newShareId()
	movedFirst := share("programs-moved01", nil, movedId, 0)
	share("programs-moved02", &movedFirst, movedId, 0)
	// a host that is no share host
	share("mta-sts", nil, newShareId(), 0)
	want := []string{islandHost, networkHost, "programs-narrow01", "programs-wide0001"}
	slices.Sort(want)
	hosts, err := world.store.CommunityShareHosts(t.Context())
	if err != nil || hosts.FromCache || !slices.Equal(hosts.Hosts, want) {
		t.Fatalf("the hosts from the store: %+v, %v, want %v", hosts, err, want)
	}
	requireAudiences := func(label string) {
		t.Helper()
		shares, err := world.store.CommunityShares(t.Context())
		if err != nil || len(shares.Shares) != len(want) {
			t.Fatalf("the shares %s: %+v, %v", label, shares, err)
		}
		for _, share := range shares.Shares {
			// every share but one is the members', the two that name no audience among them
			want := sidecar.ProgramShareAudienceTeam
			if bytes.Equal(share.Body.GetShareId(), wideId) {
				want = sidecar.ProgramShareAudienceAnyone
			}
			if share.Audience != want {
				t.Errorf("%s, the share on %s is for audience %d, want %d", label, share.Body.GetHost(), share.Audience, want)
			}
		}
	}
	requireAudiences("from the store")
	away.away.Store(true)
	requireAudiences("while the holder is away")
	cached, err := world.store.CommunityShareHosts(t.Context())
	if err != nil || !cached.FromCache || !slices.Equal(cached.Hosts, want) {
		t.Fatalf("the hosts while the holder is away: %+v, %v", cached, err)
	}
	fresh := testOpenProgramStore(t, world.device.cold())
	if _, err := fresh.CommunityShareHosts(t.Context()); !errors.Is(err, sidecar.ErrProgramCommunityNothingCached) {
		t.Errorf("hosts with nothing cached: %v", err)
	}
}

// A capability bit alone is not an agents' admission. It must never be
// promoted to a runner, even where its untagged device also has a daemon.
func TestProgramCommunityRefuseBareEnclave(t *testing.T) {
	network := newTestCommunityNetwork()
	network.enclave.row.TagIds = nil
	network.enclave.daemon = true
	devices := network.devices(sidecar.StorageModeHosted, network.enclave)
	if got := sidecar.ProgramCommunityReaders(devices); len(got) != 0 {
		t.Fatal("a lone capability bit selected a runner", got)
	}
	if err := sidecar.ProgramCommunityMayRun(devices, network.enclave.id); !errors.Is(err, sidecar.ErrProgramCommunityNotReader) {
		t.Fatal("bare bit 3", err)
	}
}

// Neither the row alone nor the sponsor alone determines a vault reader.
func TestProgramCommunityEnclaveNeedsProof(t *testing.T) {
	network := newTestCommunityNetwork()
	devices := network.devices(sidecar.StorageModeHosted, network.enclave)
	if err := sidecar.ProgramCommunityMayRun(devices, network.enclave.id); err != nil {
		t.Fatal(err)
	}
	devices.EnclaveVault = nil
	if err := sidecar.ProgramCommunityMayRun(devices, network.enclave.id); !errors.Is(err, sidecar.ErrProgramCommunityNotReader) {
		t.Fatal("missing vault proof", err)
	}
	devices.EnclaveVault = func(id sidecar.Id, member sidecar.Id) bool { return id == network.desktopEnclave.id }
	if err := sidecar.ProgramCommunityMayRun(devices, network.enclave.id); !errors.Is(err, sidecar.ErrProgramCommunityNotReader) {
		t.Fatal("proof named a different runner", err)
	}
	devices = network.devices(sidecar.StorageModeHosted, network.enclave)
	network.enclave.row.Sponsor = sidecar.NewId().Bytes()
	if err := sidecar.ProgramCommunityMayRun(devices, network.enclave.id); !errors.Is(err, sidecar.ErrProgramCommunityNotReader) {
		t.Fatal("proof named a different sponsor", err)
	}
}
