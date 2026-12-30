//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a whole move reads of api after an answer that did not say (storage_migrate_whole_access.go's back and unclear
// rows; §7.9's upgrade row; D-TEAM-36), and when an upgrade's move is due (storage_migrate_upgrade.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api's adopted log by entry, or its refusal.
type testConfigAdopter struct {
	genesis []byte
	entries [][]byte
	err     error
}

var _ ConfigLogAdopter = (*testConfigAdopter)(nil)

// Refused: nothing is posted here.
func (self *testConfigAdopter) PostConfigAdopt(ctx context.Context, adoption *ConfigAdoption) (*bridge.AuthPin, error) {
	return nil, errors.New("this test reads alone")
}

// The entries as one page, or the refusal.
func (self *testConfigAdopter) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	if self.err != nil {
		return nil, self.err
	}
	projection := &ConfigProjection{}
	if len(self.entries) == 0 {
		return projection, nil
	}
	projection.Tip = &bridge.AuthPin{Version: uint64(len(self.entries)), Chain: bytes.Repeat([]byte{1}, 32)}
	if after == 0 {
		projection.SignedGenesis = self.genesis
	}
	projection.Entries = self.entries[min(after, uint64(len(self.entries))):]
	return projection, nil
}

// Only an answer that says no is a refusal of an adoption. A lost one, or one that may have come after the write, is
// none.
func TestStorageWholeAdoptRefusalsAreOnlyDefiniteAnswers(t *testing.T) {
	for status, want := range map[int]bool{
		http.StatusForbidden: true, http.StatusConflict: true, http.StatusBadRequest: true,
		http.StatusUnauthorized: false, http.StatusTooManyRequests: false, http.StatusRequestTimeout: false,
		http.StatusServiceUnavailable: false, http.StatusInternalServerError: false,
	} {
		if got := configAdoptRefused(&SidecarApiError{Status: status}); got != want {
			t.Errorf("%d read as refused %t", status, got)
		}
	}
	if configAdoptRefused(errors.New("the connection closed")) {
		t.Error("a lost answer read as a refusal")
	}
}

// A plan that hosts the network's storage records no move: the storage's page offers it, and a row that nobody said yes to
// would stand before the person's own (StorageMoves.Start). The join's look at api's own log, for another store's log to
// merge into (storage_join_hosted.go), asks once an interval at most.
func TestAPlanRecordsNoMoveUpByItself(t *testing.T) {
	net := newTestConfigNet(t)
	device := newStorageJoinTestDeviceWith(t, net.networkId, net.owner, &QuotaLimits{Tier: "team"})
	clock := &identityTestClock{current: time.UnixMilli(net.timeMs)}
	device.sidecar.clock = clock
	asked, status := 0, http.StatusOK
	answered := `{"entries":[],"rows":[],"genesis":"bm90IHRoaXMgbG9n","tip":{"n":1,"chain":"` + strings.Repeat("A", 43) + `="}}`
	device.sidecar.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{
		answer: func(request *http.Request, requestBody []byte) (*http.Response, error) {
			if strings.HasSuffix(request.URL.Path, "/network/config/projection") {
				asked++
			}
			return syntheticResponse(request, status, answered, nil), nil
		},
	})
	component := newTestStorageComponent(t, device.sidecar, false)
	device.sidecar.leg = &sidecarConnectLeg{sidecar: device.sidecar, components: []SidecarComponent{component}}
	thisId := net.owner.sidecarId
	tracker := device.sidecar.storeTracker()
	tracker.stateLock.Lock()
	tracker.inUse = StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: storageJoinTestGenesis(net)}
	tracker.initialized, tracker.provisional = true, false
	tracker.stateLock.Unlock()
	offered := func() []*SidecarMigration {
		t.Helper()
		device.sidecar.storageJoinPass(t.Context())
		if _, err := device.sidecar.ProposeStorageMoves(t.Context()); err != nil && !errors.Is(err, ErrStorageMigrationState) {
			t.Logf("nothing was proposed: %s", err)
		}
		migrations, err := device.sidecar.StorageMigrations().List()
		if err != nil {
			t.Fatal(err)
		}
		return migrations
	}
	if moves := offered(); len(moves) != 0 || asked != 0 {
		t.Fatalf("before the log stands the device recorded %d moves and asked api %d times", len(moves), asked)
	}
	device.ownIsland(net)
	if moves := offered(); len(moves) != 0 || asked != 1 {
		t.Fatalf("with another log at api the device recorded %d moves, api asked %d times", len(moves), asked)
	}
	// the device enrolled at home before the plan, so its store keeps the log and api holds none of it
	status, answered = http.StatusConflict, `{"code":"local_store"}`
	if moves := offered(); len(moves) != 0 || asked != 1 {
		t.Fatalf("api was asked %d times inside one interval, %d moves", asked, len(moves))
	}
	_, settings := device.sidecar.storageJoinSettings()
	clock.advance(settings.ListenersListInterval)
	for range 2 {
		if moves := offered(); len(moves) != 0 {
			t.Fatalf("once the log stands the device recorded %+v", moves)
		}
		if asked != 2 {
			t.Fatalf("api was asked %d times in two intervals", asked)
		}
	}
}

// A move down is due only on the device whose store the tier names while its clients use the hosted store.
func TestStorageMoveDowngradeProposal(t *testing.T) {
	net := newTestConfigNet(t)
	state := net.log.State()
	thisId, otherId := net.owner.sidecarId, NewId()
	hosted := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Clone(state.genesisChain[:])}
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeNetwork} {
		current := StorageStoreRef{Mode: mode, HolderId: &thisId}
		proposal := storageMoveDowngradeProposal(thisId, current, hosted, true, state)
		if proposal == nil || proposal.Reason != SidecarMigrationDowngrade || !storageRefHosted(proposal.Source) || len(proposal.Destinations) != 1 ||
			proposal.Destinations[0].Mode != mode || storageMigrateHolder(proposal.Destinations[0]) != thisId {
			t.Fatalf("the move down to a held %s: %+v", mode, proposal)
		}
		if err := storageWholeBuilt(proposal.Source, proposal.Destinations[0]); err != nil {
			t.Fatalf("the proposed move down has no run: %v", err)
		}
	}
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId}
	other := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &otherId}
	for name, proposal := range map[string]*StorageMigrationProposal{
		"before the store in use was read":    storageMoveDowngradeProposal(thisId, island, hosted, false, state),
		"to another device's network store":   storageMoveDowngradeProposal(thisId, other, hosted, true, state),
		"while the tier names the hosted one": storageMoveDowngradeProposal(thisId, hosted, hosted, true, state),
		"once the island is in use":           storageMoveDowngradeProposal(thisId, island, island, true, state),
		"under another log": storageMoveDowngradeProposal(thisId, island,
			StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: bytes.Repeat([]byte{7}, 32)}, true, state),
	} {
		if proposal != nil {
			t.Errorf("a move down %s: %+v", name, proposal)
		}
	}
	if storageWholeBuilt(hosted, StorageStoreRef{Mode: StorageModeIsland, GenesisSha256: hosted.GenesisSha256}) == nil {
		t.Error("a move down to no named holder has a run")
	}
}

// A storage that comes home from our servers while the log names devices whose storage was on its way there takes those names
// off the log at its end, once: the storage may go to another device of the network then, and each of them may be removed. The
// first of them only cleans up by then. It keeps its name where our servers never held one of the network's folders, which may
// be on that device alone, and so does one that had given its store over, for what it brought is told by it.
func TestAStorageBroughtHomeNamesNobodyOnTheWayToOurServers(t *testing.T) {
	for _, c := range []struct {
		name string
		// The device named first: its store went to our servers whole, or it gave its own over.
		first bool
		gives bool
		// A folder of the log that our servers never held.
		unplaced bool
		// How many designations end, and whether the first device's stands.
		ends   int
		stands bool
	}{
		{name: "two devices wait", ends: 2},
		{name: "a device gave its store over", gives: true, ends: 2, stands: true},
		{name: "the first device only cleans up", first: true, ends: 3},
		{name: "a folder is on the first device alone", first: true, unplaced: true, ends: 2, stands: true},
	} {
		log := newStoreDesignationLogTest(t)
		log.bringsFiles(t)
		net, first, unplaced := log.net, testConfigDevice{}, []Id{}
		if c.first || c.gives {
			first = net.designated("the desktop that had the storage")
		}
		if c.gives {
			net.mustPost(first, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedMergeSet(first, "the desktop's store"))
		}
		if c.unplaced {
			unplaced = append(unplaced, net.createGeneralRepo("the photos"))
		}
		laptop, tablet := net.designated("the laptop that waits"), net.designated("the tablet that waits")
		log.follow()
		genesis := bytes.Clone(net.log.State().genesisChain[:])
		home := StorageStoreRef{Mode: StorageModeIsland, HolderId: &log.signer.sidecarId, GenesisSha256: genesis}
		kept := storageStateStoreRef(home.clone())
		if err := errors.Join(log.sidecar.BeginStoreMoveDurably(), log.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
			record.StoreArriving = &kept
		})); err != nil {
			t.Fatal(err)
		}
		goesUp := func() bool {
			return (&storageHomeStanding{state: net.log.State(), inUse: home}).goesUp()
		}
		held := laptop
		if c.first || c.gives {
			held = first
		}
		if !goesUp() || checkDeviceRevokeMoving(net.log.State(), held.sidecarId, DeviceRevokeLost) == nil {
			t.Fatalf("CONTROL FAILED: %s: the devices that the log names hold nothing back", c.name)
		}

		access, err := openStorageWholeAccess(t.Context(), log.sidecar, StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: genesis}, home, false)
		if err != nil {
			t.Fatal(err)
		}
		if access.Leaves == nil {
			t.Fatal("the move home ends nothing that the log says of other devices")
		}
		for again := range 2 {
			// the store in use stays api's, which hears the statements here: nothing serves the one at home
			if err := access.Leaves(t.Context(), unplaced); err != nil {
				t.Fatalf("%s: the end of the move: %v", c.name, err)
			}
			posts := len(log.deltaApi.postsSoFar())
			if posts != c.ends {
				t.Fatalf("%s: %d statements after end %d, not the ends of %d designations", c.name, posts, again+1, c.ends)
			}
			if again == 0 {
				for index := range posts {
					log.land(t, index)
				}
				log.follow()
			}
		}
		state := net.log.State()
		if stands := hostedStorageComesFrom(state, first.sidecarId); stands != c.stands || goesUp() != c.stands {
			t.Errorf("%s: the first device's name stands %t, and the storage is on its way to our servers %t", c.name, stands, goesUp())
		}
		for _, device := range []testConfigDevice{laptop, tablet} {
			if err := checkDeviceRevokeMoving(state, device.sidecarId, DeviceRevokeLost); err != nil {
				t.Errorf("%s: one that brought nothing can't be removed: %v", c.name, err)
			}
		}
		if err := checkDeviceRevokeMoving(state, first.sidecarId, DeviceRevokeLost); c.unplaced && err == nil {
			t.Errorf("%s: that device may be removed with the folder", c.name)
		}
	}
}

// A log whose sequencer answers a release as the test says.
type testLogReleaser struct {
	ConfigProjectionReader
	release func(tip *bridge.AuthPin) (*bridge.AuthPin, error)
}

// The test's answer.
func (self *testLogReleaser) PostConfigRelease(ctx context.Context, tip *bridge.AuthPin) (*bridge.AuthPin, error) {
	return self.release(tip)
}

// A move asks its own store first: one that does not take the log's run leaves the source sequencing it, to be given
// back, and once the source has stopped no failure to write the run gives the store back.
func TestStorageWholeStopsNoLogItsStoreRefuses(t *testing.T) {
	net := newStorageJoinTestNet(t, "network of a held store", "owner")
	ctx, networkId := t.Context(), net.networkId
	device := newStorageJoinTestDevice(t, networkId, net.owner)
	device.sidecar.clock = &identityTestClock{current: time.UnixMilli(net.timeMs)}
	setTestStorageMode(t, device.sidecar, StorageModeIsland, net.owner.sidecarId)
	component := newTestStorageComponent(t, device.sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: networkId, Log: device.sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the island did not open")
	}
	sequencer := service.ConfigSequencer()
	run, err := verifyConfigAdoptRun(sequencer.settings.Verifier, net.signedGenesis, net.entries, maps.Clone(net.source.rows))
	if err != nil {
		t.Fatal(err)
	}
	run.descended = true
	if err := sequencer.WriteRun(ctx, networkId, run); err != nil {
		t.Fatal(err)
	}
	asked := 0
	whole := &storageWholeDown{
		service: service,
		source:  StorageStoreRef{Mode: StorageModeHosted},
		log: &testLogReleaser{release: func(tip *bridge.AuthPin) (*bridge.AuthPin, error) {
			asked += 1
			return tip, nil
		}},
	}
	if _, err := sequencer.StopMoved(ctx, networkId, NewId()); err != nil {
		t.Fatal(err)
	}
	if _, err := whole.askRelease(ctx, run); !errors.Is(err, errStorageWholeNotTaken) || !storageWholeRunRefused(err) || asked != 0 {
		t.Fatalf("a log this device's store refuses was stopped %d times: %v", asked, err)
	}
	if err := whole.writeReleased(ctx, run); !configLogMoved(err) || storageWholeRunRefused(err) {
		t.Fatalf("a released run not written here gives the store back: %v", err)
	}
	if err := sequencer.ContinueMoved(ctx, networkId); err != nil {
		t.Fatal(err)
	}
	if tip, err := whole.askRelease(ctx, run); err != nil || asked != 1 || !proto.Equal(tip, run.Tip()) {
		t.Fatalf("a log this device's store takes was stopped %d times at %v: %v", asked, tip, err)
	}
}

// A kill can fall between the log's writing here and the migration's record of it, and other devices may have filed here
// since: the next run finds the log held past the tip this device verified and asks its source for nothing.
func TestStorageWholeTakesALogItsStoreHoldsNoSecondTime(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	net.consentedMember("m")
	net.fold(net.owner, net.n, 2)
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	ctx, networkId := t.Context(), net.networkId
	device := newStorageJoinTestDevice(t, networkId, net.owner)
	device.sidecar.clock = &identityTestClock{current: time.UnixMilli(net.timeMs)}
	setTestStorageMode(t, device.sidecar, StorageModeIsland, net.owner.sidecarId)
	follower := device.sidecar.ConfigFollower()
	func() {
		follower.stateLock.Lock()
		defer follower.stateLock.Unlock()
		follower.client = client
	}()
	follower.moveTo(SidecarConfigFollowerStanding, "")
	component := newTestStorageComponent(t, device.sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: networkId, Log: device.sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the island did not open")
	}
	read := errors.New("the source was asked for its log")
	whole := &storageWholeDown{
		sidecar: device.sidecar, service: service, source: StorageStoreRef{Mode: StorageModeHosted},
		log: &testLogReleaser{ConfigProjectionReader: &testConfigAdopter{err: read}},
	}
	if run, err := whole.readRun(ctx, NewId(), NewId()); run != nil || !errors.Is(err, read) {
		t.Fatalf("with no log here: %v, %v", run, err)
	}

	// the log is written, and an entry another device filed here follows it
	verified := client.State().Pin()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("another"))
	sequencer := service.ConfigSequencer()
	run, err := verifyConfigAdoptRun(sequencer.settings.Verifier, net.signedGenesis, net.entries, maps.Clone(net.source.rows))
	if err != nil {
		t.Fatal(err)
	}
	run.descended = true
	if err := sequencer.WriteRun(ctx, networkId, run); err != nil {
		t.Fatal(err)
	}
	if proto.Equal(verified, run.Tip()) {
		t.Fatal("the log here did not go on past what this device verified")
	}
	if run, err := whole.readRun(ctx, NewId(), NewId()); run != nil || err != nil {
		t.Fatalf("with the log here: %v, %v", run, err)
	}
}

// On Pro api goes on with the log up to its stop (QD-1933): a log that moved on under the move is read again and
// stopped at its new tip, one refused at the tip it still ends at is not taken, and an answer that did not say leaves
// the next run to ask again.
func TestStorageWholeStopsALogThatWentOnUnderTheMove(t *testing.T) {
	net := newStorageJoinTestNet(t, "hosted network", "owner")
	first := &ConfigAdoptedRun{state: net.log.State()}
	net.createRepo("made meanwhile")
	second := &ConfigAdoptedRun{state: net.log.State()}
	if proto.Equal(first.Tip(), second.Tip()) {
		t.Fatal("the log did not go on")
	}
	refusal := &SidecarApiError{Status: http.StatusForbidden, Code: "config_refused"}
	unclear := &SidecarApiError{Status: http.StatusServiceUnavailable, Code: "unavailable"}
	for name, test := range map[string]struct {
		reads    []*ConfigAdoptedRun
		stop     func(tip *bridge.AuthPin) (*bridge.AuthPin, error)
		taken    *ConfigAdoptedRun
		wantErr  error
		askCount int
	}{
		"went on": {
			reads: []*ConfigAdoptedRun{first, second}, taken: second, askCount: 2,
			stop: func(tip *bridge.AuthPin) (*bridge.AuthPin, error) {
				if !proto.Equal(tip, second.Tip()) {
					return nil, refusal
				}
				return tip, nil
			},
		},
		"refused where it ends": {
			reads: []*ConfigAdoptedRun{first, first}, wantErr: errStorageWholeNotReleased, askCount: 1,
			stop: func(tip *bridge.AuthPin) (*bridge.AuthPin, error) { return nil, refusal },
		},
		"no answer": {
			reads: []*ConfigAdoptedRun{first}, wantErr: unclear, askCount: 1,
			stop: func(tip *bridge.AuthPin) (*bridge.AuthPin, error) { return nil, unclear },
		},
		"another tip answered": {
			reads: []*ConfigAdoptedRun{first}, wantErr: errStorageWholeNotReleased, askCount: 1,
			stop: func(tip *bridge.AuthPin) (*bridge.AuthPin, error) { return second.Tip(), nil },
		},
		"held here already": {reads: []*ConfigAdoptedRun{nil}},
	} {
		readCount, askCount := 0, 0
		run, err := storageWholeStop(t.Context(), func(_ context.Context, run *ConfigAdoptedRun) (*bridge.AuthPin, error) {
			askCount += 1
			return test.stop(run.Tip())
		}, func() (*ConfigAdoptedRun, error) {
			readCount += 1
			return test.reads[readCount-1], nil
		})
		if run != test.taken || !errors.Is(err, test.wantErr) || readCount != len(test.reads) || askCount != test.askCount {
			t.Errorf("%s: %v, %v after %d reads and %d stops asked", name, run, err, readCount, askCount)
		}
	}
}
