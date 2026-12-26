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
	"slices"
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

// After an adoption whose answer said nothing clear, api's own log tells whether it holds none, a part, the run or
// another log. An answer that says nothing of the log never gives it back.
func TestStorageWholeReadsWhatApiHoldsAfterAnUnclearAnswer(t *testing.T) {
	entry := func(n uint64, body string) []byte {
		raw, err := proto.Marshal(&bridge.AuthEntry{N: n, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	adoption := &ConfigAdoption{SignedGenesis: []byte("this genesis"), Entries: [][]byte{entry(1, "a"), entry(2, "b"), entry(3, "c")}}
	tip := &bridge.AuthPin{Version: 3, Chain: bytes.Repeat([]byte{1}, 32)}
	later := append(append([][]byte{}, adoption.Entries...), entry(4, "d"))
	for name, test := range map[string]struct {
		api  *testConfigAdopter
		want configLogHeld
	}{
		"no log":        {api: &testConfigAdopter{}, want: configLogHeldNone},
		"a local store": {api: &testConfigAdopter{err: &SidecarApiError{Status: http.StatusConflict, Code: storageLogLocalCode}}, want: configLogHeldNone},
		"the run":       {api: &testConfigAdopter{genesis: adoption.SignedGenesis, entries: adoption.Entries}, want: configLogHeldRun},
		"the run, continued": {
			api: &testConfigAdopter{genesis: adoption.SignedGenesis, entries: later}, want: configLogHeldRun},
		"another log": {api: &testConfigAdopter{genesis: []byte("another"), entries: adoption.Entries}, want: configLogHeldOther},
		"a fork at the tip": {
			api: &testConfigAdopter{genesis: adoption.SignedGenesis, entries: [][]byte{entry(1, "a"), entry(2, "b"), entry(3, "x")}}, want: configLogHeldOther},
		"a part of it": {api: &testConfigAdopter{genesis: adoption.SignedGenesis, entries: adoption.Entries[:2]}, want: configLogHeldPart},
	} {
		if held, err := configLogHeldAt(t.Context(), test.api, adoption, tip); err != nil || held != test.want {
			t.Errorf("%s: held %d, wanted %d: %v", name, held, test.want, err)
		}
	}
	// an answer that says nothing of the log never gives it back
	for _, err := range []error{
		errors.New("the connection closed"),
		&SidecarApiError{Status: http.StatusServiceUnavailable},
		&SidecarApiError{Status: http.StatusConflict, Code: "local_store_moved"},
	} {
		if _, got := configLogHeldAt(t.Context(), &testConfigAdopter{err: err}, adoption, tip); got == nil {
			t.Errorf("%v was read as an answer", err)
		}
	}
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

// An upgrade's move is due only on the device that holds the store in use, and founded its log or hands back api's own.
func TestStorageMoveUpgradeProposal(t *testing.T) {
	net := newTestConfigNet(t)
	other := net.device("a second device", net.ownerMemberId)
	net.admitDevice(net.owner, other, 0)
	state := net.log.State()
	genesis := state.genesisChain[:]
	thisId := net.owner.sidecarId
	for _, mode := range []StorageMode{StorageModeIsland, StorageModeNetwork} {
		inUse := StorageStoreRef{Mode: mode, HolderId: &thisId, GenesisSha256: bytes.Clone(genesis)}
		proposal := storageMoveUpgradeProposal(thisId, inUse, true, state)
		if proposal == nil || proposal.Reason != SidecarMigrationUpgrade || len(proposal.Destinations) != 1 ||
			!storageRefHosted(proposal.Destinations[0]) || !bytes.Equal(proposal.Destinations[0].GenesisSha256, genesis) ||
			storageMigrateHolder(proposal.Source) != thisId {
			t.Fatalf("the upgrade of a held %s: %+v", mode, proposal)
		}
		if err := storageWholeBuilt(proposal.Source, proposal.Destinations[0]); err != nil {
			t.Fatalf("the proposed upgrade has no run: %v", err)
		}
		if storageMoveUpgradeProposal(thisId, inUse, false, state) != nil {
			t.Error("a move before the store in use was read")
		}
	}
	otherId := other.sidecarId
	if storageMoveUpgradeProposal(thisId, StorageStoreRef{Mode: StorageModeNetwork, HolderId: &otherId, GenesisSha256: bytes.Clone(genesis)}, true, state) != nil {
		t.Error("a move of a store another device holds")
	}
	none, renewed := &ConfigProjection{}, &ConfigProjection{SignedGenesis: net.log.signedGenesis, Tip: state.Pin()}
	if !storageMoveUpgradeTaken(thisId, true, none, state) || storageMoveUpgradeTaken(otherId, true, none, state) {
		t.Error("an empty api takes the log from its founder alone")
	}
	if !storageMoveUpgradeTaken(otherId, true, renewed, state) || storageMoveUpgradeTaken(otherId, false, renewed, state) {
		t.Error("api takes its own log back from any Owner's device alone")
	}
	fork := &ConfigProjection{SignedGenesis: renewed.SignedGenesis, Tip: aclTestEnginePin(state.Pin().GetVersion(), "a fork")}
	if storageMoveUpgradeTaken(thisId, true, fork, state) || storageMoveUpgradeTaken(thisId, true, &ConfigProjection{SignedGenesis: []byte("another log"), Tip: state.Pin()}, state) {
		t.Error("a log api holds another way was moved up whole")
	}
	if storageMoveUpgradeProposal(thisId, StorageStoreRef{Mode: StorageModeHosted}, true, state) != nil {
		t.Error("a move of the hosted store")
	}
	if storageMoveUpgradeProposal(thisId, StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: bytes.Repeat([]byte{7}, 32)}, true, state) != nil {
		t.Error("a move under another log")
	}
}

// A device that starts hears of its plan before its log stands: the move up is offered as the log stands, not at the
// limits' next answer. Each of the two looks at api's own log, the join's for another store's log to merge into
// (storage_join_hosted.go) and the offer's, asks once an interval at most.
func TestADeviceOffersTheMoveUpOnceItsLogStands(t *testing.T) {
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
		migrations, err := device.sidecar.StorageMigrations().List()
		if err != nil {
			t.Fatal(err)
		}
		return migrations
	}
	if moves := offered(); len(moves) != 0 || asked != 0 {
		t.Fatalf("before the log stands the device offers %d moves and asked api %d times", len(moves), asked)
	}
	device.ownIsland(net)
	if moves := offered(); len(moves) != 0 || asked != 2 {
		t.Fatalf("with another log at api the device offers %d moves, api asked %d times", len(moves), asked)
	}
	// the device enrolled at home before the plan, so its store keeps the log and api holds none of it
	status, answered = http.StatusConflict, `{"code":"local_store"}`
	if moves := offered(); len(moves) != 0 || asked != 2 {
		t.Fatalf("api was asked %d times inside one interval, %d moves", asked, len(moves))
	}
	_, settings := device.sidecar.storageJoinSettings()
	clock.advance(settings.ListenersListInterval)
	for range 2 {
		if moves := offered(); len(moves) != 1 || moves[0].Reason != SidecarMigrationUpgrade || moves[0].State != SidecarMigrationPending || !moves[0].Whole {
			t.Fatalf("once the log stands the device offers %+v", moves)
		}
		if asked != 4 {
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

// api refuses a tip it was handed alone a second time where the plan has fallen since its answer was lost, or its log
// admits this device no longer: the held log goes on only beside a log of api's that is stopped at that tip or gone, and
// one api went on with is handed over.
func TestStorageWholeNeverSequencesBesideALogApiTookBack(t *testing.T) {
	net := newStorageJoinTestNet(t, "network of a renewed store", "owner")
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
	tip := run.Tip()
	level, later := net.entries, append(slices.Clone(net.entries), []byte("an entry another device filed at api"))
	fallen := &SidecarApiError{Status: http.StatusConflict, Code: storageLogLocalCode}
	unadmitted := &SidecarApiError{Status: http.StatusForbidden, Code: "config_refused"}
	silent := &SidecarApiError{Status: http.StatusServiceUnavailable, Code: "unavailable"}
	for name, test := range map[string]struct {
		refusal error
		api     *testConfigAdopter
		// api's answer to the stop, nil for the tip asked
		release error
		asks    int
		// nil where the log is handed over
		want error
		// whether the held log sequences on
		continues bool
	}{
		"the plan fell and api went on":        {refusal: fallen, api: &testConfigAdopter{genesis: net.signedGenesis, entries: later}},
		"api's log admits this device no more": {refusal: unadmitted, api: &testConfigAdopter{genesis: net.signedGenesis, entries: later}},
		"the plan fell and api stops": {
			refusal: fallen, api: &testConfigAdopter{genesis: net.signedGenesis, entries: level}, asks: 1, want: ErrStorageMigrationHandoverRefused, continues: true},
		"api sequences the log": {
			refusal: unadmitted, api: &testConfigAdopter{genesis: net.signedGenesis, entries: level},
			release: &SidecarApiError{Status: http.StatusConflict, Code: "config_adopted"}, asks: 1, want: errStorageMigrateRetryPending},
		"no answer to the stop": {
			refusal: fallen, api: &testConfigAdopter{genesis: net.signedGenesis, entries: level}, release: silent, asks: 1, want: errStorageMigrateRetryPending},
		"api keeps no log":         {refusal: fallen, api: &testConfigAdopter{err: fallen}, want: ErrStorageMigrationHandoverRefused, continues: true},
		"api's log is not read":    {refusal: fallen, api: &testConfigAdopter{err: silent}, want: errStorageMigrateRetryPending},
		"the answer is lost again": {refusal: silent, api: &testConfigAdopter{genesis: net.signedGenesis, entries: level}, want: errStorageMigrateRetryPending},
	} {
		if moved, err := sequencer.StopMovedPast(ctx, networkId, Id{}, tip); err != nil || !proto.Equal(moved.From, moved.Tip) {
			t.Fatalf("%s: the stop: %+v, %v", name, moved, err)
		}
		// api's own log lies past this store's by now, or is not read: where it ended is the stop's to say
		if past, err := device.sidecar.storageWholePast(ctx, service, run.State()); err != nil || !proto.Equal(past, tip) {
			t.Fatalf("%s: api's copy ends at %v, not at %v: %v", name, past, tip, err)
		}
		asks := 0
		whole := &storageWholeAccess{
			sidecar: device.sidecar, service: service, adopter: test.api,
			log: &testLogReleaser{release: func(asked *bridge.AuthPin) (*bridge.AuthPin, error) {
				asks += 1
				if !proto.Equal(asked, tip) {
					t.Errorf("%s: api was asked to stop at %v", name, asked)
				}
				return asked, test.release
			}},
		}
		err := whole.settleTip(ctx, tip, test.refusal)
		moved, movedErr := sequencer.MovedTo(ctx, networkId)
		if !errors.Is(err, test.want) || asks != test.asks || movedErr != nil || (moved == nil) != test.continues {
			t.Errorf("%s: %v after %d stops asked, the held log stopped as %+v, %v", name, err, asks, moved, movedErr)
		}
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
