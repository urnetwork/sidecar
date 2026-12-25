//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A renewal's hosted log given back to api by the Owner's device that verified it (storage_log_handback.go). Synthetic
// values only.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// evs's answers to the claim and its end, and api's to the hand-back.
type testHandbackWorld struct {
	sidecar *Sidecar
	evs     *EvsClient
	repoId  Id
	// what was asked, in order: a repo's state, or adopt
	asked []string
	// the claims' ids
	claims []Id
	// evs's refusal of the claim, and api's of the hand-back, 0 for none
	claimed protocol.EvsRefusalCode
	refused int
	// the claim the config repo stands stopped under, nil for an open one, and how many of its openings evs loses
	stoppedBy *Id
	lost      int
}

// A device whose log's store left it, with evs and api set for the hand-back.
func newTestHandbackWorld(t *testing.T) *testHandbackWorld {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	world := &testHandbackWorld{sidecar: newTestStorageSidecar(t, instance, NewId())}
	client := newEvsConfigPushWorld(t, testConfigId("owner sidecar"))
	world.repoId = client.configRepoId
	args := *client.client.args
	args.Store = newEvsTestStore(t)
	args.Transport = &evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		move := &protocol.EvsMoveRequest{}
		if err := proto.Unmarshal(body, move); err != nil || request.URL.Path != "/evs/v1/repos/"+evsUrlId(world.repoId)+"/move" {
			t.Errorf("evs was asked %s %s: %v", request.Method, request.URL.Path, err)
		}
		world.asked = append(world.asked, move.GetTo().String())
		claim := Id(move.GetMigrationId())
		world.claims = append(world.claims, claim)
		refuse := func(status int, code protocol.EvsRefusalCode) {
			writer.WriteHeader(status)
			reply, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: code})
			writer.Write(reply)
		}
		switch {
		case world.claimed != 0 && move.GetTo() == protocol.EvsRepoState_EVS_REPO_MOVING:
			refuse(http.StatusConflict, world.claimed)
		case world.stoppedBy != nil && *world.stoppedBy != claim:
			refuse(http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
		case move.GetTo() == protocol.EvsRepoState_EVS_REPO_MOVING:
			world.stoppedBy = &claim
		case 0 < world.lost:
			world.lost -= 1
			refuse(http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
		default:
			world.stoppedBy = nil
		}
	})}
	evs, err := NewEvsClient(&args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(evs.Close)
	world.evs = evs
	world.sidecar.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		if request.URL.Path != "/network/config/adopt" {
			return syntheticResponse(request, http.StatusConflict, "{\"code\":\"local_store\"}", nil), nil
		}
		world.asked = append(world.asked, "adopt")
		wire := &sidecarConfigAdoptWire{}
		if err := json.Unmarshal(body, wire); err != nil || wire.Pin == nil || len(wire.Entries) != 0 || len(wire.Genesis) != 0 {
			t.Errorf("api was handed %s: %v", body, err)
		}
		if world.refused != 0 {
			return syntheticResponse(request, world.refused, "{\"code\":\"config_refused\"}", nil), nil
		}
		answer, _ := json.Marshal(wire.Pin)
		return syntheticResponse(request, http.StatusOK, string(answer), nil), nil
	}})
	return world
}

// Whether the device recorded that the hosted log stopped.
func (self *testHandbackWorld) stopped(t *testing.T) bool {
	t.Helper()
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		t.Fatal(err)
	}
	return record.HostedLogStopped
}

// The hand-back goes to api between the config repo's cut and its opening, and only an answer ends the asking: one that
// was lost is asked again, and a log a device's store took is that store's to hand back.
func TestStorageLogHandbackAsksUnderItsClaim(t *testing.T) {
	moving, active := protocol.EvsRepoState_EVS_REPO_MOVING.String(), protocol.EvsRepoState_EVS_REPO_ACTIVE.String()
	for _, test := range []struct {
		name    string
		claimed protocol.EvsRefusalCode
		refused int
		asked   []string
		fails   bool
		stopped bool
	}{
		{name: "taken back", asked: []string{moving, "adopt", active}},
		{name: "not waiting for one", refused: http.StatusConflict, asked: []string{moving, "adopt", active}, fails: true},
		{name: "the answer is lost", refused: http.StatusServiceUnavailable, asked: []string{moving, "adopt", active}, fails: true, stopped: true},
		{name: "a store has the log", claimed: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, asked: []string{moving}},
	} {
		func() {
			defer nameTestCase(t, test.name)()
			world := newTestHandbackWorld(t)
			world.claimed, world.refused = test.claimed, test.refused
			if err := world.sidecar.keepHostedLogStopped(); err != nil {
				t.Fatal(err)
			}
			pin := aclTestEnginePin(9, "stopped")
			if err := world.sidecar.handBackHostedLogAt(t.Context(), world.evs, world.repoId, pin, testHandbackPinAt); (err != nil) != test.fails {
				t.Fatalf("the hand-back: %v", err)
			}
			if !slices.Equal(world.asked, test.asked) {
				t.Fatalf("asked %v, want %v", world.asked, test.asked)
			}
			for _, claim := range world.claims {
				if claim != storageLogHandbackClaimId(pin) || claim == storageLogHandbackClaimId(aclTestEnginePin(10, "stopped")) {
					t.Fatalf("claimed under %s", claim)
				}
			}
			if stopped := world.stopped(t); stopped != test.stopped {
				t.Fatalf("the log stands stopped %t", stopped)
			}
		}()
	}
}

// The log's entry n, of a log this device has from entry 5 on.
func testHandbackPinAt(n uint64) *bridge.AuthPin {
	if n < 5 {
		return nil
	}
	return aclTestEnginePin(n, "stopped")
}

// api takes the log back at entry 9 and goes on, and the config repo's opening is lost: the next try opens it all the
// same, at the log's new tip and after a restart, and so does another Owner's device where this one never comes back.
func TestStorageLogHandbackEndsTheClaimOfAnEarlierTip(t *testing.T) {
	for _, test := range []struct {
		name string
		// the device that goes on: the same process, the device started again, or another one, which saw the log stop
		restarts bool
		another  bool
	}{{name: "the next try"}, {name: "after a restart", restarts: true}, {name: "another device", another: true}} {
		func() {
			defer nameTestCase(t, test.name)()
			world := newTestHandbackWorld(t)
			world.lost = 1
			if err := world.sidecar.keepHostedLogStopped(); err != nil {
				t.Fatal(err)
			}
			if err := world.sidecar.handBackHostedLogAt(t.Context(), world.evs, world.repoId, testHandbackPinAt(9), testHandbackPinAt); err == nil ||
				world.stoppedBy == nil || !world.stopped(t) {
				t.Fatalf("the opening that was lost: %v, stopped by %v", err, world.stoppedBy)
			}
			api := world.sidecar.sidecarApi
			if test.restarts {
				world.sidecar = newTestStorageSidecar(t, world.sidecar.instance, NewId())
				world.sidecar.sidecarApi = api
			}
			if test.another {
				instance, _, _ := enrolledInstance(t)
				world.sidecar = newTestStorageSidecar(t, instance, NewId())
				world.sidecar.sidecarApi = api
				if err := world.sidecar.keepHostedLogStopped(); err != nil {
					t.Fatal(err)
				}
			}
			// api's log took entry 10 since, so it waits for no hand-back
			world.refused = http.StatusConflict
			if err := world.sidecar.handBackHostedLogAt(t.Context(), world.evs, world.repoId, testHandbackPinAt(10), testHandbackPinAt); !configAdoptRefused(err) {
				t.Fatalf("the hand-back at the new tip: %v", err)
			}
			record, err := world.sidecar.storageStateRecord()
			if err != nil || world.stoppedBy != nil || record.HostedLogStopped || record.HostedLogClaim != nil || record.HostedLogClaimsEnd != 0 {
				t.Fatalf("the config repo is stopped by %v, and storage.state is %+v, %v", world.stoppedBy, record, err)
			}
		}()
	}
}

// A move that stopped the config repo keeps it, and each entry of the log is asked for once.
func TestStorageLogHandbackLeavesAMovesStop(t *testing.T) {
	world := newTestHandbackWorld(t)
	move := NewId()
	world.stoppedBy = &move
	if err := world.sidecar.keepHostedLogStopped(); err != nil {
		t.Fatal(err)
	}
	for try := range 2 {
		world.claims = nil
		err := world.sidecar.handBackHostedLogAt(t.Context(), world.evs, world.repoId, testHandbackPinAt(9), testHandbackPinAt)
		if err == nil || world.stoppedBy == nil || *world.stoppedBy != move || slices.Contains(world.asked, "adopt") {
			t.Fatalf("beside a move: %v, asked %v", err, world.asked)
		}
		for n := uint64(5); n < 9; n += 1 {
			if asked := slices.Contains(world.claims, storageLogHandbackClaimId(testHandbackPinAt(n))); asked != (try == 0) {
				t.Fatalf("try %d asked for entry %d: %t", try, n, asked)
			}
		}
	}
}

// A device that kept its claim goes on under it while the log's tip is the same: the config repo is not open between, for
// another Owner's device may be asking api under that id, and a move could take the log beside it.
func TestStorageLogHandbackGoesOnUnderItsClaim(t *testing.T) {
	moving, active := protocol.EvsRepoState_EVS_REPO_MOVING.String(), protocol.EvsRepoState_EVS_REPO_ACTIVE.String()
	world := newTestHandbackWorld(t)
	world.lost = 1
	if err := world.sidecar.keepHostedLogStopped(); err != nil {
		t.Fatal(err)
	}
	for try := range 2 {
		world.asked = nil
		err := world.sidecar.handBackHostedLogAt(t.Context(), world.evs, world.repoId, testHandbackPinAt(9), testHandbackPinAt)
		if (err != nil) != (try == 0) || !slices.Equal(world.asked, []string{moving, "adopt", active}) {
			t.Fatalf("try %d asked %v: %v", try, world.asked, err)
		}
	}
	if world.stoppedBy != nil || world.stopped(t) {
		t.Fatalf("the config repo is stopped by %v", world.stoppedBy)
	}
}

// A device that never saw the log stop, or handed it back before another did, meets the claim that one left as its push
// to the config repo is refused: it is ended at the tip too, the newest entry first and a bounded number a try.
func TestStorageLogHandbackEndsTheClaimAPushMet(t *testing.T) {
	for _, left := range []uint64{9, 7, 5} {
		world := newTestHandbackWorld(t)
		world.sidecar.settings.Storage.Migrate.HandbackClaimCount = 2
		claim := storageLogHandbackClaimId(testHandbackPinAt(left))
		world.stoppedBy = &claim
		tries := 0
		for ; world.stoppedBy != nil && tries < 4; tries += 1 {
			world.sidecar.setHostedConfigStopped(true)
			if err := world.sidecar.endHostedLogClaimMet(t.Context(), world.evs, world.repoId, 9, testHandbackPinAt); err != nil {
				t.Fatal(err)
			}
			if world.sidecar.hostedConfigStopped() {
				t.Fatal("asked again with no push refused since")
			}
		}
		// the tip's own each time, and each below it once
		below := int(9 - left)
		if world.stoppedBy != nil || tries != max(1, (below+1)/2) || len(world.claims) != tries+below {
			t.Errorf("the claim of entry %d was ended in %d tries of %d claims", left, tries, len(world.claims))
		}
	}
}

// The hosted store's refusal of a push as moving is kept where it is the config repo's.
func TestStorageLogHandbackNotesAStoppedConfigRepo(t *testing.T) {
	net := newStorageJoinTestNet(t, "network of a stopped config repo", "owner")
	device := newStorageJoinTestDevice(t, net.networkId, net.owner)
	device.sidecar.authorities.authority = &storageJoinTestAuthority{state: net.log.State()}
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	code := protocol.EvsRefusalCode_EVS_REFUSAL_MOVING
	client.http.setEndpoint(StorageEndpoint{
		Url: "https://evs.invalid", PeerAuthenticated: true, observeStoreStop: device.sidecar.noteHostedRepoStopped,
		Transport: evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
			reply, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: code})
			return syntheticResponse(request, http.StatusConflict, string(reply), nil), nil
		}),
	})
	configRepoId := Id(net.log.State().Genesis().GetConfigRepoId())
	for _, test := range []struct {
		repoId Id
		code   protocol.EvsRefusalCode
		noted  bool
	}{
		{repoId: NewId(), code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING},
		{repoId: configRepoId, code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING},
		{repoId: configRepoId, code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING, noted: true},
	} {
		code = test.code
		err := client.http.callMessage(t.Context(), storageMigrateMoveCall(NewId(), test.repoId, protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED), nil)
		if !IsEvsRefusal(err, test.code) || device.sidecar.hostedConfigStopped() != test.noted {
			t.Fatalf("%s of %s: %v, noted %t", test.code, test.repoId, err, device.sidecar.hostedConfigStopped())
		}
	}
}

// A move down that finds the config repo stopped under the claim of a hand-back that api answered opens it and goes on. A
// claim at the log's own tip may still be asking, and another move's stop is that move's.
func TestStoreMoveDownEndsAClaimLeftBehind(t *testing.T) {
	config := newTestConfigClientWorld(t)
	net := config.net
	net.createGeneralRepo("made after the log was handed back")
	config.publish()
	client := config.client(nil)
	config.caughtUp(client)
	tip := client.State().Pin().GetVersion()
	for name, test := range map[string]struct {
		stoppedBy Id
		taken     bool
	}{
		"a hand-back that was answered": {stoppedBy: storageLogHandbackClaimId(client.State().pinAt(tip - 1)), taken: true},
		"a hand-back at the tip":        {stoppedBy: storageLogHandbackClaimId(client.State().pinAt(tip))},
		"another move":                  {stoppedBy: NewId()},
	} {
		world := newTestHandbackWorld(t)
		world.repoId, world.stoppedBy = Id(client.State().Genesis().GetConfigRepoId()), &test.stoppedBy
		world.sidecar.setIdentity(nil, &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId, IdentityPublicKey: net.owner.publicKey()})
		world.sidecar.configFollower.Store(&SidecarConfigFollower{
			sidecar: world.sidecar, client: client, state: NewMonitorValue(SidecarConfigFollowerStanding),
		})
		t.Cleanup(func() { world.sidecar.configFollower.Store((*SidecarConfigFollower)(nil)) })
		if err := world.sidecar.TrustFirstUse(client.args.GenesisChain[:]); err != nil {
			t.Fatal(err)
		}
		world.sidecar.setStorageLimits(&QuotaLimits{Tier: "team"})
		world.sidecar.SetCurrentStoreGenesis(client.args.GenesisChain[:])
		whole := &storageWholeDown{
			sidecar: world.sidecar, from: world.evs, source: StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: client.args.GenesisChain[:]},
		}
		migrationId := NewId()
		_, err := whole.claim(t.Context(), migrationId)
		if (err == nil) != test.taken || !test.taken && !errors.Is(err, ErrStorageMigrationHandoverRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if held := *world.stoppedBy; test.taken != (held == migrationId) || !test.taken && held != test.stoppedBy {
			t.Errorf("%s: the config repo stands stopped by %s", name, held)
		}
	}
}

// An append api refuses with local_store is remembered until the hand-back, and is no tip that moved.
func TestStorageLogHandbackIsDueOnceApiRefusesAnEntry(t *testing.T) {
	api := newTestHandbackWorld(t).sidecar.sidecarApi
	if api.hostedLogStopped() {
		t.Fatal("the log reads stopped before a refusal")
	}
	if _, err := api.PostConfigDelta(t.Context(), []byte("a statement")); err == nil || !api.hostedLogStopped() {
		t.Fatalf("a refused statement was not kept: %v", err)
	}
	api.setHostedLogStopped(false)
	_, err := api.PostConfigProjection(t.Context(), &ConfigBasePublish{SignedHeader: []byte("a header"), Rows: []byte("rows")})
	if err == nil || errors.Is(err, ErrConfigTipMoved) || !api.hostedLogStopped() {
		t.Fatalf("a refused base was not kept: %v", err)
	}
}

// A store that arrives here whole is taken into use at the end of its move though the plan came back meanwhile, across
// a restart, and only while that move is open.
func TestStorageCurrentSwitchTakesAnArrivedStoreUnderARenewedPlan(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	deviceId := NewId()
	first := newTestStorageSidecar(t, instance, deviceId)
	storageCurrentTestCloseRemotes(t, first)
	first.setStorageLimits(&QuotaLimits{Tier: "team"})
	genesis := storageCurrentTestGenesis("the hosted store")
	if ref := first.SetCurrentStoreGenesis(genesis); !storageCurrentTestIs(ref, StorageModeHosted, nil) {
		t.Fatalf("before the plan ended: %+v", ref)
	}
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &deviceId, GenesisSha256: genesis}
	if err := first.storageMovesDownTo(island); err == nil {
		t.Fatal("a paid plan's store moves down")
	}
	first.setStorageLimits(&QuotaLimits{Tier: storageTierPro})
	if err := first.storageMovesDownTo(island); err == nil {
		t.Fatal("the store of a Pro network with a compute plan moves down")
	}
	// on Pro with no compute plan as on Community the store is its own devices'
	for _, limits := range []*QuotaLimits{
		{Tier: storageTierPro, Limits: map[string]int64{storageLimitsHostedKey: 0}}, {Tier: storageTierCommunity},
	} {
		first.setStorageLimits(limits)
		if err := first.storageMovesDownTo(island); err != nil {
			t.Fatalf("on %s: %v", limits.Tier, err)
		}
	}
	if err := first.BeginStoreMoveDurably(); err != nil {
		t.Fatal(err)
	}
	kept := storageStateStoreRef(island.clone())
	if err := first.updateStorageStateRecord(func(record *StorageStateRecord) { record.StoreArriving = &kept }); err != nil {
		t.Fatal(err)
	}
	first.setStorageLimits(&QuotaLimits{Tier: "team"})

	restarted := newTestStorageSidecar(t, instance, deviceId)
	storageCurrentTestCloseRemotes(t, restarted)
	restarted.setStorageLimits(&QuotaLimits{Tier: "team"})
	if arriving, err := restarted.storageArriving(island); err != nil || !arriving {
		t.Fatalf("the arriving store after a restart: %t, %v", arriving, err)
	}
	if ref, err := restarted.CompleteStoreMoveTo(island); err != nil || !ref.Equal(island) {
		t.Fatalf("the arrived store: %+v, %v", ref, err)
	}
	if ref := restarted.RefreshCurrentStore(); !ref.Equal(island) {
		t.Fatalf("the plan took the arrived store out of use: %+v", ref)
	}
	record, err := restarted.storageStateRecord()
	if err != nil || record.StoreMoveOpen || record.StoreArriving != nil || !bytes.Equal(record.StoreInUse.GenesisSha256, genesis) {
		t.Fatalf("the finished move left %+v, %v", record, err)
	}
	if ref, err := restarted.CompleteStoreMoveTo(island); err == nil {
		t.Fatalf("a store with no open move was taken into use: %+v", ref)
	}
}
