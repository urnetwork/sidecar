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
}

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
		world.claims = append(world.claims, Id(move.GetMigrationId()))
		if world.claimed != 0 && move.GetTo() == protocol.EvsRepoState_EVS_REPO_MOVING {
			writer.WriteHeader(http.StatusConflict)
			reply, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: world.claimed})
			writer.Write(reply)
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
			if err := world.sidecar.keepHostedLogStopped(true); err != nil {
				t.Fatal(err)
			}
			pin := aclTestEnginePin(9, "stopped")
			if err := world.sidecar.handBackHostedLogAt(t.Context(), world.evs, world.repoId, pin); (err != nil) != test.fails {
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
