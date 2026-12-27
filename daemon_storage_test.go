//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

// The daemon's storage methods (daemon_storage.go; D-CORE-22): storage.status plain; storage.cache at once, kept in
// storage.state; storage.cap a Confirm method, refused unconfirmed and from a hook or mcp session before any handler,
// refused by the act itself without a person's confirmation, and answered {refusal: {code, message}} on a hosted
// network and on a device that does not hold the store. Synthetic values only.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The storage methods by name over daemon.
func daemonStorageMethodsByName(daemon *Daemon) map[string]*DaemonMethod {
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonStorageMethods(daemon) {
		methods[method.Name] = method
	}
	return methods
}

// Runs method's handler on sidecar with params, confirmed or not, as the dispatch would after its checks.
func callDaemonStorage(t *testing.T, method *DaemonMethod, sidecar *Sidecar, params any, confirmed bool) (*DaemonStorageReply, error) {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	result, err := method.Handler(context.Background(), &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl}, Params: raw, Sidecar: sidecar, Confirmed: confirmed,
	})
	if err != nil {
		return nil, err
	}
	return result.(*DaemonStorageReply), nil
}

func TestDaemonStorageMethodsAreRegisteredPlainAndConfirm(t *testing.T) {
	methods := daemonStorageMethodsByName(newDispatchTestDaemon(t))
	for name, confirm := range map[string]bool{
		DaemonMethodStorageStatus:      false,
		DaemonMethodStorageCache:       false,
		DaemonMethodStorageKeepOffline: false,
		DaemonMethodStorageCap:         true,
		DaemonMethodStorageFormat2:     true,
	} {
		method := methods[name]
		if method == nil || method.Confirm != confirm || !method.Network {
			t.Errorf("%s: %+v", name, method)
		}
	}
}

// storage.cap and storage.format2 from an unconfirmed control call, a hook and mcp are refused before they reach a
// network or a handler.
func TestDaemonStorageCapRefusedUnconfirmedAndFromAHook(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	ran := 0
	for _, method := range DaemonStorageMethods(daemon) {
		method := method
		handler := method.Handler
		method.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
			ran += 1
			return handler(ctx, call)
		}
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		mode string
		line string
	}{
		{mode: DaemonModeControl, line: `{"jsonrpc":"2.0","id":1,"method":"storage.cap","params":{"cap":"none"}}`},
		{mode: DaemonModeHook, line: `{"jsonrpc":"2.0","id":2,"method":"storage.cap","params":{"cap":"none"},"ur_confirmed":true}`},
		{mode: DaemonModeMcp, line: `{"jsonrpc":"2.0","id":3,"method":"storage.cap","params":{"cap":"none"},"ur_confirmed":true}`},
		{mode: DaemonModeControl, line: `{"jsonrpc":"2.0","id":4,"method":"storage.format2","params":{"format2":"on"}}`},
		{mode: DaemonModeHook, line: `{"jsonrpc":"2.0","id":5,"method":"storage.format2","params":{"format2":"on"},"ur_confirmed":true}`},
		{mode: DaemonModeMcp, line: `{"jsonrpc":"2.0","id":6,"method":"storage.format2","params":{"format2":"on"},"ur_confirmed":true}`},
	} {
		response := dispatchTest(daemon, c.mode, c.line)
		if response.Error == nil || response.Error.Code != DaemonRpcConfirmationRequired {
			t.Errorf("%s: %+v", c.mode, response)
		}
	}
	if ran != 0 {
		t.Fatalf("a refused method reached its handler %d times", ran)
	}
}

// storage.format2 keeps the whole choice it names, and takes no other word.
func TestDaemonStorageFormat2KeepsTheWholeChoice(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	sidecar := newTestStorageSidecar(t, instance, NewId())
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	method := daemonStorageMethodsByName(newDispatchTestDaemon(t))[DaemonMethodStorageFormat2]
	for _, c := range []struct {
		params *DaemonStorageFormat2Params
		want   StorageFormat2
	}{
		{params: &DaemonStorageFormat2Params{Format2: "on", Purge: true, Drop: true}, want: StorageFormat2{On: true, Purge: true, Drop: true}},
		{params: &DaemonStorageFormat2Params{Format2: "on"}, want: StorageFormat2{On: true}},
		{params: &DaemonStorageFormat2Params{Format2: "off"}},
	} {
		reply, err := callDaemonStorage(t, method, sidecar, c.params, true)
		if err != nil || reply.Refusal != nil {
			t.Fatalf("%+v: %+v %v", c.params, reply, err)
		}
		if record, err := sidecar.storageStateRecord(); err != nil || record.Format2 == nil || *record.Format2 != c.want {
			t.Fatalf("%+v kept %+v %v", c.params, record, err)
		}
	}
	for _, params := range []*DaemonStorageFormat2Params{{}, {Format2: "2"}, {Format2: "off", Purge: true}, {Format2: "off", Drop: true}} {
		if _, err := callDaemonStorage(t, method, sidecar, params, true); !errors.Is(err, errDaemonStorageParams) {
			t.Errorf("%+v: %v", params, err)
		}
	}
	if _, err := callDaemonStorage(t, method, sidecar, &DaemonStorageFormat2Params{Format2: "on"}, false); !errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("an unconfirmed choice: %v", err)
	}
}

func TestDaemonStorageStatusCacheAndCap(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId, otherId := NewId(), NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	methods := daemonStorageMethodsByName(newDispatchTestDaemon(t))

	// FS-128: an island reads mode island with this device as holder
	reply, err := callDaemonStorage(t, methods[DaemonMethodStorageStatus], sidecar, &DaemonStorageStatusParams{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Storage == nil || reply.Storage.Mode != "island" || !reply.Storage.HolderThis || reply.Storage.HolderId == nil || *reply.Storage.HolderId != thisId {
		t.Fatalf("status %+v", reply.Storage)
	}
	if reply.NotOpen != "" {
		t.Fatalf("a store whose opening nobody tried is not open: %q", reply.NotOpen)
	}

	// storage.cache at once, with no confirmation
	reply, err = callDaemonStorage(t, methods[DaemonMethodStorageCache], sidecar, &DaemonStorageCacheParams{Cache: "bytes", ByteCount: 1 << 30}, false)
	if err != nil || reply.Refusal != nil || reply.Storage.CacheCapBytes != 1<<30 {
		t.Fatalf("cache: %+v %v", reply, err)
	}
	reply, err = callDaemonStorage(t, methods[DaemonMethodStorageCache], sidecar, &DaemonStorageCacheParams{Cache: "none"}, false)
	if err != nil || reply.Storage.CacheCapBytes != 0 {
		t.Fatalf("cache none: %+v %v", reply, err)
	}
	for _, params := range []*DaemonStorageCacheParams{{Cache: "bytes"}, {Cache: "none", ByteCount: 1}, {Cache: "lots"}} {
		if _, err := callDaemonStorage(t, methods[DaemonMethodStorageCache], sidecar, params, false); !errors.Is(err, errDaemonStorageParams) {
			t.Errorf("cache %+v: %v", params, err)
		}
	}

	// FS-131: the holder's cap, confirmed, persists
	reply, err = callDaemonStorage(t, methods[DaemonMethodStorageCap], sidecar, &DaemonStorageCapParams{Cap: "bytes", ByteCount: 3 << 20}, true)
	if err != nil || reply.Refusal != nil {
		t.Fatalf("cap: %+v %v", reply, err)
	}
	if record, err := sidecar.storageStateRecord(); err != nil || !record.CapSet || record.CapByteCount != 3<<20 {
		t.Fatalf("the cap was not kept: %+v %v", record, err)
	}
	// the act refuses an origin no person confirmed, whatever reached it
	if err := sidecar.SetStorageCap("none", 0, SidecarActHook); !errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("a hook's cap: %v", err)
	}
	if _, err := callDaemonStorage(t, methods[DaemonMethodStorageCap], sidecar, &DaemonStorageCapParams{Cap: "none"}, false); !errors.Is(err, ErrSidecarActRefused) {
		t.Fatalf("an unconfirmed cap: %v", err)
	}
	reply, err = callDaemonStorage(t, methods[DaemonMethodStorageCap], sidecar, &DaemonStorageCapParams{Cap: "none"}, true)
	if err != nil || reply.Refusal != nil {
		t.Fatalf("cap none: %+v %v", reply, err)
	}
	if record, _ := sidecar.storageStateRecord(); !record.CapSet || record.CapByteCount != 0 {
		t.Fatalf("cap none was not kept: %+v", record)
	}

	// another device holds the network store: not this device's to cap
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &otherId, "indexer", true })
	reply, err = callDaemonStorage(t, methods[DaemonMethodStorageCap], sidecar, &DaemonStorageCapParams{Cap: "none"}, true)
	if err != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalNotDriver || reply.Storage != nil {
		t.Fatalf("not the holder: %+v %v", reply, err)
	}
	// Pro: hosted, nothing to cap
	sidecar.setStorageLimits(&QuotaLimits{Tier: "team"})
	reply, err = callDaemonStorage(t, methods[DaemonMethodStorageCap], sidecar, &DaemonStorageCapParams{Cap: "bytes", ByteCount: 1}, true)
	if err != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused {
		t.Fatalf("hosted: %+v %v", reply, err)
	}
}

// The storage event's wire form carries the state, its times in milliseconds.
func TestDaemonStorageEventCarriesTheState(t *testing.T) {
	holderId := NewId()
	state := &SidecarStorageState{Mode: "network", Holder: "indexer", HolderId: &holderId, HolderUnasked: true, Queued: 3}
	wire := newDaemonEvent(nil, nil, &SidecarEvent{Kind: SidecarEventStorage, Storage: state})
	if wire.Kind != "storage" || wire.Storage == nil || wire.Storage.Mode != "network" || wire.Storage.Queued != 3 || !wire.Storage.HolderUnasked ||
		wire.Storage.HolderId == nil || *wire.Storage.HolderId != holderId {
		t.Fatalf("wire %+v", wire)
	}
}

// storage.status and its event carry the grace's reason as the core reads it, and leave it out where there is none.
func TestDaemonStorageStateCarriesTheGraceReason(t *testing.T) {
	for reason, want := range map[string]string{StorageGraceReasonPaymentFailed: `"grace_reason":"payment_failed"`, "": ""} {
		wire, err := json.Marshal(NewDaemonStorageState(&SidecarStorageState{
			Mode: string(StorageModeHosted), GraceKind: StorageGraceKindLapse, GraceReason: reason,
		}))
		if err != nil {
			t.Fatal(err)
		}
		if named := strings.Contains(string(wire), "grace_reason"); named != (want != "") || !strings.Contains(string(wire), want) {
			t.Errorf("the reason %q is sent as %s", reason, wire)
		}
	}
}
