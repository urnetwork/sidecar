//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The daemon's part in the end of an appointment as an enclave's keeper (§11.7): what it tells a person who uninstalls,
// what it ends as they confirmed it, and what it ends by itself once it can.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The world's device hosted by a daemon, online in the world's network, with the component that keeps its enclaves.
func newTestDaemonKeeping(t *testing.T) (*testEnclaveKeeping, *Daemon, *daemonEnclaveKeeper) {
	t.Helper()
	test := newTestEnclaveKeeping(t)
	network := test.net.log.State().NetworkId()
	device := test.sidecar
	func() {
		device.stateLock.Lock()
		defer device.stateLock.Unlock()
		device.identity.NetworkId = network
		device.lifecycle.state, device.lifecycle.generation = SidecarStateOnline, device.identity.Generation
	}()
	daemon := &Daemon{ctx: t.Context(), networkIdSidecars: map[Id]*Sidecar{network: device}, enclaveKeepers: map[Id]daemonEnclaveRegistration{}}
	keeper := &daemonEnclaveKeeper{daemon: daemon, device: device, network: network, ctx: t.Context()}
	daemon.enclaveKeepers[network] = keeper
	return test, daemon, keeper
}

// The names in an answer.
func testKeptNames(kept []*EnclaveKept) []string {
	names := []string{}
	for _, enclave := range kept {
		names = append(names, enclave.Name)
	}
	return names
}

// The answer of one of the three methods to a person's call with the params given.
func callTestKeptMethod[T any](t *testing.T, daemon *Daemon, name string, params any) *T {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonEnclavesKeptMethods(daemon) {
		if method.Name != name {
			continue
		}
		networks := daemon.Sidecars()
		answer, err := method.Handler(t.Context(), &DaemonCall{Params: encoded, NetworkId: networks[0].NetworkId, Sidecar: networks[0].Sidecar})
		if err != nil {
			t.Fatal(name, err)
		}
		return answer.(*T)
	}
	t.Fatal("no method " + name)
	return nil
}

// A daemon ends an appointment that nothing shows its device fit for any more, whoever took that away and whenever: it
// was uninstalled or its designation retired while no device could write. One that still holds is left alone, and so is
// one whose writer had read more of the network's log than this device has.
func TestEnclaveKeeperDaemonEndsWhatNothingHolds(t *testing.T) {
	const scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	test, _, keeper := newTestDaemonKeeping(t)
	identity := test.sidecar.currentIdentity()
	unit := true
	test.store.settings.UnitInstalled = func() (bool, error) { return unit, nil }
	test.enclave(t, "build", &test.device.sidecarId)
	if !keeper.current(t.Context(), identity) {
		t.Fatal("the hosted device is not at work")
	}
	keeper.pass(t.Context(), identity)
	test.checkEnded(t, "with the unit installed")

	unit = false
	test.away = true
	keeper.pass(t.Context(), identity)
	test.checkEnded(t, "with no store to write to")
	test.away = false
	// the same settings in another version, written by a device that had read one entry more of the log
	path := EnclaveSettingsPath(test.files["build"].EnclaveId)
	written := test.vault.paths[path][0]
	test.vault.put(path, written.signer, written.data)
	test.vault.paths[path][1].authPosition = written.authPosition + 1
	keeper.pass(t.Context(), identity)
	test.checkEnded(t, "for a writer that had read more")
	if !keeper.Active() {
		t.Fatal("the daemon may idle out before the appointment ends")
	}
	test.net.admitMember(test.net.owner, testConfigId("a later member"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	if position := test.net.log.State().Pin().GetVersion(); position != written.authPosition+1 {
		t.Fatalf("the device read on to %d, past %d", position, written.authPosition)
	}
	keeper.pass(t.Context(), identity)
	test.checkEnded(t, "once the device has read as far", "build")
	if keeper.Active() {
		t.Fatal("a daemon that keeps nothing stays up")
	}
	lists := test.vault.lists
	keeper.pass(t.Context(), identity)
	if test.vault.lists != lists {
		t.Fatal("a daemon that keeps nothing went on reading the member's settings")
	}

	// a designation that another device retires
	test, _, keeper = newTestDaemonKeeping(t)
	test.designate(scope, false)
	test.enclave(t, "build", &test.device.sidecarId)
	keeper.pass(t.Context(), test.sidecar.currentIdentity())
	test.checkEnded(t, "as an indexer")
	test.designate(scope, true)
	keeper.pass(t.Context(), test.sidecar.currentIdentity())
	test.checkEnded(t, "retired elsewhere", "build")
}

// The daemon names what its computer keeps, also with no network, as it last read it, and ends each as its person
// confirmed it whatever else holds the device up. What it can't end it answers as left.
func TestEnclavesKeptAndEndedForAPerson(t *testing.T) {
	test, daemon, keeper := newTestDaemonKeeping(t)
	test.store.settings.AlwaysOn = true
	other := testConfigId("the member's desktop")
	test.enclave(t, "studio", &test.device.sidecarId)
	test.enclave(t, "build", &test.device.sidecarId)
	test.enclave(t, "archive", &other)

	test.away = true
	if answer := callTestKeptMethod[DaemonEnclavesKept](t, daemon, DaemonMethodEnclavesKept, nil); !answer.Unread || len(answer.Enclaves) != 0 {
		t.Fatal("a daemon that never read the settings", testKeptNames(answer.Enclaves), answer.Unread)
	}
	test.away = false
	answer := callTestKeptMethod[DaemonEnclavesKept](t, daemon, DaemonMethodEnclavesKept, nil)
	if !slices.Equal(testKeptNames(answer.Enclaves), []string{"build", "studio"}) || answer.Unread {
		t.Fatal("the enclaves it keeps", testKeptNames(answer.Enclaves), answer.Unread)
	}
	keeper.setKept(answer.Enclaves)
	test.away = true
	if answer := callTestKeptMethod[DaemonEnclavesKept](t, daemon, DaemonMethodEnclavesKept, nil); !slices.Equal(testKeptNames(answer.Enclaves), []string{"build", "studio"}) || answer.Unread {
		t.Fatal("the enclaves as last read", testKeptNames(answer.Enclaves), answer.Unread)
	}
	end := callTestKeptMethod[DaemonEnclavesKeptEnd](t, daemon, DaemonMethodEnclavesKeptEnd, nil)
	if len(end.Ended) != 0 || !slices.Equal(testKeptNames(end.Left), []string{"build", "studio"}) || end.Reason == "" || !keeper.Active() {
		t.Fatal("ended with no store to write to", testKeptNames(end.Ended), testKeptNames(end.Left), end.Reason)
	}
	test.checkEnded(t, "with no store to write to")

	test.away = false
	end = callTestKeptMethod[DaemonEnclavesKeptEnd](t, daemon, DaemonMethodEnclavesKeptEnd, nil)
	if !slices.Equal(testKeptNames(end.Ended), []string{"build", "studio"}) || len(end.Left) != 0 || end.Reason != "" || keeper.Active() {
		t.Fatal("ended", testKeptNames(end.Ended), testKeptNames(end.Left), end.Reason)
	}
	test.checkEnded(t, "as the person confirmed", "build", "studio")
}

// What `ur indexer rm` names above its question: the enclaves that would lose their keeper with the designation, none
// while the device's own unit holds it up.
func TestEnclavesKeptByIndexerNamesWhatRestsOnIt(t *testing.T) {
	const scope = protocol.IndexerScope_INDEXER_SCOPE_MEMBER
	test, daemon, _ := newTestDaemonKeeping(t)
	test.enclave(t, "build", &test.device.sidecarId)
	params := &DaemonEnclavesKeptByIndexerParams{Scope: int32(scope), Store: true}
	if answer := callTestKeptMethod[DaemonEnclavesKept](t, daemon, DaemonMethodEnclavesKeptByIndexer, params); !slices.Equal(testKeptNames(answer.Enclaves), []string{"build"}) || answer.Unread {
		t.Fatal("what rests on a designation of the store alone", testKeptNames(answer.Enclaves), answer.Unread)
	}
	test.designate(scope, false)
	if answer := callTestKeptMethod[DaemonEnclavesKept](t, daemon, DaemonMethodEnclavesKeptByIndexer, params); len(answer.Enclaves) != 0 || answer.Unread {
		t.Fatal("what goes with the store of one that names services", testKeptNames(answer.Enclaves), answer.Unread)
	}
	params.Store = false
	if answer := callTestKeptMethod[DaemonEnclavesKept](t, daemon, DaemonMethodEnclavesKeptByIndexer, params); !slices.Equal(testKeptNames(answer.Enclaves), []string{"build"}) || answer.Unread {
		t.Fatal("what rests on the designation", testKeptNames(answer.Enclaves), answer.Unread)
	}
	params.Scope = int32(protocol.IndexerScope_INDEXER_SCOPE_NETWORK)
	if answer := callTestKeptMethod[DaemonEnclavesKept](t, daemon, DaemonMethodEnclavesKeptByIndexer, params); len(answer.Enclaves) != 0 || answer.Unread {
		t.Fatal("what rests on another", testKeptNames(answer.Enclaves), answer.Unread)
	}
	params.Scope = int32(scope)
	test.store.settings.AlwaysOn = true
	if answer := callTestKeptMethod[DaemonEnclavesKept](t, daemon, DaemonMethodEnclavesKeptByIndexer, params); len(answer.Enclaves) != 0 || answer.Unread {
		t.Fatal("what rests on it beside the unit", testKeptNames(answer.Enclaves), answer.Unread)
	}
	test.checkEnded(t, "after the questions")
}

// A daemon of an earlier release has none of the methods, which a command tells from a failure.
func TestDaemonMethodMissingIsNoFailure(t *testing.T) {
	missing := &DaemonRpcError{Code: daemonRpcMethodNotFound, Message: "no method enclave.kept"}
	for err, want := range map[error]bool{
		missing:                                 true,
		errors.Join(context.Canceled, missing):  true,
		&DaemonRpcError{Code: DaemonRpcTimeout}: false,
		context.Canceled:                        false,
	} {
		if IsDaemonMethodMissing(err) != want {
			t.Fatalf("%v is a missing method: %t", err, !want)
		}
	}
}
