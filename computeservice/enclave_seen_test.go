// How the broker hears that a running enclave still runs (DESIGN-COMPUTE §11.11).

package computeservice

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A room that reads its own state every minute stays reachable however long it runs, and one that stops reading is
// unreachable after UnreachableAfter. Nothing kept the time of those reads, so every enclave counted as unreachable five
// minutes after it began to run. A read counts while something else holds the enclave's lease, and a burst writes once.
func TestEnclaveOwnReadKeepsItReachable(t *testing.T) {
	network, _, read := newTestEnclaveOwnRow(t)
	caller, answer := read()
	if answer != ComputeAuthAllowed || caller.Role != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED {
		t.Fatalf("the incarnation's caller is %+v (%v)", caller, answer)
	}
	rooms, store, _, _, clock, _ := newTestEnclaveLifecycle(t)
	broker, err := NewEnclaveBroker(rooms, &testEnclaveBrokerAuthority{caller: caller.SidecarId, network: caller.NetworkId, permitted: true})
	if err != nil {
		t.Fatal(err)
	}
	fixture := testEnclaveBrokerFixture(t, broker)
	(&testEnclaveCallers{clock: network.Clock()}).serveAs(t, fixture, caller)

	ref := EnclaveIncarnation{NetworkId: caller.NetworkId, EnclaveId: network.Id("test schedule enclave"), Incarnation: 1}
	put := func(state protocol.EnclaveState) {
		store.record = &EnclaveRecord{Ref: ref, SponsorSidecarId: caller.SponsorId, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
			State: state, StateTime: clock.Now(), LastSeenTime: clock.Now()}
		store.records = map[EnclaveIncarnation]*EnclaveRecord{ref: store.record}
	}
	own := func() {
		t.Helper()
		if answer := fixture.serve(http.MethodGet, "/v1/enclaves/"+sidecar.EvsKeyId(ref.EnclaveId), fixture.token(), "", nil); answer.Code != http.StatusOK {
			t.Fatalf("the room's read of its own state answers %d %s", answer.Code, answer.Body)
		}
	}
	put(enclaveRunning)
	unreachableAfter := rooms.settings.Enclave.UnreachableAfter
	poll := sidecar.DefaultEnclaveDaemonSettings().LivenessInterval
	for waited := poll; waited <= 2*unreachableAfter; waited += poll {
		clock.Advance(poll)
		own()
		if rooms.Unreachable(store.records[ref]) {
			t.Fatalf("a room that reads its state every %v is unreachable after %v", poll, waited)
		}
	}

	seen := store.records[ref].LastSeenTime
	clock.Advance(rooms.settings.SeenInterval / 2)
	own()
	if !store.records[ref].LastSeenTime.Equal(seen) {
		t.Error("a second read within SeenInterval was written")
	}
	lease, err := rooms.tryLease(t.Context(), ref.EnclaveId)
	if err != nil || lease == nil {
		t.Fatalf("no lease: %v", err)
	}
	clock.Advance(rooms.settings.SeenInterval)
	own()
	if !store.records[ref].LastSeenTime.Equal(clock.Now()) {
		t.Error("a read under another's lease was not kept")
	}
	rooms.releaseLease(t.Context(), lease)

	clock.Advance(unreachableAfter)
	if !rooms.Unreachable(store.records[ref]) {
		t.Error("a silent room is reachable")
	}

	put(enclaveStopping)
	stopped := clock.Now()
	clock.Advance(poll)
	own()
	if !store.records[ref].LastSeenTime.Equal(stopped) {
		t.Error("a stopping room's read was kept as a running one's")
	}
}
