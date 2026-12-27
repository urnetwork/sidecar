//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// harness.runs_search_member on a network a daemon hosts, which has no member replica: the enrolled member's own vault
// answers, as an app's own process answers its search, and any other member, network or caller reads nothing.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The hosted core whose member holds one run, its network, and the held vaults.
func newTestDaemonMemberSearch(t *testing.T) (*Sidecar, *testConfigNet, *testSessionMemberVaults) {
	t.Helper()
	core, _, net, _ := newTestDaemonMemberTeamScope(t)
	held := newTestSessionMemberVaults(t, net)
	networkId := net.networkId
	core.records.stateLock.Lock()
	defer core.records.stateLock.Unlock()
	core.records.networkId, core.records.record = &networkId, held.record
	return core, net, held
}

// A person's confirmed call of the search for memberId on core's network.
func testDaemonMemberSearchCall(t *testing.T, core *Sidecar, memberId Id, query string) *DaemonCall {
	t.Helper()
	networkId := core.Identity().NetworkId
	encoded, err := json.Marshal(&HarnessRunsSearchMemberParams{Network: networkId.String(), Member: memberId, Query: query})
	if err != nil {
		t.Fatal(err)
	}
	return &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 42}, Confirmed: true, Sidecar: core,
		Network: networkId.String(), NetworkId: networkId, Params: encoded,
	}
}

// The method for a caller with no harness among its ancestors.
func testDaemonMemberSearchMethod() *DaemonMethod {
	return HarnessRunsSearchMemberDaemonMethod(func(context.Context, *DaemonCall) bool { return false })
}

// The enrolled member's search answers the run their other device wrote, in the shape of the search in an app's own
// process, and no text of it.
func TestDaemonSessionSearchForMemberReadsTheMembersVault(t *testing.T) {
	core, net, held := newTestDaemonMemberSearch(t)
	method := testDaemonMemberSearchMethod()
	if method.Name != HarnessDaemonMethodRunsSearchMember || !method.Network || !method.Confirm {
		t.Fatalf("the method is %q, network %t, confirm %t", method.Name, method.Network, method.Confirm)
	}
	value, err := method.Handler(t.Context(), testDaemonMemberSearchCall(t, core, net.ownerMemberId, "fixture"))
	if err != nil {
		t.Fatal(err)
	}
	result, ok := value.(*SessionSearchResult)
	if !ok || len(result.Runs) != 1 || result.Runs[0].RunId != held.runId || result.Runs[0].WriterSidecarId != held.writer.sidecarId ||
		result.Incomplete != nil {
		t.Fatalf("the member's search answered %#v", value)
	}
	encoded, err := json.Marshal(value)
	if err != nil || strings.Contains(string(encoded), "held fixture text") {
		t.Fatalf("the answer carries the run's text: %s, %v", encoded, err)
	}
	value, err = method.Handler(t.Context(), testDaemonMemberSearchCall(t, core, net.ownerMemberId, "absent"))
	if result, ok := value.(*SessionSearchResult); err != nil || !ok || len(result.Runs) != 0 {
		t.Fatalf("a word no run holds answered %#v, %v", value, err)
	}
}

// Another member of the network, another network and a call that names neither read nothing, though the daemon hosts the
// network the call reached; and a search whose enrollment ended answers nothing.
func TestDaemonSessionSearchForMemberRefusesAnotherBinding(t *testing.T) {
	core, net, held := newTestDaemonMemberSearch(t)
	method := testDaemonMemberSearchMethod()
	if value, err := method.Handler(t.Context(), testDaemonMemberSearchCall(t, core, held.otherMemberId, "fixture")); value != nil ||
		!errors.Is(err, errSessionSearchVault) {
		t.Fatalf("another member's search answered %#v, %v", value, err)
	}
	networkId := net.networkId.String()
	for label, params := range map[string]string{
		"another network's id":  `{"network":"` + NewId().String() + `","member":"` + net.ownerMemberId.String() + `","query":"fixture"}`,
		"no network":            `{"member":"` + net.ownerMemberId.String() + `","query":"fixture"}`,
		"no member":             `{"network":"` + networkId + `","query":"fixture"}`,
		"no query":              `{"network":"` + networkId + `","member":"` + net.ownerMemberId.String() + `","query":" "}`,
		"a log of its choosing": `{"network":"` + networkId + `","member":"` + net.ownerMemberId.String() + `","query":"fixture","log":"other"}`,
	} {
		call := testDaemonMemberSearchCall(t, core, net.ownerMemberId, "fixture")
		call.Params = json.RawMessage(params)
		if value, err := method.Handler(t.Context(), call); value != nil || !errors.Is(err, errHarnessDaemonParams) {
			t.Errorf("a search with %s answered %#v, %v", label, value, err)
		}
	}
	call := testDaemonMemberSearchCall(t, core, net.ownerMemberId, "fixture")
	core.generationRefused(core.Identity().Generation)
	if value, err := method.Handler(t.Context(), call); value != nil || !errors.Is(err, errSessionSearchVault) {
		t.Fatalf("a search after the enrollment ended answered %#v, %v", value, err)
	}
}

// Only the person's confirmed call from a process no harness started reaches the vault. The same call answers once it is
// theirs, so each refusal is its own.
func TestDaemonSessionSearchForMemberIsThePersonsAlone(t *testing.T) {
	core, net, _ := newTestDaemonMemberSearch(t)
	call := func(change func(call *DaemonCall)) *DaemonCall {
		call := testDaemonMemberSearchCall(t, core, net.ownerMemberId, "fixture")
		change(call)
		return call
	}
	refused := []*DaemonCall{
		call(func(call *DaemonCall) { call.Hello = nil }),
		call(func(call *DaemonCall) { call.Hello.Mode = DaemonModeHook }),
		call(func(call *DaemonCall) { call.Hello.PeerPid = 0 }),
		call(func(call *DaemonCall) { call.Confirmed = false }),
		call(func(call *DaemonCall) { call.Sidecar = nil }),
	}
	for i, call := range refused {
		if value, err := testDaemonMemberSearchMethod().Handler(t.Context(), call); value != nil || !errors.Is(err, ErrHarnessPersonOnly) {
			t.Errorf("refused call %d answered %#v, %v", i, value, err)
		}
	}
	asked := []int64{}
	underHarness := HarnessRunsSearchMemberDaemonMethod(func(_ context.Context, call *DaemonCall) bool {
		asked = append(asked, call.Hello.PeerPid)
		return true
	})
	own := call(func(*DaemonCall) {})
	if value, err := underHarness.Handler(t.Context(), own); value != nil || !errors.Is(err, ErrHarnessPersonOnly) || !slices.Equal(asked, []int64{42}) {
		t.Fatalf("a call from under a harness answered %#v, %v, its ancestry asked of %v", value, err, asked)
	}
	if value, err := HarnessRunsSearchMemberDaemonMethod(nil).Handler(t.Context(), own); value != nil || !errors.Is(err, ErrHarnessPersonOnly) {
		t.Fatalf("a daemon that checks no ancestry answered %#v, %v", value, err)
	}
	if value, err := testDaemonMemberSearchMethod().Handler(t.Context(), own); err != nil || value == nil {
		t.Fatalf("the person's own call answered %#v, %v", value, err)
	}
}
