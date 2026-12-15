//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A control call of team.read.scope for memberId at the enrolled identity's sidecar id and generation, on core's
// network.
func testDaemonTeamReadCall(t *testing.T, core *Sidecar, params map[string]any) *DaemonCall {
	t.Helper()
	identity := core.Identity()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	return &DaemonCall{
		Hello:     &DaemonHello{Mode: DaemonModeControl},
		Network:   identity.NetworkId.String(),
		NetworkId: identity.NetworkId,
		Sidecar:   core,
		Params:    encoded,
	}
}

// The params selecting core's own enrollment and memberId.
func testDaemonTeamReadParams(core *Sidecar, memberId Id) map[string]any {
	identity := core.Identity()
	return map[string]any{
		"network": identity.NetworkId.String(), "sidecar_id": identity.SidecarId, "generation": identity.Generation,
		"member_id": memberId,
	}
}

// The daemon's team read answers the selected enrollment's own member with its signed role and the verified pin's chain,
// unconfirmed, and a new head answers a new chain.
func TestDaemonTeamReadScopeAnswersTheSignedRoleAndPin(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	method := DaemonTeamReadScopeMethod()
	if method.Name != DaemonMethodTeamReadScope || method.Confirm || !method.Network {
		t.Fatalf("the method is %q, confirm %t, network %t", method.Name, method.Confirm, method.Network)
	}
	value, err := method.Handler(t.Context(), testDaemonTeamReadCall(t, core, testDaemonTeamReadParams(core, net.ownerMemberId)))
	if err != nil {
		t.Fatal(err)
	}
	reply, ok := value.(*daemonTeamReadReply)
	if !ok || reply.Role != bridge.MemberRole_MEMBER_ROLE_OWNER {
		t.Fatalf("the reply was %#v", value)
	}
	chain, err := hex.DecodeString(reply.Chain)
	if err != nil || hex.EncodeToString(scope.state.Pin().GetChain()) != reply.Chain || len(chain) == 0 {
		t.Fatalf("the reply's chain is not the verified pin's: %q", reply.Chain)
	}
	encoded, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]any{}
	if err := json.Unmarshal(encoded, &fields); err != nil || len(fields) != 2 {
		t.Fatalf("the reply carries more than the role and the chain: %s", encoded)
	}

	net.consentedMember("a member admitted after the first read")
	value, err = method.Handler(t.Context(), testDaemonTeamReadCall(t, core, testDaemonTeamReadParams(core, net.ownerMemberId)))
	if err != nil {
		t.Fatal(err)
	}
	if moved := value.(*daemonTeamReadReply); moved.Role != bridge.MemberRole_MEMBER_ROLE_OWNER || moved.Chain == reply.Chain {
		t.Fatal("a new head answered the old chain")
	}
}

// Every call that does not select exactly the enrolled identity's own member, from a person's control session, is refused
// with nothing in its answer.
func TestDaemonTeamReadScopeRefusesOtherScopes(t *testing.T) {
	core, _, net, _ := newTestMemberTeamScope(t)
	identity := core.Identity()
	method := DaemonTeamReadScopeMethod()
	with := func(change func(call *DaemonCall, params map[string]any)) *DaemonCall {
		params := testDaemonTeamReadParams(core, net.ownerMemberId)
		call := testDaemonTeamReadCall(t, core, params)
		change(call, params)
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		call.Params = encoded
		return call
	}
	calls := map[string]*DaemonCall{
		"no call":  nil,
		"no hello": with(func(call *DaemonCall, _ map[string]any) { call.Hello = nil }),
		"hook":     with(func(call *DaemonCall, _ map[string]any) { call.Hello.Mode = DaemonModeHook }),
		"mcp":      with(func(call *DaemonCall, _ map[string]any) { call.Hello.Mode = DaemonModeMcp }),
		"agent":    with(func(call *DaemonCall, _ map[string]any) { call.Hello.Agent = "synthetic" }),
		"a resolved agent": with(func(call *DaemonCall, _ map[string]any) {
			call.Agent = &SidecarAgent{}
		}),
		"no sidecar":          with(func(call *DaemonCall, _ map[string]any) { call.Sidecar = nil }),
		"an implicit network": with(func(call *DaemonCall, _ map[string]any) { call.Network = "" }),
		"another network": with(func(call *DaemonCall, params map[string]any) {
			params["network"] = testConfigId("another network").String()
		}),
		"another member": with(func(_ *DaemonCall, params map[string]any) {
			params["member_id"] = testConfigId("an unlisted member")
		}),
		"another sidecar": with(func(_ *DaemonCall, params map[string]any) {
			params["sidecar_id"] = testConfigId("another sidecar")
		}),
		"another generation": with(func(_ *DaemonCall, params map[string]any) {
			params["generation"] = identity.Generation + 1
		}),
		"no generation":    with(func(_ *DaemonCall, params map[string]any) { params["generation"] = 0 }),
		"an unknown field": with(func(_ *DaemonCall, params map[string]any) { params["credential"] = "synthetic" }),
	}
	for name, call := range calls {
		if value, err := method.Handler(t.Context(), call); value != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Errorf("%s: answered %#v, %v", name, value, err)
		}
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if value, err := method.Handler(ended, testDaemonTeamReadCall(t, core, testDaemonTeamReadParams(core, net.ownerMemberId))); value != nil || err == nil {
		t.Fatalf("an ended call answered %#v", value)
	}
}
