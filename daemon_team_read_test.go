//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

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

// The member scope fixture with its core's lifecycle at state, at the enrolled generation: the fixture sets no
// lifecycle, and the method answers only an Online or Offline core.
func newTestDaemonTeamReadScope(t *testing.T, state SidecarState) (*Sidecar, *testConfigNet, *MemberTeamScope) {
	t.Helper()
	core, _, net, scope := newTestMemberTeamScope(t)
	scope.client.position = NewMonitorValue(scope.log.Pin().GetVersion())
	testDaemonTeamReadLifecycle(core, state)
	return core, net, scope
}

// Moves core's lifecycle to state at its enrolled generation.
func testDaemonTeamReadLifecycle(core *Sidecar, state SidecarState) {
	generation := core.Identity().Generation
	core.stateLock.Lock()
	defer core.stateLock.Unlock()
	core.lifecycle = sidecarLifecycle{state: state, generation: generation}
}

// The params selecting core's own enrollment and memberId.
func testDaemonTeamReadParams(core *Sidecar, memberId Id) map[string]any {
	identity := core.Identity()
	return map[string]any{
		"network": identity.NetworkId.String(), "sidecar_id": identity.SidecarId, "generation": identity.Generation,
		"member_id": memberId,
	}
}

// A lock held at that instant is no answer about the member, so an app that has one yes or no to give asks again, as it
// does over a core of its own; another member's refusal is an answer.
func TestDaemonTeamReadSaysBusyForAHeldLock(t *testing.T) {
	core, net, scope := newTestDaemonTeamReadScope(t, SidecarStateOnline)
	reads := func(memberId Id) map[string]error {
		errs := map[string]error{}
		for _, method := range []*DaemonMethod{DaemonTeamReadScopeMethod(), DaemonTeamReadRolesMethod(), DaemonTeamReadWaitMethod()} {
			params := testDaemonTeamReadParams(core, memberId)
			if method.Name != DaemonMethodTeamReadScope {
				params["chain"] = hex.EncodeToString(scope.state.Pin().GetChain())
			}
			_, errs[method.Name] = method.Handler(t.Context(), testDaemonTeamReadCall(t, core, params))
		}
		return errs
	}
	for name, err := range reads(net.ownerMemberId) {
		if err != nil {
			t.Fatalf("%s with no lock held: %v", name, err)
		}
	}
	core.memberReplicaLock.Lock()
	busy := reads(net.ownerMemberId)
	core.memberReplicaLock.Unlock()
	for name, err := range busy {
		if !errors.Is(err, ErrMemberTeamScopeBusy) {
			t.Errorf("%s with a lock held: %v", name, err)
		}
	}
	for name, err := range reads(NewId()) {
		if !errors.Is(err, ErrMemberTeamScopeRefused) || errors.Is(err, ErrMemberTeamScopeBusy) {
			t.Errorf("%s for another member: %v", name, err)
		}
	}
}

// The daemon's team read answers the selected enrollment's own member with its signed role and the verified pin's chain,
// unconfirmed, and a new head answers a new chain.
func TestDaemonTeamReadScopeAnswersTheSignedRoleAndPin(t *testing.T) {
	core, net, scope := newTestDaemonTeamReadScope(t, SidecarStateOnline)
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

// The hosted network of a daemon, which has no member replica, answers its member's role.
func TestDaemonTeamReadScopeAnswersOnAHostedNetwork(t *testing.T) {
	core, _, net, scope := newTestDaemonMemberTeamScope(t)
	testDaemonTeamReadLifecycle(core, SidecarStateOnline)
	value, err := DaemonTeamReadScopeMethod().Handler(t.Context(), testDaemonTeamReadCall(t, core, testDaemonTeamReadParams(core, net.ownerMemberId)))
	if err != nil {
		t.Fatal(err)
	}
	reply, ok := value.(*daemonTeamReadReply)
	if !ok || reply.Role != bridge.MemberRole_MEMBER_ROLE_OWNER || reply.Chain != hex.EncodeToString(scope.state.Pin().GetChain()) {
		t.Fatalf("the reply was %#v", value)
	}
}

// Every call that does not select exactly the enrolled identity's own member, from a person's control session on an
// Online or Offline core, is refused by each read with nothing in its answer. The same call unchanged answers, so each
// refusal is the change's own.
func TestDaemonTeamReadsRefuseOtherScopes(t *testing.T) {
	core, net, scope := newTestDaemonTeamReadScope(t, SidecarStateOffline)
	identity := core.Identity()
	chain := hex.EncodeToString(scope.state.Pin().GetChain())
	for _, read := range []struct {
		method *DaemonMethod
		more   map[string]any
	}{
		{method: DaemonTeamReadScopeMethod()},
		{method: DaemonTeamReadRolesMethod(), more: map[string]any{"chain": chain, "member_ids": []Id{net.ownerMemberId}}},
		{method: DaemonTeamReadWaitMethod(), more: map[string]any{"chain": chain}},
	} {
		method := read.method
		with := func(change func(call *DaemonCall, params map[string]any)) *DaemonCall {
			params := testDaemonTeamReadParams(core, net.ownerMemberId)
			for name, value := range read.more {
				params[name] = value
			}
			call := testDaemonTeamReadCall(t, core, params)
			change(call, params)
			encoded, err := json.Marshal(params)
			if err != nil {
				t.Fatal(err)
			}
			call.Params = encoded
			return call
		}
		unchanged := with(func(*DaemonCall, map[string]any) {})
		if value, err := method.Handler(t.Context(), unchanged); err != nil {
			t.Fatalf("%s refused the enrolled member's own call on an Offline core: %#v, %v", method.Name, value, err)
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
				t.Errorf("%s, %s: answered %#v, %v", method.Name, name, value, err)
			}
		}
		for _, state := range []SidecarState{SidecarStateLocked, SidecarStateUnenrolled, SidecarStateRevoked} {
			testDaemonTeamReadLifecycle(core, state)
			if value, err := method.Handler(t.Context(), unchanged); value != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
				t.Errorf("%s: a %s core answered %#v, %v", method.Name, state, value, err)
			}
		}
		testDaemonTeamReadLifecycle(core, SidecarStateOnline)
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		if value, err := method.Handler(ended, unchanged); value != nil || err == nil {
			t.Fatalf("%s: an ended call answered %#v", method.Name, value)
		}
		testDaemonTeamReadLifecycle(core, SidecarStateOffline)
	}
}

// A page's roles are the signed ones at the caller's own pin: an unlisted member has none, a list past the bound is
// refused, and so is a pin the head has left.
func TestDaemonTeamReadRolesAnswerAtTheCallersPin(t *testing.T) {
	core, net, _ := newTestDaemonTeamReadScope(t, SidecarStateOnline)
	memberId, _ := net.consentedMember("a member the page lists")
	current, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil {
		t.Fatal(err)
	}
	chain := hex.EncodeToString(current.state.Pin().GetChain())
	read := func(chain string, memberIds []Id) (*daemonTeamReadRolesReply, error) {
		params := testDaemonTeamReadParams(core, net.ownerMemberId)
		params["chain"], params["member_ids"] = chain, memberIds
		value, err := DaemonTeamReadRolesMethod().Handler(t.Context(), testDaemonTeamReadCall(t, core, params))
		reply, _ := value.(*daemonTeamReadRolesReply)
		return reply, err
	}
	unlisted := testConfigId("an unlisted member")
	reply, err := read(chain, []Id{memberId, unlisted, net.ownerMemberId})
	if err != nil || reply.Chain != chain || len(reply.Roles) != 2 {
		t.Fatalf("the page's roles: %#v, %v", reply, err)
	}
	for i, id := range []Id{memberId, net.ownerMemberId} {
		role, known := current.MemberRole(id)
		if !known || reply.Roles[i].MemberId != id || reply.Roles[i].Role != role {
			t.Fatalf("a role is not the signed one: %#v", reply.Roles[i])
		}
	}
	if reply, err := read(chain, make([]Id, DaemonTeamReadRoleCount+1)); reply != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a list past the bound answered %#v, %v", reply, err)
	}
	net.consentedMember("a member admitted after the page was read")
	if reply, err := read(chain, []Id{memberId}); reply != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a pin the head has left answered %#v, %v", reply, err)
	}
}

// One answer of team.read.wait.
type testDaemonTeamReadWaited struct {
	value any
	err   error
}

// A wait on the current pin answers when the head moves, at once on any other pin, and refuses once its scope or its
// session ends.
func TestDaemonTeamReadWaitAnswersAMovedHead(t *testing.T) {
	core, net, scope := newTestDaemonTeamReadScope(t, SidecarStateOnline)
	session := make(chan struct{})
	chainOf := func(scope *MemberTeamScope) string { return hex.EncodeToString(scope.state.Pin().GetChain()) }
	wait := func(chain string, waitMs int64) <-chan testDaemonTeamReadWaited {
		params := testDaemonTeamReadParams(core, net.ownerMemberId)
		params["chain"], params["wait_ms"] = chain, waitMs
		call := testDaemonTeamReadCall(t, core, params)
		call.SessionDone = session
		answered := make(chan testDaemonTeamReadWaited, 1)
		go func() {
			value, err := DaemonTeamReadWaitMethod().Handler(t.Context(), call)
			answered <- testDaemonTeamReadWaited{value: value, err: err}
		}()
		return answered
	}
	chain := chainOf(scope)
	for _, asked := range []struct {
		chain  string
		waitMs int64
	}{{chain: chain}, {waitMs: time.Hour.Milliseconds()}} {
		answered := <-wait(asked.chain, asked.waitMs)
		if reply, ok := answered.value.(*daemonTeamReadReply); !ok || answered.err != nil || reply.Chain != chain ||
			reply.Role != bridge.MemberRole_MEMBER_ROLE_OWNER {
			t.Fatalf("an answer due at once was %#v, %v", answered.value, answered.err)
		}
	}

	moving := wait(chain, time.Hour.Milliseconds())
	net.consentedMember("a member admitted during the wait")
	scope.client.position.Set(scope.log.Pin().GetVersion())
	answered := <-moving
	if errors.Is(answered.err, ErrMemberTeamScopeRefused) {
		// the wait read the config while the admission held it, and the admission is over now
		answered = <-wait(chain, time.Hour.Milliseconds())
	}
	reply, ok := answered.value.(*daemonTeamReadReply)
	if !ok || answered.err != nil || reply.Chain == chain {
		t.Fatalf("a moved head answered %#v, %v", answered.value, answered.err)
	}

	// the admission is more than one entry, so the answer above can be of an earlier one
	latest, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil {
		t.Fatal(err)
	}
	chain = chainOf(latest)
	ending := wait(chain, time.Hour.Milliseconds())
	close(session)
	if answered := <-ending; answered.value != nil || !errors.Is(answered.err, ErrMemberTeamScopeRefused) {
		t.Fatalf("an ended session answered %#v, %v", answered.value, answered.err)
	}

	session = make(chan struct{})
	closing := wait(chain, time.Hour.Milliseconds())
	scope.client.Close()
	if answered := <-closing; answered.value != nil || !errors.Is(answered.err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a closed config answered %#v, %v", answered.value, answered.err)
	}
}
