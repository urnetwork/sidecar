//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Sign-in at the TLS edge's rules on hosted Sidecars in ur daemon's shape (tls_publish_rules.go; owner decisions 811 to
// 813; D-CORE-13; the owner's answer to tls-signin-plan-route-table-store, QD-1508): the core functions the sdk's local
// backend calls, and the daemon's tls methods, run on the follow world whose followers keep the writer for confirmed
// saves alone, as ur daemon's do, rather than on a scripted backend.
//
//	writer   the owner's device may edit the rules: it saves an endpoint's routes through the core and its invites
//	         through tls.set_invites, each the person's confirmed act and each a head the network's next base names;
//	         an MCP call, a call naming another network and the same routes again save nothing; and once its follower
//	         installs the head, the state and tls.sign_in_state read both back from the local policy
//	member   a member's device is no config writer: the state says it may not edit the rules, and its confirmed
//	         writes answer not_config_writer with no error and save no head
//
// Every wait is on a call's return, a client's log or the acl follower's installs, bounded by a real-time guard only a
// broken wiring reaches.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The endpoint the tests set rules on.
const testTlsRulesFollowName = "tls/443/wiki"

// Its routes as the person sets them and the state answers them, and as the local policy compiles them.
var (
	testTlsRulesFollowRoutes   = []sidecar.TlsSignInRoute{{Prefix: "/", Mode: "required"}, {Prefix: "/api", Mode: "public"}}
	testTlsRulesFollowCompiled = []sidecar.AclTlsRoute{{Prefix: "/", Mode: sidecar.AclTlsRouteModeRequired}, {Prefix: "/api", Mode: sidecar.AclTlsRouteModePublic}}
)

// The daemon's tls method name.
func testTlsRulesFollowMethod(t *testing.T, name string) *sidecar.DaemonMethod {
	t.Helper()
	for _, method := range sidecar.DaemonTlsMethods() {
		if method.Name == name {
			return method
		}
	}
	t.Fatalf("no method %s", name)
	return nil
}

// The endpoint's entry in state, nil for none.
func testTlsRulesFollowEndpoint(state *sidecar.TlsSignInState) *sidecar.TlsSignInEndpoint {
	index := slices.IndexFunc(state.Endpoints, func(endpoint *sidecar.TlsSignInEndpoint) bool { return endpoint.Name == testTlsRulesFollowName })
	if index < 0 {
		return nil
	}
	return state.Endpoints[index]
}

// Waits until running's acl follower installs a local policy holding the endpoint's routes and invites as given.
func testTlsRulesFollowWait(t *testing.T, running *sidecar.Sidecar, routes []sidecar.AclTlsRoute, invites []string) {
	t.Helper()
	aclFollower := running.ConfigFollower().AclFollower()
	if aclFollower == nil {
		t.Fatal("no acl follower runs")
	}
	guard := time.After(configFollowTestTimeout)
	for {
		// the channel is armed with the read, so an install after it wakes the wait
		local, changed := aclFollower.Local()
		rules := local.TlsEndpointRules(testTlsRulesFollowName)
		if slices.Equal(rules.Routes, routes) && slices.Equal(rules.Invites, invites) {
			return
		}
		select {
		case <-changed:
		case <-guard:
			t.Fatalf("the local policy holds %+v", rules)
		}
	}
}

// The owner's device in ur daemon's shape writes the rules on the person's confirmation alone, and reads them back.
func TestTlsPublishRulesOnAConfigWriterInUrDaemonsShape(t *testing.T) {
	world := newTestCarryFollowWorld(t)
	network := world.networks[0]
	running := world.host(network, nil)
	client := world.standing(running, network)
	testCarryConfirmedOnly(t, client)
	state, err := running.TlsSignInState()
	if err != nil || !state.MayEditRules || testTlsRulesFollowEndpoint(state) != nil {
		t.Fatalf("the owner's device before any rule: %+v, %v", state, err)
	}

	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	// an MCP call is refused before anything is read, on a writer as anywhere
	version := network.Heads().Version()
	if _, err := running.SetTlsRoutes(ctx, network.NetworkId(), testTlsRulesFollowName, testTlsRulesFollowRoutes, sidecar.SidecarActMcp); !errors.Is(err, sidecar.ErrSidecarActMode) {
		t.Fatalf("an MCP call: %v", err)
	}
	if network.Heads().Version() != version {
		t.Fatal("an MCP call saved a head")
	}
	// a confirmed call naming a network the Sidecar does not act on, the apps' read of a network it has left, is
	// refused, saving nothing
	elsewhere := sidecar.NewId()
	if _, err := running.SetTlsRoutes(ctx, elsewhere, testTlsRulesFollowName, testTlsRulesFollowRoutes, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrTlsSignInWrongNetwork) {
		t.Fatalf("routes in another network: %v", err)
	}
	if _, err := running.SetTlsInvites(ctx, elsewhere, testTlsRulesFollowName, []string{"ada@example.com"}, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrTlsSignInWrongNetwork) {
		t.Fatalf("invites in another network: %v", err)
	}
	if network.Heads().Version() != version {
		t.Fatal("a call naming another network saved a head")
	}
	// the routes, confirmed, save a head; no grant gives the name open routes, so the answer says one is needed
	result, err := running.SetTlsRoutes(ctx, network.NetworkId(), testTlsRulesFollowName, testTlsRulesFollowRoutes, sidecar.SidecarActConfirmed)
	if err != nil || result.Rules != sidecar.TlsSignInRulesSaved || !result.GrantNeeded {
		t.Fatalf("the routes: %+v, %v", result, err)
	}
	routesVersion := network.Heads().Version()
	if routesVersion <= version {
		t.Fatalf("the routes saved no head: %d", routesVersion)
	}
	world.standing(running, network)
	// the invites through the daemon's Confirm method on the same Sidecar, the email kept lowercase
	answer, err := testTlsRulesFollowMethod(t, sidecar.DaemonMethodTlsSetInvites).Handler(ctx, &sidecar.DaemonCall{Sidecar: running, Confirmed: true,
		Params: json.RawMessage(`{"name":"tls/443/wiki","invites":["Ada@Example.com"]}`)})
	if encoded, _ := json.Marshal(answer); err != nil || string(encoded) != `{"rules":"saved"}` {
		t.Fatalf("tls.set_invites: %s, %v", encoded, err)
	}
	if network.Heads().Version() <= routesVersion {
		t.Fatal("the invites saved no head")
	}
	world.standing(running, network)
	// the same routes again save nothing
	saved := network.Heads().Version()
	result, err = running.SetTlsRoutes(ctx, network.NetworkId(), testTlsRulesFollowName, testTlsRulesFollowRoutes, sidecar.SidecarActConfirmed)
	if err != nil || result.Rules != sidecar.TlsSignInRulesUnchanged {
		t.Fatalf("the same routes again: %+v, %v", result, err)
	}
	if network.Heads().Version() != saved {
		t.Fatal("the same routes again saved a head")
	}

	// the state reads both back from the local policy the follower installed, an endpoint no grant names
	testTlsRulesFollowWait(t, running, testTlsRulesFollowCompiled, []string{"ada@example.com"})
	state, err = running.TlsSignInState()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := testTlsRulesFollowEndpoint(state)
	if !state.MayEditRules || endpoint == nil || endpoint.Host != "wiki" || endpoint.Port != 443 || endpoint.Granted || endpoint.Published ||
		!slices.Equal(endpoint.Routes, testTlsRulesFollowRoutes) || !slices.Equal(endpoint.Invites, []string{"ada@example.com"}) {
		t.Fatalf("the state's endpoint %+v", endpoint)
	}
	// and tls.sign_in_state answers the same JSON the core does
	answer, err = testTlsRulesFollowMethod(t, sidecar.DaemonMethodTlsSignInState).Handler(ctx, &sidecar.DaemonCall{Sidecar: running, Params: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	fromDaemon, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	fromCore, err := json.Marshal(state)
	if err != nil || string(fromDaemon) != string(fromCore) {
		t.Fatalf("tls.sign_in_state %s, the core's %s, %v", fromDaemon, fromCore, err)
	}
}

// A member's device in ur daemon's shape, which keeps the writer for confirmed saves as every daemon does, is no config
// writer: it may not edit the rules, and its confirmed writes answer not_config_writer, saving no head.
func TestTlsPublishRulesOnAMembersDeviceInUrDaemonsShape(t *testing.T) {
	world := newTestCarryFollowWorld(t)
	network := world.networks[0]
	memberId := network.AdmitMember(network.Owner(), "tls rules member", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	instance, err := world.net.StartInstance("member daemon", &sidecartest.TestInstanceArgs{Start: world.follow})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	running, err := instance.AddSidecarIn(network.NetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	network.AdmitSidecar(network.Owner(), running.Identity(), memberId, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	client := world.standing(running, network)
	testCarryConfirmedOnly(t, client)
	state, err := running.TlsSignInState()
	if err != nil || state.MayEditRules || !state.RoleRefused {
		t.Fatalf("the member's device: %+v, %v", state, err)
	}

	ctx, cancel := context.WithTimeout(world.ctx, configFollowTestTimeout)
	defer cancel()
	version := network.Heads().Version()
	result, err := running.SetTlsRoutes(ctx, network.NetworkId(), testTlsRulesFollowName, testTlsRulesFollowRoutes, sidecar.SidecarActConfirmed)
	if err != nil || result.Rules != sidecar.TlsSignInRulesNotConfigWriter || result.GrantNeeded {
		t.Fatalf("the routes: %+v, %v", result, err)
	}
	answer, err := testTlsRulesFollowMethod(t, sidecar.DaemonMethodTlsSetInvites).Handler(ctx, &sidecar.DaemonCall{Sidecar: running, Confirmed: true,
		Params: json.RawMessage(`{"name":"tls/443/wiki","invites":["ada@example.com"]}`)})
	if encoded, _ := json.Marshal(answer); err != nil || string(encoded) != `{"rules":"not_config_writer","role_refused":true}` {
		t.Fatalf("tls.set_invites: %s, %v", encoded, err)
	}
	if network.Heads().Version() != version {
		t.Fatalf("a member's device saved a head: %d after %d", network.Heads().Version(), version)
	}
}
