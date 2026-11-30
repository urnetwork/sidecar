//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// Whether a harness process holds a run handle at the gateway (DESIGN-COMPUTE §25.10's Over MCP, §8.9; CONN-M13-07), as
// MCP asks before anything carrying the limited_use mark leaves for an external harness.

package sidecar

import (
	"context"
	"testing"
	"time"
)

// A process holds a run handle while a live token of a standing grant names it: a token minted bound to it does; an
// unbound token, another process, a reused pid and an unknown process hold none; and none is held once the token's
// hour ends, or once its grant is revoked.
func TestGatewayRunHandleHeldByLiveBoundToken(t *testing.T) {
	clock := newRecordTestClock()
	network := newTestGatewayNetwork(t, DefaultGatewaySettings(), clock)
	ctx := context.Background()
	grant, _, err := network.grants.Make(ctx, &GatewayGrantArgs{Harness: "codex", AgentLabel: "codex", AgentId: NewId()})
	if err != nil {
		t.Fatal(err)
	}
	harness := ProcessIdentity{Pid: 501, StartMillis: 10}
	held := func(process ProcessIdentity) bool {
		t.Helper()
		held, err := gatewayRunHandleHeld(network.grants, process)
		if err != nil {
			t.Fatal(err)
		}
		return held
	}
	if held(harness) {
		t.Fatal("a process with no token holds a handle")
	}
	if _, _, err := network.grants.Mint(ctx, grant.GrantId, nil); err != nil {
		t.Fatal(err)
	}
	if held(harness) {
		t.Fatal("an unbound token is a handle of the process")
	}
	if _, _, err := network.grants.Mint(ctx, grant.GrantId, &GatewayRunHandle{Process: harness, Above: []ProcessIdentity{{Pid: 400, StartMillis: 1}}}); err != nil {
		t.Fatal(err)
	}
	if !held(harness) {
		t.Fatal("the process its token binds holds no handle")
	}
	for _, other := range []ProcessIdentity{{Pid: 502, StartMillis: 10}, {Pid: 501, StartMillis: 99}, {Pid: 400, StartMillis: 1}, {}} {
		if held(other) {
			t.Errorf("%+v holds the handle of another process", other)
		}
	}
	clock.advance(DefaultGatewaySettings().TokenLife + time.Second)
	if held(harness) {
		t.Fatal("a token past its hour is a handle")
	}
	if _, _, err := network.grants.Mint(ctx, grant.GrantId, &GatewayRunHandle{Process: harness}); err != nil {
		t.Fatal(err)
	}
	if _, err := network.grants.Revoke(ctx, grant.GrantId); err != nil {
		t.Fatal(err)
	}
	if held(harness) {
		t.Fatal("a revoked grant's token is a handle")
	}
}
