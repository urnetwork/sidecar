//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// Whether a harness process holds a run handle at the gateway (DESIGN-COMPUTE §25.10's Over MCP, §8.9; CONN-M13-07), as
// MCP asks before anything carrying the limited_use mark leaves for an external harness.

package sidecar

import (
	"context"
	"testing"
	"time"
)

// Every live binding must agree on one grant of the exact process. Aliases, ancestors, reuse and expired tokens fail.
func TestGatewayReadGrantRequiresOneStandingGrant(t *testing.T) {
	clock := newRecordTestClock()
	settings := DefaultGatewaySettings()
	network := newTestGatewayNetwork(t, settings, clock)
	ctx := context.Background()
	harness := ProcessIdentity{Pid: 501, StartMillis: 10}
	ancestor := ProcessIdentity{Pid: 400, StartMillis: 5}
	handle := &GatewayRunHandle{Process: harness, Above: []ProcessIdentity{ancestor}}
	newGrant := func(label string) Id {
		t.Helper()
		grant, _, err := network.grants.Make(ctx, &GatewayGrantArgs{Harness: "codex", AgentLabel: label, AgentId: NewId()})
		if err != nil {
			t.Fatal(err)
		}
		return grant.GrantId
	}
	mint := func(grantId Id, bound *GatewayRunHandle) {
		t.Helper()
		if _, _, err := network.grants.Mint(ctx, grantId, bound); err != nil {
			t.Fatal(err)
		}
	}
	check := func(process ProcessIdentity, name string, want Id) {
		t.Helper()
		got, err := network.grants.ReadGrant(process, name)
		if got != want || (err != nil) != (want == (Id{})) {
			t.Fatalf("process %+v as %q returned %v, %v, want %v", process, name, got, err, want)
		}
	}
	first := newGrant("agent1")
	mint(first, nil)
	check(harness, "", Id{})
	mint(first, handle)
	check(harness, "codex", first)
	check(harness, "claude", Id{})
	check(ancestor, "", Id{})
	check(ProcessIdentity{Pid: harness.Pid, StartMillis: 11}, "", Id{})
	check(ProcessIdentity{Pid: harness.Pid}, "", Id{})
	mint(first, handle)
	check(harness, "", first)
	second := newGrant("agent2")
	mint(second, handle)
	check(harness, "", Id{})
	if revoked, err := network.grants.Revoke(ctx, second); err != nil || !revoked {
		t.Fatalf("revoke returned %v, %v", revoked, err)
	}
	check(harness, "codex", first)
	clock.advance(settings.TokenLife + time.Second)
	check(harness, "codex", Id{})
}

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
