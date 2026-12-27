//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

// A member's claims in the harness config, from one device to another (daemon_claims_config.go).

import (
	"errors"
	"strings"
	"testing"
)

// The member's claims in the harness config, written on one device and read on another at a session's start: each key's
// own, an agent's in the member's place, and every other key kept.
func TestMemberClaimsReachTheOtherDevices(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.phone, []byte(`{"version": 1, "models": {"later": "kept"}, "agents": {"builder": {"claims": {"default": "prompt"}}}}`))
	phone := &memberRunsConfig{store: func() (*MemberHarnessConfig, error) { return world.store, nil }}
	laptop := world.storeOf(t, world.laptop)
	read := func(agentLabel string) *SidecarMemberClaims {
		t.Helper()
		member, err := readMemberClaims(t.Context(), laptop, agentLabel)
		if err != nil {
			t.Fatal(err)
		}
		return member
	}
	if member := read(""); member != nil {
		t.Fatalf("a file that sets no claims: %+v", member)
	}

	if err := phone.SetMemberClaims(t.Context(), "", DirectoryRunClaimsOff); err != nil {
		t.Fatal(err)
	}
	if err := phone.SetMemberClaims(t.Context(), testClaimsProjectKey, DirectoryRunClaimsAuto); err != nil {
		t.Fatal(err)
	}
	if member := read(""); member == nil || member.Default != SidecarClaimsOff || len(member.Projects) != 1 || member.Projects[testClaimsProjectKey] != SidecarClaimsAuto {
		t.Fatalf("on the laptop: %+v", member)
	}
	if member := read("builder"); member == nil || member.Default != SidecarClaimsPrompt || len(member.Projects) != 0 {
		t.Fatalf("for an agent with a value of its own: %+v", member)
	}
	if member := read("reviewer"); member == nil || member.Default != SidecarClaimsOff {
		t.Fatalf("for an agent with none: %+v", member)
	}
	if file, err := laptop.Read(t.Context()); err != nil || !strings.Contains(string(file.Bytes()), `"models": {"later": "kept"}`) {
		t.Fatalf("the member's other keys: %v", err)
	}

	// what the file holds already is not written again
	writeCount := world.vault.writeCount
	if err := phone.SetMemberClaims(t.Context(), "", DirectoryRunClaimsOff); err != nil || world.vault.writeCount != writeCount {
		t.Fatalf("the same value: %d writes after %d, %v", world.vault.writeCount, writeCount, err)
	}
}

// A value a later build wrote reads off, and claims that are no object read as an error, which announces nothing.
func TestMemberClaimsNotKnownReadOff(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.phone, []byte(`{"version": 1, "claims": {"default": "sometimes", "projects": {"p": "auto", "q": "weekly"}}}`))
	member, err := readMemberClaims(t.Context(), world.store, "")
	if err != nil || member.Default != SidecarClaimsOff || member.Projects["p"] != SidecarClaimsAuto || member.Projects["q"] != SidecarClaimsOff {
		t.Fatalf("values this build does not know: %+v %v", member, err)
	}
	world.vault.put(world.phone, []byte(`{"version": 1, "claims": ["off"]}`))
	if member, err := readMemberClaims(t.Context(), world.store, ""); !errors.Is(err, ErrSidecarClaims) || member != nil {
		t.Fatalf("claims that are no object: %+v %v", member, err)
	}
}
