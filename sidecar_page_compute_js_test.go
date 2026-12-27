//go:build js && wasm && sidecar_page && !ios_extension && !sidecar_http

package sidecar

// What a browser's own Harness has for cloud computers and spending, as every other app does: the eight tools at their
// tiers, the device's side of a rented room, and the invite that the room is let in with.

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// A page's agent has the tools for enclaves and spending at the tiers they have elsewhere, so that one which spends or
// reaches out waits for its person here too.
func TestPageHasTheToolsForEnclavesAndSpending(t *testing.T) {
	for name, tier := range map[string]string{
		"enclave_list": HarnessToolTierRead, "enclave_create": HarnessToolTierOutward, "enclave_start": HarnessToolTierOutward,
		"enclave_stop": HarnessToolTierWrite, "enclave_delete": HarnessToolTierOutward,
		HarnessToolComputeBalance: HarnessToolTierRead, HarnessToolComputeSpend: HarnessToolTierRead, HarnessToolComputeBudgetRaise: HarnessToolTierOutward,
	} {
		spec := harnessToolSpecs[name]
		if spec == nil || !spec.BuiltIn || !slices.Contains(spec.Profiles, HarnessProfileLocal) {
			t.Errorf("%s is not a tool of a page's agent: %+v", name, spec)
			continue
		}
		tool, err := spec.New(&Harness{})
		if errors.Is(err, ErrHarnessToolOff) {
			// no compute behind this Harness; the tool says its tier all the same
			tool, err = &computeHarnessTool{name: name}, nil
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if tool.Tier() != tier {
			t.Errorf("%s: tier %s, want %s", name, tool.Tier(), tier)
		}
	}
	// a page has no terminal to an enclave
	if harnessToolSpecs["ssh_exec"] != nil {
		t.Error("a page's agent has ssh_exec")
	}
}

// A page rents a room for agents, and can't install a template in it (DESIGN-UI D-UI-131).
func TestPageInstallsNoTemplate(t *testing.T) {
	if answer := *(&Sidecar{settings: DefaultSidecarSettings()}).EnclaveProvider(); answer != (EnclaveProviderAnswer{None: true}) {
		t.Errorf("a page answers %+v", answer)
	}
}

// Without the room's host every enclave tool would answer that nobody rents one.
func TestPageRentsARoomByItself(t *testing.T) {
	if provisionEnclaveRooms == nil {
		t.Error("a page has no part that rents a room")
	}
	if !DefaultEnclaveClientSettings().Rooms {
		t.Error("a page's settings leave rooms out")
	}
	for lifetime, valid := range map[time.Duration]bool{
		15 * time.Minute: true, 5 * time.Minute: true, 16 * time.Minute: false, 4 * time.Minute: false, 5*time.Minute + time.Millisecond: false,
	} {
		if cloudInviteLifetimeValid(lifetime) != valid {
			t.Errorf("an invite of %s: %t", lifetime, !valid)
		}
	}
}
