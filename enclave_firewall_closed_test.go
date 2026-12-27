//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// A closed container is dropped in both directions before any accept, in every mode, and takes only the nameserver's
// port. OpenContainer gives it the very rules that any other container has.
func TestEnclaveFirewallClosedContainer(t *testing.T) {
	ctx := context.Background()
	system := &testEnclaveFirewallSystem{}
	firewall := NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: system})
	closed, other := *testEnclaveFirewallContainers()[0], testEnclaveFirewallContainers()[1]
	closed.Closed = true
	if err := firewall.Install(ctx, &EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressAuto}); err != nil {
		t.Fatal(err)
	}
	if err := firewall.OpenContainer(ctx, &closed); !errors.Is(err, ErrEnclaveFirewallPlan) {
		t.Fatalf("opened a container that isn't admitted: %v", err)
	}
	for _, network := range []*EnclaveContainerNetwork{&closed, other} {
		if err := firewall.AdmitContainer(ctx, network); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range EnclaveEgressModes {
		if err := firewall.SetMode(ctx, mode); err != nil {
			t.Fatal(err)
		}
		_, forward, _ := strings.Cut(system.listing, "chain forward {")
		forward, _, _ = strings.Cut(forward, "chain output {")
		rules := []string{}
		for _, line := range enclaveFirewallListingLines(forward) {
			if strings.Contains(line, `"`+closed.HostInterface+`"`) {
				rules = append(rules, line)
			}
		}
		want := []string{`iifname "ve-ur-agents" drop`, `oifname "ve-ur-agents" drop`}
		if mode == EnclaveEgressDirect {
			// the other container's own rule against its neighbours
			want = append(want, `iifname "ve-ur-edit" oifname "ve-ur-agents" drop`)
		}
		if !slices.Equal(rules, want) {
			t.Errorf("mode %s forwards %q, want %q", mode, rules, want)
		}
		if first := enclaveFirewallListingLines(forward)[1:3]; !slices.Equal(first, want[:2]) {
			t.Errorf("mode %s has %q in front", mode, first)
		}
	}
	if err := firewall.OpenContainer(ctx, &closed); err != nil {
		t.Fatal(err)
	}
	installed, err := firewall.Installed()
	if err != nil {
		t.Fatal(err)
	}
	open := testEnclaveFirewallContainers()
	want, err := EnclaveFirewallRuleset(&EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: installed.Mode, Containers: open}, DefaultEnclaveFirewallSettings())
	if err != nil {
		t.Fatal(err)
	}
	if system.listing != want {
		t.Error("an opened container's rules differ from any other's")
	}
}
