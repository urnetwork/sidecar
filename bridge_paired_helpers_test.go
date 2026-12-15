//go:build !ios_extension && !sidecar_http

// The paired Community bridge's answer, address and rule helpers, which the paired tests and the bridge component's
// own tests share, so they build on every leg those tests build on.
package sidecar

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// sidecarId's i-th derivation in the network's derived block, as 32 bits.
func testBridgePairedIpv4(t testing.TB, networkId Id, sidecarId Id, i int) uint32 {
	t.Helper()
	hostBits, err := CommunityBridgeAddress(networkId, sidecarId, i)
	if err != nil {
		t.Fatal(err)
	}
	return CommunityBridgeBlock(networkId).GetAddress() | hostBits
}

// sidecarId's reach answer at its i-th derivation, naming routes.
func testBridgePairedAnswer(t testing.TB, networkId Id, sidecarId Id, i int, routes ...string) *BridgePairedPeer {
	t.Helper()
	return &BridgePairedPeer{SidecarId: sidecarId, Address: bridgeAddressOf(testBridgePairedIpv4(t, networkId, sidecarId, i)).String(), Derivation: i, Routes: routes}
}

// A prefix in text as the wire carries it.
func testBridgePairedWire(t testing.TB, text string) *bridge.BridgeIpv4Prefix {
	t.Helper()
	prefix, err := bridgePrefixWire(netip.MustParsePrefix(text))
	if err != nil {
		t.Fatal(err)
	}
	return prefix
}

// The link targets of an entry, in order; nil for no entry.
func testBridgePairedTargets(entry *bridge.BridgeRuleEntry) []Id {
	if entry == nil {
		return nil
	}
	targets := []Id{}
	for _, link := range entry.GetLinks() {
		targets = append(targets, Id(link.GetTargetSidecarId()))
	}
	return targets
}

// Whether any entry links target.
func testBridgePairedLinked(rules *bridge.BridgeRules, target Id) bool {
	return slices.ContainsFunc(rules.GetEntries(), func(entry *bridge.BridgeRuleEntry) bool {
		return slices.Contains(testBridgePairedTargets(entry), target)
	})
}

// The first label of form, numbered from 0, whose id accept takes: a search that runs the same on every run.
func testBridgePairedLabel(t testing.TB, form string, accept func(sidecarId Id) bool) string {
	t.Helper()
	for n := range 4_000_000 {
		if label := fmt.Sprintf(form, n); accept(testConfigId(label)) {
			return label
		}
	}
	t.Fatalf("no label of %q", form)
	return ""
}
