// The rules' compute exits at the device role (bridge_rules_compute_exits.go; QD-1478): a well-formed list parses
// beside sidecartest's full fixture, and each malformed compute exit, alone, refuses the whole of the rules.

package device_test

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The fixture's rules with two compute exits, a sidecar's and a tag's, each over a clone of a link the fixture holds.
func bridgeRulesComputeExitsTwin(t *testing.T) *bridge.BridgeRules {
	t.Helper()
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(bridgeRulesTestFixture().Bytes(), rules); err != nil {
		t.Fatal(err)
	}
	clone := func(link *bridge.BridgeRuleLink) *bridge.BridgeRuleLink {
		link = proto.Clone(link).(*bridge.BridgeRuleLink)
		link.DrainingSince, link.DrainUntil = 0, 0
		return link
	}
	first, second := clone(rules.Entries[4].Links[0]), clone(rules.Entries[4].Links[1])
	rules.ComputeExits = []*bridge.BridgeRuleComputeExit{
		{Exit: "sidecar:0123456789abcdef0123456789abcdef", Links: []*bridge.BridgeRuleLink{first}},
		{Exit: "tag:exit", Links: []*bridge.BridgeRuleLink{clone(first), second}},
	}
	return rules
}

func TestParseBridgeRulesTakesComputeExits(t *testing.T) {
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(bridgeRulesComputeExitsTwin(t))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := device.ParseBridgeRules(encoded, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.GetComputeExits()) != 2 || len(parsed.GetComputeExits()[1].GetLinks()) != 2 {
		t.Fatalf("the compute exits parsed: %v", parsed.GetComputeExits())
	}
}

func TestParseBridgeRulesRefusesEachMalformedComputeExit(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(rules *bridge.BridgeRules)
	}{
		{"an exit that is no selector", func(rules *bridge.BridgeRules) { rules.ComputeExits[1].Exit = "exit" }},
		{"an exit of another scheme", func(rules *bridge.BridgeRules) { rules.ComputeExits[1].Exit = "group:exit" }},
		{"a scheme naming nothing", func(rules *bridge.BridgeRules) { rules.ComputeExits[1].Exit = "tag:" }},
		{"exits out of order", func(rules *bridge.BridgeRules) {
			rules.ComputeExits[0], rules.ComputeExits[1] = rules.ComputeExits[1], rules.ComputeExits[0]
		}},
		{"an exit twice", func(rules *bridge.BridgeRules) { rules.ComputeExits[0].Exit = rules.ComputeExits[1].Exit }},
		{"an exit with no link", func(rules *bridge.BridgeRules) { rules.ComputeExits[0].Links = nil }},
		{"an exit over a share link", func(rules *bridge.BridgeRules) {
			rules.ComputeExits[0].Links[0].ShareId = rules.ComputeExits[0].Links[0].TargetSidecarId
			rules.ComputeExits[0].Links[0].TargetNetworkId = rules.ComputeExits[0].Links[0].TargetSidecarId
		}},
		{"a link's client id short", func(rules *bridge.BridgeRules) {
			rules.ComputeExits[1].Links[1].TargetClientId = rules.ComputeExits[1].Links[1].TargetClientId[:15]
		}},
		{"a link of weight 0", func(rules *bridge.BridgeRules) { rules.ComputeExits[1].Links[0].Weight = 0 }},
		{"a target twice in an exit", func(rules *bridge.BridgeRules) {
			rules.ComputeExits[1].Links[1].TargetClientId = rules.ComputeExits[1].Links[0].TargetClientId
		}},
	}
	for _, c := range cases {
		rules := bridgeRulesComputeExitsTwin(t)
		c.mutate(rules)
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(rules)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := device.ParseBridgeRules(encoded, nil); !errors.Is(err, device.ErrBridgeRulesMalformed) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
