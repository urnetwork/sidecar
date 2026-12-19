//go:build !ios_extension && !sidecar_http

// The rule is a response hint. Policy checks do not infer access from omission.
package sidecar

import (
	"encoding/json"
	"testing"
)

// A verified Team floor outranks a personal switch. Unavailable evidence must never open the gate.
func TestMcpModelReadRule(t *testing.T) {
	key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
	network := DefaultComputeNetworkModels()
	check := func(want ComputeModelRule, valid bool) {
		t.Helper()
		got, err := mcpModelReadRule(network, key)
		if got != want || (err == nil) != valid {
			t.Fatalf("got %q, %v, want %q, verified %v", got, err, want, valid)
		}
	}
	check("", true)
	key.Key.TeeOnly = true
	check(ComputeModelRuleTeeOnly, true)
	for _, level := range []ComputeLabel{ComputeLabelAp, ComputeLabelA1, ComputeLabelA2} {
		network.Floor = level
		check(ComputeModelRuleFloor, true)
	}
	key.Key.TeeOnly = false
	check(ComputeModelRuleFloor, true)
	key.Unreadable = true
	check("", false)
	key.Unreadable = false
	network.Floor = ComputeLabelNone
	check("", true)
	network = nil
	check("", false)
	network = DefaultComputeNetworkModels()
	key = nil
	check("", false)
}

// Omit an unknown rule. Never add a setting the person or an agent could write to claim authorization.
func TestModelReadRuleIsResponseOnly(t *testing.T) {
	for _, rule := range []ComputeModelRule{"", ComputeModelRuleTeeOnly, ComputeModelRuleFloor} {
		data, err := json.Marshal(&InferModelsSettings{McpReadRule: rule})
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			t.Fatal(err)
		}
		value, exists := fields["mcp_read_rule"]
		if exists != (rule != "") || exists && string(value) != "\""+string(rule)+"\"" {
			t.Fatal("wrong presence or value for the read-only rule")
		}
	}
	var update InferModelsChange
	if err := json.Unmarshal([]byte(`{"mcp_read_rule":"tee_only"}`), &update); err == nil && !update.Empty() {
		t.Fatal("a read-only hint became a writable setting")
	}
}
