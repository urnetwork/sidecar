//go:build !js && !ios && !android && !sdk_mobile_bind

// Hook registration shared by `ur hook` and the daemon. Each vendor registers its parser, optional local answer,
// and any restriction on installing an unreleased adapter. Runtime lookups only read the registry.

package mcp

import "slices"

// A harness's hook adapter, its optional local response, and any conformance refusal before install.
type mcpHarness struct {
	hook              HookAdapter
	hookAnswer        func(*HookEvent) []byte
	installRefusal    func(project bool) error
	relayNamesHarness bool
}

// The harnesses, keyed by their hook ids and populated during package initialization.
var mcpHarnesses = map[string]mcpHarness{}

// Registers one harness from its adapter's init.
func registerMcpHarness(harness mcpHarness) {
	harnessId := harness.hook.Harness()
	if _, exists := mcpHarnesses[harnessId]; exists {
		panic("duplicate MCP harness " + harnessId)
	}
	mcpHarnesses[harnessId] = harness
}

// The adapter of a harness `ur hook` names.
func HookAdapterFor(harness string) (HookAdapter, bool) {
	entry, ok := mcpHarnesses[harness]
	return entry.hook, ok
}

// The harnesses `ur hook` takes, sorted.
func HookHarnesses() []string {
	harnesses := make([]string, 0, len(mcpHarnesses))
	for harness := range mcpHarnesses {
		harnesses = append(harnesses, harness)
	}
	slices.Sort(harnesses)
	return harnesses
}

// The answer `ur hook` prints for a parsed event, if its harness provides one.
func HookAnswerFor(event *HookEvent) []byte {
	if event == nil {
		return nil
	}
	answer := mcpHarnesses[event.Harness].hookAnswer
	if answer == nil {
		return nil
	}
	return answer(event)
}
