//go:build sidecar_testhooks && linux && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Private Go tests can drive the clock of one owning Sidecar's status writer.
package sidecar

import (
	"sync"
	"testing"
)

// One fixture's clock and notification, selected by its own skill settings.
type agentStatusFixture struct {
	clock   Clock
	written func(AgentName, error)
}

var agentStatusFixtures sync.Map

// Registers a clock and write callback for one fixture's SkillSettings before its Sidecar starts.
// The remaining Sidecar components keep their own clock.
func UseAgentStatusWriterForTest(t testing.TB, settings *SkillSettings, clock Clock, written func(AgentName, error)) {
	t.Helper()
	if !testing.Testing() {
		panic("UseAgentStatusWriterForTest runs only in a test binary")
	}
	if settings == nil || clock == nil {
		t.Fatal("an agent status fixture needs its own settings and clock")
	}
	_, loaded := agentStatusFixtures.LoadOrStore(settings, agentStatusFixture{clock: clock, written: written})
	if loaded {
		t.Fatal("these agent status fixture settings are already registered")
	}
	t.Cleanup(func() { agentStatusFixtures.Delete(settings) })
}

// Selects the fixture registered by this owning Sidecar's settings.
func agentStatusFixtureOptions(settings *SkillSettings, clock Clock) (Clock, func(AgentName, error)) {
	value, ok := agentStatusFixtures.Load(settings)
	if !ok {
		return clock, nil
	}
	fixture := value.(agentStatusFixture)
	return fixture.clock, fixture.written
}
