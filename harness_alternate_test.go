//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/connect"
)

// A provider chosen for always is said to be used once where the person didn't confirm the
// change of their settings, and the run goes on; any other failure ends it.
func TestHarnessProviderForAlwaysNotConfirmedIsSaid(t *testing.T) {
	world := newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	connect.AssertEqual(t, true, agent.rememberedProvider("deepseek-r2", "engy/deepseek-r2", nil) == nil)
	end := agent.rememberedProvider("deepseek-r2", "engy/deepseek-r2", errors.New("the store is busy"))
	if end == nil || end.stopReason != HarnessStopError || end.errorMessage != "the store is busy" {
		t.Fatalf("a failed save ended the run with %+v", end)
	}
	connect.AssertEqual(t, true, agent.rememberedProvider("deepseek-r2", "engy/deepseek-r2", fmt.Errorf("models: %w", ErrSidecarActPresence)) == nil)
	events := log.until(t, HarnessEventProviderOnce)
	connect.AssertEqual(t, 1, len(slices.DeleteFunc(slices.Clone(events), func(event *HarnessEvent) bool { return event.Type != HarnessEventProviderOnce })))
	said := events[len(events)-1]
	connect.AssertEqual(t, "engy/deepseek-r2", said.fields.str("provider"))

	// what another device sees of the run doesn't name the provider
	withheld := said.WithholdWork()
	connect.AssertEqual(t, "", withheld.fields.str("provider"))
}
