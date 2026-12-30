//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/timezone"
)

// A network of a test that has a time zone.
type testZonedNetwork struct {
	*testFormat2EvsNetwork
	zone *sidecar.TimeZone
}

func (self *testZonedNetwork) TimeZone() *sidecar.TimeZone { return self.zone }

// An evening in America is the next day in UTC. A tool answers with the network's evening, and takes a day as the network's.
func TestAToolReadsAndWritesTheNetworksTimes(t *testing.T) {
	location, err := timezone.Load("America/Chicago")
	if err != nil {
		t.Fatal(err)
	}
	env, bare := newTestFormat2EvsEnv(t)
	network := &testZonedNetwork{testFormat2EvsNetwork: bare, zone: &sidecar.TimeZone{Location: location, Name: "America/Chicago", IsNetworks: true}}
	env.daemon.hostNetwork(env.networkId, network)
	evening := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
	const want = "2026-12-29T21:00:00-06:00"
	drop := testDropState(sidecar.NewId(), evening)
	env.evs.repos[env.general].histories = map[string]*sidecar.EvsHistory{"notes.md": {Path: "notes.md", HeadVersion: 2, Versions: []*sidecar.EvsHistoryVersion{
		{Version: 2, CommitVersion: 2, State: sidecar.EvsVersionStateDropPending, DropId: drop.DropId, DropSignerId: drop.SignerSidecarId, DropNotBefore: evening, Time: evening},
	}}}
	env.put(env.general, "notes.md", "the newest notes", env.tools.identity.SidecarId)
	history := &mcpEvsHistoryOut{}
	testViewData(t, env.callTool(env.conn("2025-11-25"), "2025-11-25", "evs_history", map[string]any{"repo": env.general.String(), "path": "notes.md"}), history)
	if len(history.Versions) != 1 || history.Versions[0].Time != want || history.Versions[0].NotBefore != want {
		t.Errorf("the versions are %+v", history.Versions)
	}

	call := &McpCall{Network: network}
	refusal := mcpEvsDroppedError(drop).zoned(call.timeZone())
	if refusal.Drop.NotBefore != want {
		t.Errorf("a dropped version ends at %s", refusal.Drop.NotBefore)
	}
	for text, want := range map[string]time.Time{"2026-12-29": time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC), "2026-12-29T21:00:00": evening} {
		if at, err := mcpRecordTime(call, text, false); err != nil || !at.Equal(want) {
			t.Errorf("%s is %s, %v", text, at, err)
		}
	}
	// a network that can't say has UTC
	if at := (&McpCall{Network: bare}).timeZone().TimeText(evening); at != "2026-12-30T03:00:00Z" {
		t.Errorf("without a zone it is %s", at)
	}
}
