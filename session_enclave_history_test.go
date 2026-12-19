//go:build !ios_extension && !sidecar_http && !js

// Verify actual signed records on a second device, including a second
// signature by the named device for a different agent within one run.
package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A new continuation may neither discard prior marks nor choose another
// agent, writer, program or ancestor. The preview never dispatches work.
func TestSessionEnclaveSignedHistory(t *testing.T) {
	ctx := t.Context()
	world := newTestSessionJournalWorld(t, nil, nil)
	source, tip := testSessionContinueSource(t, world, "An old question.", "An old answer.")
	host := newTestSessionHarnessHost(t, world.world, false)
	id := source.run.RunId
	before, err := host.continues.Plan(ctx, &sidecar.SessionContinueSpec{RunId: id})
	if err != nil || before.EntryId != source.nodes[tip].journaled.Entry.EntryId || before.AgentId != *source.run.AgentId {
		t.Fatal("could not read the signed source", err)
	}
	run := func(agent, writer, node sidecar.Id, program *sidecar.Id) (*sidecar.SessionContinuePlan, error) {
		return host.continues.EnclaveHistoryForTest(ctx, world.world.vaultId, id, agent, writer, node,
			program, true, sidecar.HarnessMarkPrivate|sidecar.HarnessMarkLimitedUse)
	}
	agent, writer, node := before.AgentId, before.WriterSidecarId, before.EntryId
	result, err := run(agent, writer, node, nil)
	if err != nil || result.RunId != id || result.EntryId != node || result.AgentId != agent ||
		result.Cut || !result.Tainted || !result.Private || !result.LimitedUse || result.Model != before.Model {
		t.Fatalf("signed path or inherited scope changed: %+v, %v", result, err)
	}
	other := sidecar.NewId()
	refuse := func(plan *sidecar.SessionContinuePlan, err error) {
		t.Helper()
		if plan != nil || !errors.Is(err, sidecar.ErrSessionContinueRefused) {
			t.Fatal("accepted a substituted or stale history", err)
		}
	}
	refuse(run(other, writer, node, nil))
	refuse(run(agent, other, node, nil))
	refuse(run(agent, writer, other, nil))
	refuse(run(agent, writer, node, &other))
	host.live.set(sidecar.AgentStateWorking, nil)
	refuse(run(agent, writer, node, nil))
	host.live.set("", nil)
	last := source.message(tip, testSessionRebuildUser("A later prompt."), "")
	if err := world.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	refuse(run(agent, writer, node, nil))
	latest := source.nodes[last].journaled.Entry.EntryId
	if _, err := run(agent, writer, latest, nil); err != nil {
		t.Fatal("current authenticated tip refused", err)
	}
	source.run.AgentId = &other
	changed := source.message(last, testSessionRebuildAssistant("An unrelated agent.", ""), "")
	if err := world.record.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	refuse(run(agent, writer, source.nodes[changed].journaled.Entry.EntryId, nil))
	if len(host.router.made()) != 0 || len(host.harness.Agents()) != 0 {
		t.Fatal("checking history replayed a prompt or started an agent")
	}
}
