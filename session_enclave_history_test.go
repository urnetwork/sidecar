//go:build !ios_extension && !sidecar_http && !js

// Verify actual signed records on a second device, including a second
// signature by the named device for a different agent within one run.
package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Two independently signed reports can corroborate one loss. Every
// authority read must still check both signers, even after finding the
// least entry ID. A stop signed later invalidates both orders.
func TestSessionEnclaveSignedLossCorroboration(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	one, two, observer := world.device(true), world.device(true), world.device(true)
	first, second := one.open(), two.open()
	reader := observer.open().Reader()
	target := sidecar.EnclaveLifecycleTarget{EnclaveId: sidecar.NewId(), Incarnation: 1, SidecarId: sidecar.NewId()}
	provider := sidecar.EnclaveProviderCathedral
	appendEvent := func(record *sidecar.SidecarRecord, event, cause uint32) sidecar.Id {
		t.Helper()
		ref := testRecordAppend(t, record, &sidecar.RecordDraft{
			Kind: sidecar.RecordKindEnclave, Source: sidecar.RecordSourceObserved, NoSession: true,
			Body: &protocol.EnclaveEntryBody{
				EnclaveId: target.EnclaveId.Bytes(), Incarnation: target.Incarnation,
				SidecarId: target.SidecarId.Bytes(), Role: uint32(protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS),
				Provider: provider, Event: event, Cause: cause,
			},
		})
		if err := record.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		return ref.EntryId
	}
	read := func() {
		t.Helper()
		if err := reader.Sync(ctx, world.vaultId); err != nil {
			t.Fatal(err)
		}
		if _, err := reader.FetchBodies(ctx, world.vaultId, func(entry *sidecar.RecordReadEntry) bool {
			return entry.Kind() == sidecar.RecordKindEnclave
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Kind 57 event 6 and cause 4 are a provider loss (§11.12).
	a, b := appendEvent(first, 6, 4), appendEvent(second, 6, 4)
	if a == b {
		t.Fatal("the two signed observations must be distinct")
	}
	least := a
	if b.Cmp(a) < 0 {
		least = b
	}
	read()
	var revoked sidecar.Id
	current := func(id sidecar.Id) bool {
		return id != revoked && (id == one.sidecarId || id == two.sidecarId)
	}
	for _, reverse := range []bool{false, true} {
		check := func(subject sidecar.EnclaveLifecycleTarget, code string, want bool) {
			t.Helper()
			id, ok := reader.EnclaveLossForTest(world.vaultId, subject, code, reverse, current)
			if ok != want || ok && id != least || !ok && id != (sidecar.Id{}) {
				t.Fatalf("observation order reversed=%v: witness %v, accepted=%v, want %v", reverse, id, ok, want)
			}
		}
		check(target, provider, true)
		for _, device := range []sidecar.Id{one.sidecarId, two.sidecarId} {
			revoked = device
			check(target, provider, false)
			revoked = sidecar.Id{}
			check(target, provider, true)
		}
		stale := target
		stale.SidecarId = sidecar.NewId()
		check(stale, provider, false)
		stale = target
		stale.Incarnation++
		check(stale, provider, false)
		check(target, "other", false)
	}
	// Event 3 with cause 1 is a person's stop of that same incarnation.
	appendEvent(second, 3, 1)
	read()
	for _, reverse := range []bool{false, true} {
		if _, ok := reader.EnclaveLossForTest(world.vaultId, target, provider, reverse, current); ok {
			t.Fatal("the corroboration overrode a conflicting stop")
		}
	}
}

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
