//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// The native calendar registration persists the mark before even enumerating link labels. A failed mark and a
// container-origin run each refuse the tool before it asks for the calendar core.
func TestEnclaveCalendarUseMarksPrivate(t *testing.T) {
	host := newTestCalendarProposalHost(t, false)
	admitTestEnclaveMailCalendar(t, host.sidecar)
	installTestEnclaveMailCalendarCrossing(t, nil)
	harness := &Harness{network: &harnessSidecarNetwork{sidecar: host.sidecar}}
	spec := harnessToolSpecs[CalendarToolList]
	if !slices.Equal(spec.Profiles, []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave}) {
		t.Fatalf("calendar profiles: %v", spec.Profiles)
	}
	tool, err := spec.New(harness)
	if err != nil {
		t.Fatal(err)
	}
	backend := &runSyncFaultBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	instance, runs, clock := newTestRunStoreOn(t, backend)
	run := newHarnessTestRun(t, runs, nil)
	host.afterList = func() {
		reopened := reopenTestRunStore(t, instance, clock)
		marks, err := reopened.Marks(run.Id())
		if err != nil || HarnessMarkOf(marks)&HarnessMarkPrivate == 0 {
			t.Fatalf("calendar link lookup preceded the durable mark: %v, %v", marks, err)
		}
	}
	execute := func(run *HarnessRun) (*harnessToolCallResult, error) {
		call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileEnclave, ToolName: spec.Name})
		return harnessRunToolCall(t.Context(), call, spec, tool, []byte(`{"start":"2026-12-06","end":"2026-12-07"}`), nil)
	}
	if got, err := execute(run); !errors.Is(err, errHarnessMailCalendarCrossingUnavailable) ||
		got != nil || host.listCalls.Load() != 0 {
		t.Fatalf("missing crossing rule reached link lookup: %v, %v, %d calls", got, err, host.listCalls.Load())
	}
	installTestEnclaveMailCalendarCrossing(t, testEnclaveMailCalendarCrossing)
	if _, err := execute(run); CalendarErrorCodeOf(err) != CalendarCodeNoLink || host.listCalls.Load() != 1 {
		t.Fatalf("calendar link lookup: %v, %d calls", err, host.listCalls.Load())
	}

	unpersisted := newHarnessTestRun(t, runs, nil)
	backend.setFailing(true)
	if got, err := execute(unpersisted); err == nil || got != nil || host.listCalls.Load() != 1 {
		t.Fatalf("a failed mark reached link lookup: %v, %v, %d calls", got, err, host.listCalls.Load())
	}
	backend.setFailing(false)

	containerRun := newHarnessTestRun(t, runs, &HarnessRunArgs{
		TaintReasons: []RunTaintReason{connectionContainerTaint}, Marks: HarnessMarkPrivate,
	})
	if got, err := execute(containerRun); !errors.Is(err, errHarnessMailCalendarPrivateContainer) ||
		got != nil || host.listCalls.Load() != 1 {
		t.Fatalf("the container run reached link lookup: %v, %v, %d calls", got, err, host.listCalls.Load())
	}
}

// A fresh incarnation starts without a link entry. The existing device keeper seals it to that incarnation,
// and a later one needs its own entry after the prior incarnation is revoked.
func TestEnclaveIncarnationAsksSealedEntry(t *testing.T) {
	ctx := t.Context()
	world := newTestDeviceSealWorld(t)
	memberId := NewId()
	args := &testDeviceSealDeviceArgs{member: &memberId, consented: true}
	desktop := newTestCalendarLinkDevice(t, world, args, nil)
	incarnation := newTestCalendarLinkDevice(t, world, args, nil)
	// the incarnation starts as the link is saved
	world.unseen(incarnation.id)
	const secret = "synthetic calendar credential"
	saved, err := desktop.store.Save(ctx, testCalendarLinkCaldavArgs("enclave", secret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := incarnation.store.Open(ctx, saved.RepoId); !errors.Is(err, ErrDeviceSealNoEntry) || incarnation.pokes != 1 {
		t.Fatalf("opening without the incarnation's own entry: %v, %d pokes", err, incarnation.pokes)
	}
	if result := incarnation.syncLinks(t, saved.RepoId); !result.Asked {
		t.Fatal("the new incarnation did not request its sealed entry")
	}
	if result := desktop.syncLinks(t, saved.RepoId); !slices.Contains(result.Sealed, incarnation.id) {
		t.Fatal("the keeper did not answer that incarnation")
	}
	opened, err := incarnation.store.Open(ctx, saved.RepoId)
	if err != nil {
		t.Fatal(err)
	}
	matches := string(opened.Secret()) == secret
	opened.Clear()
	if !matches {
		t.Fatal("the incarnation did not open its own sealed entry")
	}

	world.withdraw(memberId, incarnation.id)
	successor := newTestCalendarLinkDevice(t, world, args, nil)
	if _, err := successor.store.Open(ctx, saved.RepoId); !errors.Is(err, ErrDeviceSealNoEntry) {
		t.Fatalf("the successor opened the prior incarnation's entry: %v", err)
	}
	if result := successor.syncLinks(t, saved.RepoId); !result.Asked {
		t.Fatal("the successor did not request its sealed entry")
	}
	resealed := desktop.syncLinks(t, saved.RepoId)
	if !slices.Contains(resealed.Sealed, successor.id) {
		t.Fatal("the keeper did not answer the successor")
	}
	if _, err := incarnation.store.Open(ctx, saved.RepoId); !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("the revoked incarnation opened a link: %v", err)
	}
}
