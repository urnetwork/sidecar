package computetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The scripted reference adapter forwards VM calls, keeps the evidence
// opaque and observes the next state at the fixture's clock.
func TestFakeEnclaveProviderScriptThroughReferenceAdapter(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	vm := &computeservice.ComputeVm{VmId: "fixture-vm-1", State: computeservice.ComputeVmCreating}
	shape := &computeservice.ComputeProviderShape{ShapeId: "cpu-2", VcpuCount: 2, Label: sidecar.ComputeLabelA1}
	nonce := []byte("fixture-nonce")
	evidence := &computeservice.ComputeEvidence{Scheme: "fixture-evidence-v1", Document: []byte("fixture-document")}
	fake := NewFakeScriptedEnclaveProvider(FakeScriptedEnclaveProviderArgs{
		Clock:   clock,
		Catalog: &computeservice.ComputeProviderCatalog{Shapes: []*computeservice.ComputeProviderShape{shape}},
		Scripts: []FakeEnclaveVmScript{{
			Match: FakeEnclaveVmMatch{Incarnation: 1, ShapeId: shape.ShapeId, ImageVersion: "fixture-image"},
			Vm:    vm,
			Steps: []FakeEnclaveVmStep{
				{Operation: FakeEnclaveStatus, Vm: &computeservice.ComputeVm{VmId: vm.VmId, State: computeservice.ComputeVmRunning}},
				{Operation: FakeEnclaveEvidence, Nonce: nonce, Evidence: evidence},
				{Operation: FakeEnclaveDelete},
				{Operation: FakeEnclaveDelete},
			},
		}},
	})
	provider := computeservice.NewReferenceProvider(fake)
	shape.VcpuCount = 40
	vm.State = computeservice.ComputeVmLost
	evidence.Document[0] = 'X'
	nonce[0] = 'X'
	catalog, err := provider.Catalog(ctx)
	if err != nil || catalog == nil || catalog.Provider != computeservice.ComputeProviderIdReference || len(catalog.Shapes) != 1 || catalog.Shapes[0].VcpuCount != 2 {
		t.Fatalf("catalog: %+v, %v", catalog, err)
	}
	catalog.Shapes[0].VcpuCount = 24
	catalog, err = provider.Catalog(ctx)
	if err != nil || catalog == nil || len(catalog.Shapes) != 1 || catalog.Shapes[0].VcpuCount != 2 {
		t.Fatalf("catalog after mutating the returned shape: %+v, %v", catalog, err)
	}
	spec := &computeservice.ComputeVmSpec{
		EnclaveId: sidecar.NewId(), Incarnation: 1, ShapeId: "cpu-2", ImageVersion: "fixture-image",
	}
	created, err := provider.CreateVm(ctx, spec)
	if err != nil || created == nil || created.VmId != vm.VmId || created.State != computeservice.ComputeVmCreating || !created.ReadTime.Equal(clock.Now()) {
		t.Fatalf("create: %+v, %v", created, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := provider.VmStatus(canceled, created.VmId); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled status: %v", err)
	}
	clock.Advance(time.Second)
	running, err := provider.VmStatus(ctx, created.VmId)
	if err != nil || running == nil || running.State != computeservice.ComputeVmRunning || !running.ReadTime.Equal(clock.Now()) {
		t.Fatalf("running: %+v, %v", running, err)
	}
	if _, err := provider.VmEvidence(ctx, created.VmId, []byte("other-fixture-nonce")); !errors.Is(err, ErrFakeProviderUnscripted) {
		t.Fatalf("unexpected nonce: %v", err)
	}
	observed, err := provider.VmEvidence(ctx, created.VmId, []byte("fixture-nonce"))
	if err != nil || observed == nil || observed.Scheme != "fixture-evidence-v1" || string(observed.Document) != "fixture-document" {
		t.Fatalf("evidence: %+v, %v", observed, err)
	}
	for range 2 {
		if err := provider.DeleteVm(ctx, created.VmId); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := provider.VmStatus(ctx, created.VmId); !errors.Is(err, ErrFakeProviderUnscripted) {
		t.Fatalf("status after all turns: %v", err)
	}
	var operations []FakeEnclaveOperation
	calls := fake.Calls()
	for _, call := range calls {
		operations = append(operations, call.Operation)
	}
	want := []FakeEnclaveOperation{
		FakeEnclaveCatalog, FakeEnclaveCatalog, FakeEnclaveCreate, FakeEnclaveStatus, FakeEnclaveStatus,
		FakeEnclaveEvidence, FakeEnclaveEvidence, FakeEnclaveDelete, FakeEnclaveDelete, FakeEnclaveStatus,
	}
	if !slices.Equal(operations, want) {
		t.Fatalf("provider calls: %v, want %v", operations, want)
	}
	if calls[2].Match.EnclaveId != spec.EnclaveId || calls[2].VmId != created.VmId || !errors.Is(calls[3].Err, context.Canceled) ||
		!errors.Is(calls[5].Err, ErrFakeProviderUnscripted) || !errors.Is(calls[9].Err, ErrFakeProviderUnscripted) {
		t.Fatalf("provider call trace: %+v", calls)
	}
}

// Invalid fixture responses fail with a named error and appear in the trace.
func TestFakeEnclaveProviderRejectsInvalidReportScripts(t *testing.T) {
	for _, operation := range []FakeEnclaveOperation{FakeEnclaveStatus, FakeEnclaveEvidence} {
		const vmId = "fixture-vm"
		fake := NewFakeScriptedEnclaveProvider(FakeScriptedEnclaveProviderArgs{Scripts: []FakeEnclaveVmScript{{
			Match: FakeEnclaveVmMatch{Incarnation: 1}, Vm: &computeservice.ComputeVm{VmId: vmId},
			Steps: []FakeEnclaveVmStep{{Operation: operation}},
		}}})
		if _, err := fake.CreateVm(t.Context(), &computeservice.ComputeVmSpec{Incarnation: 1}); err != nil {
			t.Fatal(err)
		}
		var err error
		if operation == FakeEnclaveStatus {
			_, err = fake.VmStatus(t.Context(), vmId)
		} else {
			_, err = fake.VmEvidence(t.Context(), vmId, []byte("fixture-nonce"))
		}
		calls := fake.Calls()
		if !errors.Is(err, ErrFakeProviderInvalid) || len(calls) != 2 || !errors.Is(calls[1].Err, ErrFakeProviderInvalid) {
			t.Errorf("invalid %s report: %v, trace %+v", operation, err, calls)
		}
	}
}

// Concurrent same-shape creates consume each enclave's explicit script, with
// status and removal following the corresponding VM's own sequence.
func TestFakeEnclaveProviderIndependentScripts(t *testing.T) {
	var specs []*computeservice.ComputeVmSpec
	var scripts []FakeEnclaveVmScript
	for index := range 3 {
		spec := &computeservice.ComputeVmSpec{EnclaveId: sidecar.NewId(), Incarnation: 1, ShapeId: "cpu-2", ImageVersion: "fixture-image"}
		vmId := fmt.Sprintf("fixture-vm-%d", index)
		specs = append(specs, spec)
		scripts = append(scripts, FakeEnclaveVmScript{
			Match: FakeEnclaveVmMatch{EnclaveId: spec.EnclaveId, Incarnation: 1, ShapeId: spec.ShapeId, ImageVersion: spec.ImageVersion},
			Vm:    &computeservice.ComputeVm{VmId: vmId, State: computeservice.ComputeVmCreating},
			Steps: []FakeEnclaveVmStep{
				{Operation: FakeEnclaveStatus, Vm: &computeservice.ComputeVm{VmId: vmId, State: computeservice.ComputeVmRunning}},
				{Operation: FakeEnclaveDelete},
			},
		})
	}
	fake := NewFakeScriptedEnclaveProvider(FakeScriptedEnclaveProviderArgs{Scripts: scripts})
	provider := computeservice.NewReferenceProvider(fake)
	start := make(chan struct{})
	var creates sync.WaitGroup
	var workers sync.WaitGroup
	creates.Add(len(specs))
	for index, spec := range specs {
		workers.Go(func() {
			<-start
			vm, err := provider.CreateVm(t.Context(), spec)
			creates.Done()
			creates.Wait()
			if err != nil || vm == nil || vm.VmId != scripts[index].Vm.VmId {
				t.Errorf("enclave %s create: %+v, %v", spec.EnclaveId, vm, err)
				return
			}
			running, err := provider.VmStatus(t.Context(), vm.VmId)
			if err != nil || running == nil || running.VmId != vm.VmId || running.State != computeservice.ComputeVmRunning {
				t.Errorf("enclave %s status: %+v, %v", spec.EnclaveId, running, err)
			}
			if err := provider.DeleteVm(t.Context(), vm.VmId); err != nil {
				t.Errorf("enclave %s delete: %v", spec.EnclaveId, err)
			}
		})
	}
	close(start)
	workers.Wait()
	if calls := fake.Calls(); len(calls) != len(specs)*3 {
		t.Fatalf("calls: %+v", calls)
	}
}
