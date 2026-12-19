//go:build !ios_extension && !sidecar_http && !js

// Idle stop, approved and manual wake, attested image and snapshot verification
// on the existing FakeEnclaveProvider. No guest starts a process on the device.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/protocol"
)

// One imported pack, with an independently verified VM for each incarnation.
type importProviderFixture struct {
	world                         *testEnclaveRouteWorld
	snapshot                      sidecar.ProgramSha256
	capacity                      sidecar.ProgramImportCapacity
	current                       string
	approved                      bool
	asks                          int
	member, program, billingAgent sidecar.Id
	machine, model                uint64
}

// Reading this meter never increments a charge or confers an extra start.
func (self *importProviderFixture) ImportCharges(ctx context.Context, id sidecar.Id, snapshot sidecar.ProgramSha256) (*sidecar.ProgramImportCharges, error) {
	return &sidecar.ProgramImportCharges{
		MemberId: self.member, ProgramId: self.program, BillingAgentId: self.billingAgent,
		EnclaveId: id, Snapshot: snapshot, Period: self.world.clock.Now().UTC().Format("2006-01"),
		RunningNanoUsd: &self.machine, ModelNanoUsd: &self.model, Community: self.capacity.Tier == "community",
	}, ctx.Err()
}

// The fixture changes plan or usage between wake attempts.
func (self *importProviderFixture) Capacity(ctx context.Context, id sidecar.Id) (*sidecar.ProgramImportCapacity, error) {
	return &self.capacity, nil
}

// A tool's wake never inherits the person's own authority.
func (self *importProviderFixture) ApproveWake(ctx context.Context, id sidecar.Id) error {
	self.asks++
	if !self.approved {
		return sidecar.ErrProgramConfirmationRequired
	}
	return nil
}

// A fresh provider VM boots, and must pass the enrolled device's evidence verifier.
func (self *importProviderFixture) Start(ctx context.Context, id sidecar.Id) error {
	world := self.world
	if id != world.enclaveId {
		return sidecar.ErrProgramImportChanged
	}
	self.capacity.Starts++
	incarnation := uint64(self.capacity.Starts)
	root := world.provider.Image(testEnclaveRouteImageVersion).PayloadRootSha256()
	bootstrap := world.bootstrap(incarnation, testEnclaveRouteImageVersion, root[:])
	nonce, err := world.verifier.Nonce()
	if err != nil {
		return err
	}
	answer, _ := world.answer(incarnation, bootstrap, nonce)
	if _, err := world.verifier.Verify(ctx, world.args(bootstrap, nonce, answer)); err != nil {
		return err
	}
	vms, err := world.provider.ListVms(ctx)
	if err != nil {
		return err
	}
	for _, vm := range vms {
		if vm.EnclaveId == id && vm.Incarnation == incarnation && vm.State == computeservice.ComputeVmRunning {
			self.current = vm.VmId
			return nil
		}
	}
	return sidecar.ErrProgramImportChanged
}

// A digest supplied by the vault independently of the expected one.
func (self *importProviderFixture) Restore(ctx context.Context, id sidecar.Id, expected sidecar.ProgramSha256) (sidecar.ProgramSha256, error) {
	return self.snapshot, nil
}

// Delete the incarnation, preserving only the import's own snapshot.
func (self *importProviderFixture) Stop(ctx context.Context, id sidecar.Id) error {
	if err := self.world.provider.DeleteVm(ctx, self.current); err != nil {
		return err
	}
	self.current = ""
	return nil
}

// A running turn keeps its VM. Idle stop and a damaged snapshot leave no running VM.
func TestProgramImportSessionOnFakeProvider(t *testing.T) {
	world := newTestEnclaveRouteWorld(t, sidecar.ComputePolicyCpuTdx, true)
	runtime := &importProviderFixture{world: world, member: sidecar.NewId(), program: sidecar.NewId(), billingAgent: sidecar.NewId(), snapshot: sha256.Sum256([]byte("fixture snapshot"))}
	runtime.capacity.Reset = world.clock.Now().Add(24 * time.Hour)
	reference := &sidecar.ProgramImportReference{
		Name: "folding", Task: "build", Enclave: world.enclaveId.String(), Snapshot: runtime.snapshot.String(),
		Fields: &protocol.ImportFields{
			Source: "https://source.example/fixtures.git", Commit: strings.Repeat("b", 40), TreeSha256: bytes.Repeat([]byte{0x71}, 32),
			Formats: []string{"Agent Skills"}, Harness: "codex", Model: "fixture-model", Size: "cpu-2", SetupHosts: []string{"source.example"}, Egress: "default",
			Env:  []*protocol.ImportEnv{{Name: "DISABLE_TELEMETRY", Value: "1"}, {Name: "DO_NOT_TRACK", Value: "1"}},
			Repo: "ask", On: []string{"skills/fold"}, IdleStop: 30, BudgetMonth: 20_000_000_000,
			Licences: []*protocol.ImportLicence{{Path: "skills/fold", Spdx: "MIT"}},
		},
	}
	session, err := sidecar.NewProgramImportSession(reference, runtime, world.clock, true)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := session.Begin(ctx, false); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) || runtime.current != "" {
		t.Fatal(err)
	}
	if err := session.Begin(ctx, true); err != nil || runtime.current == "" || runtime.asks != 1 {
		t.Fatal(err)
	}
	world.clock.Advance(30 * time.Minute)
	if err := session.StopIdle(ctx); err != nil || session.Phase() != "running" {
		t.Fatal("running turn suspended", err)
	}
	session.Finish()
	world.clock.Advance(29 * time.Minute)
	if err := session.StopIdle(ctx); err != nil || session.Phase() != "ready" {
		t.Fatal(err)
	}
	world.clock.Advance(time.Minute)
	if err := session.StopIdle(ctx); err != nil || session.Phase() != "stopped" || runtime.current != "" {
		t.Fatal(err)
	}
	stopped, err := world.provider.ListVms(ctx)
	if err != nil || len(stopped) != 1 || stopped[0].RunningFor <= 0 {
		t.Fatal("meter at stop", stopped, err)
	}
	meter := stopped[0].RunningFor
	world.clock.Advance(time.Minute)
	stopped, err = world.provider.ListVms(ctx)
	if err != nil || len(stopped) != 1 || stopped[0].RunningFor != meter {
		t.Fatal("provider billed stopped time", stopped, err)
	}
	runtime.capacity.Running = 2
	if err := session.Begin(ctx, true); err == nil || runtime.current != "" {
		t.Fatal("community count")
	}
	runtime.capacity.Tier = "pro"
	runtime.approved = true
	runtime.snapshot[0] ^= 1
	if err := session.Begin(ctx, false); !errors.Is(err, sidecar.ErrProgramImportChanged) || runtime.current != "" || runtime.asks != 2 {
		t.Fatal("snapshot", err)
	}
	runtime.capacity.Starts = 10
	if err := session.Begin(ctx, true); err == nil || !strings.Contains(err.Error(), runtime.capacity.Reset.UTC().Format(time.RFC3339)) {
		t.Fatal("daily count", err)
	}
	vms, err := world.provider.ListVms(ctx)
	if err != nil || len(vms) != 2 {
		t.Fatal(vms, err)
	}
	for _, vm := range vms {
		if vm.State != computeservice.ComputeVmDeleted {
			t.Fatalf("remaining VM %s", vm.VmId)
		}
	}
}
