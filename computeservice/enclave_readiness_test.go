package computeservice

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Simulates the device's verified, role-specific observation of one boot.
func testEnclaveReadiness(record *EnclaveRecord) (*ComputeCaller, EnclaveReadinessReport) {
	caller := &ComputeCaller{
		NetworkId: record.Ref.NetworkId, SidecarId: record.SponsorSidecarId, MemberId: sidecar.NewId(), Consented: true,
	}
	report := EnclaveReadinessReport{Ref: record.Ref, Role: record.Role, BootstrapSha256: record.BootstrapSha256}
	switch record.Role {
	case protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER:
		report.Health = sidecar.EnclaveReadiness{MailReceiverUp: true, SearchUp: true}
	case protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS:
		report.Health = sidecar.EnclaveReadiness{HarnessServing: true, CardsTakenOver: true}
		report.HostKeyVerified = true
	}
	return caller, report
}

// A successful boot and the wrong observer, the wrong boot, and incomplete
// role health must all leave the initial hold in place and the window shut.
func TestEnclaveReadinessByRole(t *testing.T) {
	orchestrator, lifecycle, _, holds, clock, request := newTestEnclaveLifecycle(t)
	store := NewEnclaveStore(&testEnclaveWindowEnv{db: &testEnclaveWindowDb{t: t, lifecycle: lifecycle}})
	created, err := orchestrator.Create(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	caller, report := testEnclaveReadiness(created)
	if _, err := orchestrator.Ready(t.Context(), caller, report); !errors.Is(err, ErrEnclaveConflict) {
		t.Fatalf("skipped joining: %v", err)
	}
	joining := testEnclaveAdvanceMilestones(t, orchestrator, created, enclaveJoining)
	later := report
	later.Ref.Incarnation++
	if _, err := orchestrator.Ready(t.Context(), caller, later); !errors.Is(err, ErrEnclaveNotFound) {
		t.Fatalf("unknown incarnation: %v", err)
	}
	for _, change := range []struct {
		reason string
		vary   func(*ComputeCaller, *EnclaveReadinessReport)
	}{
		{reason: "different network", vary: func(c *ComputeCaller, _ *EnclaveReadinessReport) { c.NetworkId = sidecar.NewId() }},
		{reason: "different sponsor device", vary: func(c *ComputeCaller, _ *EnclaveReadinessReport) { c.SidecarId = sidecar.NewId() }},
		{reason: "no member", vary: func(c *ComputeCaller, _ *EnclaveReadinessReport) { c.MemberId = sidecar.Id{} }},
		{reason: "tagged", vary: func(c *ComputeCaller, _ *EnclaveReadinessReport) { c.TagIds = []sidecar.Id{sidecar.NewId()} }},
		{reason: "no consent", vary: func(c *ComputeCaller, _ *EnclaveReadinessReport) { c.Consented = false }},
		{reason: "incarnation", vary: func(c *ComputeCaller, _ *EnclaveReadinessReport) { c.EnclaveIncarnation = true }},
		{reason: "another boot", vary: func(_ *ComputeCaller, r *EnclaveReadinessReport) { r.BootstrapSha256[0] ^= 1 }},
		{reason: "another role", vary: func(_ *ComputeCaller, r *EnclaveReadinessReport) { r.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER }},
		{reason: "missing host key check", vary: func(_ *ComputeCaller, r *EnclaveReadinessReport) { r.HostKeyVerified = false }},
		{reason: "mail health", vary: func(_ *ComputeCaller, r *EnclaveReadinessReport) {
			r.Health = sidecar.EnclaveReadiness{MailReceiverUp: true, SearchUp: true}
		}},
		{reason: "no harness", vary: func(_ *ComputeCaller, r *EnclaveReadinessReport) { r.Health.HarnessServing = false }},
		{reason: "cards pending", vary: func(_ *ComputeCaller, r *EnclaveReadinessReport) { r.Health.CardsTakenOver = false }},
	} {
		actor, observed := *caller, report
		change.vary(&actor, &observed)
		if _, err := orchestrator.Ready(t.Context(), &actor, observed); !errors.Is(err, ErrEnclaveInvalid) && !errors.Is(err, ErrEnclaveConflict) {
			t.Fatalf("%s: %v", change.reason, err)
		}
		testReadEnclaveRunWindow(t, store, joining, time.Time{}, time.Time{})
	}
	if holds.releases != 0 {
		t.Fatal("readiness refusal released the initial hold")
	}
	clock.Advance(time.Second)
	caller.Community, caller.Consented = true, false
	running, err := orchestrator.Ready(t.Context(), caller, report)
	if err != nil || running == nil || running.State != enclaveRunning {
		t.Fatalf("verified Community device: %+v, %v", running, err)
	}
	testReadEnclaveRunWindow(t, store, running, clock.Now(), time.Time{})
}
