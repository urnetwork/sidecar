//go:build !ios_extension && !sidecar_http && !js

// An offline enrolled store and local policy verifier are the only inputs.
package sidecar

import (
	"context"
	"strings"
	"testing"
)

type importNoticeFixture struct {
	*importRunnerFixture
	scope ProgramImportNoticeScope
	gate  *ComputePolicyGate
}

// Return the same verified gate even after its current admission has expired.
func (self *importNoticeFixture) FeaturedPolicyGate() *ComputePolicyGate {
	return self.gate
}

// Reject a selection other than the installed local version.
func (self *importNoticeFixture) ImportNoticeScope(ctx context.Context, installed *ProgramImportReference) (*ProgramImportNoticeScope, error) {
	if !self.matchesInstallation(installed) {
		return nil, ErrProgramImportChanged
	}
	return &self.scope, nil
}

// A Keep acknowledges the signed reason only for this local installation.
func testFeaturedLocalKeep(t *testing.T, gate *ComputePolicyGate) {
	t.Helper()
	ctx := t.Context()
	instance, _, _ := enrolledInstance(t)
	host := &importNoticeFixture{importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)}, gate: gate,
		scope: ProgramImportNoticeScope{DeviceId: NewId(), MemberId: NewId(), EntryId: NewId(), Store: instance.Store(&testNetworkId)}}
	review, _, fields := testFeaturedFolder(t)
	name := review.Pin.Name
	ref := &ProgramImportReference{Name: name, Task: "build", Fields: fields, Enclave: NewId().String(), Snapshot: strings.Repeat("1", 64)}
	host.saved = []*ProgramImportProgress{{Phase: "ready", Reference: ref}}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	notice, err := settings.PackWarning(ctx, name)
	if err != nil || notice == nil || notice.Withdrawal.Reason != "Unsafe script" || notice.Update != "" ||
		notice.Line != name+" was pulled from Featured skills on 2026-12-03: Unsafe script." {
		t.Fatalf("missing local warning %v", err)
	}
	if err := settings.KeepPack(ctx, name, notice.Withdrawal.Reason, notice.Digest, true); err == nil {
		t.Fatal("read-only device acknowledged warning")
	}
	host.scope.CanApprove = true
	if err := settings.KeepPack(ctx, name, notice.Withdrawal.Reason, notice.Digest, false); err == nil {
		t.Fatal("missing confirmation")
	}
	if err := settings.KeepPack(ctx, name, "different reason", notice.Digest, true); err == nil {
		t.Fatal("kept for wrong reason")
	}
	if err := settings.KeepPack(ctx, name, notice.Withdrawal.Reason, notice.Digest, true); err != nil {
		t.Fatal(err)
	}
	if next, err := settings.PackWarning(ctx, name); err != nil || next != nil {
		t.Fatalf("receipt lost %v", err)
	}
	initial := host.scope
	for _, id := range []*Id{&host.scope.MemberId, &host.scope.DeviceId, &host.scope.EntryId} {
		*id = NewId()
		next, err := settings.PackWarning(ctx, name)
		if err != nil || next == nil || next.Digest == notice.Digest {
			t.Fatalf("receipt crossed local scope %v", err)
		}
		if err := settings.KeepPack(ctx, name, notice.Withdrawal.Reason, notice.Digest, true); err == nil {
			t.Fatal("accepted stale notice")
		}
		host.scope = initial
	}
	changed := notice.Withdrawal
	changed.Reason = "Changed explanation"
	next, store, err := host.scope.notice(ref, &changed)
	if err != nil || next.Digest == notice.Digest {
		t.Fatalf("did not bind new reason %v", err)
	}
	if kept, err := next.kept(store); err != nil || kept {
		t.Fatalf("suppressed new warning %v", err)
	}
	fields.Featured = nil
	if next, err := settings.PackWarning(ctx, name); err != nil || next != nil {
		t.Fatal("warned on unfeatured repository")
	}
	if host.saved[0].Reference != ref || host.saved[0].Phase != "ready" || len(host.broker) != 0 || len(host.requests) != 0 || len(host.steps) != 0 {
		t.Fatal("warning changed execution or disclosed installation")
	}
}
