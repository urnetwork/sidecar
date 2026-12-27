//go:build !ios_extension && !sidecar_http

// A template's install after one that left no branch (DESIGN-COMPUTE §41.29), on the first run's own test world.
package sidecar_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The person's word alone starts a stopped install again: a new version of the same program on the same schedule, under
// an approval that is not the first one's. Saying it twice files nothing more, and once the branch stands it does
// nothing at all.
func TestProgramTemplateInstallAgain(t *testing.T) {
	run := newTemplateFirstRun(t)
	ctx, gate := t.Context(), run.world.gate
	run.host.refuse = []error{sidecar.ErrProgramInvalid}
	if result, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule); !errors.Is(err, sidecar.ErrProgramInvalid) || result == nil || result.Outcome != sidecar.ProgramScheduleStopped {
		t.Fatalf("the refused install ended %+v %v", result, err)
	}
	first, presented := gate.approvalId, len(gate.presented)
	gate.approved, gate.approvalId = false, sidecar.NewId()
	request := *run.request
	request.Again = true
	for range 2 {
		pending, err := run.standing.InstallTemplate(ctx, &request, true)
		if err != nil || pending.Pending != gate.approvalId.String() || pending.Program != run.program || pending.Schedule != run.schedule {
			t.Fatalf("installing again answered %+v %v", pending, err)
		}
	}
	asked := gate.presented[presented:]
	if len(asked) != 2 || !bytes.Equal(asked[0], asked[1]) || bytes.Equal(asked[0], gate.decided[first]) {
		t.Fatalf("installing again asked %d times, not twice for one new action", len(asked))
	}
	if entries := run.world.schedules(run.schedule); len(entries) != 3 {
		t.Fatalf("an unapproved second install filed %d entries", len(entries))
	}
	gate.approved = true
	if err := sidecar.FileApprovedTemplateForTest(ctx, run.standing, gate.approvalId, asked[0]); err != nil {
		t.Fatal(err)
	}
	if result, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule); err != nil || result == nil || result.Outcome != sidecar.ProgramScheduleCompleted || run.host.deliveries != 1 {
		t.Fatalf("the second install ended %+v %v after %d deliveries", result, err, run.host.deliveries)
	}
	// the new approval's entry repeats what the last run came to, as every replaced schedule does
	run.check(t, "", sidecar.ProgramScheduleRunning, sidecar.ProgramScheduleStopped, sidecar.ProgramScheduleStopped, sidecar.ProgramScheduleRunning, sidecar.ProgramScheduleCompleted)

	if installed, err := run.standing.InstallTemplate(ctx, &request, true); err != nil || installed.Pending != "" || installed.Program != run.program || run.host.deliveries != 1 {
		t.Fatalf("installing what stands answered %+v %v after %d deliveries", installed, err, run.host.deliveries)
	}
	if entries := run.world.schedules(run.schedule); len(entries) != 6 {
		t.Fatalf("installing what stands filed %d entries", len(entries))
	}
}

// An install nobody approved yet gives way to a newer preview of the same repository, whose approval is another. One
// that stopped does not: the person first hears why.
func TestProgramTemplateInstallMoved(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx, gate := t.Context(), world.gate
	host.snapshot.RunnerId = world.device.sidecarId
	file := func() (*sidecar.ProgramTemplateResult, error) {
		preview, err := standing.PreviewTemplate(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		asked := *request
		asked.PreviewSha256 = preview.PreviewSha256
		return standing.InstallTemplate(ctx, &asked, true)
	}
	first, err := file()
	if err != nil || first.Pending == "" {
		t.Fatalf("the first install answered %+v %v", first, err)
	}
	host.snapshot.Base = "moved"
	second, err := file()
	if err != nil || second.Pending == "" || second.Program != first.Program || second.Schedule != first.Schedule || len(gate.presented) != 2 || bytes.Equal(gate.presented[0], gate.presented[1]) {
		t.Fatalf("the newer preview answered %+v %v after %d requests", second, err, len(gate.presented))
	}
	gate.approved = true
	if err := sidecar.FileApprovedTemplateForTest(ctx, standing, gate.approvalId, gate.presented[0]); err == nil {
		t.Fatal("the approval of the older preview still installs")
	}
	if err := sidecar.FileApprovedTemplateForTest(ctx, standing, gate.approvalId, gate.presented[1]); err != nil {
		t.Fatal(err)
	}
	run := &templateFirstRun{world: world, standing: standing, host: host, schedule: second.Schedule, program: second.Program}
	host.refuse = []error{sidecar.ErrProgramInvalid}
	if result, err := sidecar.InstallTemplateForTest(ctx, run.scheduler(), run.schedule); !errors.Is(err, sidecar.ErrProgramInvalid) || result == nil {
		t.Fatalf("the refused install ended %+v %v", result, err)
	}
	host.snapshot.Base = "moved on"
	if answer, err := file(); !errors.Is(err, sidecar.ErrProgramTemplateInstallStopped) {
		t.Fatalf("a newer preview over a stopped install answered %+v %v", answer, err)
	}
}
