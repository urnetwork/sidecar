//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Local scheduled starts require the running daemon's own hosted
// network and config follower. No provider or OS listener is needed.
package sidecar

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Register once on an enrolled network, then remove the host and
// verify the old occurrence cannot supply a model to another daemon.
func TestScheduledLocalDaemonRegistration(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	device := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	daemon := &Daemon{ctx: t.Context()}
	network := enrollment.networkId
	refused := func() {
		t.Helper()
		if remove, err := daemon.HostLocalProgramSchedules(network); remove != nil || !errors.Is(err, ErrProgramScheduleRefused) {
			t.Fatal("registered an unhosted schedule", err)
		}
	}
	refused()
	if err := daemon.AddSidecar(network, device); err != nil {
		t.Fatal(err)
	}
	refused()
	if _, err := device.FollowConfig(nil); err != nil {
		t.Fatal(err)
	}
	if device.RunsProgramSchedules() {
		t.Fatal("runs schedules that no daemon hosts")
	}
	remove, err := daemon.HostLocalProgramSchedules(network)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	if !device.RunsProgramSchedules() {
		t.Fatal("does not say that it runs its schedules")
	}
	pageRuns := func(tagged bool) bool {
		t.Helper()
		world := newTestProgramListWorld()
		world.tagged = tagged
		program := world.program("Report", "writer")
		list := world.list(t)
		if page, err := list.Show(t.Context(), program.Id); err != nil || page.RunsSchedules {
			t.Fatal("a list of no sidecar runs schedules", err)
		}
		list.app = device
		page, err := list.Show(t.Context(), program.Id)
		if err != nil {
			t.Fatal(err)
		}
		return page.RunsSchedules
	}
	if !pageRuns(false) || pageRuns(true) {
		t.Fatal("the page of the person alone says that the schedules run here")
	}
	if duplicate, err := daemon.HostLocalProgramSchedules(network); err == nil || duplicate != nil {
		t.Fatal("two schedule hosts")
	}
	if daemon.RemoveSidecar(network) != device {
		t.Fatal("lost original hosted device")
	}
	refused()
	start, run, _ := testScheduledExecution(t)
	agent := start.Approval.Agents[0]
	model := ProgramScheduledModel{ProgramId: run.program, ScheduleId: run.schedule, ApprovalId: run.approval, RunId: run.root,
		Agent: agent.Name, Model: agent.Model, Label: agent.Label}
	if err := device.localProgramScheduleHost().CheckModel(run.bind(t.Context()), model); !errors.Is(err, ErrProgramScheduleRefused) {
		t.Fatal("accepted a claim without the current runner", err)
	}
	remove()
	if device.RunsProgramSchedules() {
		t.Fatal("runs schedules after its host is gone")
	}
	if pageRuns(false) {
		t.Fatal("the page says that the schedules run after their host is gone")
	}
}

// An app that runs its Sidecar itself has no daemon: the Sidecar hosts its
// own schedules once its config follower runs, one host at a time, until it
// is told to stop or closes.
func TestScheduledAppSidecarRegistration(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	device := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	refused := func(why string) {
		t.Helper()
		if remove, err := device.HostLocalProgramSchedules(); remove != nil || err == nil {
			t.Fatal(why, err)
		}
	}
	// its run loop reads the identity from the keychain, which an app waits for too
	awaitSidecarStatus(t, device, func(SidecarStatus) bool { return device.Identity() != nil })
	refused("hosted schedules with no config follower")
	if _, err := device.FollowConfig(nil); err != nil {
		t.Fatal(err)
	}
	remove, err := device.HostLocalProgramSchedules()
	if err != nil {
		t.Fatal(err)
	}
	if !device.RunsProgramSchedules() {
		t.Fatal("does not say that it runs its schedules")
	}
	refused("two schedule hosts")
	remove()
	if device.RunsProgramSchedules() {
		t.Fatal("runs schedules after its host is gone")
	}
	if remove, err = device.HostLocalProgramSchedules(); err != nil {
		t.Fatal("not hosted again", err)
	}
	defer remove()
	device.Close()
	if device.RunsProgramSchedules() {
		t.Fatal("runs schedules after it closed")
	}
	refused("hosted schedules on a closed Sidecar")
}

// An occurrence that is refused leaves no outcome for the list, so the daemon's log says which schedule and why, and says
// nothing of what the error held. A run's end and a notice about every schedule add no line here.
func TestScheduledLocalDaemonLogsARefusal(t *testing.T) {
	lines := []string{}
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Log = recordingLogger{recordingConnectLogger: recordingConnectLogger{lines: &lines}}
	instance, enrollment := newTestEnrolledInstance(t)
	device := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	report, id := device.localProgramScheduleHost().Report, NewId()
	logged := func() []string {
		found := []string{}
		for _, line := range lines {
			if strings.Contains(line, "starts no run") {
				found = append(found, line)
			}
		}
		return found
	}
	const private = "the words of a prompt"
	for index, step := range []struct {
		err  error
		says string
	}{
		{err: fmt.Errorf("%w: %s", ErrProgramScheduleRefused, private), says: "a new approval of the schedule"},
		{err: ErrProgramScheduleLimit, says: "as many active schedules"},
		{err: ErrProgramVaultUnavailable, says: "vault does not open"},
		{err: ErrProgramStandingHistoryUnproved, says: "cannot be proved"},
		{err: ErrProgramStandingNotCovered, says: "does not cover"},
		{err: errors.New(private), says: "tried again"},
	} {
		report(ProgramScheduleNotice{ScheduleId: id, Err: step.err})
		found := logged()
		if len(found) != index+1 || !strings.Contains(found[index], id.String()) || !strings.Contains(found[index], step.says) || strings.Contains(found[index], private) {
			t.Fatalf("%v is logged as %q", step.err, found)
		}
	}
	count := len(logged())
	report(ProgramScheduleNotice{ScheduleId: id, Result: ProgramScheduleResult{Outcome: ProgramScheduleStopped}, Err: ErrProgramScheduleRefused})
	report(ProgramScheduleNotice{ScheduleId: id, Result: ProgramScheduleResult{Outcome: ProgramScheduleStopped}})
	report(ProgramScheduleNotice{Err: ErrProgramScheduleRefused})
	if found := logged(); len(found) != count {
		t.Errorf("a run's end or a notice of the host's own is logged as a refusal: %q", found[count:])
	}
}
