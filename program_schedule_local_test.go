//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Local scheduled starts require the running daemon's own hosted
// network and config follower. No provider or OS listener is needed.
package sidecar

import (
	"errors"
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
}
