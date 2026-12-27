//go:build !ios_extension && !sidecar_http && !js && !ios && !android

package sidecar

// The input an enclave takes in while its egress is none (enclave_offline_input.go).

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	testOfflineInputNone  = protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_NONE
	testOfflineInputTaken = protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_TAKEN
)

// A container's system that says whether its commands still run.
type testEnclaveIdleSystem struct {
	*enclaveContainerTestSystem
	idle func() (bool, error)
}

// What the test says of its commands.
func (self *testEnclaveIdleSystem) ExecIdle(plan *EnclaveContainerPlan) (bool, error) {
	return self.idle()
}

// A container's system that calls run as a command starts.
type testEnclaveOvertakenSystem struct {
	*enclaveContainerTestSystem
	run func()
}

// Runs the test's calls first, then starts the command.
func (self *testEnclaveOvertakenSystem) Run(ctx context.Context, command *EnclaveContainerCommand) (EnclaveContainerProcess, error) {
	self.run()
	return self.enclaveContainerTestSystem.Run(ctx, command)
}

// A mark counts only where the firewall holds none or cannot say, and nothing clears it (DESIGN-COMPUTE §7.10, QD-1991).
func TestEnclaveInputWatchCountsWhatCameAtNone(t *testing.T) {
	mode, modeErr := EnclaveEgressAuto, error(nil)
	read := func() (EnclaveEgressMode, error) { return mode, modeErr }
	for _, test := range []struct {
		mode EnclaveEgressMode
		err  error
		want protocol.EnclaveOfflineInput
	}{
		{mode: EnclaveEgressAuto, want: testOfflineInputNone},
		{mode: EnclaveEgressExits, want: testOfflineInputNone},
		{mode: EnclaveEgressDirect, want: testOfflineInputNone},
		{mode: EnclaveEgressNone, want: testOfflineInputTaken},
		{mode: EnclaveEgressAuto, err: ErrEnclaveFirewallFailed, want: testOfflineInputTaken},
	} {
		watch := NewEnclaveInputWatch(read)
		mode, modeErr = test.mode, test.err
		watch.Mark()
		mode, modeErr = EnclaveEgressAuto, nil
		watch.Mark()
		if report := watch.Report(); report != test.want {
			t.Errorf("a mark at %s, %v: %s, want %s", test.mode, test.err, report, test.want)
		}
	}
	var indexer *EnclaveInputWatch
	if report := indexer.Report(); report != protocol.EnclaveOfflineInput_ENCLAVE_OFFLINE_INPUT_UNSPECIFIED {
		t.Errorf("a role with no watch reported %s", report)
	}
}

// A command begun before the move to none and still running then can take input afterwards, so it counts, and so does one
// whose start the move overtook; one that ended before does not. A move between two open modes counts nothing.
func TestEnclaveInputWatchCountsWhatOutlivesTheMove(t *testing.T) {
	enclaveId, incarnationId := NewId(), NewId()
	running, idleErr := false, error(nil)
	overtaken := func(watch *EnclaveInputWatch) {}
	for name, test := range map[string]struct {
		before func(watch *EnclaveInputWatch)
		to     string
		want   protocol.EnclaveOfflineInput
	}{
		"nothing ran":           {to: "none", want: testOfflineInputNone},
		"a command that ended":  {before: func(watch *EnclaveInputWatch) { watch.Mark() }, to: "none", want: testOfflineInputNone},
		"a command that runs":   {before: func(watch *EnclaveInputWatch) { watch.Mark(); running = true }, to: "none", want: testOfflineInputTaken},
		"no word of a command":  {before: func(watch *EnclaveInputWatch) { idleErr = errors.New("no cgroup") }, to: "none", want: testOfflineInputTaken},
		"a start the move took": {before: func(watch *EnclaveInputWatch) { overtaken = (*EnclaveInputWatch).Mark }, to: "none", want: testOfflineInputTaken},
		"a move to an exit":     {before: func(watch *EnclaveInputWatch) { watch.Mark(); running = true }, to: "exits", want: testOfflineInputNone},
	} {
		running, idleErr, overtaken = false, nil, func(watch *EnclaveInputWatch) {}
		follow := newTestEnclaveEgressFollow(t, enclaveId, incarnationId, false)
		watch := NewEnclaveInputWatch(func() (EnclaveEgressMode, error) {
			installed, err := follow.firewall.Installed()
			if err != nil {
				return "", err
			}
			return installed.Mode, nil
		})
		follow.follower.args.Input = watch
		follow.pass(t, name, EnclaveEgressAuto, false)
		container, system, _ := newEnclaveContainerTest(t, DefaultEnclaveContainerSettings().StartPollInterval)
		watch.watchContainer(container)
		looks := 0
		container.system = &testEnclaveIdleSystem{enclaveContainerTestSystem: system, idle: func() (bool, error) {
			if looks += 1; looks == 1 {
				overtaken(watch)
			}
			return !running, idleErr
		}}
		if err := container.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if test.before != nil {
			test.before(watch)
		}
		if report := watch.Report(); report != testOfflineInputNone {
			t.Fatalf("%s: %s before the move", name, report)
		}
		if test.to == "exits" {
			follow.specs = []*BridgeLedgerEgress{{
				Subject: EnclaveIdTagAtom(enclaveId), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitSidecarIds: []Id{NewId()},
			}}
			follow.pass(t, name, EnclaveEgressExits, false)
		} else {
			follow.file.Egress = test.to
			follow.pass(t, name, EnclaveEgressNone, false)
		}
		if report := watch.Report(); report != test.want {
			t.Errorf("%s: %s, want %s", name, report, test.want)
		}
		if err := container.Stop(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// A read that fails closes the egress under a command that runs, which then counts as one that outlived a move to none.
func TestEnclaveInputWatchCountsAFailedReadsNone(t *testing.T) {
	follow := newTestEnclaveEgressFollow(t, NewId(), NewId(), false)
	container, _, _ := newEnclaveContainerTest(t, DefaultEnclaveContainerSettings().StartPollInterval)
	if err := container.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer container.Stop(context.Background())
	watch := NewEnclaveInputWatch(func() (EnclaveEgressMode, error) { return EnclaveEgressAuto, nil })
	follow.follower.args.Input = watch
	follow.pass(t, "at the start", EnclaveEgressAuto, false)
	// its system cannot say whether a command runs
	watch.watchContainer(container)
	follow.fileErr = errors.New("the vault did not answer")
	follow.pass(t, "unread", EnclaveEgressNone, true)
	if report := watch.Report(); report != testOfflineInputTaken {
		t.Errorf("%s after the egress closed on a failed read", report)
	}
}

// Every command of a container the incarnation made is a mark, whoever begins it: one overtaken by the move to none as it
// starts among them.
func TestEnclaveContainerExecMarksItsWatch(t *testing.T) {
	mode := EnclaveEgressAuto
	watch := NewEnclaveInputWatch(func() (EnclaveEgressMode, error) { return mode, nil })
	system := &testEnclaveOvertakenSystem{enclaveContainerTestSystem: &enclaveContainerTestSystem{t: t, terminates: true}, run: func() {}}
	container, err := NewEnclaveContainer(&EnclaveContainerArgs{
		Role: EnclaveContainerRoleAgents, System: system, Firewall: &enclaveContainerTestFirewall{system: system.enclaveContainerTestSystem}, Input: watch,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := container.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer container.Stop(context.Background())
	exec := func() {
		t.Helper()
		if _, err := container.Exec(t.Context(), &EnclaveContainerExec{Argv: []string{"fixture"}}); err != nil {
			t.Fatal(err)
		}
	}
	exec()
	if report := watch.Report(); report != testOfflineInputNone {
		t.Fatalf("%s after a command at auto", report)
	}
	system.run = func() { mode = EnclaveEgressNone }
	exec()
	if report := watch.Report(); report != testOfflineInputTaken {
		t.Errorf("%s after a command that the move to none overtook", report)
	}
}

// So is a private one, which runs beside the container as a user of its own: a person's values are input as well. One
// the container refuses begins nothing and is no mark.
func TestEnclaveContainerExecPrivateMarksItsWatch(t *testing.T) {
	watch := NewEnclaveInputWatch(func() (EnclaveEgressMode, error) { return EnclaveEgressNone, nil })
	container, plain, _ := newEnclaveContainerTest(t, DefaultEnclaveContainerSettings().StartPollInterval)
	container.system, container.input = &enclaveContainerPrivateTestSystem{enclaveContainerTestSystem: plain}, watch
	if err := container.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer container.Stop(context.Background())
	var output bytes.Buffer
	if _, err := container.ExecPrivate(t.Context(), &EnclaveContainerPrivate{Stdout: &output, Stderr: &output}); !errors.Is(err, ErrEnclaveContainerRefused) {
		t.Fatalf("a private command with no program: %v", err)
	}
	if report := watch.Report(); report != testOfflineInputNone {
		t.Fatalf("%s after a refused command", report)
	}
	if _, err := container.ExecPrivate(t.Context(), &EnclaveContainerPrivate{Argv: []string{"/bin/fixture"}, Stdout: &output, Stderr: &output}); err != nil {
		t.Fatal(err)
	}
	if report := watch.Report(); report != testOfflineInputTaken {
		t.Errorf("%s after a private command at none", report)
	}
}

// A run's taint in the enclave's Harness counts as the enclave's input, whatever tool brought it, and one of a Harness
// that serves no enclave tells nobody.
func TestEnclaveHarnessTaintMarksItsEnclave(t *testing.T) {
	marks := 0
	role := &enclaveHarnessRole{}
	stop, err := role.start(&enclaveHarnessService{
		ctx: t.Context(), container: newTestHarnessBashContainer(), mark: func() { marks += 1 },
		check: func(context.Context) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	(&HarnessRun{harness: &Harness{container: role}}).noteTaint()
	if marks != 1 {
		t.Errorf("a taint made %d marks", marks)
	}
	if _, err := role.Exec(t.Context(), &EnclaveContainerExec{Argv: []string{"fixture"}}); err != nil {
		t.Fatal(err)
	}
	if marks != 2 {
		t.Errorf("a command made %d marks before its container's own", marks-1)
	}
	stop()
	(&HarnessRun{harness: &Harness{container: role}}).noteTaint()
	(&HarnessRun{harness: &Harness{container: newTestHarnessBashContainer()}}).noteTaint()
	if marks != 2 {
		t.Error("a taint outside a serving enclave made a mark")
	}
}
