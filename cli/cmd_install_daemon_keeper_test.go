// What ur uninstall-daemon and ur indexer rm say and end where this computer keeps an enclave, over a control socket.
// The daemon's own part is sidecar's (daemon_enclave_kept_test.go).
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon whose device keeps enclaves, recording into the unit runner's log what it was told to end and retire.
type testKeepingUrDaemonTarget struct {
	testIndexerUrDaemonTarget
	kept   []*sidecar.EnclaveKept
	unread bool
	// why no appointment can end now
	reason string
}

// The keeping methods, in place of those of a daemon with a network.
func (self *testKeepingUrDaemonTarget) methods() []*sidecar.DaemonMethod {
	answer := func(context.Context, *sidecar.DaemonCall) (any, error) {
		return &sidecar.DaemonEnclavesKept{Enclaves: self.kept, Unread: self.unread}, nil
	}
	return []*sidecar.DaemonMethod{
		{Name: sidecar.DaemonMethodEnclavesKept, Handler: answer},
		{Name: sidecar.DaemonMethodEnclavesKeptByIndexer, Handler: answer},
		{
			Name: sidecar.DaemonMethodEnclavesKeptEnd, Confirm: true,
			Handler: func(ctx context.Context, _ *sidecar.DaemonCall) (any, error) {
				self.order.run(ctx, "end")
				if self.reason != "" {
					return &sidecar.DaemonEnclavesKeptEnd{Left: self.kept, Reason: self.reason}, nil
				}
				ended := self.kept
				self.kept = nil
				return &sidecar.DaemonEnclavesKeptEnd{Ended: ended}, nil
			},
		},
		{
			Name: urMethodIndexerRetireOne, Confirm: true,
			Handler: func(ctx context.Context, _ *sidecar.DaemonCall) (any, error) {
				self.order.run(ctx, "retire")
				if self.reason == "" {
					self.kept = nil
				}
				return nil, nil
			},
		},
		{
			Name: sidecar.DaemonMethodStorageDesignate, Confirm: true,
			Handler: func(ctx context.Context, _ *sidecar.DaemonCall) (any, error) {
				self.order.run(ctx, "designate")
				return &sidecar.DaemonStorageReply{}, nil
			},
		},
	}
}

func startTestKeepingDaemon(t *testing.T, target *testKeepingUrDaemonTarget) *testUrDaemon {
	t.Helper()
	return startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		stubbed := map[string]bool{}
		for _, method := range target.methods() {
			stubbed[method.Name] = true
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
		methods := urDaemonMethods("test", target, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil })
		for _, method := range methods {
			if stubbed[method.Name] {
				continue
			}
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// One run of a command of the instance "work", whose unit is installed: its exit, what it asked, what it said, what
// ran, and whether the unit is there after it.
type testKeepingRun struct {
	code      int
	asked     string
	said      string
	ran       []string
	installed bool
}

func runTestKeeping(t *testing.T, target *testKeepingUrDaemonTarget, answers []string, args ...string) *testKeepingRun {
	t.Helper()
	runner := &testUnitRunner{}
	target.order = runner
	daemon := startTestKeepingDaemon(t, target)
	cli := newUnitTestUrCli(t, daemon.socketPath, t.TempDir(), runner)
	tty := &testTty{lines: answers}
	cli.openTty = func() (urTty, error) { return tty, nil }
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cli.stdout, cli.stderr = stdout, stderr
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env, err := cli.unitEnv()
	if err != nil {
		t.Fatal(err)
	}
	if err := installDaemonUnit(t.Context(), env, runner.run, "work", executable, 0); err != nil {
		t.Fatal(err)
	}
	plan, err := unitPlanFor(env, "work", executable, 0)
	if err != nil {
		t.Fatal(err)
	}
	before := len(runner.ran())
	run := &testKeepingRun{code: cli.main(t.Context(), append([]string{"ur", "--instance", "work"}, args...))}
	run.ran = runner.ran()[before:]
	run.asked = tty.written.String()
	run.said = stdout.String() + stderr.String()
	_, err = os.Stat(plan.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	run.installed = err == nil
	return run
}

func newTestKept(names ...string) []*sidecar.EnclaveKept {
	kept := []*sidecar.EnclaveKept{}
	for _, name := range names {
		kept = append(kept, &sidecar.EnclaveKept{NetworkId: sidecar.NewId(), EnclaveId: sidecar.NewId(), Name: name})
	}
	return kept
}

// One question names each enclave and covers the designations too, the appointments end before the designations and
// the unit, and the person reads how each enclave gets another keeper.
func TestUninstallEndsItsKeepingFirst(t *testing.T) {
	for _, designations := range []int{0, 2} {
		target := &testKeepingUrDaemonTarget{kept: newTestKept("build", "studio")}
		target.designations = designations
		run := runTestKeeping(t, target, []string{"yes"}, "uninstall-daemon")
		first := []string{"end"}
		if 0 < designations {
			first = append(first, "retire")
		}
		if run.code != urExitOk || run.installed || len(run.ran) <= len(first) || !slices.Equal(run.ran[:len(first)], first) || len(target.kept) != 0 {
			t.Fatalf("%d designations: exit %d, installed %t, ran %v: %s", designations, run.code, run.installed, run.ran, run.said)
		}
		if strings.Count(run.asked, "[y/N]") != 1 || strings.Contains(run.asked, "2 designation(s)") != (0 < designations) {
			t.Fatalf("%d designations: asked %q", designations, run.asked)
		}
		for _, name := range []string{"build", "studio"} {
			if !strings.Contains(run.asked, "keeps the enclave "+name+": ") || !strings.Contains(run.asked, "it waits for you") {
				t.Fatalf("the question does not say what follows for %s: %q", name, run.asked)
			}
			if !strings.Contains(run.said, "The enclave "+name+" has no keeper now. To appoint another: ur enclave keeper "+name+" <device>\n") {
				t.Fatalf("%s: %q", name, run.said)
			}
		}
	}
}

// A no leaves everything as it was, and so does a script, which has no terminal to answer on.
func TestUninstallOfAKeeperAsksAPerson(t *testing.T) {
	for _, answers := range [][]string{{"n"}, {}} {
		target := &testKeepingUrDaemonTarget{kept: newTestKept("build")}
		run := runTestKeeping(t, target, answers, "uninstall-daemon")
		if run.code == urExitOk || !run.installed || len(run.ran) != 0 || len(target.kept) != 1 {
			t.Fatalf("answered %v: exit %d, installed %t, ran %v", answers, run.code, run.installed, run.ran)
		}
		if len(answers) != 0 && !strings.Contains(run.said, "uninstall stopped: this computer goes on keeping build") {
			t.Fatalf("said %q", run.said)
		}
	}
}

// With no network the person uninstalls all the same and reads that the appointment stands and how it ends: by itself or
// on another device where the state stays, and with the sign-out where --purge takes that too. Where not even the names
// are known, they read where to look.
func TestUninstallOfAKeeperWithNoNetwork(t *testing.T) {
	target := &testKeepingUrDaemonTarget{kept: newTestKept("build"), reason: "no store can be reached"}
	run := runTestKeeping(t, target, []string{"yes"}, "uninstall-daemon")
	if run.code != urExitOk || run.installed || run.ran[0] != "end" {
		t.Fatalf("exit %d, installed %t, ran %v: %s", run.code, run.installed, run.ran, run.said)
	}
	purge := func() string {
		cli, stdout, _ := newTestUrCli(startTestKeepingDaemon(t, target).socketPath)
		if err := endDaemonEnclavesKept(t.Context(), cli, target.kept, true); err != nil {
			t.Fatal(err)
		}
		return stdout.String()
	}()
	for _, said := range []string{run.said, purge} {
		if !strings.Contains(said, "The enclave build still names this computer as its keeper: no store can be reached.\n") ||
			strings.Contains(said, "has no keeper now") {
			t.Fatalf("said %q", said)
		}
	}
	if !strings.Contains(run.said, "as soon as ur runs here again with a network, or on another of your devices: ur enclave keeper build off\n") ||
		!strings.Contains(purge, "  That ends as this computer signs out of your network.\n") || strings.Contains(purge, "ur runs here again") {
		t.Fatalf("what ends it here: %q, with --purge %q", run.said, purge)
	}
	run = runTestKeeping(t, &testKeepingUrDaemonTarget{unread: true}, nil, "uninstall-daemon")
	if run.code != urExitOk || run.installed || !strings.Contains(run.said, "ur enclave ls on another of your devices") {
		t.Fatalf("with nothing known: exit %d, installed %t, said %q", run.code, run.installed, run.said)
	}
}

// ur indexer rm names what rests on the designation, and says afterwards which enclave has no keeper and which still
// names this device.
func TestIndexerRmEndsWhatRestsOnIt(t *testing.T) {
	run := runTestKeeping(t, &testKeepingUrDaemonTarget{kept: newTestKept("build")}, []string{"yes"}, "indexer", "rm")
	if run.code != urExitOk || !slices.Equal(run.ran, []string{"retire"}) || !strings.Contains(run.asked, "keeps the enclave build: ") ||
		!strings.Contains(run.asked, "end its keeping") || !strings.Contains(run.said, "The enclave build has no keeper now.") {
		t.Fatalf("exit %d, ran %v, asked %q, said %q", run.code, run.ran, run.asked, run.said)
	}
	run = runTestKeeping(t, &testKeepingUrDaemonTarget{kept: newTestKept("build"), reason: "no store can be reached"}, []string{"yes"}, "indexer", "rm")
	if run.code != urExitOk || !strings.Contains(run.said, "The enclave build still names this device as its keeper.") || strings.Contains(run.said, "has no keeper now") {
		t.Fatalf("exit %d, said %q", run.code, run.said)
	}
	run = runTestKeeping(t, &testKeepingUrDaemonTarget{}, []string{"yes"}, "indexer", "rm")
	if run.code != urExitOk || strings.Contains(run.asked+run.said, "enclave") {
		t.Fatalf("a device that keeps none: exit %d, asked %q, said %q", run.code, run.asked, run.said)
	}
}

// A store that moves off this device takes its designation along at the end of the move, so the question that starts it
// names what rests on that. The appointments stand until then.
func TestIndexerRmStoreNamesWhatRestsOnIt(t *testing.T) {
	target := &testKeepingUrDaemonTarget{kept: newTestKept("build")}
	run := runTestKeeping(t, target, []string{"yes"}, "indexer", "rm", "--store")
	if run.code != urExitOk || !slices.Equal(run.ran, []string{"designate"}) || len(target.kept) != 1 ||
		!strings.Contains(run.asked, "keeps the enclave build: once the storage has moved ") || !strings.Contains(run.asked, "it waits for you.\nstop sharing") ||
		strings.Contains(run.said, "has no keeper now") {
		t.Fatalf("exit %d, ran %v, asked %q, said %q", run.code, run.ran, run.asked, run.said)
	}
	run = runTestKeeping(t, &testKeepingUrDaemonTarget{kept: newTestKept("build")}, []string{"no"}, "indexer", "rm", "--store")
	if run.code != urExitOk || len(run.ran) != 0 {
		t.Fatalf("after a no: exit %d, ran %v", run.code, run.ran)
	}
	run = runTestKeeping(t, &testKeepingUrDaemonTarget{}, []string{"yes"}, "indexer", "rm", "--store")
	if run.code != urExitOk || strings.Contains(run.asked+run.said, "enclave") {
		t.Fatalf("a device that keeps none: exit %d, asked %q, said %q", run.code, run.asked, run.said)
	}
}

// Whether the instance's unit is installed, which holds up an enclave's keeper while a command's daemon runs in place
// of the unit's (EnclaveSettings.UnitInstalled).
func TestDaemonUnitInstalled(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range testUnitEnvs(t.TempDir()) {
		runner := &testUnitRunner{}
		cli, _, _ := newTestUrCli("")
		cli.instance = "work"
		cli.unitEnv = func() (*unitEnv, error) { return env, nil }
		cli.unitRunner = func(*urCli) unitRunner { return runner.run }
		plan, err := unitPlanFor(env, "work", executable, 0)
		if err != nil {
			t.Fatal(err)
		}
		if plan.path == "" {
			// Windows keeps no file, so its task is asked for
			if installed, err := daemonUnitInstalled(t.Context(), cli); err != nil || !installed || !slices.Equal(runner.ran(), []string{strings.Join(plan.installed, " ")}) {
				t.Fatalf("%s: %t, %v, ran %v", env.goos, installed, err, runner.ran())
			}
			runner.fail = map[string]bool{strings.Join(plan.installed, " "): true}
			if installed, err := daemonUnitInstalled(t.Context(), cli); err == nil || installed {
				t.Fatalf("%s: a question that could not be asked: %t, %v", env.goos, installed, err)
			}
			// no task, no folder of ur's tasks, and a task this user may not read, which is there
			for code, absent := range map[uint32]bool{0x80070002: true, 0x80070003: true, 0x80070005: false, 1: false} {
				cli.unitRunner = func(*urCli) unitRunner {
					return func(context.Context, string, ...string) error {
						return fmt.Errorf("schtasks: %w", testUnitExit(code))
					}
				}
				if installed, err := daemonUnitInstalled(t.Context(), cli); installed || (err == nil) != absent {
					t.Fatalf("%s: schtasks exits with %#x: %t, %v", env.goos, code, installed, err)
				}
			}
			continue
		}
		if installed, err := daemonUnitInstalled(t.Context(), cli); err != nil || installed {
			t.Fatalf("%s before: %t, %v", env.goos, installed, err)
		}
		if err := installDaemonUnit(t.Context(), env, runner.run, "work", executable, 0); err != nil {
			t.Fatal(err)
		}
		if installed, err := daemonUnitInstalled(t.Context(), cli); err != nil || !installed {
			t.Fatalf("%s after: %t, %v", env.goos, installed, err)
		}
		// each instance is a device of its own, held up by its own unit alone
		cli.instance = "home"
		if installed, err := daemonUnitInstalled(t.Context(), cli); err != nil || installed {
			t.Fatalf("%s for the other instance: %t, %v", env.goos, installed, err)
		}
		cli.instance = "work"
		if env.goos != "linux" {
			continue
		}
		// a daemon that a program with a configuration folder of its own started still finds the unit
		moved := *env
		moved.xdgConfigHome = t.TempDir()
		cli.unitEnv = func() (*unitEnv, error) { return &moved, nil }
		if installed, err := daemonUnitInstalled(t.Context(), cli); err != nil || !installed {
			t.Fatalf("%s with XDG_CONFIG_HOME moved: %t, %v", env.goos, installed, err)
		}
		// and what installs one where none is leaves it at that
		ran := len(runner.ran())
		if installed, err := installDaemonUnitIfAbsent(t.Context(), cli); err != nil || installed || len(runner.ran()) != ran {
			t.Errorf("%s installed a second unit with XDG_CONFIG_HOME moved: %t, %v", env.goos, installed, err)
		}
		// and an uninstall run from there takes it away, its socket unit with it, or it would read as installed for good
		if err := installDaemonUnit(t.Context(), env, runner.run, "work", executable, 21234); err != nil {
			t.Fatal(err)
		}
		if err := uninstallDaemonUnit(t.Context(), &moved, runner.run, "work", executable); err != nil {
			t.Fatal(err)
		}
		if plan, err = unitPlanFor(env, "work", executable, 21234); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{plan.path, plan.socketPath} {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s stayed after an uninstall with XDG_CONFIG_HOME moved: %v", path, err)
			}
		}
		if installed, err := daemonUnitInstalled(t.Context(), cli); err != nil || installed {
			t.Errorf("%s uninstalled with XDG_CONFIG_HOME moved: %t, %v", env.goos, installed, err)
		}
	}
}

// A command that ended with an exit code, as *exec.ExitError answers one.
type testUnitExit uint32

func (self testUnitExit) Error() string { return fmt.Sprintf("exit status %#x", uint32(self)) }

func (self testUnitExit) ExitCode() int { return int(self) }
