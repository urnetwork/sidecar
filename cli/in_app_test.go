package cli

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar"
)

// In an app's process nothing takes the app's own program for ur: a hook, a harness's settings or a daemon that named it
// would open the app. Every other file asks urRunningExecutable.
func TestNothingTakesTheAppForUr(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil || len(names) == 0 {
		t.Fatalf("cli's files: %d, %v", len(names), err)
	}
	// where the running program lies, whichever it is, is what these ask
	allowed := map[string]bool{"in_app.go": true, "tun_windows.go": true}
	for _, name := range names {
		if allowed[name] || strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), "os.Executable()") {
			t.Errorf("%s asks for the running program, which is the app where the app runs the daemon: urRunningExecutable", name)
		}
	}
}

// What the daemon in an app leaves out against `ur daemon`, whole: its service's sockets, the start at sign-in, the update
// and the crash file, which are the app's own. An ending app's gateway doesn't drain, since the app gives all of it one
// bound, and the browser's native host is the app's own program in place of ur's. Mail, the Bot, the programs' schedules
// (Daemon.HostLocalProgramSchedules), the bridges and the Go apps are ur daemon's, so nothing else may stand behind the
// question whether an app runs it.
func TestInAppDaemonLeavesOutOnlyThese(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil || len(names) == 0 {
		t.Fatalf("cli's files: %d, %v", len(names), err)
	}
	files := token.NewFileSet()
	left := map[string]bool{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(files, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			branch, ok := node.(*ast.IfStmt)
			if !ok {
				return true
			}
			condition := &strings.Builder{}
			if err := printer.Fprint(condition, files, branch.Cond); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(condition.String(), ".inApp == nil") {
				return true
			}
			ast.Inspect(branch.Body, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok {
					function := &strings.Builder{}
					if err := printer.Fprint(function, files, call.Fun); err != nil {
						t.Fatal(err)
					}
					left[name+" "+function.String()] = true
				}
				return true
			})
			return true
		})
	}
	want := []string{
		"cmd_daemon.go daemon.Close", "cmd_daemon.go daemon.RegisterMethod", "cmd_daemon.go newUrDaemonSignIn",
		"cmd_daemon.go signIn.methods", "cmd_daemon.go startUrDaemonCrashFile", "cmd_daemon.go startUrDaemonUpdate", "cmd_daemon.go stopServing",
		"cmd_daemon.go urDaemonServingContext", "cmd_daemon.go urGatewayInheritedListeners",
		"native_host_keep.go self.nativeHostPlan", "native_host_keep.go urHarnessExecutable",
	}
	if got := slices.Sorted(maps.Keys(left)); !slices.Equal(got, want) {
		t.Fatalf("an app's daemon leaves out\n%s\nnot\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestInAppNamesTheInstalledUr(t *testing.T) {
	defer urInAppArgs.Store(nil)
	if _, err := urRunningExecutable(); err != nil {
		t.Fatal(err)
	}
	if directory, path := urHelperDirectory(), urHelperPath("ur-engine"); directory != "" || path != "" {
		t.Fatalf("ur's own helpers: %q, %q", directory, path)
	}
	installed := ""
	urInAppArgs.Store(&sidecar.InAppDaemonArgs{
		UrPath: func() string { return installed }, HelperDirectory: "helpers", PromptWindow: func() uint64 { return 7 },
	})
	for name, executable := range map[string]func() (string, error){
		"urRunningExecutable": urRunningExecutable, "urCommandExecutable": urCommandExecutable, "urHarnessExecutable": urHarnessExecutable,
	} {
		if path, err := executable(); !errors.Is(err, errUrInAppNoUr) {
			t.Errorf("%s with no ur installed: %q, %v", name, path, err)
		}
	}
	installed = filepath.Join(t.TempDir(), "ur")
	if path, err := urHarnessExecutable(); err != nil || path != installed {
		t.Errorf("with ur installed: %q, %v", path, err)
	}
	engine := filepath.Join("helpers", "ur-engine")
	if runtime.GOOS == "windows" {
		engine += ".exe"
	}
	if path := urHelperPath("ur-engine"); path != engine {
		t.Errorf("the engine: %q", path)
	}
	if window := urPromptWindow(); window != 7 {
		t.Errorf("the prompt's window: %d", window)
	}
}

// A Sidecar that still closes holds the app's daemon, and so the lock and the next start, until it has ended. ur's own
// process ends instead.
func TestInAppDaemonWaitsForASidecarThatClosesLate(t *testing.T) {
	(*urInAppDaemon)(nil).closedLate(func(context.Context) error { t.Error("ur waited"); return nil })
	(*urInAppDaemon)(nil).waitForLate()
	synctest.Test(t, func(t *testing.T) {
		daemon := &urInAppDaemon{cancel: func() {}, done: make(chan struct{})}
		daemon.waitForLate()
		for _, after := range []time.Duration{time.Minute, time.Hour} {
			closed := time.After(after)
			daemon.closedLate(func(ctx context.Context) error {
				select {
				case <-closed:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
		}
		from := time.Now()
		daemon.waitForLate()
		if waited := time.Since(from); waited != time.Hour {
			t.Fatalf("waited %s for the slowest", waited)
		}
	})
	// and the lock goes back after that wait
	source, err := os.ReadFile("cmd_daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	wait, release := strings.Index(string(source), "cli.inApp.waitForLate()"), strings.Index(string(source), "daemon.ReleaseLock()")
	if wait < 0 || release < wait || strings.Count(string(source), "daemon.ReleaseLock()") != 1 ||
		strings.Count(string(source), "cli.inApp.closedLate(running.CloseAndWait)") != 1 {
		t.Fatalf("the wait at %d, the lock back at %d", wait, release)
	}
}

// Where the programs of the app's process leave outside the VPN, both of the daemon's gits read this computer alone.
func TestInAppDaemonsGitReachesNoNetworkOutsideTheVpn(t *testing.T) {
	for _, leaves := range []bool{true, false} {
		if daemon := (&urInAppDaemon{args: &sidecar.InAppDaemonArgs{ProgramsLeaveVpn: leaves}}); daemon.programsLeaveVpn() != leaves {
			t.Errorf("an app whose programs leave outside the VPN is %t, and the daemon says otherwise", leaves)
		}
	}
	if (*urInAppDaemon)(nil).programsLeaveVpn() {
		t.Error("ur's git reaches no network")
	}
	source, err := os.ReadFile("cmd_daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	// the restore points' git reaches no network in any daemon (mcp's TestRestorePointReachesNoRemote)
	if line := "settings.Evs.GitLocalOnly = cli.inApp.programsLeaveVpn()"; strings.Count(string(source), line) != 1 {
		t.Errorf("the daemon is without %q", line)
	}
}

// Everything that closes has the one moment, however late it begins.
func TestInAppCloseHasOneBound(t *testing.T) {
	daemon := &urInAppDaemon{cancel: func() {}, done: make(chan struct{})}
	cli := &urCli{settings: defaultUrSettings(), inApp: daemon}
	if daemon.refusesSidecars() {
		t.Error("an app that runs starts no Sidecar")
	}
	daemon.Close()
	first, cancelFirst := cli.closeContext()
	defer cancelFirst()
	// the second close is a later one
	for closed := time.Now(); !closed.Before(time.Now()); {
		runtime.Gosched()
	}
	daemon.Close()
	second, cancelSecond := cli.closeContext()
	defer cancelSecond()
	firstEnd, _ := first.Deadline()
	secondEnd, _ := second.Deadline()
	if !firstEnd.Equal(secondEnd) || urInAppCloseTimeout < time.Until(firstEnd) {
		t.Errorf("two parts have until %s and %s", firstEnd, secondEnd)
	}
	if !daemon.refusesSidecars() || (*urInAppDaemon)(nil).refusesSidecars() {
		t.Error("an app that closes starts Sidecars, or ur starts none")
	}
	own := &urCli{settings: defaultUrSettings()}
	ownClose, cancelOwn := own.closeContext()
	defer cancelOwn()
	if end, _ := ownClose.Deadline(); time.Until(end) < own.settings.CloseTimeout/2 {
		t.Errorf("ur's own close has %s", time.Until(end))
	}
}
