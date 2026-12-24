package cli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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
	allowed := map[string]bool{"in_app.go": true, "tun_windows.go": true, "cmd_go.go": true}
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
	time.Sleep(time.Millisecond)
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
