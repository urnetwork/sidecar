package cli

// The native host inside a desktop app, and the manifests as a daemon keeps them: what the browser is told where the app is
// closed, that an extension can't name itself another, and that ur leaves an app's launcher alone.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Our extension's requests to the host as an app has it, with openApp in place of the app's.
func runTestAppNativeHost(t *testing.T, socketPath string, openApp func() error, requests ...string) []map[string]any {
	t.Helper()
	cli, stdout, _ := newTestUrCli(socketPath)
	cli.nativeHostIds = func() (*nativeHostIds, error) { return testNativeHostIds(), nil }
	cli.stdin = testNativeHostFrames(t, requests...)
	cli.attachOnly = true
	if err := serveNativeHost(context.Background(), cli, []string{sidecar.AppNativeHostArgument, "chrome-extension://" + testNativeHostChromeId + "/"}, openApp); err != nil {
		t.Fatal(err)
	}
	return testNativeHostReplies(t, stdout.Bytes())
}

// With the app closed the extension hears so with a text and may open it. ur's own host opens nothing.
func TestAppNativeHostOfAClosedApp(t *testing.T) {
	socketPath := filepath.Join(shortTestDirectory(t), "none.sock")
	state := `{"jsonrpc":"2.0","id":1,"method":"` + sidecar.DaemonMethodMailBrowserState + `"}`
	open := `{"jsonrpc":"2.0","id":1,"method":"` + sidecar.MailBrowserOpenAppMethod + `"}`
	opened := 0
	openApp := func() error { opened += 1; return nil }
	answer := func(open func() error, request string) map[string]any {
		t.Helper()
		replies := runTestAppNativeHost(t, socketPath, open, request)
		if len(replies) != 1 {
			t.Fatalf("%d replies", len(replies))
		}
		result, _ := replies[0]["result"].(map[string]any)
		return result
	}
	if result := answer(openApp, state); result["text"] != sidecar.MailBrowserTextAppClosed || result["action"] != sidecar.MailBrowserActionOpenApp || opened != 0 {
		t.Errorf("a closed app: %v", result)
	}
	if result := answer(openApp, open); result["opened"] != true || opened != 1 {
		t.Errorf("the app wasn't opened: %v", result)
	}
	if result := answer(func() error { return errors.New("synthetic") }, open); result["opened"] == true {
		t.Errorf("an app that couldn't start is said to be open: %v", result)
	}
	if result := answer(nil, open); result["opened"] == true {
		t.Errorf("ur opened an app: %v", result)
	}
}

// The daemon sees the extension that the browser named, whatever the request says.
func TestNativeHostNamesTheExtensionItself(t *testing.T) {
	seen := []string{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodMailBrowserState, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			request := &sidecar.MailBrowserRequest{}
			if err := json.Unmarshal(call.Params, request); err != nil {
				return nil, err
			}
			seen = append(seen, request.Extension)
			return &sidecar.MailBrowserState{State: sidecar.MailBrowserUnpaired}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	runTestAppNativeHost(t, daemon.socketPath, nil,
		`{"jsonrpc":"2.0","id":1,"method":"`+sidecar.DaemonMethodMailBrowserState+`","params":{"extension":"ponmlkjihgfedcbaponmlkjihgfedcba"}}`)
	if !slices.Equal(seen, []string{testNativeHostChromeId}) {
		t.Errorf("the daemon saw %v", seen)
	}
}

// A browser that isn't there gets no manifest, and an app's launcher stays while the app is there.
func TestKeptNativeHostManifests(t *testing.T) {
	home := t.TempDir()
	env := &unitEnv{goos: "linux", home: home}
	stateDirectory, app := filepath.Join(home, "state"), filepath.Join(home, "app")
	planOf := func(program string, argument string) *nativeHostPlan {
		t.Helper()
		plan, err := nativeHostPlanWith(env, stateDirectory, program, argument, testNativeHostIds())
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	plan := planOf(app, sidecar.AppNativeHostArgument)
	plan.keepForBrowsers("linux", func(path string) bool { return strings.HasSuffix(path, ".mozilla") })
	manifests := 0
	for _, file := range plan.files {
		if strings.HasSuffix(file.path, ".json") {
			manifests += 1
			if !strings.Contains(file.path, ".mozilla") {
				t.Errorf("a manifest for a browser that isn't there: %s", file.path)
			}
		}
	}
	if manifests != 1 || len(plan.files) != 2 || plan.written() {
		t.Fatalf("%d manifests of %d files", manifests, len(plan.files))
	}
	runner := func(ctx context.Context, name string, args ...string) error {
		return fmt.Errorf("ran %s", name)
	}
	if err := installNativeHostPlan(context.Background(), runner, plan); err != nil || !plan.written() {
		t.Fatalf("the files weren't written: %v", err)
	}
	launcherOf := func(plan *nativeHostPlan) string {
		plan.keepLauncherProgram()
		for _, file := range plan.files {
			if !strings.HasSuffix(file.path, ".json") {
				return nativeHostLauncherProgram(file.content)
			}
		}
		return ""
	}
	// the app is gone: ur takes the launcher
	if program := launcherOf(planOf("/synthetic/ur", "")); program != "/synthetic/ur" {
		t.Errorf("a launcher of an app that is gone runs %q", program)
	}
	if err := os.WriteFile(app, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	if program := launcherOf(planOf("/synthetic/ur", "")); program != app {
		t.Errorf("ur took the app's launcher, for %q", program)
	}
}
