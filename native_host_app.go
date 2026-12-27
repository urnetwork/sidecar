//go:build !ios_extension && !sidecar_http && !js

// The browser's native host inside a desktop app (§18.8): a computer with the app and no ur has one program that a browser
// can start for URnetwork's extension, the app's own. Started so, the program shows no window: it relays the extension's
// calls to the app that runs, and ends with the browser's stream. The relay is ur native-host's own (sidecar/cli), which
// cli registers here, as it registers the daemon that an app runs (daemon_in_app.go).

package sidecar

import (
	"context"
	"slices"
	"sync"
)

// The argument that has the app's program be the native host, before the browser's own.
const AppNativeHostArgument = "--native-host"

// Serves a browser on this process's stdin and stdout until its stream ends: arguments are the browser's own, and openApp
// starts the app for a person who asked for it. The answer is the process's exit code.
type AppNativeHost func(ctx context.Context, arguments []string, openApp func() error) int

var appNativeHost struct {
	stateLock sync.Mutex
	run       AppNativeHost
}

// Registers this build's relay, from cli's init. The first counts.
func RegisterAppNativeHost(run AppNativeHost) {
	appNativeHost.stateLock.Lock()
	defer appNativeHost.stateLock.Unlock()
	if appNativeHost.run == nil {
		appNativeHost.run = run
	}
}

// Whether arguments, the program's without its own name, start it as the native host.
func IsAppNativeHost(arguments []string) bool {
	return 0 < len(arguments) && arguments[0] == AppNativeHostArgument
}

// Runs this build's relay for the program's arguments, and answers its exit code: 1 at once for a build without one.
func RunAppNativeHost(ctx context.Context, arguments []string, openApp func() error) int {
	run := func() AppNativeHost {
		appNativeHost.stateLock.Lock()
		defer appNativeHost.stateLock.Unlock()
		return appNativeHost.run
	}()
	if run == nil || !IsAppNativeHost(arguments) {
		return 1
	}
	return run(ctx, slices.Clone(arguments[1:]), openApp)
}
