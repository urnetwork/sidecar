// The native host's manifests as each daemon keeps them (native_host_manifest.go): the default instance's daemon, ur's or
// the one in a desktop app, writes them at its start for the browsers this person has, so URnetwork's extension reaches it
// from the first launch on and always through the program that runs now. A browser without its folder gets none, and nothing
// is written for a daemon whose state isn't at its usual place, or in a sandbox, whose files a browser can't see.
//
// What it opens is small: a browser starts the host for URnetwork's extension alone, and the daemon gives that extension
// nothing before the person paired it (mail_browser.go).

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

func init() {
	sidecar.RegisterAppNativeHost(runUrAppNativeHost)
}

// The native host inside a desktop app's program: it starts no daemon, since the app is the daemon.
func runUrAppNativeHost(ctx context.Context, arguments []string, openApp func() error) int {
	cli := newUrCli()
	cli.instance, cli.instanceSelected = nativeHostInstance, true
	cli.attachOnly = true
	if err := serveNativeHost(ctx, cli, arguments, openApp); err != nil {
		fmt.Fprintf(cli.stderr, "%s\n", err)
		return 1
	}
	return 0
}

// The plan of the program that runs this daemon: ur, or the app's own with the argument that makes it the host.
func (self *urCli) keptNativeHostPlan(env *unitEnv) (*nativeHostPlan, error) {
	if self.inApp == nil {
		executable, err := urHarnessExecutable()
		if err != nil {
			return nil, err
		}
		return self.nativeHostPlan(env, executable)
	}
	if self.instance != nativeHostInstance {
		return nil, nil
	}
	executable, err := urInAppProgramPath()
	if err != nil {
		return nil, err
	}
	ids, err := self.nativeHostIds()
	if err != nil {
		return nil, err
	}
	stateDirectory, err := self.stateDirectory(self.instance)
	if err != nil {
		return nil, err
	}
	return nativeHostPlanWith(env, stateDirectory, executable, sidecar.AppNativeHostArgument, ids)
}

// Whether this daemon is the one that a browser's native host would reach: the default instance's, at its usual place and
// outside a sandbox.
func (self *urCli) browsersReachDaemon(env *unitEnv) bool {
	if self.instance != nativeHostInstance || env.goos == "linux" && fileExists("/.flatpak-info") {
		return false
	}
	usual, err := sidecar.SidecarStateDirectory(self.instance)
	if err != nil {
		return false
	}
	stateDirectory, err := self.stateDirectory(self.instance)
	return err == nil && filepath.Clean(stateDirectory) == filepath.Clean(usual)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// keepNativeHost beside the daemon's start. What it answers ends that and waits for it, since the launcher lies in the
// daemon's state.
func (self *urCli) startNativeHost(ctx context.Context, log sidecar.Logger) (end func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		self.keepNativeHost(ctx, log)
	}()
	return func() {
		cancel()
		<-done
	}
}

// Writes the manifests for the browsers of this computer. A failure costs the extension alone.
func (self *urCli) keepNativeHost(ctx context.Context, log sidecar.Logger) {
	if err := self.writeNativeHost(ctx); err != nil && ctx.Err() == nil {
		log.Warningf("[ur]URnetwork's extension can't reach this daemon: %s", err)
	}
}

func (self *urCli) writeNativeHost(ctx context.Context) error {
	env, err := self.unitEnv()
	if err != nil {
		return err
	}
	if !self.browsersReachDaemon(env) {
		return nil
	}
	plan, err := self.keptNativeHostPlan(env)
	if err != nil || plan == nil {
		return err
	}
	plan.keepForBrowsers(env.goos, fileExists)
	if env.goos == "windows" && plan.written() {
		// the registry's keys were set with these files
		return nil
	}
	return installNativeHostPlan(ctx, self.unitRunner(self), plan)
}

// Leaves out the manifests of browsers that this person doesn't have: those whose own folder isn't there. The launcher and
// Windows' files, which lie in the daemon's own state, stay.
func (self *nativeHostPlan) keepForBrowsers(goos string, exists func(path string) bool) {
	if goos == "windows" {
		return
	}
	self.files = slices.DeleteFunc(self.files, func(file nativeHostFile) bool {
		return strings.HasSuffix(file.path, nativeHostName+".json") && !exists(filepath.Dir(filepath.Dir(file.path)))
	})
}

// Whether every file is there as planned.
func (self *nativeHostPlan) written() bool {
	return !slices.ContainsFunc(self.files, func(file nativeHostFile) bool {
		existing, err := os.ReadFile(file.path)
		return err != nil || string(existing) != string(file.content)
	})
}

// Leaves the launcher as it is where it runs another program that is still there: the desktop app's, whose daemon wrote it.
func (self *nativeHostPlan) keepLauncherProgram() {
	for i, file := range self.files {
		if !strings.HasPrefix(filepath.Base(strings.ReplaceAll(file.path, `\`, "/")), "ur-native-host") {
			continue
		}
		existing, err := os.ReadFile(file.path)
		if err != nil {
			continue
		}
		program := nativeHostLauncherProgram(existing)
		if program != "" && program != nativeHostLauncherProgram(file.content) && strings.Contains(string(existing), sidecar.AppNativeHostArgument) && fileExists(program) {
			self.files[i].content = existing
		}
	}
}

// The program that a launcher runs, "" for none.
func nativeHostLauncherProgram(content []byte) string {
	for line := range strings.Lines(string(content)) {
		line = strings.TrimPrefix(strings.TrimSpace(line), "exec ")
		if rest, ok := strings.CutPrefix(line, `"`); ok {
			program, _, _ := strings.Cut(rest, `"`)
			return program
		}
	}
	return ""
}

// Opens the app in place of a browser's person, by the program that is the host.
func openUrApp(open func() error) error {
	if open == nil {
		return errors.New("no app runs this native host")
	}
	return open()
}
