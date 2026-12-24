// The release a daemon leaves in its instance's state, and the spelling of releases (daemon_release.go).

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Runs the rest of the test as a build of version.
func setTestUrVersion(t *testing.T, version string) {
	t.Helper()
	before := sidecar.Version
	sidecar.Version = version
	t.Cleanup(func() { sidecar.Version = before })
}

// An older release takes over a newer one's state only at the newer one's own path, or by the person's word.
func TestDaemonReleaseRefusesAnOlderUr(t *testing.T) {
	newer := &urDaemonRelease{Version: "2026.12.2+101", Path: "/usr/lib/urnetwork/ur", Format: urDaemonStateFormat}
	unreadable := &urDaemonRelease{Version: "2026.12.2+101", Path: "/usr/lib/urnetwork/ur", Format: urDaemonStateFormat + 1}
	for _, c := range []struct {
		name    string
		last    *urDaemonRelease
		version string
		path    string
		allowed bool
	}{
		{name: "no record", version: "2026.12.1+100", path: "/usr/bin/ur", allowed: true},
		{name: "the same release", last: newer, version: "2026.12.2+101", path: "/usr/bin/ur", allowed: true},
		{name: "a newer release", last: newer, version: "2026.12.10+90", path: "/usr/bin/ur", allowed: true},
		{name: "an older release", last: newer, version: "2026.12.1+100", path: "/usr/bin/ur"},
		{name: "an older code", last: newer, version: "2026.12.2+100", path: "/usr/bin/ur"},
		{name: "a rollback at its path", last: newer, version: "2026.12.1+100", path: "/usr/lib/urnetwork/ur", allowed: true},
		{name: "a rollback over a newer format", last: unreadable, version: "2026.12.1+100", path: "/usr/lib/urnetwork/ur"},
		{name: "a newer release that knows only the older format", last: unreadable, version: "2026.12.10+90", path: "/usr/bin/ur"},
		{name: "a build that names no release", last: &urDaemonRelease{Version: "dev"}, version: "2026.12.1+100", allowed: true},
	} {
		if err := c.last.allows("default", c.version, c.path); (err == nil) != c.allowed {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// The record is the last daemon's, an older one changes nothing, and one a crash broke keeps no ur from running.
func TestDaemonReleaseRecord(t *testing.T) {
	directory := t.TempDir()
	take := func(version string, allowOlder bool) error {
		return takeUrDaemonRelease(directory, "default", version, false, false, true, allowOlder)
	}
	if err := take("2026.12.2+101", false); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(directory, urDaemonReleaseName)
	info, err := os.Stat(record)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the record is %v, %v", info, err)
	}
	// as another install left it
	if err := writeUrDaemonRelease(directory, &urDaemonRelease{Version: "2026.12.3+102", Path: "/elsewhere/ur", Restarts: true}); err != nil {
		t.Fatal(err)
	}
	if err := take("2026.12.2+101", false); err == nil {
		t.Fatal("an older ur took a newer one's state")
	}
	if err := take("", false); err != nil {
		t.Fatalf("a build from source: %s", err)
	}
	if release, err := readUrDaemonRelease(directory); err != nil || release == nil || release.Version != "2026.12.3+102" {
		t.Fatalf("the record after a refusal: %+v, %v", release, err)
	}
	if err := take("2026.12.2+101", true); err != nil {
		t.Fatalf("with --allow-older: %s", err)
	}
	if release, err := readUrDaemonRelease(directory); err != nil || release == nil || release.Version != "2026.12.2+101" || !release.Restarts || release.Unit {
		t.Fatalf("the record after --allow-older: %+v, %v", release, err)
	}
	if err := os.WriteFile(record, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := take("2026.12.1+100", false); err != nil {
		t.Fatalf("over a broken record: %s", err)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 1 {
		t.Fatalf("the record left more than itself: %v, %v", entries, err)
	}
}

// A binary carries its release with a + before the code (build's run.sh), and ur update compares it with ur.io's, which
// has a -: read as it is, every release's check failed on its own version.
func TestUpdateReadsAReleaseBuildsVersion(t *testing.T) {
	setTestUrVersion(t, "2026.12.2+101")
	host := newUrUpdateHost()
	if _, err := parseUrUpdateVersion(host.version); err != nil || host.version != "2026.12.2-101" {
		t.Fatalf("this build's release reads %q, %v", host.version, err)
	}
	world := newTestUpdateWorld(t, testUpdateOld)
	updater := world.updater()
	updater.host.run = func(ctx context.Context, argv []string) ([]byte, error) {
		if len(argv) == 2 && argv[1] == "--version" {
			return []byte("ur 2026.12.2+101\n"), nil
		}
		return nil, nil
	}
	if err := updater.selfTestThrough(t.Context(), "/ur", "2026.12.2-101"); err != nil {
		t.Fatalf("the new release's self-test: %s", err)
	}
	line, ok := updater.skewLine(&sidecar.DaemonHelloRefusal{Code: sidecar.DaemonHelloErrorVersionSkew, Version: "2026.12.2+101"})
	if !ok || !strings.Contains(line, "2026.12.2-101") {
		t.Fatalf("a release's daemon of another version: %q, %t", line, ok)
	}
}

// Where the URnetwork app runs the daemon, ur names the older of the two as what to update, and never says that the
// app's daemon restarts by itself.
func TestOtherReleaseInTheApp(t *testing.T) {
	for _, test := range []struct {
		name    string
		app     string
		ur      string
		says    string
		another string
	}{
		{name: "an older ur", app: "2026.12.2+101", ur: "2026.12.1+90", says: "Update this ur: ur update", another: "Update the app"},
		{name: "an older app", app: "2026.12.1+90", ur: "2026.12.2+101", says: "Update the app", another: "ur update"},
		{name: "a build from source", app: "2026.12.1+90", ur: "", says: "Quit the app", another: "Update"},
	} {
		text := urAppOtherReleaseText(test.app, test.ur)
		if !strings.Contains(text, test.says) || strings.Contains(text, test.another) || !strings.Contains(text, urReleaseName(test.app)) {
			t.Errorf("%s: %q", test.name, text)
		}
	}
	for _, goos := range []string{"linux", "darwin", "windows"} {
		world := newTestUpdateWorld(t, testUpdateOld)
		updater := world.updater()
		updater.host.goos = goos
		line, ok := updater.skewLine(&sidecar.DaemonHelloRefusal{Code: sidecar.DaemonHelloErrorVersionSkew, Version: "2026.12.2+101", InApp: true})
		if !ok || !strings.Contains(line, "The URnetwork app runs") || strings.Contains(line, "restarts") {
			t.Errorf("on %s: %q, %t", goos, line, ok)
		}
	}
}

// The app's own ur names the app as what updates it, by where it is.
func TestUpdateNamesTheAppsUr(t *testing.T) {
	world := newTestUpdateWorld(t, testUpdateOld)
	path := filepath.Join(world.root, "usr", "lib", "urnetwork", "ur")
	world.settings.AppBinPaths = []string{path}
	world.host.executable = func() (string, error) { return path, nil }
	if install, err := world.updater().findInstall(t.Context()); err != nil || install.kind != urUpdateInstallApp {
		t.Fatalf("on Linux: %+v, %v", install, err)
	}
	windows := filepath.Join(world.root, "Programs", "URnetwork")
	if err := os.MkdirAll(windows, 0o755); err != nil {
		t.Fatal(err)
	}
	world.host.goos = "windows"
	world.host.executable = func() (string, error) { return filepath.Join(windows, "ur.exe"), nil }
	if install, err := world.updater().findInstall(t.Context()); err != nil || install.kind != urUpdateInstallWindows {
		t.Fatalf("the Windows zip's: %+v, %v", install, err)
	}
	if err := os.WriteFile(filepath.Join(windows, "URnetwork.exe"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if install, err := world.updater().findInstall(t.Context()); err != nil || install.kind != urUpdateInstallApp {
		t.Fatalf("on Windows: %+v, %v", install, err)
	}
	world.host.goos = "darwin"
	world.host.executable = func() (string, error) {
		return "/Applications/URnetwork.app/Contents/Helpers/ur.app/Contents/MacOS/ur", nil
	}
	if install, err := world.updater().findInstall(t.Context()); err != nil || install.kind != urUpdateInstallApp {
		t.Fatalf("on macOS: %+v, %v", install, err)
	}

	// it takes no release of ur's, so it asks GitHub for none, though a newer one is out
	world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
	want := "This ur came with the URnetwork app, whose own updates update it."
	if code, stdout, stderr := world.update(&testTty{lines: []string{"y"}}); code != urExitOk || strings.TrimSpace(stdout) != want || stderr != "" {
		t.Fatalf("ur update: %d %q %q", code, stdout, stderr)
	}
	if code, stdout, stderr := world.update(nil, "--check"); code != urExitFailed || stdout != "" || !strings.Contains(stderr, want) {
		t.Fatalf("ur update --check: %d %q %q", code, stdout, stderr)
	}
	if paths := world.github.requestPaths(); len(paths) != 0 {
		t.Fatalf("the app's ur asked for %v", paths)
	}
}
