//go:build linux

// ur tun helper on Linux, with a computer of the test's own: its folders stand in for the system's, and what would run as
// root is written down and done to them. Nothing here runs sudo or systemctl.

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/tunhelper"
)

// The computer of a person numbered 1000.
type testTunHelperLinux struct {
	*urTunHelperLinux
	// each command as it ran, but tee's own
	ran []string
}

func newTestTunHelperLinux(t *testing.T) *testTunHelperLinux {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{"usr/local", "etc/systemd/system/sockets.target.wants", "ur"} {
		if err := os.MkdirAll(filepath.Join(root, folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "ur", urTunHelperName), []byte("the helper of this ur"), 0o755); err != nil {
		t.Fatal(err)
	}
	self := &testTunHelperLinux{}
	self.urTunHelperLinux = &urTunHelperLinux{
		tools:       testSystemToolsAt(),
		uid:         1000,
		root:        root,
		administers: func() bool { return true },
		executable:  func() (string, error) { return filepath.Join(root, "ur", "ur"), nil },
		build:       func() (int, error) { return tunhelper.Build, nil },
		run: func(ctx context.Context, argv []string, input []byte) error {
			return self.do(ctx, testSystemToolNames(t, argv), input)
		},
	}
	return self
}

func (self *testTunHelperLinux) do(ctx context.Context, argv []string, input []byte) error {
	argv = slices.DeleteFunc(slices.Clone(argv), func(word string) bool { return word == "sudo" })
	self.ran = append(self.ran, strings.ReplaceAll(strings.Join(argv, " "), self.root, ""))
	last := argv[len(argv)-1]
	switch strings.Join(argv[:min(2, len(argv))], " ") {
	case "install -d":
		return os.MkdirAll(last, 0o755)
	case "tee " + last:
		return os.WriteFile(last, input, 0o644)
	case "chmod 755":
		return os.Chmod(last, 0o755)
	case "mv -f":
		return os.Rename(argv[2], last)
	case "rm -f":
		for _, path := range argv[2:] {
			os.Remove(path)
		}
	case "systemctl enable":
		return os.Symlink("../"+urTunHelperName+"@.socket", self.wanted(last))
	case "systemctl disable":
		return os.Remove(self.wanted(last))
	}
	return nil
}

func (self *testTunHelperLinux) all(t *testing.T, steps []*urTunHelperStep, err error) error {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	self.ran = nil
	return runUrTunHelperStepsAs(context.Background(), self.urTunHelperLinux, false, steps)
}

func TestTunHelperLinuxInstallsAndRemoves(t *testing.T) {
	place, ctx := newTestTunHelperLinux(t), context.Background()
	if place.Installed() || place.Fits(ctx) {
		t.Fatal("it is there before anything was done")
	}
	steps, err := place.InstallSteps(ctx)
	if err := place.all(t, steps, err); err != nil {
		t.Fatal(err)
	}
	if want := []string{
		"install -d -m 755 /usr/local/libexec/urnetwork", "tee /usr/local/libexec/urnetwork/ur-tun-helper.new",
		"chmod 755 /usr/local/libexec/urnetwork/ur-tun-helper.new",
		"mv -f /usr/local/libexec/urnetwork/ur-tun-helper.new /usr/local/libexec/urnetwork/ur-tun-helper",
		"tee /etc/systemd/system/ur-tun-helper@.service", "tee /etc/systemd/system/ur-tun-helper@.socket", "systemctl daemon-reload",
		"systemctl enable ur-tun-helper@1000.socket", "systemctl restart ur-tun-helper@1000.socket",
	}; !slices.Equal(place.ran, want) {
		t.Fatalf("ran %q", place.ran)
	}
	if err := place.RootsAlone(); err != nil || !place.Installed() || !place.Fits(ctx) {
		t.Fatalf("installed: %v, fits: %v, %v", place.Installed(), place.Fits(ctx), err)
	}
	service, err := os.ReadFile(filepath.Join(place.root, "etc/systemd/system/ur-tun-helper@.service"))
	if err != nil || strings.Count(string(service), "\nExecStart=/usr/local/libexec/urnetwork/ur-tun-helper\n") != 1 {
		t.Fatalf("%v\n%s", err, service)
	}

	// a second person's stays, and the program with it
	other := place.wanted("ur-tun-helper@1001.socket")
	if err := os.Symlink("../ur-tun-helper@.socket", other); err != nil {
		t.Fatal(err)
	}
	stop := []string{"systemctl disable --now ur-tun-helper@1000.socket", "systemctl stop ur-tun-helper@*-1000.service"}
	steps, err = place.RemoveSteps(ctx)
	if err := place.all(t, steps, err); err != nil || !slices.Equal(place.ran, stop) || place.Installed() {
		t.Fatalf("%v, ran %q", err, place.ran)
	}
	os.Remove(other)
	os.Symlink("../ur-tun-helper@.socket", place.wanted(place.socket()))
	steps, err = place.RemoveSteps(ctx)
	if err := place.all(t, steps, err); err != nil || !slices.Equal(place.ran, append(stop, "rm -f /etc/systemd/system/ur-tun-helper@.socket "+
		"/etc/systemd/system/ur-tun-helper@.service /usr/local/libexec/urnetwork/ur-tun-helper", "systemctl daemon-reload")) {
		t.Fatalf("%v, ran %q", err, place.ran)
	}
	if _, err := os.Lstat(place.program()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the program: %v", err)
	}
}

// Every step of the helper's on Linux, and what it asks systemd, with a planted program of each name first on PATH.
func TestNoPathChoosesWhatTheHelpersStepsRun(t *testing.T) {
	for silent, want := range map[bool]string{false: "sudo systemctl enable ", true: "sudo -n systemctl enable "} {
		tools := newTestSystemTools(t, "linux", testSystemToolDoes{"sudo": testSudo, "systemctl": "exit 0", "install": "", "tee": "", "chmod": "", "mv": "", "rm": ""})
		root := newTestTunHelperLinux(t).root
		place, err := newUrTunHelperLinux("")
		if err != nil {
			t.Fatal(err)
		}
		linux := place.(*urTunHelperLinux)
		linux.root, linux.executable = root, func() (string, error) { return filepath.Join(root, "ur", "ur"), nil }
		if _, err := linux.unitProperties(t.Context(), linux.socket()); err != nil {
			t.Error(err)
		}
		tools.runHelperSteps(linux, silent)
		if ran := tools.require(); !slices.ContainsFunc(ran, func(line string) bool { return strings.HasPrefix(line, want) }) {
			t.Errorf("no %q among %q", want, ran)
		}
	}
}

// Where a package brought the helper, a person's socket is all that changes.
func TestTunHelperLinuxSwitchesAPackagesOn(t *testing.T) {
	place, ctx := newTestTunHelperLinux(t), context.Background()
	place.addPackage(t)
	steps, err := place.InstallSteps(ctx)
	if err := place.all(t, steps, err); err != nil || !slices.Equal(place.ran, []string{
		"systemctl enable ur-tun-helper@1000.socket", "systemctl restart ur-tun-helper@1000.socket"}) || !place.Fits(ctx) {
		t.Fatalf("%v, ran %q", err, place.ran)
	}
}

// What others can change is nothing for root to run: a folder on the way, and a copy that isn't what ur wrote.
func TestTunHelperLinuxTrustsRootAlone(t *testing.T) {
	place, ctx := newTestTunHelperLinux(t), context.Background()
	if err := os.Chmod(filepath.Join(place.root, "usr/local"), 0o775); err != nil {
		t.Fatal(err)
	}
	steps, err := place.InstallSteps(ctx)
	if err := place.all(t, steps, err); err == nil || !strings.Contains(err.Error(), "/usr/local can be changed by others than root") || len(place.ran) != 1 {
		t.Fatalf("%v, ran %q", err, place.ran)
	}
	os.Chmod(filepath.Join(place.root, "usr/local"), 0o755)
	do := place.do
	place.run = func(ctx context.Context, argv []string, input []byte) error { return do(ctx, argv, append(input, 'x')) }
	if err := place.all(t, steps, nil); err == nil || !strings.Contains(err.Error(), "nothing uses it") || place.Installed() {
		t.Fatalf("%v, ran %q", err, place.ran)
	}
}

// Include the service as shipped. A socket and executable alone are not a complete package.
func (self *testTunHelperLinux) addPackage(t *testing.T) {
	t.Helper()
	for _, folder := range []string{urTunHelperPackageUnitFolder, urTunHelperPackageFolder} {
		if err := os.MkdirAll(filepath.Join(self.root, folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, suffix := range []string{"@.socket", "@.service"} {
		name := urTunHelperName + suffix
		content, err := urTunHelperUnits.ReadFile("ur-tun-helper/units/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(self.root, urTunHelperPackageUnitFolder, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(self.root, urTunHelperPackageFolder, urTunHelperName), []byte("packaged helper"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// Stale local templates, a partial package and an unsafe executable must all block activation.
func TestTunHelperLinuxRefusesShadowedPackage(t *testing.T) {
	for _, problem := range []string{"local", "missing", "writable", "wrong program", "drop-in"} {
		place := newTestTunHelperLinux(t)
		if problem == "local" {
			steps, err := place.InstallSteps(t.Context())
			if err := place.all(t, steps, err); err != nil {
				t.Fatal(err)
			}
		}
		place.addPackage(t)
		service := filepath.Join(place.root, urTunHelperPackageUnitFolder, urTunHelperName+"@.service")
		var err error
		switch problem {
		case "missing":
			err = os.Remove(service)
		case "writable":
			err = os.Chmod(filepath.Join(place.root, urTunHelperPackageFolder, urTunHelperName), 0o777)
		case "wrong program":
			err = os.WriteFile(service, []byte("[Service]\nExecStart=/wrong\n"), 0o644)
		case "drop-in":
			err = os.Mkdir(filepath.Join(place.root, urTunHelperUnitFolder, urTunHelperName+"@.service.d"), 0o755)
		}
		if err != nil {
			t.Fatal(err)
		}
		place.build = func() (int, error) { return tunhelper.Build - 1, nil }
		if steps, err := place.InstallSteps(t.Context()); err == nil || len(steps) != 0 || place.Fits(t.Context()) || place.RootsAlone() == nil {
			t.Errorf("%s accepted, steps %v error %v", problem, steps, err)
		}
	}
}

// Ask the running manager too. A clean vendor directory alone cannot prove what it loaded.
func TestTunHelperLinuxVerifiesActiveUnitsAndBuild(t *testing.T) {
	place := newTestTunHelperLinux(t)
	place.addPackage(t)
	for _, problem := range []string{"", "service", "socket", "drop-in", "reload", "build"} {
		place.unitProperties = func(ctx context.Context, instance string) ([]byte, error) {
			suffix := filepath.Ext(instance)
			folder := urTunHelperPackageUnitFolder
			if "."+problem == suffix {
				folder = urTunHelperUnitFolder
			}
			path := filepath.Join(place.root, folder, urTunHelperName+"@"+suffix)
			dropIn, reload := "", "no"
			if problem == "drop-in" {
				dropIn = "/run/override.conf"
			}
			if problem == "reload" {
				reload = "yes"
			}
			return []byte("FragmentPath=" + path + "\nDropInPaths=" + dropIn + "\nNeedDaemonReload=" + reload + "\n"), nil
		}
		if problem == "build" {
			place.build = func() (int, error) { return tunhelper.Build - 1, nil }
		}
		if err := checkUrTunHelperInstall(t.Context(), place); (err == nil) != (problem == "") {
			t.Errorf("case %q got %v", problem, err)
		}
	}
}
