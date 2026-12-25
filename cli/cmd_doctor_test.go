// Offline doctor fixtures use a private home, a stopped daemon and recorded service commands.
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Every possible system command is intercepted. The fixture executable is never run.
func testUrDoctor(t *testing.T) (*urDoctor, *bytes.Buffer, *[]string) {
	t.Helper()
	cli, _, home, state, env := testInstallBatch(t)
	output := &bytes.Buffer{}
	cli.instance = "default"
	cli.stdout = output
	cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
	calls := []string{}
	cli.settings.Update = defaultUrUpdateSettings()
	update := cli.settings.Update
	update.ScriptLibDirectory = filepath.Join(home, "lib", "ur")
	update.ScriptBinDirectory = filepath.Join(home, "bin")
	update.PackageBinPath = filepath.Join(home, "package", "ur")
	update.ImageMarkerPath = filepath.Join(home, "image")
	target := filepath.Join(update.ScriptLibDirectory, "0.4.2", "ur")
	testInstallFile(t, target, "fixture", 0700)
	if err := os.MkdirAll(update.ScriptBinDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	stable := filepath.Join(update.ScriptBinDirectory, "ur")
	if err := os.Symlink(target, stable); err != nil {
		t.Fatal(err)
	}
	env["PATH"] = update.ScriptBinDirectory
	host := cli.updateHost
	host.version = ""
	host.goos = "linux"
	host.now = func() time.Time { return time.Unix(1700000000, 0).UTC() }
	host.euid = func() int { return 501 }
	host.executable = func() (string, error) { return target, nil }
	host.stateDirectory = func(*urCli) (string, error) { return filepath.Join(home, "update"), nil }
	host.lookPath = func(name string) (string, error) { return "", os.ErrNotExist }
	host.run = func(ctx context.Context, command []string) ([]byte, error) {
		calls = append(calls, strings.Join(command, " "))
		if command[0] == "ssh" {
			return []byte("OpenSSH_9.5p1"), nil
		}
		return nil, nil
	}
	unit := &unitEnv{home: home, goos: "linux", headless: true}
	cli.unitEnv = func() (*unitEnv, error) { return unit, nil }
	cli.unitRunner = func(*urCli) unitRunner {
		return func(ctx context.Context, name string, args ...string) error {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return nil
		}
	}
	cli.nativeHostIds = func() (*nativeHostIds, error) {
		return &nativeHostIds{Chrome: []string{strings.Repeat("a", 32)}}, nil
	}
	cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		return nil, os.ErrNotExist
	}
	cli.hostList = func() (*sidecar.SidecarHostList, error) { return &sidecar.SidecarHostList{}, nil }
	settings := defaultUrDoctorSettings()
	settings.systemUpdatePath = filepath.Join(home, "etc", "update.json")
	return &urDoctor{cli: cli, settings: settings, updater: cli.updater(), executable: stable, state: state, env: unit}, output, &calls
}

// Simulate the real installer seal at a release path. Changing releases must rewrite its entries, not merely reseal them.
func TestDoctorRepairsStableHarness(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	cli := doctor.cli
	target, err := cli.updateHost.executable()
	if err != nil {
		t.Fatal(err)
	}
	urHarnessExecutable = func() (string, error) { return target, nil }
	if code := cli.main(t.Context(), []string{"ur", "install", "codex", "--yes"}); code != 0 {
		t.Fatalf("install: %d %s", code, cli.stderr)
	}
	config := filepath.Join(doctor.env.home, ".codex", "config.toml")
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	original := read()
	if !strings.Contains(original, target) {
		t.Fatal("fixture did not start at a versioned path")
	}
	checks := []urDoctorCheck{{name: "harnesses", read: doctor.harnesses}}
	for _, dry := range []bool{true, false} {
		output.Reset()
		if err := doctor.report(t.Context(), checks, dry, dry); err == nil || read() != original || !strings.Contains(output.String(), doctor.executable) {
			t.Fatalf("read-only report: %v\n%s", err, output)
		}
	}
	output.Reset()
	if err := doctor.report(t.Context(), checks, false, true); err != nil {
		t.Fatalf("repair: %v\n%s", err, output)
	}
	if strings.Contains(read(), target) || !strings.Contains(read(), doctor.executable) {
		t.Fatal("commands still name the release")
	}
	if err := doctor.report(t.Context(), checks, true, false); err != nil {
		t.Fatalf("recheck: %v\n%s", err, output)
	}
}

// Duplicate programs and interrupted updates require manual work even after a personal link repair.
func TestDoctorLinksAndUpdates(t *testing.T) {
	doctor, output, calls := testUrDoctor(t)
	u := doctor.updater
	testInstallFile(t, u.settings.PackageBinPath, "other", 0700)
	testInstallFile(t, filepath.Join(u.settings.ScriptLibDirectory, ".incoming", "archive"), "partial", 0600)
	stale := u.host.now().Add(-8 * 24 * time.Hour)
	if err := u.writeState(&urUpdateState{CheckedAt: stale, Expires: stale, Signed: u.host.now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	checks := []urDoctorCheck{{name: "binary", read: doctor.binary}, {name: "updates", read: doctor.updates}}
	if err := doctor.report(t.Context(), checks, false, true); err == nil {
		t.Fatal("manual work remains")
	}
	for _, text := range []string{"8 days ago", "expired", "clock is behind", "Check PATH", "sudo rm", "git-remote-ur", "git-credential-ur"} {
		if !strings.Contains(output.String(), text) {
			t.Fatalf("missing %s\n%s", text, output)
		}
	}
	for _, name := range []string{"git-remote-ur", "git-credential-ur"} {
		if target, err := os.Readlink(filepath.Join(u.settings.ScriptBinDirectory, name)); err != nil || target != doctor.executable {
			t.Fatal(name, err, target)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("ran a command: %v", *calls)
	}
	testInstallFile(t, doctor.settings.systemUpdatePath, `{"daily":"off"}`, 0600)
	output.Reset()
	_ = doctor.report(t.Context(), checks, true, false)
	if strings.Contains(output.String(), "8 days ago") {
		t.Fatal("ignored administrator's switch")
	}
}

// Private data is not opened for writing. A link out of the state tree cannot change its target.
func TestDoctorNarrowsModesOnly(t *testing.T) {
	doctor, _, _ := testUrDoctor(t)
	path := filepath.Join(doctor.state, "net", "store", "object")
	other := filepath.Join(doctor.env.home, "other")
	for _, file := range []string{path, other} {
		testInstallFile(t, file, "private", 0600)
		if err := os.Chmod(file, 0444); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(other, filepath.Join(doctor.state, "link")); err != nil {
		t.Fatal(err)
	}
	checks := []urDoctorCheck{{name: "state", read: doctor.permissions}}
	if err := doctor.report(t.Context(), checks, false, true); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]os.FileMode{path: 0400, other: 0444} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != want {
			t.Fatal(file, err, info)
		}
		if content, err := os.ReadFile(file); err != nil || string(content) != "private" {
			t.Fatal("data changed")
		}
	}
}

// A stale launcher, missing manifest and stopped unit are all presented before an action. A changed file blocks the repair.
func TestDoctorServiceTemplates(t *testing.T) {
	doctor, output, calls := testUrDoctor(t)
	checks := []urDoctorCheck{{name: "unit", read: doctor.daemon}, {name: "extension", read: doctor.nativeHost}}
	if err := doctor.report(t.Context(), checks, true, false); err == nil || !strings.Contains(output.String(), "open runs") && !strings.Contains(output.String(), "Open runs") {
		t.Fatal(err, output)
	}
	if len(*calls) != 1 || !strings.Contains((*calls)[0], "is-active") {
		t.Fatal(*calls)
	}
	if err := doctor.report(t.Context(), checks, false, true); err != nil {
		t.Fatal(err, output)
	}
	plan, err := unitPlanFor(doctor.env, "default", doctor.executable, 0)
	if err != nil {
		t.Fatal(err)
	}
	if content, err := os.ReadFile(plan.path); err != nil || !bytes.Equal(content, plan.content) {
		t.Fatal("wrong unit")
	}
	if !slices.Contains(*calls, "systemctl --user restart ur@default") {
		t.Fatal(*calls)
	}
	if findings := doctor.nativeHost(t.Context()); len(findings) != 0 {
		t.Fatal(findings)
	}
	files, err := doctor.cli.nativeHostPlan(doctor.env, doctor.executable)
	if err != nil || files == nil {
		t.Fatal("no manifests")
	}
	file := files.files[0]
	testInstallFile(t, file.path, "stale", 0600)
	findings := doctor.nativeHost(t.Context())
	testInstallFile(t, file.path, "replacement", 0600)
	if len(findings) != 1 || findings[0].apply(t.Context()) == nil {
		t.Fatal("overwrote a post-preview edit")
	}
}

// Timeouts, quarantined credentials and intercepted services are independent failures. A note alone succeeds.
func TestDoctorIndependentChecks(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	doctor.settings.checkTimeout = 100 * time.Millisecond
	note := urDoctorCheck{name: "optional", read: func(context.Context) []urDoctorFinding { return []urDoctorFinding{urDoctorNote("ur install gemini")} }}
	if err := doctor.report(t.Context(), []urDoctorCheck{note}, false, false); err != nil {
		t.Fatal(err)
	}
	doctor.updater.host.apiTime = func(context.Context) (time.Time, bool) { return doctor.updater.host.now().Add(3 * time.Minute), true }
	checks := []urDoctorCheck{
		{name: "blocked", read: func(ctx context.Context) []urDoctorFinding { <-ctx.Done(); return nil }},
		{name: "clock", read: doctor.clock},
		{name: "identity", read: func(context.Context) []urDoctorFinding {
			return urDoctorIdentity(&urStatusReply{CredentialStores: []string{"extension"}, CredentialStoreAdvice: []string{sidecar.SidecarHostCredentialStore{Kind: "extension"}.Advice()}, Networks: []urNetworkStatus{{State: "locked", PolicyIgnored: []string{"later_line"}}, {Reason: "parent_lost", PolicyIgnored: []string{"later_line"}}}})
		}},
		{name: "hosts", read: func(context.Context) []urDoctorFinding {
			return urDoctorHostFailures(&urHostReport{Probes: []*urHostProbe{{Reached: true, Chain: urHostChainIntercepted}, {Failure: "timeout"}}})
		}},
		{name: "approval", read: func(context.Context) []urDoctorFinding {
			return []urDoctorFinding{{message: "broken", failure: true, preview: "fix", apply: func(context.Context) error { return errors.New("fixture failure") }}}
		}},
	}
	if err := doctor.report(t.Context(), checks, false, true); err == nil {
		t.Fatal("ignored failures")
	}
	for _, text := range []string{"timed out", "clock", "ur setup", "ur unlock", "extension", "intercepted", "Cannot reach", "fixture failure", "can't read: later_line. What"} {
		if !strings.Contains(output.String(), text) {
			t.Fatalf("missing %s\n%s", text, output)
		}
	}
}

// The command refuses root and non-human approval before any discovery.
func TestDoctorCallerAndInstances(t *testing.T) {
	doctor, _, calls := testUrDoctor(t)
	cli := doctor.cli
	for _, root := range []bool{true, false} {
		cli.updateHost.euid = func() int {
			if root {
				return 0
			}
			return 501
		}
		cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return true, nil }
		if code := cli.main(t.Context(), []string{"ur", "doctor", "--yes"}); code != 1 {
			t.Fatal("untrusted approval", root, code)
		}
	}
	if len(*calls) != 0 {
		t.Fatal(*calls)
	}
	cli.stateDirectory = func(name string) (string, error) { return filepath.Join(doctor.env.home, "state", name), nil }
	for _, name := range []string{"default", "work", "not.valid"} {
		path, _ := cli.stateDirectory(name)
		testInstallFile(t, filepath.Join(path, "data"), "untouched", 0600)
	}
	if names := doctor.instances(); fmt.Sprint(names) != "[default work]" {
		t.Fatal(names)
	}
	cli.instanceSelected = true
	if names := doctor.instances(); fmt.Sprint(names) != "[default]" {
		t.Fatal(names)
	}
}

// Only local, trusted coverage after installation is relevant to the hook-trust hint.
func TestDoctorHookCoverage(t *testing.T) {
	activity := &urDoctorActivity{}
	row := &sidecar.RecordCoverageRow{Harness: "codex", TimeMillis: 10, Ended: true, Trust: sidecar.RecordTrustOwn, Sources: []string{sidecar.RecordCoverageSourceHooks}}
	activity.observe(row)
	row.TimeMillis = 30
	row.Sources = []string{sidecar.RecordCoverageSourceMcp}
	activity.observe(row)
	if !activity.untrusted("codex", 20) || activity.untrusted("codex", 40) {
		t.Fatal("wrong install boundary")
	}
	row.Sources = []string{sidecar.RecordCoverageSourceHooks}
	row.TimeMillis = 50
	row.Stub = true
	activity.observe(row)
	if !activity.untrusted("codex", 20) {
		t.Fatal("accepted a withheld row")
	}
	row.Stub = false
	activity.observe(row)
	if activity.untrusted("codex", 20) {
		t.Fatal("missed a trusted hook")
	}
	row.Ended = false
	activity.observe(row)
	if activity.Open != 1 {
		t.Fatal("no warning for an open run")
	}
}

// The actual dispatcher must honor the explicit instance, display all repairs and leave a dry run untouched.
func TestDoctorCommandDryRun(t *testing.T) {
	doctor, output, calls := testUrDoctor(t)
	cli := doctor.cli
	cli.settings.Doctor = doctor.settings
	if code := cli.main(t.Context(), []string{"ur", "--instance=work", "doctor", "--dry-run", "--yes"}); code != urExitFailed {
		t.Fatalf("expected stopped daemon, got %d: %s", code, cli.stderr)
	}
	for _, text := range []string{"This computer", "Instance work", "Proposed fixes", "daemon socket", "git-remote-ur"} {
		if !strings.Contains(output.String(), text) {
			t.Fatalf("missing %s\n%s", text, output)
		}
	}
	if strings.Contains(output.String(), "Instance default") {
		t.Fatal("ignored instance selection")
	}
	for _, call := range *calls {
		if call != "ssh -V" && !strings.Contains(call, "is-active") {
			t.Fatalf("unexpected program %s", call)
		}
	}
	if _, err := os.Lstat(filepath.Join(doctor.updater.settings.ScriptBinDirectory, "git-remote-ur")); !os.IsNotExist(err) {
		t.Fatal("dry run wrote a link")
	}
	if !urDoctorGatewayBusy(&sidecar.GatewayServerStatus{Serving: true, Addresses: []sidecar.GatewayAddressStatus{{Serving: true}, {InUse: true}}}) {
		t.Fatal("missed occupied second gateway address")
	}
}

// What keeps ur from its key file is named by the path: a mode, a link, a file that doesn't open.
func TestDoctorNamesTheKeyFileThatFails(t *testing.T) {
	directory := filepath.Join(t.TempDir(), urKeyStoreDirectoryName)
	path := filepath.Join(directory, "synthetic-item")
	testInstallFile(t, path, "synthetic", 0600)
	chmod := func(path string, mode os.FileMode) {
		t.Helper()
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	requireFinding := func(name string, parts ...string) {
		t.Helper()
		finding := urDoctorKeyFile(directory)
		for _, part := range parts {
			if !finding.failure || !strings.Contains(finding.message, part) {
				t.Errorf("%s: %q lacks %q", name, finding.message, part)
			}
		}
	}
	chmod(directory, 0700)
	if finding := urDoctorKeyFile(directory); finding.failure {
		t.Errorf("a key file in order: %q", finding.message)
	}
	chmod(directory, 0755)
	requireFinding("a directory open to others", directory+": ", errOsKeyStoreLooseMode.Error())
	chmod(directory, 0700)
	chmod(path, 0640)
	requireFinding("a file open to others", path+": ", errOsKeyStoreLooseMode.Error())
	chmod(path, 0200)
	if os.Geteuid() != 0 {
		requireFinding("a file its user can't read", path+": permission denied.")
	}
	chmod(path, 0600)
	link := filepath.Join(directory, "a-link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	requireFinding("a link", link+": ", "not a regular file")
	if err := os.RemoveAll(directory); err != nil {
		t.Fatal(err)
	}
	requireFinding("no directory", directory+": ")
}
