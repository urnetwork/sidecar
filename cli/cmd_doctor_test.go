// Offline doctor fixtures use a private home, a stopped daemon and recorded service commands.
package cli

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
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
	if err := u.writeState(&urUpdateState{CheckedAt: stale, GoodAt: stale, Expires: stale, Signed: u.host.now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	checks := []urDoctorCheck{{name: "binary", read: doctor.binary}, {name: "updates", read: doctor.updates}}
	if err := doctor.report(t.Context(), checks, false, true); err == nil {
		t.Fatal("manual work remains")
	}
	for _, text := range []string{"8 days ago", "expired", "clock is behind", "2 ur on this computer", "No unit or harness names one of them", "sudo rm",
		"2 fixes, and 1 command for you to run with sudo.", "git-remote-ur", "git-credential-ur"} {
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

// Windows takes git's helpers as copies of ur.exe: a missing one and one of another release are told, and the copies a
// release holds pass, with no fix offered that doctor could not make.
func TestDoctorChecksTheHelperCopiesOnWindows(t *testing.T) {
	doctor, _, calls := testUrDoctor(t)
	doctor.updater.host.goos = "windows"
	program, err := os.ReadFile(doctor.executable)
	if err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(filepath.Dir(doctor.executable), "git-remote-ur.exe")
	credential := filepath.Join(filepath.Dir(doctor.executable), "git-credential-ur.exe")
	other := append([]byte{program[0] + 1}, program[1:]...)
	for _, test := range []struct {
		remote     []byte
		credential []byte
		words      []string
	}{
		{remote: program, words: []string{"git-remote-ur.exe is a copy of this ur", "git-credential-ur.exe is missing beside ur.exe"}},
		{remote: other, credential: program, words: []string{"git-remote-ur.exe is not a copy of this ur", "git-credential-ur.exe is a copy of this ur"}},
		{remote: append(slices.Clone(program), 0), credential: program, words: []string{"git-remote-ur.exe is not a copy of this ur", "git-credential-ur.exe is a copy of this ur"}},
		{remote: program, credential: program, words: []string{"git-remote-ur.exe is a copy of this ur", "git-credential-ur.exe is a copy of this ur"}},
	} {
		for path, body := range map[string][]byte{remote: test.remote, credential: test.credential} {
			if body != nil {
				testInstallFile(t, path, string(body), 0700)
			} else if err := os.RemoveAll(path); err != nil {
				t.Fatal(err)
			}
		}
		found := []urDoctorFinding{}
		for _, finding := range doctor.binary(t.Context()) {
			if strings.HasPrefix(finding.message, "git-") {
				found = append(found, finding)
			}
		}
		if len(found) != len(test.words) {
			t.Fatalf("%v, not a finding for each of %q", found, test.words)
		}
		for i, words := range test.words {
			bad := !strings.Contains(words, "is a copy")
			if !strings.HasPrefix(found[i].message, words) || found[i].failure != bad || found[i].apply != nil {
				t.Errorf("%+v, not %q", found[i], words)
			}
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("ran a command: %v", *calls)
	}
}

// Checks that failed since do not make the last good one newer, and a check that never passed is named as that.
func TestDoctorNamesTheLastGoodCheck(t *testing.T) {
	const never = "no check has passed yet"
	for _, test := range []struct {
		what    string
		good    time.Duration
		checked time.Duration
		says    string
	}{
		{what: "failing for eight days", good: 8*24*time.Hour + time.Hour, checked: time.Hour, says: "the last good check was 8 days ago. Run ur update --check."},
		{what: "failing since yesterday", good: 24 * time.Hour, checked: time.Hour},
		{what: "passed an hour ago", good: time.Hour, checked: time.Hour},
		{what: "never passed", checked: time.Hour, says: never + ". Run ur update --check."},
		{what: "never checked"},
	} {
		doctor, output, _ := testUrDoctor(t)
		now := doctor.updater.host.now()
		state := &urUpdateState{}
		if test.good != 0 {
			state.GoodAt = now.Add(-test.good)
		}
		if test.checked != 0 {
			state.CheckedAt = now.Add(-test.checked)
		}
		if err := doctor.updater.writeState(state); err != nil {
			t.Fatal(err)
		}
		err := doctor.report(t.Context(), []urDoctorCheck{{name: "updates", read: doctor.updates}}, true, false)
		if (err == nil) != (test.says == "") || !strings.Contains(output.String(), test.says) {
			t.Errorf("%s: %v\n%s", test.what, err, output)
		}
		if test.says == "" && (strings.Contains(output.String(), "days ago") || strings.Contains(output.String(), never)) {
			t.Errorf("%s:\n%s", test.what, output)
		}
	}
}

// Private data is not opened for writing. A link out of the state tree cannot change its target.
func TestDoctorNarrowsModesOnly(t *testing.T) {
	doctor, _, _ := testUrDoctor(t)
	path := filepath.Join(doctor.state, "net", "store", "object")
	other := filepath.Join(doctor.env.home, "other")
	hook := filepath.Join(doctor.state, "net", "git", "repo.hooks", "pre-receive")
	for _, file := range []string{path, hook, other} {
		testInstallFile(t, file, "private", 0600)
		if err := os.Chmod(file, 0444); err != nil {
			t.Fatal(err)
		}
	}
	// a repo's hook is a program: it still runs once it is narrowed
	if err := os.Chmod(hook, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(doctor.state, "link")); err != nil {
		t.Fatal(err)
	}
	checks := []urDoctorCheck{{name: "state", read: doctor.permissions}}
	if err := doctor.report(t.Context(), checks, false, true); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]os.FileMode{path: 0400, hook: 0700, other: 0444} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != want {
			t.Fatal(file, err, info)
		}
		if content, err := os.ReadFile(file); err != nil || string(content) != "private" {
			t.Fatal("data changed")
		}
	}
}

// A path may hold a credential's text. Doctor covers it where it names the problem, and again where it says how each fix
// went, one that worked and one that did not.
func TestDoctorCoversACredentialInEachFixItTells(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	key := newTestUrcliAuthKey(t)
	_, invite, _ := newTestUrTeamInvite(t)
	narrowed, gone := filepath.Join(doctor.state, "net", key), filepath.Join(doctor.state, "net", invite)
	for _, path := range []string{narrowed, gone} {
		testInstallFile(t, path, "private", 0644)
	}
	checks := []urDoctorCheck{
		{name: "state", read: doctor.permissions},
		// the second file goes once its fix is planned, so that one fails
		{name: "gone", read: func(context.Context) []urDoctorFinding {
			if err := os.Remove(gone); err != nil {
				t.Error(err)
			}
			return nil
		}},
	}
	if err := doctor.report(t.Context(), checks, false, true); err == nil {
		t.Fatal("a fix that failed is no pass")
	}
	for _, test := range []struct {
		mark       string
		credential string
		path       string
	}{
		{mark: "  ✗ ", credential: key, path: strings.Replace(narrowed, key, "ur-authkey-[redacted]", 1)},
		{mark: "  ✗ ", credential: invite, path: strings.Replace(gone, invite, "ur-invite-[redacted]", 1)},
		{mark: "  ✓ Fixed ", credential: key, path: strings.Replace(narrowed, key, "ur-authkey-[redacted]", 1)},
		{mark: ". Fix failed. open ", credential: invite, path: strings.Replace(gone, invite, "ur-invite-[redacted]", 1)},
	} {
		told := false
		for line := range strings.Lines(output.String()) {
			if !strings.Contains(line, test.mark) {
				continue
			}
			told = told || strings.Contains(line, test.mark+test.path)
			if strings.Contains(line, test.credential) {
				t.Errorf("a line with %q holds the credential: %s", test.mark, line)
			}
		}
		if !told {
			t.Errorf("no line tells %q of %s\n%s", test.mark, test.path, output)
		}
	}
}

// A proposed fix names its path too, and may show a file's new lines: a credential in either is covered, with its
// client-only part, and every other line stays whole, those that hold a # among them.
func TestDoctorCoversACredentialInAProposedFix(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	key := newTestUrcliAuthKey(t)
	link, invite, fragment := newTestUrTeamInvite(t)
	keyPath, invitePath := filepath.Join(doctor.state, "net", key), filepath.Join(doctor.state, "net", invite)
	for _, path := range []string{keyPath, invitePath} {
		testInstallFile(t, path, "private", 0644)
	}
	whole := "Replace SKILL.md with\n+ # Mail\n+\n+ ## Before you send #1\n+ color = \"#336699\" # as in your-invite-list.toml"
	checks := []urDoctorCheck{
		{name: "state", read: doctor.permissions},
		{name: "files", read: func(context.Context) []urDoctorFinding {
			apply := func(context.Context) error { return nil }
			return []urDoctorFinding{
				{message: "a skill is old", failure: true, preview: whole, apply: apply},
				{message: "a config is old", failure: true, preview: "Replace config.toml with\n+ # joined by " + link + " # in May\n+ key = \"" + key + "#c3ludGhldGlj\"", apply: apply},
			}
		}},
	}
	if err := doctor.report(t.Context(), checks, true, false); err == nil {
		t.Fatal("fixes that wait are no pass")
	}
	_, proposed, found := strings.Cut(output.String(), "\nProposed fixes\n")
	if !found {
		t.Fatalf("no fix is proposed:\n%s", output)
	}
	for _, want := range []string{
		"Narrow " + strings.Replace(keyPath, key, "ur-authkey-[redacted]", 1) + " to 0600\n",
		"Narrow " + strings.Replace(invitePath, invite, "ur-invite-[redacted]", 1) + " to 0600\n",
		whole + "\n",
		"Replace config.toml with\n+ # joined by ur-invite-[redacted] # in May\n+ key = \"ur-authkey-[redacted]\"\n",
	} {
		if !strings.Contains(proposed, want) {
			t.Errorf("no fix is proposed as %q", want)
		}
	}
	for _, credential := range []string{key, invite, fragment, "c3ludGhldGlj"} {
		if strings.Contains(proposed, credential) {
			t.Errorf("a proposed fix shows %q", credential)
		}
	}
	if t.Failed() {
		t.Log(proposed)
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
	// what an install writes into <state> is the person's alone from the start
	for _, finding := range doctor.permissions(t.Context()) {
		if strings.Contains(finding.message, "native-host") {
			t.Fatal(finding.message)
		}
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

// Run from a program that moved XDG_CONFIG_HOME for itself, as a snap's terminal does, doctor reads the unit where it
// stands, and its repair writes that one: a second unit, which systemd never reads, would be all that it repaired.
func TestDoctorFindsTheUnitWhereItStands(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	standing := doctor.env
	moved := *standing
	moved.xdgConfigHome = t.TempDir()
	doctor.env = &moved
	plan, err := unitPlanFor(standing, "default", doctor.executable, 0)
	if err != nil {
		t.Fatal(err)
	}
	work, err := unitPlanFor(standing, "work", doctor.executable, 0)
	if err != nil {
		t.Fatal(err)
	}
	testInstallFile(t, plan.path, "stale", 0600)
	testInstallFile(t, work.path, string(work.content), 0600)
	if names := doctor.instances(); !slices.Contains(names, "work") {
		t.Errorf("the unit of another instance is not seen: %v", names)
	}
	if said := doctor.named([]string{doctor.executable}); said != "The unit names "+doctor.executable+"." {
		t.Error(said)
	}
	checks := []urDoctorCheck{{name: "unit", read: doctor.daemon}}
	if err := doctor.report(t.Context(), checks, false, true); err != nil {
		t.Fatal(err, output)
	}
	if strings.Contains(output.String(), "The unit is missing") {
		t.Error(output)
	}
	if content, err := os.ReadFile(plan.path); err != nil || !bytes.Equal(content, plan.content) {
		t.Errorf("the unit that stands was not repaired: %q, %v", content, err)
	}
	second, err := unitPlanFor(&moved, "default", doctor.executable, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(second.path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a second unit was written: %v", err)
	}
}

// An older daemon answers only its own release's ur: doctor asks as that one, and so says what a restart ends. One that
// answers nobody is restarted with no count made up.
func TestDoctorAsksAnOlderDaemon(t *testing.T) {
	const old = "2026.1.1+100000001"
	version := sidecar.Version
	t.Cleanup(func() { sidecar.Version = version })
	doctor, _, _ := testUrDoctor(t)
	sidecar.Version = old
	daemon := startTestControlDaemon(t, &testUrDaemonTarget{}, nil)
	sidecar.Version = "2026.1.8+100000002"
	doctor.cli.socketPath = func(string) (string, error) { return daemon.socketPath, nil }
	for _, test := range []struct {
		dial func(ctx context.Context, path string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error)
		ends string
	}{
		{sidecar.DialDaemon, "Restart the default daemon. Open runs may be interrupted (0 sockets, 0 live shares)."},
		{func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			return nil, &sidecar.DaemonHelloRefusal{Code: sidecar.DaemonHelloErrorVersionSkew, Version: old}
		}, "Restart the default daemon. Open runs may be interrupted."},
	} {
		doctor.cli.dialDaemon = test.dial
		findings := doctor.daemon(t.Context())
		if len(findings) != 1 || !strings.HasPrefix(findings[0].message, "The daemon runs ") || findings[0].apply == nil || !strings.HasSuffix(findings[0].preview, test.ends) {
			t.Errorf("want the preview to end %q, got %+v", test.ends, findings)
		}
	}
}

// A daemon of ur's own release is no older one: its build carries the version yyyy.m.d+code, which its release, and so
// ur here, spells yyyy.m.d-code.
func TestDoctorTakesADaemonOfItsOwnRelease(t *testing.T) {
	version := sidecar.Version
	t.Cleanup(func() { sidecar.Version = version })
	doctor, _, _ := testUrDoctor(t)
	sidecar.Version = "2026.1.8+100000002"
	doctor.updater.host.version = "2026.1.8-100000002"
	daemon := startTestControlDaemon(t, &testUrDaemonTarget{}, nil)
	doctor.cli.socketPath = func(string) (string, error) { return daemon.socketPath, nil }
	doctor.cli.dialDaemon = sidecar.DialDaemon
	status := &urStatusReply{}
	if err := doctor.query(t.Context(), urMethodStatus, status); err != nil || status.Version != sidecar.Version {
		t.Fatalf("the daemon's status names %q: %v", status.Version, err)
	}
	for _, finding := range doctor.daemon(t.Context()) {
		if strings.HasPrefix(finding.message, "The daemon runs ") {
			t.Errorf("a daemon of ur's own release: %s", finding.message)
		}
	}
}

// What a check found and why a fix failed reach the terminal without the Team invite they name.
func TestDoctorPrintsNoInvite(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	_, bearer, _ := newTestUrTeamInvite(t)
	err := doctor.report(t.Context(), []urDoctorCheck{{name: "synthetic", read: func(context.Context) []urDoctorFinding {
		return []urDoctorFinding{
			urDoctorFailure("A host refused " + bearer + " here."),
			{message: "A synthetic fix", failure: true, preview: "Fix it", apply: func(context.Context) error {
				return errors.New("a host refused " + bearer + " again")
			}},
		}
	}}}, false, true)
	if err == nil || !strings.Contains(output.String(), "A host refused ") || !strings.Contains(output.String(), "a host refused ") {
		t.Fatalf("%v:\n%s", err, output.String())
	}
	if strings.Contains(output.String(), bearer) {
		t.Errorf("ur doctor printed an invite:\n%s", output.String())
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
			return doctor.identities(&urStatusReply{CredentialStores: []urCredentialStore{urCredentialStoreOf(sidecar.SidecarHostCredentialStore{Kind: "extension"})}, Networks: []urNetworkStatus{{State: "locked", PolicyIgnored: []string{"later_line"}}, {Reason: "parent_lost", PolicyIgnored: []string{"later_line"}}}})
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

// A private deployment's authority, which connect is told of and the system is not, is trusted.
func TestDoctorTrustsAPrivateDeployment(t *testing.T) {
	privateCa := newTestHostCa(t, "synthetic private issuer")
	world := newTestHostWorld(t)
	list := testHostList(t)
	for _, entry := range list.Hosts {
		world.serve(entry.Host, privateCa)
	}
	doctor, _, _ := testUrDoctor(t)
	doctor.cli.hostList = func() (*sidecar.SidecarHostList, error) { return list, nil }
	doctor.cli.hostProber = &urHostProber{connectSettings: world.prober().connectSettings}
	t.Setenv(connect.ExtraRootCAFileEnv, "")
	if findings := doctor.hosts(t.Context()); len(findings) != len(list.Hosts) {
		t.Fatalf("hosts of an authority nobody named: %+v", findings)
	}
	file := filepath.Join(t.TempDir(), "private.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: privateCa.certificate.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(connect.ExtraRootCAFileEnv, file)
	if findings := doctor.hosts(t.Context()); len(findings) != 0 {
		t.Fatalf("hosts of the deployment's own authority: %+v", findings)
	}
}

// A host the table pins no issuer for is named where this computer does not trust who answers for it, and one both trust
// is not. A pinned one is named once, for its pin.
func TestDoctorNamesAnUntrustedCertificate(t *testing.T) {
	realCa := newTestHostCa(t, "synthetic real issuer")
	otherCa := newTestHostCa(t, "synthetic other issuer")
	world := newTestHostWorld(t, realCa)
	list := testHostList(t)
	opened := list.Hosts[0].Host
	for _, entry := range list.Hosts {
		world.serve(entry.Host, realCa)
	}
	doctor, _, _ := testUrDoctor(t)
	doctor.cli.hostList = func() (*sidecar.SidecarHostList, error) { return list, nil }
	doctor.cli.hostProber = world.prober()
	if findings := doctor.hosts(t.Context()); len(findings) != 0 {
		t.Fatalf("hosts this computer trusts: %+v", findings)
	}
	world.serve(opened, otherCa)
	for _, pins := range [][]string{nil, {realCa.spkiDigest()}} {
		list = testHostList(t, pins...)
		want := "The certificate of " + opened + " is not trusted here"
		if pins != nil {
			want = "Connection to " + opened + " intercepted"
		}
		if findings := doctor.hosts(t.Context()); len(findings) != 1 || !findings[0].failure || !strings.HasPrefix(findings[0].message, want) {
			t.Errorf("with the pins %q: %+v, want %q", pins, findings, want)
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

// Only this device's coverage after installation is relevant to the hook-trust hint, and a session no hook has bound is
// tainted, so its row reads untrusted.
func TestDoctorHookCoverage(t *testing.T) {
	activity := &urDoctorActivity{}
	row := &sidecar.RecordCoverageRow{Harness: "codex", TimeMillis: 10, Ended: true, Trust: sidecar.RecordTrustOwn, Local: true, Sources: []string{sidecar.RecordCoverageSourceHooks}}
	activity.observe(row)
	row.TimeMillis = 30
	row.Sources = []string{sidecar.RecordCoverageSourceMcp}
	row.Local = false
	activity.observe(row)
	if activity.untrusted("codex", 20) {
		t.Fatal("took another device's session")
	}
	row.Local, row.Trust = true, sidecar.RecordTrustUntrusted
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

// A network's runs, a page at a time, or why there is none.
type testDoctorCoverage struct {
	pages []*sidecar.RecordCoveragePage
	err   error
}

// See urDoctorCoverage.
func (self *testDoctorCoverage) Coverage(ctx context.Context, args *sidecar.RecordCoverageArgs) (*sidecar.RecordCoveragePage, error) {
	if self.err != nil {
		return nil, self.err
	}
	for i, page := range self.pages {
		if args.Cursor == "" || 0 < i && args.Cursor == self.pages[i-1].NextCursor {
			return page, nil
		}
	}
	return nil, errors.New("a cursor no page gave")
}

// A daemon of two networks, one of whose config is not read yet: the other's sessions still say that a harness's hooks are
// not trusted and that a run is open, and the number of open runs is not given for more than it is.
func TestDoctorReadsTheOtherNetworks(t *testing.T) {
	unread := &testDoctorCoverage{err: sidecar.ErrRecordLogUnread}
	read := &testDoctorCoverage{pages: []*sidecar.RecordCoveragePage{
		{NextCursor: "1", Rows: []*sidecar.RecordCoverageRow{{Harness: "codex", TimeMillis: 30, Ended: true, Local: true, Sources: []string{sidecar.RecordCoverageSourceMcp}}}},
		{Rows: []*sidecar.RecordCoverageRow{{Harness: "codex", TimeMillis: 40, Local: true}}},
	}}
	for _, test := range []struct {
		networks []*testDoctorCoverage
		unread   bool
		words    string
	}{
		{networks: []*testDoctorCoverage{read}, words: "1 open run. "},
		{networks: []*testDoctorCoverage{unread, read}, unread: true, words: "At least 1 open run. "},
		{networks: []*testDoctorCoverage{read, unread}, unread: true, words: "At least 1 open run. "},
		{networks: []*testDoctorCoverage{unread}, unread: true},
		{words: "0 open runs. "},
	} {
		activity := &urDoctorActivity{}
		for _, network := range test.networks {
			if err := activity.read(t.Context(), network, &sidecar.RecordCoverageArgs{}); err != nil {
				t.Fatal(err)
			}
		}
		if words := activity.openRuns(); words != test.words || activity.Unread != test.unread {
			t.Errorf("%q and unread %t, want %q and %t", words, activity.Unread, test.words, test.unread)
		}
		if untrusted := activity.untrusted("codex", 20); untrusted != slices.Contains(test.networks, read) {
			t.Errorf("%d networks: untrusted hooks %t", len(test.networks), untrusted)
		}
	}
	failed := errors.New("a log that cannot be read")
	if err := (&urDoctorActivity{}).read(t.Context(), &testDoctorCoverage{err: failed}, &sidecar.RecordCoverageArgs{}); !errors.Is(err, failed) {
		t.Errorf("another failure reads %v", err)
	}
}

// After a start over ur doctor names the sign-in that is left, and the way back only where something still opens the old
// device: with its key file gone from the disk nothing does.
func TestDoctorNamesTheSignInAfterAStartOver(t *testing.T) {
	doctor, _, _ := testUrDoctor(t)
	networkId := sidecar.Id{0x11}
	started := "This computer started over in network " + networkId.String() + " and isn't in it yet. Run ur login --network=" + networkId.String()
	for name, testCase := range map[string]struct {
		network urNetworkStatus
		says    string
	}{
		"the old device can come back": {network: testUrKeptNetwork(true, false), says: started + ", or ur keychain start-over --undo to bring the old device back."},
		"nothing opens the old device": {network: urNetworkStatus{NetworkId: networkId, State: "unenrolled", StartedOver: true}, says: started + "."},
		"it was never started over": {network: urNetworkStatus{NetworkId: networkId, State: "unenrolled", Reason: "refused"},
			says: "This device is no longer enrolled in network " + networkId.String() + " (refused). Run ur setup."},
	} {
		if findings := doctor.identities(&urStatusReply{Networks: []urNetworkStatus{testCase.network}}); len(findings) != 1 || !findings[0].failure || findings[0].message != testCase.says {
			t.Errorf("%s: %+v, want %q", name, findings, testCase.says)
		}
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

// A link in a folder of root's is the person's to put right: its command is in the preview once, counted apart from the
// fixes, and no question is asked for it alone.
func TestDoctorPrintsRootCommands(t *testing.T) {
	doctor, output, calls := testUrDoctor(t)
	target, err := os.Stat(doctor.executable)
	if err != nil {
		t.Fatal(err)
	}
	system := *doctor
	system.executable = "/usr/bin/ur"
	links := urDoctorCheck{name: "links", read: func(context.Context) []urDoctorFinding {
		return []urDoctorFinding{system.link(target, "git-remote-ur"), system.link(target, "git-credential-ur")}
	}}
	fix := urDoctorCheck{name: "fix", read: func(context.Context) []urDoctorFinding {
		return []urDoctorFinding{{message: "narrow", failure: true, preview: "narrow it", apply: func(context.Context) error { return nil }}}
	}}
	for _, test := range []struct {
		checks []urDoctorCheck
		count  string
	}{
		{checks: []urDoctorCheck{links}, count: "2 commands for you to run with sudo."},
		{checks: []urDoctorCheck{fix, links}, count: "1 fix, and 2 commands for you to run with sudo."},
	} {
		output.Reset()
		if err := doctor.report(t.Context(), test.checks, false, true); err == nil {
			t.Fatal("a command left to the person is no pass")
		}
		for _, text := range []string{
			"git-remote-ur is missing beside ur. Run sudo ln -sfn '/usr/bin/ur' '/usr/bin/git-remote-ur'\n",
			"\n  sudo ln -sfn '/usr/bin/ur' '/usr/bin/git-remote-ur'\n  sudo ln -sfn '/usr/bin/ur' '/usr/bin/git-credential-ur'\n",
			"\n" + test.count + "\n",
		} {
			if !strings.Contains(output.String(), text) {
				t.Fatalf("missing %q\n%s", text, output)
			}
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("ran a command: %v", *calls)
	}
}

// Beside a second ur, doctor says which one the unit and the harnesses name and how the other's own manager removes it.
func TestDoctorNamesEachUr(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	u := doctor.updater
	testInstallFile(t, u.settings.PackageBinPath, "other", 0700)
	plan, err := unitPlanFor(doctor.env, "default", doctor.executable, 0)
	if err != nil {
		t.Fatal(err)
	}
	testInstallFile(t, plan.path, string(plan.content), 0600)
	doctor.cli.getenv = func(name string) string {
		if name == "PATH" {
			return filepath.Dir(u.settings.PackageBinPath) + ":" + u.settings.ScriptBinDirectory
		}
		return ""
	}
	vendor, tools := "", []string{}
	u.host.lookPath = func(name string) (string, error) {
		if slices.Contains(tools, name) {
			return "/usr/bin/" + name, nil
		}
		return "", os.ErrNotExist
	}
	u.host.run = func(ctx context.Context, command []string) ([]byte, error) {
		switch command[0] {
		case "dpkg":
			return []byte("ur: " + u.settings.PackageBinPath + "\n"), nil
		case "dpkg-query":
			return []byte(vendor), nil
		case "rpm":
			return []byte("ur\t" + vendor + "\n"), nil
		}
		return nil, os.ErrNotExist
	}
	path := u.settings.PackageBinPath
	for _, test := range []struct {
		tools  []string
		vendor string
		says   string
	}{
		{tools: []string{"dpkg", "apt-get"}, vendor: u.settings.PackageVendor, says: "To remove " + path + ", run sudo apt-get remove ur."},
		{tools: []string{"dpkg"}, vendor: u.settings.PackageVendor, says: "To remove " + path + ", run sudo dpkg -r ur."},
		{tools: []string{"rpm", "dnf"}, vendor: u.settings.PackageVendor, says: "To remove " + path + ", run sudo dnf remove ur."},
		{tools: []string{"dpkg", "apt-get"}, vendor: "Example Tools", says: path + " belongs to the package ur, which isn't URnetwork's."},
		{says: "Check where " + path + " came from before you remove it."},
	} {
		tools, vendor = test.tools, test.vendor
		output.Reset()
		if err := doctor.report(t.Context(), []urDoctorCheck{{name: "binary", read: doctor.binary}}, true, false); err == nil {
			t.Fatal("two ur are no pass")
		}
		want := "2 ur on this computer: " + path + " (package), " + doctor.executable + " (script). The unit names " + doctor.executable +
			". Your shell finds " + path + " first, not " + doctor.executable + ". " + test.says + "\n"
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing %q\n%s", want, output)
		}
	}
}

// After ur moved, the harness's line and the unit's name the ur that is gone, and the manifest's its browser. A second
// instance's commands name it, since a bare one acts on the default instance.
func TestDoctorNamesWhatIsGone(t *testing.T) {
	doctor, _, _ := testUrDoctor(t)
	cli := doctor.cli
	gone := filepath.Join(doctor.env.home, "opt", "ur")
	testInstallFile(t, gone, "fixture", 0700)
	urHarnessExecutable = func() (string, error) { return gone, nil }
	if code := cli.main(t.Context(), []string{"ur", "install", "codex", "--yes"}); code != 0 {
		t.Fatalf("install: %d %s", code, cli.stderr)
	}
	plan, err := unitPlanFor(doctor.env, "default", gone, 0)
	if err != nil {
		t.Fatal(err)
	}
	testInstallFile(t, plan.path, string(plan.content), 0600)
	host, err := cli.nativeHostPlan(doctor.env, doctor.executable)
	if err != nil || host == nil {
		t.Fatal("no manifests", err)
	}
	for _, file := range host.files {
		if file.browser == "Edge" {
			testInstallFile(t, file.path, "changed", 0600)
		} else if file.browser != "Chrome" {
			testInstallFile(t, file.path, string(file.content), 0600)
		} else if err := os.MkdirAll(filepath.Dir(filepath.Dir(file.path)), 0700); err != nil {
			// a browser that is here, whose manifest isn't: one that isn't here lacks nothing
			t.Fatal(err)
		}
	}
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	doctor.cli.instance = "default"
	for _, test := range []struct {
		read func(context.Context) []urDoctorFinding
		says string
	}{
		{read: doctor.harnesses, says: "codex: ur's hooks name " + gone + ", which is gone, not " + doctor.executable},
		{read: doctor.daemon, says: "The daemon socket did not answer. The unit names " + gone + ", which is gone. Restart the unit."},
		{read: doctor.nativeHost, says: "The extension's host manifest for Chrome is missing; manifest for Edge is changed."},
	} {
		findings := test.read(t.Context())
		if len(findings) == 0 || findings[0].message != test.says || findings[0].apply == nil {
			t.Errorf("want %q, got %+v", test.says, findings)
		}
		closeUrDoctorFindings(findings)
	}
	doctor.cli.instance = "work"
	findings := doctor.identities(&urStatusReply{Networks: []urNetworkStatus{{State: "locked"}, {Reason: "parent_lost"}, {Reason: "keystore_lost"}}})
	if len(findings) != 3 || !strings.HasSuffix(findings[0].message, "Run ur --instance=work unlock.") || !strings.HasSuffix(findings[1].message, "(parent_lost). Run ur --instance=work setup.") ||
		!strings.HasSuffix(findings[2].message, "Run ur --instance=work keychain recover with your recovery code, or ur --instance=work keychain start-over without it.") {
		t.Fatalf("got %+v", findings)
	}
}

// Data that waits is a note with its own command: each repo with a path to repair, a store that has content to move, and
// a network no indexer mirrors, whose command the computer that holds the store sends to another. A store that is where
// it belongs has no line, and data takes nothing from the sign-in's own line.
func TestDoctorNamesDataAndLeavesIt(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	repoId, networkId, settledId, sidecarId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	status := &urStatusReply{Networks: []urNetworkStatus{{NetworkId: networkId, SidecarId: &sidecarId}, {NetworkId: settledId, SidecarId: &sidecarId}}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{Name: urMethodStatusPrefix, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
				units := []*sidecar.EvsPrefixIgnored{{RepoId: repoId, Path: "plans/a.md", Version: 2}, {RepoId: repoId, Path: "plans/a.md", Version: 3}}
				return &urStatusPrefixReply{Lines: urStatusPrefixLines(units), Repos: urStatusPrefixRepos(units)}, nil
			}},
			{Name: sidecar.DaemonMethodStorageStatus, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.DaemonStorageStatusParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				state := &sidecar.DaemonStorageState{Mode: "network", HolderThis: params.Network != networkId.String()}
				if params.Network == networkId.String() {
					state.Migrations, state.MigrationBytes = 1, 4096
				}
				return &sidecar.DaemonStorageReply{Storage: state}, nil
			}},
			{Name: urMethodStatusCoverage, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
				reply := &urStatusCoverageReply{}
				for _, id := range []sidecar.Id{networkId, settledId} {
					reply.Networks = append(reply.Networks, &urNetworkCoverage{NetworkId: id, Lines: []string{"unmirrored: network " + id.String() + ": no indexer is designated for mirror"}})
				}
				return reply, nil
			}},
			{Name: urMethodStatus, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) { return status, nil }},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	reached, _, _ := newTestUrCli(daemon.socketPath)
	doctor.cli.socketPath, doctor.cli.dialDaemon = reached.socketPath, reached.dialDaemon
	check := urDoctorCheck{name: "Sign-in and keys", read: doctor.identity}
	if err := doctor.report(t.Context(), []urDoctorCheck{check}, false, true); err != nil {
		t.Fatalf("a note is no failure: %v\n%s", err, output)
	}
	want := "  ✓ Sign-in and keys\n" +
		"  · A path waits for its repair in repo " + repoId.String() + ". Data, not doctor's: ur evs repair " + repoId.String() + "\n" +
		"  · A store of network " + networkId.String() + " must move. Data, not doctor's: ur storage migrate --network=" + networkId.String() + "\n" +
		"  · No indexer mirrors all of network " + networkId.String() + ". Data, not doctor's: ur indexer add --network=" + networkId.String() + "\n" +
		"  · No indexer mirrors all of network " + settledId.String() + ". Data, not doctor's: ur indexer add --network=" + settledId.String() + " on another computer\n"
	if output.String() != want {
		t.Fatalf("want\n%s\ngot\n%s", want, output)
	}
}

// A harness whose own entry starts plain ur, which speaks no MCP (CO-257), is named with what puts the right one there.
// ur's own entry, made plain by hand, is put back by the repair, and is named once.
func TestDoctorNamesAHarnessThatStartsPlainUr(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	cli := doctor.cli
	testInstallFile(t, filepath.Join(doctor.env.home, ".codex", "config.toml"), "[mcp_servers.ur]\ncommand = \"ur\"\n", 0600)
	testInstallFile(t, filepath.Join(doctor.env.home, ".claude.json"), `{"mcpServers": {"sidecar": {"command": "ur", "args": []}}}`, 0600)
	testInstallFile(t, filepath.Join(doctor.env.home, ".gemini", "config", "mcp_config.json"), `{"mcpServers": {"ur": {"command": "ur"}}}`, 0600)
	checks := []urDoctorCheck{{name: "harnesses", read: doctor.harnesses}}
	if err := doctor.report(t.Context(), checks, true, false); err == nil {
		t.Fatalf("nothing is wrong:\n%s", output)
	}
	for _, want := range []string{
		`codex starts ur alone as its MCP server "ur"`, "Run ur install codex.",
		`claude starts ur alone as its MCP server "sidecar"`, "Run ur install claude, and take that entry out.",
		`agy starts ur alone as its MCP server "ur"`, `Give it the argument "mcp" there.`,
	} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, output)
		}
	}
	urHarnessExecutable = func() (string, error) { return doctor.executable, nil }
	if code := cli.main(t.Context(), []string{"ur", "install", "codex", "--yes"}); code != 0 {
		t.Fatalf("install: %d %s", code, cli.stderr)
	}
	output.Reset()
	doctor.report(t.Context(), checks, true, false)
	if strings.Contains(output.String(), "codex starts ur alone") {
		t.Errorf("the entry that ur install wrote:\n%s", output)
	}
}

// The doctor names the trace of a daemon's last crash, beside what it says of the daemon, and says nothing of one that runs.
func TestDoctorNamesACrash(t *testing.T) {
	doctor, output, _ := testUrDoctor(t)
	doctor.cli.settings.DaemonLog = defaultUrDaemonLogSettings()
	report := func() string {
		output.Reset()
		doctor.report(t.Context(), []urDoctorCheck{{name: "unit", read: doctor.daemonAndCrashes}}, true, false)
		return output.String()
	}
	file := newUrDaemonCrashFile(doctor.cli.settings.DaemonLog)
	if _, err := file.start(doctor.state); err != nil {
		t.Fatal(err)
	}
	defer file.end()
	if said := report(); strings.Contains(said, "crash") {
		t.Fatalf("a daemon that runs is told as crashed: %s", said)
	}
	path := urDaemonCrashPath(doctor.state, 1)
	testInstallFile(t, path, "panic: synthetic", 0600)
	at := time.Date(2026, 12, 29, 13, 35, 0, 0, time.UTC)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
	if said, want := report(), "· The daemon crashed on 2026-12-29 at 13:35 UTC. Its trace is "+path+".\n"; !strings.Contains(said, want) {
		t.Fatalf("the doctor says %q, not %q", said, want)
	}
}
