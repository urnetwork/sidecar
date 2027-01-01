//go:build darwin

// ur tun's helper as ur install and ur setup offer it, and as ur uninstall and ur doctor see it, on the Mac of the
// test's own (cmd_tun_helper_darwin_test.go).

package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/tunhelper"
)

// A computer with Claude Code and that Mac's helper, and a person who answers answers.
func newTestTunHelperSetup(t *testing.T, answers ...string) (*urCli, *testTunHelperMac, func() string, string) {
	t.Helper()
	mac := newTestTunHelperMac(t)
	cli, tty, home, _, _ := testInstallBatch(t, answers...)
	testInstallFile(t, filepath.Join(home, ".local/bin/claude"), "#!/bin/sh\n", 0o700)
	// --project's files go into the folder it runs in
	cli.cwd = func() (string, error) { return home, nil }
	return cli, mac, func() string { return tty.written.String() }, home
}

const testTunHelperChecked = "[x] ur tun's helper · lets this computer join the network's private addresses"

func TestInstallOffersTheTunHelperAndPutsItLast(t *testing.T) {
	cli, mac, said, home := newTestTunHelperSetup(t, "", "y")
	settings := filepath.Join(home, ".claude.json")
	run := mac.run
	mac.run = func(ctx context.Context, argv []string, input []byte) error {
		if _, err := os.Stat(settings); filepath.Base(argv[0]) == "sudo" && err != nil {
			t.Errorf("sudo ran before Claude Code's files were written: %q", argv)
		}
		return run(ctx, argv, input)
	}
	if exit := cli.main(t.Context(), []string{"ur", "install"}); exit != urExitOk {
		t.Fatalf("exit %d: %s", exit, cli.stderr)
	}
	for _, words := range []string{
		"This computer\n", testTunHelperChecked, "all internet traffic of this computer, other accounts' too",
		"sudo asks for your password then, and runs:\n/usr/bin/sudo /usr/bin/mkdir -p ", "/usr/bin/sudo /usr/bin/launchctl bootstrap system ",
		"Write these changes to 1 harness's files, seal them and install ur tun's helper?", "ur tun's helper: installed.",
	} {
		if !strings.Contains(said(), words) {
			t.Errorf("%q isn't said: %s", words, said())
		}
	}
	if strings.Count(said(), "[y/N]") != 1 || !mac.Installed() || !mac.loaded {
		t.Fatalf("ran %q", mac.ran)
	}
	// what is there is offered no second time
	if cli, _, again, _ := newTestTunHelperSetup(t, "0"); true {
		urTunHelperPlatform = func(string) (urTunHelperPlace, error) { return mac.urTunHelperMac, nil }
		if cli.main(t.Context(), []string{"ur", "install"}); strings.Contains(again(), "ur tun's helper") {
			t.Fatalf("offered again: %s", again())
		}
	}
}

func TestInstallWithoutThePasswordKeepsTheRest(t *testing.T) {
	cli, mac, said, home := newTestTunHelperSetup(t, "", "y")
	mac.fails = "sudo mkdir"
	if exit := cli.main(t.Context(), []string{"ur", "install"}); exit != urExitOk || !strings.Contains(said(), "ur tun's helper: not installed; ur tun asks again") {
		t.Fatalf("exit %d: %s %s", exit, said(), cli.stderr)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude.json")); err != nil || len(mac.ran) != 1 {
		t.Fatalf("%v, ran %q", err, mac.ran)
	}
	requireTestTunHelperNothing(t, mac)
	// a no to the one question
	cli, mac, _, home = newTestTunHelperSetup(t, "", "n")
	if exit := cli.main(t.Context(), []string{"ur", "install"}); exit != urExitOk || 0 < len(mac.ran) {
		t.Fatalf("exit %d, ran %q", exit, mac.ran)
	}
	if _, err := os.Stat(filepath.Join(home, ".claude.json")); err == nil {
		t.Fatal("a no wrote Claude Code's files")
	}
}

func TestInstallOffersTheTunHelperOnlyToAPerson(t *testing.T) {
	for _, args := range [][]string{{"--all", "--yes"}, {"--dry-run"}, {"--project"}, {"claude"}} {
		cli, mac, said, _ := newTestTunHelperSetup(t, "", "y")
		if cli.main(t.Context(), append([]string{"ur", "install"}, args...)); strings.Contains(said(), "ur tun's helper") || 0 < len(mac.ran) {
			t.Errorf("%q: ran %q, said %s", args, mac.ran, said())
		}
	}
	cli, mac, said, _ := newTestTunHelperSetup(t, "", "y")
	cli.updateHost.underHarness = func(context.Context, *urCli, *urUpdateSettings) (bool, error) { return true, nil }
	if cli.main(t.Context(), []string{"ur", "install"}); strings.Contains(said(), "ur tun's helper") || 0 < len(mac.ran) {
		t.Errorf("an agent: ran %q, said %s", mac.ran, said())
	}
}

func TestInstallLeavesTheTunHelperUncheckedWhereItIsLittleUse(t *testing.T) {
	for name, change := range map[string]func(mac *testTunHelperMac, home string){
		"the app": func(mac *testTunHelperMac, home string) {
			os.MkdirAll(filepath.Join(home, "Applications/URnetwork.app"), 0o755)
		},
		"no administrator": func(mac *testTunHelperMac, home string) { mac.administers = func() bool { return false } },
	} {
		cli, mac, said, home := newTestTunHelperSetup(t, "", "y")
		change(mac, home)
		if exit := cli.main(t.Context(), []string{"ur", "install"}); exit != urExitOk || !strings.Contains(said(), strings.Replace(testTunHelperChecked, "x", " ", 1)) || 0 < len(mac.ran) {
			t.Errorf("%s: exit %d, ran %q, said %s", name, exit, mac.ran, said())
		}
	}
}

func TestInstallWithNoHarnessStillOffersTheTunHelper(t *testing.T) {
	mac := newTestTunHelperMac(t)
	cli, tty, _, _, _ := testInstallBatch(t, "", "y")
	if exit := cli.main(t.Context(), []string{"ur", "install"}); exit != urExitOk || !mac.Installed() {
		t.Fatalf("exit %d, ran %q: %s", exit, mac.ran, cli.stderr)
	}
	for _, words := range []string{"No harness this release sets up was found. Pick what to set up:", "\nInstall ur tun's helper?"} {
		if !strings.Contains("\n"+tty.written.String(), words) {
			t.Errorf("%q isn't said: %s", words, tty.written.String())
		}
	}
}

func TestInstallQuestionNamesTheTunHelper(t *testing.T) {
	helper := &urInstallTunHelper{picked: true}
	for question, want := range map[string]string{
		"": "Install ur tun's helper?",
		"Write these changes to 3 harnesses' files and seal them?":              "Write these changes to 3 harnesses' files, seal them and install ur tun's helper?",
		"Write these changes to 1 harness's files and import 1 featured skill?": "Write these changes to 1 harness's files, import 1 featured skill and install ur tun's helper?",
		"Import 2 featured skills?":                                             "Import 2 featured skills and install ur tun's helper?",
	} {
		if got := helper.question(question); got != want {
			t.Errorf("%q", got)
		}
		if got := (&urInstallTunHelper{}).question(question); got != question {
			t.Errorf("not picked: %q", got)
		}
	}
}

func TestUninstallAndDoctorSeeTheTunHelper(t *testing.T) {
	cli, mac, said, _ := newTestTunHelperSetup(t)
	doctor := &urDoctor{cli: cli}
	see := func(mark func(urDoctorFinding) bool, words string) {
		t.Helper()
		found := doctor.tunHelper(t.Context())
		if len(found) != 1 || !mark(found[0]) || !strings.Contains(found[0].message, words) || found[0].apply != nil {
			t.Errorf("%q isn't found: %+v", words, found)
		}
	}
	note := func(finding urDoctorFinding) bool { return finding.note && !finding.failure }
	failure := func(finding urDoctorFinding) bool { return finding.failure }
	see(note, "isn't installed. Run ur tun helper install.")
	if err := runUrTunHelperStepsAs(t.Context(), mac, false, testTunHelperSteps(t, mac)); err != nil {
		t.Fatal(err)
	}
	see(func(finding urDoctorFinding) bool { return !finding.note && !finding.failure }, "all internet traffic with it where that is turned on")
	mac.build = tunhelper.Build - 1
	see(note, "has a newer one")
	mac.build, mac.urSigned = tunhelper.Build, false
	see(note, "another build of ur")
	mac.urSigned, mac.loaded = true, false
	see(failure, "System Settings, General, Login Items & Extensions")
	if err := os.Chmod(mac.unit(), 0o666); err != nil {
		t.Fatal(err)
	}
	see(failure, "can be changed by others than root. Run ur tun helper remove.")

	if exit := cli.main(t.Context(), []string{"ur", "uninstall"}); exit != urExitOk || !strings.Contains(said(), "ur tun's helper stays: ur tun helper remove takes it away") {
		t.Fatalf("exit %d: %s", exit, said())
	}
	if slices.ContainsFunc(mac.ran, func(line string) bool { return strings.Contains(line, " rm ") }) {
		t.Fatalf("uninstall ran %q", mac.ran)
	}
}

func testTunHelperSteps(t *testing.T, mac *testTunHelperMac) []*urTunHelperStep {
	t.Helper()
	steps, err := mac.InstallSteps(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return steps
}
