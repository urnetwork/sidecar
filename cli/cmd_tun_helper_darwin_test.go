//go:build darwin

// ur tun helper and the question of ur tun, with a computer of the test's own: its folders stand in for the system's,
// and what would run as root is written down and done to them. Nothing here runs sudo.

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

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar/tunhelper"
)

const testTunHelperProgram = "the helper of this ur"

// The Mac of a person numbered 501: sudo's commands act on its folder.
type testTunHelperMac struct {
	*urTunHelperMac
	// each command that ran, "sudo" and all, by its programs' names, and by their paths
	ran    []string
	full   []string
	loaded bool
	build  int
	// a command that fails, by its beginning
	fails string
	// whether codesign finds ur, and the helper, signed by us
	urSigned     bool
	helperSigned bool
}

func newTestTunHelperMac(t *testing.T) *testTunHelperMac {
	t.Helper()
	root := t.TempDir()
	for _, folder := range []string{"Library/LaunchDaemons", "var/log", "ur"} {
		if err := os.MkdirAll(filepath.Join(root, folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "ur", urTunHelperName), []byte(testTunHelperProgram), 0o755); err != nil {
		t.Fatal(err)
	}
	self := &testTunHelperMac{urSigned: true, helperSigned: true}
	self.urTunHelperMac = &urTunHelperMac{
		tools:       testSystemToolsAt(),
		uid:         501,
		root:        root,
		administers: func() bool { return true },
		executable:  func() (string, error) { return filepath.Join(root, "ur", "ur"), nil },
		build: func() (int, error) {
			if !self.loaded {
				return 0, os.ErrNotExist
			}
			return self.build, nil
		},
		run: func(ctx context.Context, argv []string, input []byte) error {
			full := strings.ReplaceAll(strings.Join(argv, " "), root, "")
			count := len(self.ran)
			err := self.do(ctx, testSystemToolNames(t, argv), input)
			if count < len(self.ran) {
				self.full = append(self.full, full)
			}
			return err
		},
	}
	previous := urTunHelperPlatform
	t.Cleanup(func() { urTunHelperPlatform = previous })
	urTunHelperPlatform = func(account string) (urTunHelperPlace, error) { return self.urTunHelperMac, nil }
	return self
}

func (self *testTunHelperMac) do(ctx context.Context, argv []string, input []byte) error {
	line := strings.ReplaceAll(strings.Join(argv, " "), self.root, "")
	if argv[0] == "codesign" {
		if self.urSigned && strings.Contains(line, `"network.ur.cli"`) || self.helperSigned && strings.Contains(line, `"network.ur.tun-helper"`) {
			return nil
		}
		if strings.Contains(line, "network.ur.cli") {
			return errUrTunHelperLocalBuild
		}
		return errors.New("not signed so")
	}
	if strings.HasPrefix(line, "launchctl print") {
		if self.loaded {
			return nil
		}
		return errors.New("no such unit")
	}
	self.ran = append(self.ran, line)
	if self.fails != "" && strings.HasPrefix(line, self.fails) {
		return errors.New("exit status 1")
	}
	if argv[0] != "sudo" {
		return fmt.Errorf("%s ran without sudo", line)
	}
	argv = argv[1:]
	if argv[0] == "-n" {
		argv = argv[1:]
	}
	last := argv[len(argv)-1]
	switch argv[0] {
	case "mkdir":
		return os.MkdirAll(last, 0o755)
	case "tee":
		return os.WriteFile(last, input, 0o644)
	case "chmod":
		return os.Chmod(last, 0o755)
	case "mv":
		if err := os.Rename(argv[2], last); err != nil {
			return err
		}
		self.build = tunhelper.Build
		return nil
	case "rm":
		for _, path := range argv[2:] {
			os.Remove(path)
		}
	case "launchctl":
		self.loaded = argv[1] == "bootstrap"
		if self.loaded {
			self.build = tunhelper.Build
		}
	default:
		return fmt.Errorf("no such command: %s", argv[0])
	}
	return nil
}

// ur tun helper with args, typed by the person who answers lines, or by an agent's program.
func runTestTunHelper(t *testing.T, agent bool, terminal bool, options docopt.Opts, lines ...string) (string, error) {
	t.Helper()
	cli, _, output := newTestUrIdpCli(agent, lines...)
	if !terminal {
		cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	}
	err := runUrTunHelper(context.Background(), cli, options)
	return output(), err
}

// The computer is as it was before.
func requireTestTunHelperNothing(t *testing.T, mac *testTunHelperMac) {
	t.Helper()
	if _, err := os.Stat(mac.program()); err == nil || mac.Installed() || mac.loaded {
		t.Fatalf("something is installed, after %q", mac.ran)
	}
}

func TestTunHelperAsksOnceAndInstalls(t *testing.T) {
	mac := newTestTunHelperMac(t)
	output, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y")
	if err != nil {
		t.Fatal(err)
	}
	for _, words := range []string{
		"a small helper that runs as root, since only root may open a tunnel",
		"nothing else", "all internet traffic of this computer, other accounts' too", "sudo asks for your password next. [y/N]",
		"The helper is installed. ur tun helper remove takes it away",
	} {
		if !strings.Contains(output, words) {
			t.Errorf("%q isn't said: %s", words, output)
		}
	}
	if strings.Count(output, "[y/N]") != 1 {
		t.Fatalf("it asked: %s", output)
	}
	program, err := os.ReadFile(mac.program())
	if err != nil || string(program) != testTunHelperProgram {
		t.Fatalf("%q %v", program, err)
	}
	unit, err := os.ReadFile(mac.unit())
	if err != nil {
		t.Fatal(err)
	}
	for _, words := range []string{
		"<string>network.ur.tun-helper.501</string>", "<string>/Library/PrivilegedHelperTools/network.ur.tun-helper</string>",
		"<string>/var/run/network.ur.tun-helper.501.sock</string>", "<key>SockPathOwner</key>\n\t\t\t<integer>501</integer>",
		"<key>SockPathMode</key>\n\t\t\t<integer>384</integer>", "<key>inetdCompatibility</key>",
	} {
		if !strings.Contains(string(unit), words) {
			t.Errorf("the unit has no %q", words)
		}
	}
	// launchd knows it only once everything is in place
	if last := mac.ran[len(mac.ran)-1]; last != "sudo launchctl bootstrap system /Library/LaunchDaemons/network.ur.tun-helper.501.plist" {
		t.Fatalf("the last step is %s", last)
	}
	mac.ran = nil
	if output, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}); err != nil || 0 < len(mac.ran) || !strings.Contains(output, "installed already") {
		t.Fatalf("again: %q, %v, ran %q", output, err, mac.ran)
	}
}

// Every step of the helper's on a Mac, and every check by codesign, with a planted program of each name first on PATH.
func TestNoPathChoosesWhatTheHelpersStepsRun(t *testing.T) {
	for _, c := range []struct {
		codesign string
		silent   bool
		want     string
	}{
		{"exit 0", false, "sudo launchctl bootstrap system "},
		{"exit 0", true, "sudo -n launchctl bootstrap system "},
		// one's own build of ur
		{`case "$*" in *network.ur.cli*) exit 3 ;; *--display*) echo Signature=adhoc ;; esac`, false, "codesign --display --verbose=2 "},
	} {
		tools := newTestSystemTools(t, "darwin", testSystemToolDoes{"sudo": testSudo, "codesign": c.codesign, "launchctl": "exit 0",
			"mkdir": "", "tee": "", "chmod": "", "mv": "", "rm": ""})
		root := newTestTunHelperMac(t).root
		place, err := newUrTunHelperMac("")
		if err != nil {
			t.Fatal(err)
		}
		mac := place.(*urTunHelperMac)
		mac.root, mac.executable = root, func() (string, error) { return filepath.Join(root, "ur", "ur"), nil }
		tools.runHelperSteps(mac, c.silent)
		if ran := tools.require(); !slices.ContainsFunc(ran, func(line string) bool { return strings.HasPrefix(line, c.want) }) {
			t.Errorf("no %q among %q", c.want, ran)
		}
	}
}

func TestTunHelperNoLeavesEverything(t *testing.T) {
	for _, answer := range []string{"", "n", "no", "sure", "Y es"} {
		mac := newTestTunHelperMac(t)
		output, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, answer)
		if err != nil || !strings.Contains(output, "Not installed. ur bridge reaches the network without a tunnel.") || 0 < len(mac.ran) {
			t.Errorf("%q: %s %v, ran %q", answer, output, err, mac.ran)
		}
		requireTestTunHelperNothing(t, mac)
	}
	// a password not given
	mac := newTestTunHelperMac(t)
	mac.fails = "sudo mkdir"
	if _, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y"); err == nil || !strings.Contains(err.Error(), "wasn't installed") {
		t.Fatalf("a refused sudo: %v", err)
	}
	if len(mac.ran) != 1 {
		t.Fatalf("it went on: %q", mac.ran)
	}
	requireTestTunHelperNothing(t, mac)
}

func TestTunHelperIsNoAgentsToInstall(t *testing.T) {
	for _, options := range []docopt.Opts{{"install": true}, {"install": true, "--yes": true}, {"remove": true, "--yes": true}} {
		mac := newTestTunHelperMac(t)
		if options["remove"] == true {
			if err := os.WriteFile(mac.unit(), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		output, err := runTestTunHelper(t, true, true, options, "y")
		if !errors.Is(err, errUrTunHelperHarness) || strings.Contains(output, "[y/N]") || 0 < len(mac.ran) {
			t.Errorf("%v: %v, said %q, ran %q", options, err, output, mac.ran)
		}
	}
}

func TestTunHelperNeedsATerminalAndAnAdministrator(t *testing.T) {
	mac := newTestTunHelperMac(t)
	if _, err := runTestTunHelper(t, false, false, docopt.Opts{"install": true}); !errors.Is(err, errUrTunHelperNoTty) || 0 < len(mac.ran) {
		t.Fatalf("no terminal: %v, ran %q", err, mac.ran)
	}
	// a server that lets sudo pass with no password
	if _, err := runTestTunHelper(t, false, false, docopt.Opts{"install": true, "--yes": true}); err != nil || !strings.HasPrefix(mac.ran[0], "sudo -n ") {
		t.Fatalf("--yes with no terminal: %v, ran %q", err, mac.ran)
	}
	mac = newTestTunHelperMac(t)
	mac.administers = func() bool { return false }
	output, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y")
	if err == nil || !strings.Contains(err.Error(), "ur tun helper install --for=") || strings.Contains(output, "[y/N]") || 0 < len(mac.ran) {
		t.Fatalf("no administrator: %v, said %q, ran %q", err, output, mac.ran)
	}
}

func TestTunHelperDryRunShowsTheVerySteps(t *testing.T) {
	mac := newTestTunHelperMac(t)
	// an agent may look
	shown, err := runTestTunHelper(t, true, false, docopt.Opts{"install": true, "--dry-run": true})
	if err != nil || 0 < len(mac.ran) {
		t.Fatalf("%v, ran %q", err, mac.ran)
	}
	if _, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y"); err != nil {
		t.Fatal(err)
	}
	shownCommands := []string{}
	for _, line := range strings.Split(strings.ReplaceAll(shown, mac.root, ""), "\n") {
		if strings.HasPrefix(line, "/usr/bin/sudo ") {
			command, _, _ := strings.Cut(line, "   (")
			shownCommands = append(shownCommands, command)
		}
	}
	if !slices.Equal(shownCommands, mac.full) {
		t.Fatalf("shown %q\nran   %q", shownCommands, mac.full)
	}
}

func TestTunHelperUsesNoCopyThatChanged(t *testing.T) {
	for name, change := range map[string]func(mac *testTunHelperMac){
		"another program in the copy": func(mac *testTunHelperMac) {
			tee := mac.run
			mac.run = func(ctx context.Context, argv []string, input []byte) error {
				if len(argv) == 3 && filepath.Base(argv[1]) == "tee" && strings.HasSuffix(argv[2], ".new") {
					input = append(bytes.Clone(input), 'x')
				}
				return tee(ctx, argv, input)
			}
		},
		"a helper we didn't sign beside an ur we did": func(mac *testTunHelperMac) { mac.helperSigned = false },
		"a folder that others can change": func(mac *testTunHelperMac) {
			if err := os.Chmod(filepath.Join(mac.root, "Library"), 0o777); err != nil {
				t.Fatal(err)
			}
		},
	} {
		mac := newTestTunHelperMac(t)
		change(mac)
		if _, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y"); err == nil {
			t.Errorf("%s: installed", name)
		}
		requireTestTunHelperNothing(t, mac)
	}
}

// One's own build has no signature of ours for the helper to know it by. Its install says what that means, and the word
// that allows it stands in root's plist. An ur of ours takes it out again.
func TestTunHelperForOnesOwnBuild(t *testing.T) {
	mac := newTestTunHelperMac(t)
	install := func(ownBuild bool) (string, string) {
		t.Helper()
		mac.ran, mac.urSigned, mac.helperSigned = nil, !ownBuild, !ownBuild
		output, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y")
		if err != nil || len(mac.ran) == 0 {
			t.Fatalf("%v, ran %q, said %s", err, mac.ran, output)
		}
		unit, err := os.ReadFile(mac.unit())
		if err != nil {
			t.Fatal(err)
		}
		return output, string(unit)
	}
	const words, argument = "the helper will answer any program of your account", "<string>501</string>\n\t\t<string>own-build</string>\n\t</array>"
	for range 2 {
		if output, unit := install(true); !strings.Contains(output, words) || !strings.Contains(unit, argument) {
			t.Fatalf("one's own: %s\n%s", output, unit)
		}
		if output, unit := install(false); strings.Contains(output, words) || strings.Contains(unit, "own-build") {
			t.Fatalf("ours: %s\n%s", output, unit)
		}
	}
	mac.urSigned = false
	if output, err := runTestTunHelper(t, false, true, docopt.Opts{}); err != nil || !strings.Contains(output, "set up by another build of ur") {
		t.Fatalf("%s %v", output, err)
	}
}

func TestTunHelperInstallsOverAnOlderOneAlone(t *testing.T) {
	mac := newTestTunHelperMac(t)
	if _, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y"); err != nil {
		t.Fatal(err)
	}
	mac.ran, mac.build = nil, tunhelper.Build-1
	if _, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y"); err != nil {
		t.Fatal(err)
	}
	// the unit is as it was, so nothing that runs is stopped
	if slices.ContainsFunc(mac.ran, func(line string) bool { return strings.Contains(line, "launchctl") }) || len(mac.ran) != 4 {
		t.Fatalf("ran %q", mac.ran)
	}
	mac.ran, mac.build = nil, tunhelper.Build+1
	if _, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y"); err != nil || 0 < len(mac.ran) {
		t.Fatalf("over a newer one: %v, ran %q", err, mac.ran)
	}
}

func TestTunHelperSaysWhatIsThere(t *testing.T) {
	mac := newTestTunHelperMac(t)
	say := func(want string) {
		t.Helper()
		if output, err := runTestTunHelper(t, true, false, docopt.Opts{}); err != nil || !strings.Contains(output, want) {
			t.Errorf("%q isn't said: %q %v", want, output, err)
		}
	}
	say("isn't installed: ur tun helper install")
	if _, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y"); err != nil {
		t.Fatal(err)
	}
	say("is installed and works\n")
	mac.build = tunhelper.Build - 1
	say("This ur has a newer one")
	mac.loaded = false
	say("System Settings, General, Login Items & Extensions")
}

func TestTunHelperRemoves(t *testing.T) {
	mac := newTestTunHelperMac(t)
	if _, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y"); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(mac.root, urTunHelperUnitFolder, urTunHelperLabel+".502.plist")
	if err := os.WriteFile(other, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if output, err := runTestTunHelper(t, false, true, docopt.Opts{"remove": true}, "y"); err != nil || !strings.Contains(output, "A tunnel that is up ends") {
		t.Fatalf("%q %v", output, err)
	}
	if _, err := os.Stat(mac.program()); err != nil || mac.Installed() || mac.loaded {
		t.Fatalf("another person's helper lost its program: %v", err)
	}
	os.Remove(other)
	if err := os.WriteFile(mac.unit(), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := runTestTunHelper(t, false, true, docopt.Opts{"remove": true}, "y"); err != nil {
		t.Fatal(err)
	}
	requireTestTunHelperNothing(t, mac)
}

// ur tun offers it only where the daemon lacked the right.
func TestTunOffersTheHelperWhereItIsMissing(t *testing.T) {
	mac := newTestTunHelperMac(t)
	cli, _, _ := newTestUrIdpCli(false, "y")
	other := errors.New("ur tun carries another network")
	if again, err := offerUrTunHelper(context.Background(), cli, other); again || err != other || 0 < len(mac.ran) {
		t.Fatalf("another refusal: %v %v", again, err)
	}
	// the daemon's refusal reaches ur as its words alone
	refusal := errors.New((&urTunPrivilegeError{text: urTunDarwinPrivilegeText}).Error())
	if again, err := offerUrTunHelper(context.Background(), cli, refusal); !again || err != nil || !mac.Installed() {
		t.Fatalf("%v %v", again, err)
	}
	mac = newTestTunHelperMac(t)
	cli, _, _ = newTestUrIdpCli(false, "n")
	if again, err := offerUrTunHelper(context.Background(), cli, refusal); again || err == nil {
		t.Fatalf("a no: %v %v", again, err)
	}
	requireTestTunHelperNothing(t, mac)
}

// A transient error must never turn a release into an account-wide install.
// The second and third checks from the old implementation must never occur.
func TestTunHelperUsesOneCallerDecision(t *testing.T) {
	for _, failAt := range []int{1, 2, 3} {
		mac := newTestTunHelperMac(t)
		checks := 0
		mac.run = func(ctx context.Context, argv []string, input []byte) error {
			if filepath.Base(argv[0]) == "codesign" && strings.Contains(strings.Join(argv, " "), "network.ur.cli") {
				checks++
				if checks == failAt {
					return errors.New("verification unavailable")
				}
			}
			return mac.do(ctx, testSystemToolNames(t, argv), input)
		}
		output, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true}, "y")
		if checks != 1 {
			t.Errorf("fault %d, %d checks", failAt, checks)
		}
		if failAt == 1 {
			if err == nil || len(mac.ran) != 0 {
				t.Fatal("indeterminate verification permitted install")
			}
			continue
		}
		unit, readErr := os.ReadFile(mac.unit())
		if err != nil || readErr != nil || strings.Contains(output, urTunHelperAskOwnBuild) || bytes.Contains(unit, []byte("own-build")) {
			t.Fatalf("fault %d, %v %v %s", failAt, err, readErr, output)
		}
	}
}

// A preview must retain the same caller policy even if subsequent probes would disagree.
func TestTunHelperPreviewFreezesCallerPolicy(t *testing.T) {
	cli, mac, _, _ := newTestTunHelperSetup(t, "", "y")
	var preview bytes.Buffer
	cli.stdout = &preview
	mac.urSigned = false
	plan := &urInstallTunHelper{}
	plan.find(t.Context(), cli)
	if plan.place == nil {
		t.Fatal("missing install plan")
	}
	plan.picked = true
	mac.urSigned = true
	plan.preview(t.Context(), cli)
	if !strings.Contains(preview.String(), urTunHelperAskOwnBuild) {
		t.Fatal("missing policy warning")
	}
}

// An old responding build must never be reported as an upgrade, even with a target account.
func TestTunHelperChecksInstalledBuild(t *testing.T) {
	for _, account := range []string{"", "other"} {
		mac := newTestTunHelperMac(t)
		mac.urTunHelperMac.build = func() (int, error) { return tunhelper.Build - 1, nil }
		output, err := runTestTunHelper(t, false, true, docopt.Opts{"install": true, "--for": account}, "y")
		if err == nil || !strings.Contains(err.Error(), "still running") || strings.Contains(output, "The helper is installed.") {
			t.Fatalf("%q got %s %v", account, output, err)
		}
	}
}
