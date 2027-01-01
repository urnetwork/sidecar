//go:build !windows

// The system's programs that ur starts (system_tools.go). Nothing here runs the computer's sudo: the tests have a folder
// of stand-ins as the system's, and before it on PATH a folder with a planted program of every name.

package cli

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// Tools at /usr/bin, whether this computer has them there or not, for a test that runs none of them.
func testSystemToolsAt() *urSystemTools {
	return &urSystemTools{names: slices.Concat(slices.Collect(maps.Values(urSystemToolNames))...), folders: []string{"/usr/bin"}, check: func(string) error { return nil }}
}

// A system's tools, stood in for, with all that could lead past them.
type testSystemTools struct {
	t *testing.T
	// the folder of the stand-ins, and where they write each command and its environment
	folder  string
	asked   string
	planted string
}

// The system's tools by name, and what the stand-in of each does besides writing down that it was asked. "" is what the
// computer's own does, which a test lets act on its own folders alone.
type testSystemToolDoes map[string]string

// The stand-in for sudo starts what it is told.
const testSudo = `[ "$1" != -n ] || shift; exec "$@"`

func newTestSystemTools(t *testing.T, goos string, does testSystemToolDoes) *testSystemTools {
	t.Helper()
	top := t.TempDir()
	self := &testSystemTools{t: t, folder: filepath.Join(top, "system"), asked: filepath.Join(top, "asked"), planted: filepath.Join(top, "planted-ran")}
	plants := filepath.Join(top, "plants")
	for _, folder := range []string{self.folder, plants} {
		if err := os.Mkdir(folder, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put := func(path string, script string) {
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, script := range does {
		if script == "" {
			computers := &urSystemTools{names: []string{name}, folders: urSystemToolFolders(), check: urSystemToolCheck}
			own, err := computers.path(name)
			if err != nil {
				t.Fatal(err)
			}
			script = "exec " + own + ` "$@"`
		}
		put(filepath.Join(self.folder, name), fmt.Sprintf("{ printf %%s \"ran $0 $*\" | /usr/bin/tr '\\n' ' '; echo; /usr/bin/env; } >> '%s'\n%s", self.asked, script))
	}
	for _, names := range urSystemToolNames {
		for _, name := range names {
			put(filepath.Join(plants, name), fmt.Sprintf("echo \"$0 $*\" >> '%s'", self.planted))
		}
	}
	t.Setenv("PATH", plants+":"+os.Getenv("PATH"))
	for _, name := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "SUDO_ASKPASS", "SUDO_PROMPT", "BASH_ENV", "ENV"} {
		t.Setenv(name, filepath.Join(plants, "none"))
	}
	previous := urTools
	t.Cleanup(func() { urTools = previous })
	urTools = &urSystemTools{names: urSystemToolNames[goos], folders: []string{self.folder}, environment: urSystemToolEnvironment(), check: func(path string) error {
		_, err := os.Stat(path)
		return err
	}}
	return self
}

// The system's own ran, each by its full path and sudo's commands too, and with nothing of this process's environment but
// the variables own. Answers the commands, by their names.
func (self *testSystemTools) require(own ...string) []string {
	self.t.Helper()
	if planted, err := os.ReadFile(self.planted); err == nil {
		self.t.Errorf("planted programs ran:\n%s", planted)
	}
	asked, err := os.ReadFile(self.asked)
	if err != nil {
		self.t.Fatalf("nothing of the system's ran: %v", err)
	}
	commands := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(asked)), "\n") {
		command, ran := strings.CutPrefix(line, "ran ")
		if !ran {
			// what a shell sets itself is none of this process's
			if name, _, _ := strings.Cut(line, "="); !slices.Contains(append([]string{"PATH", "LANG", "LC_ALL", "TERM", "PWD", "OLDPWD", "SHLVL", "_"}, own...), name) {
				self.t.Errorf("a tool got %s", line)
			}
			continue
		}
		words := slices.DeleteFunc(strings.Fields(command), func(word string) bool { return word == "-n" })
		if filepath.Base(words[0]) == "sudo" && filepath.Dir(words[1]) != self.folder {
			self.t.Errorf("sudo finds %s itself", words[1])
		}
		commands = append(commands, strings.ReplaceAll(command, self.folder+"/", ""))
	}
	return commands
}

// Puts the helper in place, over itself and away again, each step as it runs for a person who said yes.
func (self *testSystemTools) runHelperSteps(place urTunHelperPlace, silent bool) {
	self.t.Helper()
	for _, stepsOf := range []func(context.Context) ([]*urTunHelperStep, error){place.InstallSteps, place.InstallSteps, place.RemoveSteps} {
		steps, err := stepsOf(self.t.Context())
		if err == nil {
			err = runUrTunHelperStepsAs(self.t.Context(), place, silent, steps)
		}
		if err != nil {
			self.t.Fatal(err)
		}
	}
}

// Every command of the daemon's unit, on all three systems: its install, its start, its restart and its removal.
func TestNoPathChoosesWhatTheUnitRuns(t *testing.T) {
	for goos, names := range map[string][]string{"linux": {"systemctl", "loginctl"}, "darwin": {"launchctl"}, "windows": {"schtasks"}} {
		does := testSystemToolDoes{}
		for _, name := range names {
			does[name] = "exit 0"
		}
		tools, home := newTestSystemTools(t, goos, does), t.TempDir()
		cli, _, _ := newTestUrCli("")
		env := &unitEnv{home: home, goos: goos, uid: 501, headless: true}
		plan, err := unitPlanFor(env, "test", filepath.Join(home, "ur"), 0)
		if err != nil {
			t.Fatal(err)
		}
		if plan.path != "" {
			if err := errors.Join(os.MkdirAll(filepath.Dir(plan.path), 0o755), os.WriteFile(plan.path, plan.content, 0o644)); err != nil {
				t.Fatal(err)
			}
		}
		commands := slices.Concat(plan.reset, plan.install, unitStartCommands(env, "test"), plan.uninstall, plan.afterUninstall)
		for _, more := range [][]string{plan.installed, unitRestartCommand(goos, "test")} {
			if 0 < len(more) {
				commands = append(commands, more)
			}
		}
		for _, command := range commands {
			if err := execUnitRunner(cli)(t.Context(), command[0], command[1:]...); err != nil {
				t.Errorf("%s: %q: %v", goos, command, err)
			}
		}
		if ran := tools.require(urPersonVariables...); len(ran) != len(commands) {
			t.Errorf("%s: %d of %d commands ran: %q", goos, len(ran), len(commands), ran)
		}
	}
}

// Every step of an update and of its way back. What the person was shown is what ran.
func TestNoPathChoosesWhatAnUpdateRuns(t *testing.T) {
	files := testSystemToolDoes{"sudo": testSudo, "true": "exit 0", "install": "", "cp": "", "chmod": "", "tar": "", "ln": "", "mv": "", "rm": ""}
	deb := testSystemToolDoes{"dpkg": `[ "$1" != -S ] || echo "ur: $2"`, "dpkg-query": "echo 'URnetwork <support@ur.io>'"}
	rpm := testSystemToolDoes{"rpm": `[ "$1" != -qf ] || printf 'ur\tURnetwork\n'`}
	pacman := testSystemToolDoes{"pacman": `case $1 in -Qo) echo "$2 is owned by ur 1" ;; -Qi) echo "Packager : URnetwork <support@ur.io>" ;; esac`}
	for _, c := range []struct {
		name string
		// the package's tools, none for a script install
		more     []testSystemToolDoes
		terminal bool
		want     string
	}{
		{"a script install", nil, true, "sudo rm -f "},
		{"a script install with no terminal", nil, false, "sudo -n rm -f "},
		{"a deb", []testSystemToolDoes{deb, {"apt-get": "exit 0"}}, true, "sudo apt-get install "},
		{"a deb without apt-get", []testSystemToolDoes{deb}, true, "sudo dpkg -i "},
		{"an rpm", []testSystemToolDoes{rpm, {"dnf": "exit 0"}}, true, "sudo dnf install -y "},
		{"an rpm without dnf", []testSystemToolDoes{rpm}, true, "sudo rpm -U "},
		{"an Arch package", []testSystemToolDoes{pacman}, true, "sudo pacman -U --noconfirm "},
	} {
		does := maps.Clone(files)
		for _, more := range c.more {
			maps.Copy(does, more)
		}
		tools, world := newTestSystemTools(t, "linux", does), newTestUpdateWorld(t, testUpdateOld)
		world.host.tool, world.host.run = urTools.path, urUpdateRunCommand
		if c.more == nil {
			world.installScript(testUpdateOld)
		} else {
			world.installPackage(testUpdateOld)
		}
		world.release(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		shown := ""
		update := func(args ...string) {
			t.Helper()
			tty := &testTty{lines: []string{"y"}}
			if !c.terminal {
				tty, args = nil, append(args, "--yes")
			}
			code, stdout, stderr := world.update(tty, args...)
			if code != urExitOk {
				t.Errorf("%s: %q: %d %q %q", c.name, args, code, stdout, stderr)
			}
			shown += stdout
		}
		update()
		if c.more == nil {
			update("--rollback")
		}
		ran := tools.require(urPersonVariables...)
		if !slices.ContainsFunc(ran, func(line string) bool { return strings.HasPrefix(line, c.want) }) {
			t.Errorf("%s: no %q among %q", c.name, c.want, ran)
		}
		for _, line := range ran {
			step, ok := strings.CutPrefix(line, "sudo ")
			name, rest, _ := strings.Cut(strings.TrimPrefix(step, "-n "), " ")
			if ok && name != "true" && !strings.Contains(shown, "    "+tools.folder+"/sudo "+tools.folder+"/"+name+" "+rest+"\n") {
				t.Errorf("%s: %q ran and wasn't shown: %s", c.name, line, shown)
			}
		}
	}
}

// A tool is on the list and in one of the system's folders, where only root can change it. Elsewhere ur says what it
// didn't find and where, as on a Linux that keeps its programs in folders of its own.
func TestSystemToolComesFromTheSystemAlone(t *testing.T) {
	writable := errors.New("/one/sudo can be changed by others than root")
	for _, c := range []struct {
		name string
		// what the check says of the tool in each folder
		in   map[string]error
		want string
		says string
	}{
		{"sudo", map[string]error{"/one/sudo": nil, "/two/sudo": nil}, "/one/sudo", ""},
		{"sudo", map[string]error{"/two/sudo": nil}, "/two/sudo", ""},
		{"sudo", map[string]error{"/one/sudo": writable, "/two/sudo": nil}, "/two/sudo", ""},
		{"sudo", map[string]error{"/one/sudo": writable}, "", writable.Error()},
		{"sudo", nil, "", "this system has no sudo in /one, /two"},
		{"sh", map[string]error{"/one/sh": nil}, "", "sh is no program of the system that ur starts"},
		{"../one/sudo", map[string]error{"/one/sudo": nil}, "", "../one/sudo is no program of the system that ur starts"},
		// NixOS: its plain sudo can't become root, the one in wrappers can
		{"systemctl", map[string]error{"/run/current-system/sw/bin/systemctl": nil}, "/run/current-system/sw/bin/systemctl", ""},
		{"sudo", map[string]error{"/run/current-system/sw/bin/sudo": nil, "/run/wrappers/bin/sudo": nil}, "/run/wrappers/bin/sudo", ""},
		{"sudo", map[string]error{"/run/wrappers/bin/sudo": nil, "/usr/bin/sudo": nil}, "/usr/bin/sudo", ""},
	} {
		folders := []string{"/one", "/two"}
		if strings.HasPrefix(c.want, "/run/") || strings.HasPrefix(c.want, "/usr/") {
			folders = urSystemToolFoldersOf("linux")
		}
		tools := &urSystemTools{names: []string{"sudo", "systemctl"}, folders: folders, check: func(path string) error {
			if err, there := c.in[path]; there {
				return err
			}
			return fs.ErrNotExist
		}}
		path, err := tools.path(c.name)
		if path != c.want || (err == nil) != (c.says == "") || err != nil && err.Error() != c.says {
			t.Errorf("%s in %v: %q, %v", c.name, c.in, path, err)
		}
	}
	// this computer's own rm, and a file that isn't root's alone
	if path, err := urTools.path("rm"); err != nil || !filepath.IsAbs(path) {
		t.Errorf("rm: %q, %v", path, err)
	}
	// a sudo that only root may read, as the Mac's and NixOS' are
	if info, err := os.Stat("/usr/bin/sudo"); err == nil {
		if err := urSystemToolCheck("/usr/bin/sudo"); err != nil {
			t.Errorf("sudo, %v: %v", info.Mode(), err)
		}
	} else if runtime.GOOS == "darwin" {
		t.Errorf("sudo: %v", err)
	}
	if folders := urSystemToolFoldersOf("darwin"); len(folders) != 4 || slices.ContainsFunc(folders, func(folder string) bool { return strings.HasPrefix(folder, "/run") }) {
		t.Errorf("a Mac's folders: %q", folders)
	}
	own := filepath.Join(t.TempDir(), "rm")
	if err := errors.Join(os.WriteFile(own, nil, 0o755), os.Chmod(own, 0o775)); err != nil {
		t.Fatal(err)
	}
	if err := urSystemToolCheck(own); err == nil || !strings.Contains(err.Error(), "can be changed by others than root") {
		t.Errorf("another's program: %v", err)
	}
}

// No program is started by a bare name, and where ur takes a step as root, checks one or runs its unit, nothing is started
// but through system_tools.go, or by the full paths of ur's own programs.
func TestSourceStartsNothingByABareName(t *testing.T) {
	// what opens the sign-in page in the person's browser is the person's to choose
	names := map[string][]string{"urcli_token.go": {`"open"`, `"rundll32"`, `"xdg-open"`}}
	paths := map[string][]string{"tun_helper_install_windows.go": {"program"}, "app_daemon_sign_in.go": {"entry.program"}, "cmd_app_daemon.go": {"copied"}}
	strict := []string{"cmd_tun_helper", "tun_helper_install", "cmd_update", "cmd_doctor", "cmd_install_daemon", "cmd_app_daemon", "app_daemon", "daemon_update", "unit"}
	// the argument that names the program
	starts := map[string]int{"exec.Command": 0, "exec.CommandContext": 1, "exec.LookPath": 0}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source: %v", err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		isStrict := slices.ContainsFunc(strict, func(start string) bool { return strings.HasPrefix(name, start) })
		text := func(node ast.Node) string {
			written := &strings.Builder{}
			printer.Fprint(written, set, node)
			return written.String()
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			at, ok := starts[text(call.Fun)]
			if !ok {
				return true
			}
			program := text(call.Args[at])
			bare := strings.HasPrefix(program, `"`) && !strings.HasPrefix(program, `"/`) && text(call.Fun) != "exec.LookPath"
			if bare && !slices.Contains(names[name], program) || isStrict && !slices.Contains(paths[name], program) {
				t.Errorf("%s starts %s", set.Position(call.Pos()), program)
			}
			return true
		})
	}
}
