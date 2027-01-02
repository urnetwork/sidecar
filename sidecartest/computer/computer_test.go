//go:build unix

package computer_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest/computer"
)

// A computer, closed with the test, which holds that every program in it was followed.
func newComputer(t *testing.T, args *computer.Args) *computer.Computer {
	t.Helper()
	if args.Directory == "" {
		args.Directory = t.TempDir()
	}
	made, err := computer.New(args)
	if errors.Is(err, computer.ErrUnsupported) {
		t.Skipf("not run: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := made.Close(); err != nil {
			t.Errorf("closing the computer: %v", err)
		}
	})
	return made
}

// Runs a shell's words as the person, and holds how they ended.
func shell(t *testing.T, on *computer.Computer, exit int, words string) *computer.Result {
	t.Helper()
	result, err := on.Run(t.Context(), &computer.Command{Argv: []string{"/bin/sh", "-c", words}})
	if err != nil {
		t.Fatalf("%s: %v\n%+v", words, err, result)
	}
	if result.Exit != exit {
		t.Fatalf("%s: exit %d, want %d\n%s\n%s", words, result.Exit, exit, result.Stdout, result.Stderr)
	}
	return result
}

func TestComputerRunsThePersonsPrograms(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Debian, Hosts: map[string]string{"ur.example": "127.0.0.9"}})
	got := shell(t, on, 0, `id -u; id -un; pwd; . /etc/os-release; echo "$ID"; getent hosts ur.example; cd /usr/local/lib; pwd -P; mkdir -p "$HOME/a/b"; cd "$HOME/a/b"; pwd -P; echo hello > file; ln -s ../b/file link; cat link; readlink link; readlink -f link; stat -c '%u %a' file; ls`).Stdout
	want := "1000\ndana\n/home/dana\ndebian\n127.0.0.9       ur.example\n/usr/local/lib\n/home/dana/a/b\nhello\n../b/file\n/home/dana/a/b/file\n1000 644\nfile\nlink\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if data, err := on.ReadFile("/home/dana/a/b/link"); err != nil || string(data) != "hello\n" {
		t.Fatalf("got %q and %v", data, err)
	}
	// the person may not write outside the home, and the kernel's reasons are the ones a program expects
	refused := shell(t, on, 1, `touch /usr/bin/thing; mkdir -p /usr/local/bin && echo there; mkdir /usr/local/bin/x; rm /usr/bin/env; echo x > /etc/hosts; ln -s x /usr/local/bin/y; [ -w /usr/local/bin ] && echo writable; [ -w "$HOME" ] && echo mine; stat -c '%u' /usr/local/bin; exit 1`)
	if refused.Stdout != "there\nmine\n0\n" || strings.Count(refused.Stderr, "Permission denied") != 5 {
		t.Fatalf("got\n%s\n%s", refused.Stdout, refused.Stderr)
	}
	count := 0
	for _, write := range on.Writes() {
		if write.Root {
			t.Fatalf("a write as root with no sudo: %+v", write)
		}
		if write.Refused {
			count += 1
		}
	}
	if count != 5 {
		t.Fatalf("got %d refused writes, want 5: %+v", count, on.Writes())
	}
	if steps := on.RootSteps(); len(steps) != 0 {
		t.Fatalf("got %v as root", steps)
	}
}

func TestComputerSudoRunsAsRoot(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	got := shell(t, on, 0, `sudo sh -c 'id -u; id -un; echo "$SUDO_USER"; cp /etc/hosts /usr/bin/thing; mkdir -p /usr/share/man/man9; echo page > /usr/share/man/man9/thing.9; chown root:root /usr/bin/thing; rm /usr/bin/env; echo more >> /etc/services'; sudo -n -- install -d -m 0755 /var/cache/ur; stat -c '%u %a %n' /usr/bin/thing /var/cache/ur; ls /usr/bin/env; id -u`)
	if got.Stdout != "0\nroot\ndana\n0 644 /usr/bin/thing\n0 755 /var/cache/ur\n1000\n" || !strings.Contains(got.Stderr, "No such file") {
		t.Fatalf("got\n%s\n%s", got.Stdout, got.Stderr)
	}
	// the machine has none of it
	for _, name := range []string{"/usr/bin/thing", "/var/cache/ur", "/usr/share/man/man9/thing.9"} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the machine has %s: %v", name, err)
		}
		if !on.Exists(name) {
			t.Fatalf("the computer has no %s", name)
		}
	}
	if _, err := os.Stat("/usr/bin/env"); err != nil {
		t.Fatalf("the machine lost its env: %v", err)
	}
	if steps := on.RootSteps(); len(steps) != 2 || !strings.HasPrefix(steps[0], "sh -c id -u") || steps[1] != "install -d -m 0755 /var/cache/ur" {
		t.Fatalf("got %q", steps)
	}
	for _, exec := range on.Execs() {
		if slices.Contains([]string{"cp", "mkdir", "chown", "rm", "install"}, exec.Argv[0]) && !exec.Root || exec.Argv[0] == "ls" && exec.Root {
			t.Fatalf("ran as another: %+v", exec)
		}
	}
	// ur asks sudo this first; true is a shell's own word as well as a file
	if got := shell(t, on, 0, "sudo -n true && sudo -n printf there"); got.Stdout != "there" {
		t.Fatalf("got %+v from a sudo that needs no password", got)
	}
}

func TestComputerSudoAsksForAPassword(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain, Sudo: computer.SudoPassword, Password: "correct horse"})
	if got := shell(t, on, 1, "sudo -n true"); !strings.Contains(got.Stderr, "a password is required") {
		t.Fatalf("got %q", got.Stderr)
	}
	if got := shell(t, on, 1, "sudo true"); !strings.Contains(got.Stderr, "a terminal is required") {
		t.Fatalf("got %q", got.Stderr)
	}
	terminal, err := on.OpenTerminal(&computer.Command{Argv: []string{"/bin/sh", "-c", "sudo id -u && sudo id -un"}})
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	for _, typed := range []string{"wrong\n", "correct horse\n"} {
		if err := terminal.Expect(t.Context(), "password for dana: "); err != nil {
			t.Fatal(err)
		}
		if err := terminal.Type(typed); err != nil {
			t.Fatal(err)
		}
	}
	result, err := terminal.Wait(t.Context())
	if err != nil || result.Exit != 0 {
		t.Fatalf("got %+v and %v", result, err)
	}
	if result.Stdout != "[sudo] password for dana: \nSorry, try again.\n[sudo] password for dana: \n0\nroot\n" {
		t.Fatalf("got %q", result.Stdout)
	}
	if err := terminal.Expect(t.Context(), "never shown"); !errors.Is(err, computer.ErrNotShown) {
		t.Fatalf("got %v, want ErrNotShown", err)
	}
	denied := newComputer(t, &computer.Args{Family: computer.Plain, Sudo: computer.SudoDenied})
	if got := shell(t, denied, 1, "sudo true"); !strings.Contains(got.Stderr, "not in the sudoers file") || len(denied.RootSteps()) != 0 {
		t.Fatalf("got %q and %v", got.Stderr, denied.RootSteps())
	}
	absent := newComputer(t, &computer.Args{Family: computer.Plain, Sudo: computer.SudoAbsent})
	if got := shell(t, absent, 127, "sudo true"); !strings.Contains(got.Stderr, "not found") {
		t.Fatalf("got %q", got.Stderr)
	}
}

func TestComputerRunsScriptsAndInterpreters(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain, Lends: []string{"/usr/local/bin/node"}})
	for name, data := range map[string]string{
		"/usr/local/bin/outer":  "#!/usr/local/bin/inner -x\nthe script\n",
		"/usr/local/bin/inner":  "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\"\n",
		"/usr/local/bin/bare":   "echo bare \"$0\"\n",
		"/usr/local/bin/python": "#!/usr/bin/env python3\nimport os, sys, pathlib\nprint(sys.argv[0], os.getcwd(), sorted(os.listdir('/usr/local/bin'))[0])\npathlib.Path.home().joinpath('made').write_text('x')\n",
		"/usr/local/bin/script": "#!/usr/bin/env node\nconst fs = require('fs');\nconsole.log(process.argv[1], fs.realpathSync('/usr/local/bin/current'), fs.readdirSync('/usr/local/lib', {withFileTypes: true}).length);\n",
	} {
		if err := on.WriteFile(name, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := on.Symlink("inner", "/usr/local/bin/current"); err != nil {
		t.Fatal(err)
	}
	got := shell(t, on, 0, "outer one 'two three'; bare; python; script; cat made").Stdout
	want := "/usr/local/bin/inner\n-x\n/usr/local/bin/outer\none\ntwo three\nbare /usr/local/bin/bare\n/usr/local/bin/python /home/dana bare\n/usr/local/bin/script /usr/local/bin/inner 0\nx"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// The test binary is a static Go program with threads of its own, as ur is.
func TestComputerRunsAGoProgram(t *testing.T) {
	if os.Getenv("COMPUTER_GUEST") != "" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, "note"), []byte(fmt.Sprint(executable, " ", os.Getuid())), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("/usr/bin/note", nil, 0o600); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("got %v, want a refusal", err)
		}
		return
	}
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := on.WriteFile("/usr/local/lib/guest/1/guest", data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := on.Symlink("/usr/local/lib/guest/1/guest", "/usr/local/bin/guest"); err != nil {
		t.Fatal(err)
	}
	result, err := on.Run(t.Context(), &computer.Command{Argv: []string{"guest", "-test.run", "^TestComputerRunsAGoProgram$"}, Env: on.Environ("COMPUTER_GUEST=1")})
	if err != nil || result.Exit != 0 {
		t.Fatalf("got %+v and %v", result, err)
	}
	if note, err := on.ReadFile("/home/dana/note"); err != nil || string(note) != "/usr/local/lib/guest/1/guest 1000" {
		t.Fatalf("got %q and %v", note, err)
	}
	if execs := on.Execs(); len(execs) != 1 || execs[0].Path != "/usr/local/lib/guest/1/guest" || execs[0].Argv[0] != "guest" {
		t.Fatalf("got %+v", execs)
	}
}

func TestComputerStopsAProgramJustBeforeItStarts(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	on.OnExec(1, func(exec *computer.Exec) bool { return exec.Path == "/usr/bin/cat" }, func(exec *computer.Exec) computer.Action {
		if err := on.WriteFile("/home/dana/file", []byte("swapped"), 0o644); err != nil {
			t.Error(err)
		}
		return computer.Action{}
	})
	if got := shell(t, on, 0, "echo first > file; cat file; cat file; echo last > file; cat file").Stdout; got != "swappedswappedlast\n" {
		t.Fatalf("got %q", got)
	}
	// a power cut: the shell and what it left behind are gone too, and nothing after the step ran
	on.OnExec(1, func(exec *computer.Exec) bool { return exec.String() == "rm file" }, func(*computer.Exec) computer.Action { return computer.Action{Kill: true} })
	result, err := on.Run(t.Context(), &computer.Command{Argv: []string{"/bin/sh", "-c", "trap 'echo trapped' EXIT; sleep 1000 & touch before; rm file; touch after"}})
	if !errors.Is(err, computer.ErrStopped) || result.Stdout != "" {
		t.Fatalf("got %+v and %v, want ErrStopped", result, err)
	}
	if !on.Exists("/home/dana/before") || !on.Exists("/home/dana/file") || on.Exists("/home/dana/after") {
		t.Fatal("the cut came at another step")
	}
	if got := shell(t, on, 0, "cat file").Stdout; got != "last\n" {
		t.Fatalf("got %q after the cut", got)
	}
}

// A program in the computer ends for the test when it ends, whatever other programs the test has running: on every thread
// that started one, the kernel counts it among that thread's own (INST-20, whose Nginx went on beside the computer).
func TestComputerWaitsForItsOwnProgramsAlone(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	const others = 64
	started, all := make(chan *exec.Cmd, others), make(chan struct{})
	for range others {
		go func() {
			// each on a thread of its own until all have started
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			other := exec.Command("sleep", "1000")
			if err := other.Start(); err != nil {
				t.Error(err)
				other = nil
			}
			started <- other
			<-all
		}()
	}
	running := []*exec.Cmd{}
	for range others {
		if other := <-started; other != nil {
			running = append(running, other)
		}
	}
	close(all)
	for range 20 {
		process, err := on.Start(&computer.Command{Argv: []string{"/bin/sh", "-c", "sleep 1000 & true"}})
		if err != nil {
			t.Fatal(err)
		}
		<-process.Exited()
		if err := process.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	for _, other := range running {
		other.Process.Kill()
		var ended *exec.ExitError
		if err := other.Wait(); !errors.As(err, &ended) {
			t.Fatalf("the test's own program: %v", err)
		}
	}
}

// A program killed while it starts others leaves none behind: one whose maker died before the kernel could report it is
// killed with the rest.
func TestComputerStopsAProgramThatKeepsStartingOthers(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	for range 60 {
		process, err := on.Start(&computer.Command{Argv: []string{"python3", "-c", `
import os, signal
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
print("up", flush=True)
while True:
    if os.fork() == 0:
        os._exit(0)
`}})
		if err != nil {
			t.Fatal(err)
		}
		for stdout := ""; stdout == ""; stdout, _ = process.Output() {
			select {
			case <-process.Exited():
				t.Fatal("the program ended on its own")
			default:
				runtime.Gosched()
			}
		}
		if err := process.Stop(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestComputerFillsItsDisk(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	refusal, err := on.Refuse(&computer.Refusal{Path: "/var/cache/ur/", Error: "ENOSPC"})
	if err != nil {
		t.Fatal(err)
	}
	if got := shell(t, on, 1, "sudo mkdir /var/cache/ur && sudo cp /etc/hosts /var/cache/ur/copy"); !strings.Contains(got.Stderr, "No space left on device") {
		t.Fatalf("got %q", got.Stderr)
	}
	if refusal.Acted() != 1 || on.Exists("/var/cache/ur/copy") {
		t.Fatalf("the refusal acted %d times", refusal.Acted())
	}
	on.ClearFaults()
	shell(t, on, 0, "sudo cp /etc/hosts /var/cache/ur/copy")
}

// A program that fills the worker's own disk is still heard, so a test that ran out of room says so.
func TestComputerHearsAProgramOnAFullDisk(t *testing.T) {
	// the worker's smallest disk, so filling it takes little
	directory, err := os.MkdirTemp("/dev/shm", "computer")
	if err != nil {
		t.Skipf("not run: no /dev/shm to fill: %v", err)
	}
	t.Cleanup(func() {
		os.RemoveAll(directory)
	})
	on := newComputer(t, &computer.Args{Family: computer.Plain, Directory: directory})
	got := shell(t, on, 3, `cat /dev/zero > "$HOME/fill"; echo "the disk is full" >&2; exit 3`)
	if !strings.Contains(got.Stderr, "No space left on device") || !strings.Contains(got.Stderr, "the disk is full") {
		t.Fatalf("got %q", got.Stderr)
	}
	if _, err := on.Run(t.Context(), &computer.Command{Argv: []string{"true"}}); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("a program with no room to speak: %v", err)
	}
	if err := os.Remove(on.Host("/home/dana/fill")); err != nil {
		t.Fatal(err)
	}
	shell(t, on, 0, "true")
}

func TestComputerHasAClockOfItsOwn(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain, ClockOffset: -400 * 24 * time.Hour, Lends: []string{"/usr/local/bin/node"}})
	want := time.Now().Add(-400 * 24 * time.Hour).Unix()
	for _, words := range []string{"date +%s", "python3 -c 'import time; print(int(time.time()))'", "node -p 'Math.floor(Date.now()/1000)'"} {
		got, err := strconv.ParseInt(strings.TrimSpace(shell(t, on, 0, words).Stdout), 10, 64)
		if err != nil || got < want || want+60 < got {
			t.Fatalf("%s: got %d and %v, want %d", words, got, err, want)
		}
	}
}

func TestComputerKeepsSocketsAndWhatIsLeftRunning(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	folder := "state/" + strings.Repeat("long/", 12)
	serve := `import os, socket
os.makedirs("` + folder + `")
s = socket.socket(socket.AF_UNIX)
s.bind(os.path.expanduser("~/` + folder + `ur.sock"))
s.listen()
if os.fork() == 0:
    while True:
        c, _ = s.accept()
        c.sendall(b"served")
        c.close()
`
	result, err := on.Run(t.Context(), &computer.Command{Argv: []string{"python3", "-c", serve}})
	if err != nil || result.Exit != 0 {
		t.Fatalf("got %+v and %v", result, err)
	}
	ask := `python3 -c 'import os, socket; s = socket.socket(socket.AF_UNIX); s.connect(os.path.expanduser("~/` + folder + `ur.sock")); print(s.recv(100).decode())'`
	if got := shell(t, on, 0, ask).Stdout; got != "served\n" {
		t.Fatalf("got %q", got)
	}
	if err := on.Kill(); err != nil {
		t.Fatal(err)
	}
	if got := shell(t, on, 1, ask); !strings.Contains(got.Stderr, "Connection refused") {
		t.Fatalf("got %q after everything was killed", got.Stderr)
	}
}

func TestComputerKeepsThePersonsUnits(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain, Units: true})
	const served = `#!/usr/bin/python3
import os, socket, sys
held = [socket.socket(fileno=3 + i) for i in range(int(os.environ.get("LISTEN_FDS", "0")))]
assert not held or int(os.environ["LISTEN_PID"]) == os.getpid()
with open(os.path.expanduser("~/variables"), "w") as file:
    file.write(" ".join(os.environ.get(name, "-") for name in ("HTTPS_PROXY", "NO_PROXY")))
with open(os.path.expanduser("~/started"), "a") as file:
    file.write(" ".join([str(os.getpid()), os.environ.get("LISTEN_FDNAMES", "-"), *[str(s.getsockname()[1]) for s in held], *sys.argv[1:]]) + "\n")
os.mkfifo(os.path.expanduser("~/fifo-%d" % os.getpid()))
sys.exit(int(open(os.path.expanduser("~/fifo-%d" % os.getpid())).read()))
`
	for name, data := range map[string]string{
		"/usr/local/bin/served":                                  served,
		"/home/dana/.config/systemd/user/served@default.service": "[Service]\nType=simple\nExecStart=\"/usr/local/bin/served\" \"--instance\" \"default one\"\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n",
		"/home/dana/.config/systemd/user/served@default.socket":  "[Socket]\nListenStream=127.0.0.1:18090\nListenStream=[::1]:18090\nFileDescriptorName=gateway\n\n[Install]\nWantedBy=sockets.target\n",
		"/home/dana/.config/systemd/user/broken.service":         "[Service]\nExecStart=/nowhere\n",
		"/etc/environment":                                       "# the computer's own\nHTTPS_PROXY=http://127.0.0.1:3128\nNO_PROXY=\"ur.example\"\n",
	} {
		if err := on.WriteFile(name, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	started := func(count int) []string {
		// a start is told by what the program wrote, which comes a moment after systemctl returns
		words := fmt.Sprintf("import os, select\nn = os.path.expanduser('~/started')\nwhile not os.path.exists(n) or len(open(n).readlines()) < %d: select.select([], [], [], 0.01)\nprint(open(n).read(), end='')", count)
		result, err := on.Run(t.Context(), &computer.Command{Argv: []string{"python3", "-c", words}})
		if err != nil || result.Exit != 0 {
			t.Fatalf("got %+v and %v", result, err)
		}
		return strings.Split(strings.TrimSpace(result.Stdout), "\n")
	}
	shell(t, on, 3, "systemctl --user is-active --quiet served@default.service")
	shell(t, on, 0, "systemctl --user daemon-reload && HTTPS_PROXY=http://127.0.0.1:9 systemctl --user enable --now served@default && systemctl --user is-active served@default")
	first := strings.Fields(started(1)[0])
	if !slices.Equal(first[1:], []string{"-", "--instance", "default", "one"}) || !on.Exists("/home/dana/.config/systemd/user/default.target.wants/served@default.service") {
		t.Fatalf("got %q", first)
	}
	// a unit has the computer's variables, whatever those of its starter say
	if data, err := on.ReadFile("/home/dana/variables"); err != nil || string(data) != "http://127.0.0.1:3128 ur.example" {
		t.Fatalf("the unit has %q and %v", data, err)
	}
	// a failure starts it again, and its own good end does not
	shell(t, on, 0, "kill -9 "+first[0])
	second := strings.Fields(started(2)[1])
	shell(t, on, 0, "systemctl --user enable --now served@default.socket && systemctl --user --no-block restart served@default.service")
	third := strings.Fields(started(3)[2])
	if first[0] == second[0] || second[0] == third[0] || !slices.Equal(third[1:4], []string{"gateway:gateway", "18090", "18090"}) {
		t.Fatalf("got %q, %q and %q", first, second, third)
	}
	shell(t, on, 1, "kill -0 "+second[0])
	shell(t, on, 0, "loginctl enable-linger; loginctl show-user | grep yes; systemctl --user disable --now served@default.socket served@default")
	shell(t, on, 1, "kill -0 "+third[0])
	shell(t, on, 3, "systemctl --user is-active served@default")
	if on.Exists("/home/dana/.config/systemd/user/default.target.wants/served@default.service") {
		t.Fatal("a disabled unit is still wanted")
	}
	shell(t, on, 5, "systemctl --user start absent")
	shell(t, on, 1, "systemctl --user mask served@default")
	shell(t, on, 1, "sudo systemctl --user start served@default")
	if execs := on.Execs(); !slices.ContainsFunc(execs, func(exec computer.Exec) bool {
		return exec.String() == "systemctl --user --no-block restart served@default.service"
	}) {
		t.Fatalf("the log misses a call: %v", execs)
	}
	bare := newComputer(t, &computer.Args{Family: computer.Plain})
	shell(t, bare, 127, "systemctl --user daemon-reload")
}

// A service that asks for its own restart, and reads all systemctl says before it ends, as a program that keeps a
// command's output does. Systemd does the job itself, so nothing holds that output open.
func TestComputerRestartsAServiceThatAsksForItself(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain, Units: true})
	const asks = `#!/usr/bin/python3
import os, signal, subprocess
home = os.path.expanduser("~/")
if os.path.exists(home + "asked"):
    with open(home + "again", "w") as file:
        file.write("started again")
    raise SystemExit
open(home + "asked", "w").close()
signal.signal(signal.SIGTERM, lambda *_: None)
subprocess.check_output(["systemctl", "--user", "--no-block", "restart", "asks"], stderr=subprocess.STDOUT)
`
	for name, data := range map[string]string{
		"/usr/local/bin/asks":                          asks,
		"/home/dana/.config/systemd/user/asks.service": "[Service]\nExecStart=/usr/local/bin/asks\n",
	} {
		if err := on.WriteFile(name, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	shell(t, on, 0, "mkfifo ~/again")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	result, err := on.Run(ctx, &computer.Command{Argv: []string{"/bin/sh", "-c", "systemctl --user start asks && cat ~/again"}})
	if err != nil || result.Exit != 0 || result.Stdout != "started again" {
		t.Fatalf("the service waits for its own restart: %+v and %v", result, err)
	}
}

func TestComputerIsAMacToAScript(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Macos, Programs: map[string][]byte{"/usr/bin/pkgutil": []byte("#!/bin/sh\necho \"pkgutil $*\"\nexit 1\n")}})
	if got := shell(t, on, 0, `uname -s; uname -m; echo "$HOME"; pkgutil --pkgs || true; command -v dpkg rpm pacman || true`).Stdout; got != "Darwin\narm64\n/Users/dana\npkgutil --pkgs\n" {
		t.Fatalf("got %q", got)
	}
}

// A Windows account's folders for a script that runs in its own interpreter: a \ in a path is a /, and the names a
// program makes are the ones a test reads.
func TestComputerIsWindowsToAScript(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Windows, Programs: map[string][]byte{`/Windows/System32/schtasks.exe`: []byte("#!/bin/sh\necho \"schtasks $*\"\n")}})
	got := shell(t, on, 0, `echo "$HOME"; mkdir "$HOME\\AppData" "$HOME/AppData\\ur"; echo there > "$HOME\\AppData\\ur\\file"; cat "$HOME/AppData/ur/file"; ls "$HOME"; '/Windows\System32\schtasks.exe' /Query; command -v sudo || true; rm "$HOME\\AppData\\ur\\file"; ls "$HOME/AppData/ur"`).Stdout
	if want := "/Users/dana\nthere\nAppData\nschtasks /Query\n"; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	writes := []string{}
	for _, write := range on.Writes() {
		writes = append(writes, write.Kind+" "+write.Path)
	}
	if want := []string{"mkdir /Users/dana/AppData", "mkdir /Users/dana/AppData/ur", "open /Users/dana/AppData/ur/file", "unlink /Users/dana/AppData/ur/file"}; !slices.Equal(writes, want) {
		t.Fatalf("got %q, want %q", writes, want)
	}
}

// A program that asks where the cursor is has a terminal's answer, whatever the pieces its request comes in.
func TestComputerTerminalSaysWhereItsCursorIs(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain})
	terminal, err := on.OpenTerminal(&computer.Command{Argv: []string{"/bin/sh", "-c",
		`stty raw -echo; printf 'one\r\n\033[1mtwo\033[6n'; first=$(dd bs=1 count=6 2>/dev/null); printf '\033['; sleep 0.2; printf 6n; second=$(dd bs=1 count=6 2>/dev/null); stty sane; echo " at ${first#?} and ${second#?}"`}})
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	if result, err := terminal.Wait(t.Context()); err != nil || !strings.HasSuffix(result.Stdout, " at [2;4R and [2;4R\n") {
		t.Fatalf("got %+v and %v", result, err)
	}
}

// Two people on one computer: each has their own home, name and sudo, neither reaches what the other keeps closed, and a
// socket tells who is at its other end.
func TestComputerHasOtherPeople(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain, Others: []string{"sam"}})
	run := func(person string, words string) *computer.Result {
		t.Helper()
		result, err := on.Run(t.Context(), &computer.Command{Argv: []string{"/bin/sh", "-c", words}, Person: person})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if got := run("", "umask 077; mkdir ~/closed; echo hers > ~/closed/letter; umask 022; echo open > ~/note; echo secret > ~/key; chmod 600 ~/key; id -u"); got.Stdout != "1000\n" {
		t.Fatalf("got %+v", got)
	}
	got := run("sam", `id -u; id -g; id -un; echo "$HOME $XDG_RUNTIME_DIR"; pwd; echo his > note; stat -c '%u %n' note /home/dana /home/dana/note /run/user/1001 /etc/hosts; cat /home/dana/note; sudo sh -c 'id -u; echo "$SUDO_USER $SUDO_UID"'`)
	if want := "1001\n1001\nsam\n/home/sam /run/user/1001\n/home/sam\n1001 note\n1000 /home/dana\n1000 /home/dana/note\n1001 /run/user/1001\n0 /etc/hosts\nopen\n0\nsam 1001\n"; got.Stdout != want {
		t.Fatalf("got %+v, want\n%s", got, want)
	}
	for _, words := range []string{"cat /home/dana/closed/letter", "ls /home/dana/closed", "cat /home/dana/key", "echo x > /home/dana/mine", "rm -f /home/dana/note", "ls /run/user/1000"} {
		if got := run("sam", words); got.Exit == 0 || !strings.Contains(got.Stderr, "Permission denied") {
			t.Fatalf("%s: got %+v", words, got)
		}
	}
	if data, err := on.ReadFile(on.HomeOf("sam") + "/note"); err != nil || string(data) != "his\n" {
		t.Fatalf("got %q and %v", data, err)
	}
	// the server goes to the background once it listens, and writes who called before it hangs up on them
	if got := run("", `python3 -c '
import os, socket, struct
door = socket.socket(socket.AF_UNIX)
door.bind("/tmp/door")
os.chmod("/tmp/door", 0o666)
door.listen()
if os.fork(): os._exit(0)
nothing = os.open("/dev/null", os.O_RDWR)
for number in range(3): os.dup2(nothing, number)
with open("/tmp/callers", "w") as callers:
    for _ in range(2):
        caller, _ = door.accept()
        print(struct.unpack("3i", caller.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1:], file=callers, flush=True)
        caller.close()
'`); got.Exit != 0 {
		t.Fatalf("got %+v from the server", got)
	}
	for _, person := range []string{"sam", ""} {
		if got := run(person, `python3 -c 'import socket
door = socket.socket(socket.AF_UNIX)
door.connect("/tmp/door")
door.recv(1)'`); got.Exit != 0 {
			t.Fatalf("got %+v from %q at the door", got, person)
		}
	}
	if data, err := on.ReadFile("/tmp/callers"); err != nil || string(data) != "(1001, 1001)\n(1000, 1000)\n" {
		t.Fatalf("the server met %q and %v", data, err)
	}
	if !slices.ContainsFunc(on.Writes(), func(write computer.Write) bool {
		return write.Person == "sam" && write.Path == "/home/dana/mine" && write.Refused
	}) {
		t.Fatal("the log does not say sam was refused")
	}
	if _, err := on.Start(&computer.Command{Argv: []string{"true"}, Person: "kim"}); !errors.Is(err, computer.ErrArgs) {
		t.Fatalf("got %v for somebody with no account", err)
	}
}

// A clock that moves while programs run: a fortnight passes for a server that was started before.
func TestComputerMovesItsClock(t *testing.T) {
	on := newComputer(t, &computer.Args{Family: computer.Plain, ClockMoves: true})
	shell(t, on, 0, "mkfifo /tmp/ready /tmp/ask")
	server, err := on.Start(&computer.Command{Argv: []string{"python3", "-c", `
import time
print(int(time.time()), flush=True)
open("/tmp/ready", "w").close()
open("/tmp/ask").read()
print(int(time.time()), flush=True)
`}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	near := func(text string, offset time.Duration) {
		t.Helper()
		got, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		want := time.Now().Add(offset).Unix()
		if err != nil || got < want-60 || want+60 < got {
			t.Fatalf("got %q, want about %d", text, want)
		}
	}
	// ends once the server has read its first time
	shell(t, on, 0, "cat /tmp/ready")
	near(shell(t, on, 0, "date +%s").Stdout, 0)
	const fortnight = 14 * 24 * time.Hour
	if err := on.SetClockOffset(fortnight); err != nil {
		t.Fatal(err)
	}
	near(shell(t, on, 0, "date +%s; echo > /tmp/ask").Stdout, fortnight)
	result, err := server.Wait(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	before, after, _ := strings.Cut(strings.TrimSpace(result.Stdout), "\n")
	near(before, 0)
	near(after, fortnight)
	still := newComputer(t, &computer.Args{Family: computer.Plain})
	if err := still.SetClockOffset(fortnight); !errors.Is(err, computer.ErrArgs) {
		t.Fatalf("got %v for a computer on the machine's clock", err)
	}
}

// Time passes while programs run: a day for a server that waits for it, whose clocks move on together, and never back.
func TestComputerLetsTimePass(t *testing.T) {
	const day = 24 * time.Hour
	on := newComputer(t, &computer.Args{Family: computer.Plain, ClockMoves: true})
	shell(t, on, 0, "mkfifo /tmp/ready")
	server, err := on.Start(&computer.Command{Argv: []string{"python3", "-c", `
import select, signal, time
signal.signal(signal.SIGURG, lambda *_: None)
wall, monotonic, boot = time.time(), time.monotonic(), time.clock_gettime(time.CLOCK_BOOTTIME)
open("/tmp/ready", "w").close()
select.select([], [], [], 86400)
print(int(time.time() - wall), int(time.monotonic() - monotonic), int(time.clock_gettime(time.CLOCK_BOOTTIME) - boot))
`}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	// ends once the server has read its first times
	shell(t, on, 0, "cat /tmp/ready")
	before := on.Now()
	if err := on.Elapse(day); err != nil {
		t.Fatal(err)
	}
	if passed := on.Now().Sub(before); passed < day || day+time.Minute < passed {
		t.Errorf("the computer's clock moved on by %s", passed)
	}
	// a look at a time, until the server had begun to wait
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for waiting := true; waiting; {
		select {
		case <-server.Exited():
			waiting = false
		default:
			if err := on.Elapse(0); err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("a day passed, and the server waits on")
		}
	}
	result, err := server.Wait(ctx)
	if err != nil || result.Exit != 0 {
		t.Fatalf("got %+v and %v", result, err)
	}
	for _, text := range strings.Fields(result.Stdout) {
		if passed, err := strconv.Atoi(text); err != nil || passed < 86400 || 86400+60 < passed {
			t.Errorf("the server measured %q: %v", result.Stdout, err)
		}
	}
	// the wall clock may be set back, and what has passed has passed
	if err := on.SetClockOffset(0); err != nil {
		t.Fatal(err)
	}
	still := newComputer(t, &computer.Args{Family: computer.Plain})
	const clocks = `python3 -c 'import time; print(int(time.time()), int(time.monotonic()))'`
	var wall, monotonic, machineWall, machineMonotonic int64
	if _, err := fmt.Sscan(shell(t, still, 0, clocks).Stdout, &machineWall, &machineMonotonic); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Sscan(shell(t, on, 0, clocks).Stdout, &wall, &monotonic); err != nil {
		t.Fatal(err)
	}
	if later := wall - machineWall; later < 0 || 60 < later {
		t.Errorf("the wall clock is %d s from the machine's after it was set back", later)
	}
	if later := monotonic - machineMonotonic; later < 86400 || 86400+60 < later {
		t.Errorf("%d s more have passed than on the machine, want a day", later)
	}
	if err := on.Elapse(-time.Second); !errors.Is(err, computer.ErrArgs) {
		t.Errorf("got %v for time that runs back", err)
	}
	if err := still.Elapse(time.Second); !errors.Is(err, computer.ErrArgs) {
		t.Errorf("got %v for a computer on the machine's clock", err)
	}
}
