//go:build darwin || linux

package cli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"

	"github.com/creack/pty"
	"golang.org/x/term"
)

// Has the program of these tests know a command that asks at the terminal, and one that crashes on SIGUSR1.
const testUrShellVariable = "UR_TEST_SHELL"

func init() {
	if os.Getenv(testUrShellVariable) == "" {
		return
	}
	registerUrCommand(&urCommand{name: "test-ask", usage: "  ur test-ask", raw: func(_ context.Context, cli *urCli, _ []string) int {
		yes, err := confirmOnTty(cli, "Go on?")
		fmt.Fprintf(cli.stdout, "yes %t, %v\n", yes, err)
		return urExitOk
	}})
	registerUrCommand(&urCommand{name: "test-crash", usage: "  ur test-crash", raw: func(_ context.Context, cli *urCli, _ []string) int {
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGUSR1)
		fmt.Fprintln(cli.stdout, "armed")
		<-signals
		panic("it broke")
	}})
}

// ur bash as a program on a terminal of the system's.
type testShellProcess struct {
	*testScreen
	master  *os.File
	command *exec.Cmd
	before  *term.State
	ended   chan error
}

func startTestShellProcess(t *testing.T) *testShellProcess {
	t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close() })
	defer slave.Close()
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 100, Rows: 40}); err != nil {
		t.Fatal(err)
	}
	process := &testShellProcess{testScreen: newTestScreen(100, 40), master: master, ended: make(chan error, 1)}
	// a new line goes to its start only where the terminal sends that
	process.isRaw, process.isAwaited = true, true
	if process.before, err = term.GetState(int(master.Fd())); err != nil {
		t.Fatal(err)
	}
	process.command = exec.Command(os.Args[0], "bash")
	home := t.TempDir()
	process.command.Env = []string{"HOME=" + home, "XDG_STATE_HOME=" + home, "TERM=xterm", testUrProcessVersionVariable + "=1.0.0", testUrShellVariable + "=1"}
	process.command.Stdin, process.command.Stdout, process.command.Stderr = slave, slave, slave
	process.command.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := process.command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { process.command.Process.Kill() })
	go func() {
		data := make([]byte, 4096)
		for {
			count, err := master.Read(data)
			process.Write(data[:count])
			if err != nil {
				return
			}
		}
	}()
	go func() { process.ended <- process.command.Wait() }()
	process.shows(t, "\n/tmp $")
	return process
}

func (self *testShellProcess) types(t *testing.T, keys string) {
	t.Helper()
	if _, err := self.master.WriteString(keys); err != nil {
		t.Fatal(err)
	}
}

// Whether the terminal's settings are those from before the shell.
func (self *testShellProcess) isAsBefore(t *testing.T) bool {
	t.Helper()
	now, err := term.GetState(int(self.master.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	return testUrHarnessConsolePtyAttributesRestored(self.before, now)
}

// On a real terminal: single keys at the prompt, whole lines for what a command reads or asks, and Ctrl-C for the command
// that runs. The terminal is as it was before whichever way the shell ends: by exit, by a signal or by a crash.
func TestUrShellOnARealTerminal(t *testing.T) {
	shell := startTestShellProcess(t)
	if shell.isAsBefore(t) {
		t.Error("the prompt reads no single keys")
	}
	for _, step := range [][2]string{
		{"echo one two\x1b[D\x1b[D\x1b[Dand \r", "\none and two\n/tmp $"},
		{"echo begun; cat; echo then\r", "\nbegun\n"}, {"typed\n", "\ntyped\ntyped\n"}, {"\x04", "\ntyped\nthen\n/tmp $"},
		{"echo begun; cat\r", "\nbegun\n"}, {"\x03", "\nbegun\n^C\n/tmp $"}, {"echo $?\r", "\n130\n/tmp $"},
		{"read -sp 'Secret? ' x; echo; echo ${#x}\r", "\nSecret?"}, {"hidden\n", "\nSecret?\n6\n/tmp $"},
		{"test-ask\r", "\nGo on? [y/N]"}, {"y\n", "\nGo on? [y/N] y\nyes true, <nil>\n/tmp $"},
		{"test-ask\r", "\nGo on? [y/N]"}, {"\x03", "\nGo on? [y/N] ^C\nyes false, ended by Ctrl-C\n/tmp $"},
		{"test-ask\r", "\nGo on? [y/N]"}, {"\n", "\nGo on? [y/N]\nyes false, <nil>\n/tmp $"},
		{"[ -t 0 ] && [ -t 1 ] && echo a terminal\r", "\na terminal\n/tmp $"},
	} {
		shell.types(t, step[0])
		shell.shows(t, step[1])
	}
	shell.types(t, "exit 5\r")
	if <-shell.ended; shell.command.ProcessState.ExitCode() != 5 || !shell.isAsBefore(t) || 0 < len(shell.mistakes) {
		t.Errorf("exit: %v, the terminal as before %t, %v", shell.command.ProcessState, shell.isAsBefore(t), shell.mistakes)
	}
	for _, one := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		shell := startTestShellProcess(t)
		if err := shell.command.Process.Signal(one); err != nil {
			t.Fatal(err)
		}
		if <-shell.ended; shell.command.ProcessState.ExitCode() != 128+int(one) || !shell.isAsBefore(t) {
			t.Errorf("%s: %v, the terminal as before %t\n%s", one, shell.command.ProcessState, shell.isAsBefore(t), shell.text())
		}
	}
	shell = startTestShellProcess(t)
	shell.types(t, "test-crash &\r")
	shell.shows(t, "\narmed\n/tmp $")
	if err := shell.command.Process.Signal(syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	if <-shell.ended; shell.command.ProcessState.ExitCode() != 2 || !shell.isAsBefore(t) || !strings.Contains(shell.text(), "it broke") {
		t.Errorf("a crash: %v, the terminal as before %t\n%s", shell.command.ProcessState, shell.isAsBefore(t), shell.text())
	}
}
