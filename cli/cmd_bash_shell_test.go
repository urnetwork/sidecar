package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// ur bash at a terminal in memory, over the network of startTestScriptDaemon.
type testShell struct {
	*testScreen
	cli        *urCli
	daemon     *testScriptDaemon
	interrupts chan os.Signal
	settings   *urShellSettings
	end        context.CancelCauseFunc
	statuses   chan int
}

func startTestShell(t *testing.T, columns int, change func(shell *testShell)) *testShell {
	t.Helper()
	daemon, socketPath := startTestScriptDaemon(t)
	cli, _, _ := newTestUrCli(socketPath)
	shell := &testShell{testScreen: newTestScreen(columns, 200), cli: cli, daemon: daemon, interrupts: make(chan os.Signal, 1), settings: defaultUrShellSettings(), statuses: make(chan int, 1)}
	cli.stdout, cli.stderr = shell.testScreen, shell.testScreen
	if change != nil {
		change(shell)
	}
	folder := t.TempDir()
	temporary, err := bash.NewLocalFiles(folder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { temporary.Close() })
	ctx, end := context.WithCancelCause(t.Context())
	shell.end = end
	go func() {
		shell.statuses <- cli.typeAt(ctx, &urScriptPlace{name: "bash", temporary: temporary, folder: folder, dir: "/tmp"}, shell.testScreen, shell.interrupts, shell.settings)
	}()
	shell.shows(t, "\n/tmp $")
	return shell
}

// Types a command, and waits for what it shows and the next prompt, both after the command itself.
func (self *testShell) runs(t *testing.T, command string, want string) {
	t.Helper()
	self.types(command + "\r")
	self.shows(t, "$ "+strings.TrimRight(command, " ")+"\n"+want)
}

func (self *testShell) leaves(t *testing.T, status int) {
	t.Helper()
	if got := <-self.statuses; got != status {
		t.Errorf("left with %d, want %d\n%s", got, status, self.text())
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.isRaw || self.rawCount != self.restoreCount || 0 < len(self.mistakes) {
		t.Errorf("raw %d times, restored %d, %v", self.rawCount, self.restoreCount, self.mistakes)
	}
}

// It begins with what it is and how to go on, and each line that is typed finds the shell as the last one left it.
func TestUrShellKeepsWhatALineDoes(t *testing.T) {
	shell := startTestShell(t, 80, nil)
	intro := strings.TrimSuffix(shell.text(), "\n/tmp $")
	if lines := strings.Split(strings.TrimSpace(intro), "\n"); 8 < len(lines) || !strings.Contains(intro, "/evs/<name>") || !strings.Contains(intro, "exit") {
		t.Errorf("begins with\n%s", intro)
	}
	for _, one := range [][2]string{
		{"cd /evs/notes", "/evs/notes $"},
		{"cat todo.md; x=5", "fix the gate\n/evs/notes $"},
		{"echo $x; f() { echo hi $1; }", "5\n/evs/notes $"},
		{"f there; alias ll='ls -1'", "hi there\n/evs/notes $"},
		{"ll", "2026\ntodo.md\n/evs/notes $"},
		{"ls", "2026  todo.md\n/evs/notes $"},
		{"echo new > made; ur share", "ur share: shares were asked for\n/evs/notes $"},
		{"nosuch", "bash: nosuch: command not found\n/evs/notes $"},
		{"echo $?; cd 2026", "127\n/evs/notes/2026 $"},
		{"fi", "bash: syntax error near unexpected token `fi'\n/evs/notes/2026 $"},
		{"printf 'no end'", "no end\n/evs/notes/2026 $"},
		{"cd /tmp; buffer", "/tmp [0 for sync] $"},
		{"echo a > /evs/notes/a; echo b > /evs/notes/b", "/tmp [2 for sync] $"},
		{"sync", "/tmp $"},
		{"buffer; echo c > /evs/notes/c", "/tmp [1 for sync] $"},
	} {
		shell.runs(t, one[0], one[1])
	}
	if shell.daemon.stateLock.Lock(); len(shell.daemon.saves) != 2 {
		t.Errorf("%d saves", len(shell.daemon.saves))
	}
	shell.daemon.stateLock.Unlock()
	shell.types("(exit 3)\r\x04")
	shell.leaves(t, 3)
	if !strings.HasSuffix(shell.text(), "bash: the shell ended before sync, so 1 change wasn't saved\n") {
		t.Errorf("ends with\n%s", shell.text())
	}
}

// SHL-23, SHL-24. What is typed in a shell that an agent started has the rules for its commands, each told once and behind the
// command that it is of. A script file that one runs has the real sed, and so has a person's shell.
func TestUrShellHoldsAnAgentsCommands(t *testing.T) {
	const made, plan = `printf 'oar 4\noar 41\n' > a`, "# Boat\n\n- Tar the hull\n- Mend the net\n"
	const since = " here, since CODEX_THREAD_ID is set, so an agent started what this command runs in; if you typed it yourself, run it in a terminal you opened yourself\n/tmp $"
	start := func(mark string) *testShell {
		return startTestShell(t, 400, func(shell *testShell) {
			shell.daemon.files["plan.md"] = plan
			shell.cli.getenv = func(name string) string {
				if name == mark {
					return "1"
				}
				return ""
			}
		})
	}
	shell := start("CODEX_THREAD_ID")
	for _, one := range [][2]string{
		{made, "/tmp $"},
		{"sed -i 's/oar 4/net 9/' a", "bash: 1 place was left as it was, since the number in \"oar 4\" is part of a longer one there:\n  /tmp/a:2  \"oar 41\"\n" +
			"  if it was meant too, this makes \"net 91\" of it: sed -i 's/oar [4]/net 9/' /tmp/a\nbash: a number is replaced whole" + since},
		{"cat a", "net 9\noar 41\n/tmp $"},
		{"sort a > a", "bash: read /tmp/a before writing it\nbash: a command reads the file that it writes" + since},
		{"cat a", "net 9\noar 41\n/tmp $"},
		{made + `; echo "sed -i 's/oar 4/net 9/' a" > mend.sh; bash mend.sh; cat a`, "net 9\nnet 91\n/tmp $"},
		{"sed -i 's/- Tar.*/- Mend the net/' /evs/notes/plan.md", `bash: /evs/notes/plan.md wasn't changed: line 3, "- Tar the hull", would say the same as line 4, "- Mend the net", which then stands there twice` +
			"\nTo take line 3 out: sed -i '/^- Tar the hull$/d' /evs/notes/plan.md\nTo have the other one twice all the same: " + `sed -i '/^- Tar the hull$/c\- Mend the net' /evs/notes/plan.md` +
			"\nsed: /evs/notes/plan.md: it wasn't changed\nbash: a change is looked at first" + since},
		{"cat /evs/notes/plan.md", plan + "/tmp $"},
		{"sed -i '/^- Tar the hull$/d' /evs/notes/plan.md; cat /evs/notes/plan.md", "# Boat\n\n- Mend the net\n/tmp $"},
	} {
		shell.runs(t, one[0], one[1])
	}
	shell.types("exit\r")
	shell.leaves(t, 0)
	shell = start("")
	shell.runs(t, made+"; sed -i 's/oar 4/net 9/' a; cat a", "net 9\nnet 91\n/tmp $")
	shell.types("exit\r")
	shell.leaves(t, 0)
}

// A command that isn't whole goes on after another prompt, and comes back whole.
func TestUrShellCommandGoesOn(t *testing.T) {
	shell := startTestShell(t, 80, nil)
	for _, step := range [][2]string{
		{"for i in 1 2\r", "/tmp $ for i in 1 2\n>"},
		{"do echo $i\r", "> do echo $i\n>"},
		{"done\r", "> done\n1\n2\n/tmp $"},
		{"\x1b[A", "/tmp $ for i in 1 2\ndo echo $i\ndone"},
		{"\x7f\x7f\x7f\x7f\x7f; echo x; done\r", "\n1\nx\n2\nx\n/tmp $"},
		{"cat << END\r", ">"}, {"it's\r", "> it's\n>"}, {"END\r", "> END\nit's\n/tmp $"},
		{"echo 'a\r", ">"}, {"b\x03", "> b^C\n/tmp $"},
		{"echo \"a\r", ">"}, {"\x04", "bash: unexpected EOF while looking for matching `\"'\n/tmp $"},
		{"\x1b[200~echo one\necho two\n\x1b[201~", "$ echo one\necho two"}, {"\r", "\none\ntwo\n/tmp $"},
	} {
		shell.types(step[0])
		shell.shows(t, step[1])
	}
	shell.types("exit 7\r")
	shell.leaves(t, 7)
}

// Ctrl-C ends the command that runs, whatever it waits for, and never the shell. One that doesn't end takes the shell with
// it at the next, once the person was told.
func TestUrShellInterrupts(t *testing.T) {
	shell := startTestShell(t, 80, nil)
	shell.runs(t, "x=1", "/tmp $")
	for _, command := range []string{"echo begun; sleep 100000", "echo begun; cat", "echo begun; read y", "f() { local x=2; echo begun; sleep 100000; }; f", "echo begun; sleep 100000 | cat", "echo begun; while :; do :; done", "echo begun; cat | cat"} {
		shell.types(command + "\r")
		await(t, shell, "\nbegun\n")
		shell.interrupts <- os.Interrupt
		shell.shows(t, "\nbegun\n\n/tmp $")
		shell.runs(t, "echo $? $x", "130 1\n/tmp $")
	}
	shell.types("exit\r")
	shell.leaves(t, 0)

	registerTestUrShellCommands(t, map[string]func(ctx context.Context, cli *urCli) int{
		"test-deaf": func(ctx context.Context, cli *urCli) int {
			cli.printf("deaf\n")
			select {}
		},
	})
	shell = startTestShell(t, 80, func(shell *testShell) { shell.settings.InterruptTimeout = time.Millisecond })
	shell.types("test-deaf\r")
	await(t, shell, "\ndeaf\n")
	shell.interrupts <- os.Interrupt
	await(t, shell, "Ctrl-C again leaves the shell, and it with it\n")
	shell.interrupts <- os.Interrupt
	shell.leaves(t, urExitInterrupted)
}

// Waits until the screen ends in a text, whether somebody reads the keys or not.
func await(t *testing.T, shell *testShell, want string) {
	t.Helper()
	timeout := time.After(60 * time.Second)
	for {
		shell.stateLock.Lock()
		text, changed := shell.textWithLock(), shell.changed
		shell.stateLock.Unlock()
		if strings.HasSuffix(text, want) {
			return
		}
		select {
		case <-changed:
		case <-timeout:
			t.Fatalf("the screen doesn't come to %q:\n%s", want, text)
		}
	}
}

func registerTestUrShellCommands(t *testing.T, nameRuns map[string]func(ctx context.Context, cli *urCli) int) {
	t.Helper()
	for name, run := range nameRuns {
		urCommands[name] = &urCommand{name: name, usage: "  ur " + name, raw: func(ctx context.Context, cli *urCli, _ []string) int { return run(ctx, cli) }}
		t.Cleanup(func() { delete(urCommands, name) })
	}
}

// A command reads what the person types while it runs, also what came with the line that began it, and hides a secret.
func TestUrShellCommandReadsTheTerminal(t *testing.T) {
	shell := startTestShell(t, 80, nil)
	shell.types("read -p 'Name? ' name; echo \"$name\"\r")
	await(t, shell, "\nName?")
	shell.types("Dana Plum\n")
	shell.shows(t, "Name? Dana Plum\n/tmp $")
	shell.types("read x; head -n 1\rahead\ralso ahead\recho $x\r")
	shell.shows(t, "\nalso ahead\n/tmp $ echo $x\nahead\n/tmp $")
	shell.types("read -s secret; echo ${#secret}\r")
	shell.types("hidden\n")
	shell.shows(t, "\n6\n/tmp $")
	if !slices.Equal(shell.echoes, []bool{false, true}) {
		t.Errorf("the echo was %v", shell.echoes)
	}
	shell.types("\x04")
	shell.leaves(t, 0)
}

// What was typed comes back with Up, and is listed and forgotten by history, which holds it in memory alone.
func TestUrShellHistory(t *testing.T) {
	shell := startTestShell(t, 80, nil)
	shell.runs(t, "echo one", "one\n/tmp $")
	shell.runs(t, "echo two", "two\n/tmp $")
	shell.types("\x1b[A\x1b[A")
	shell.shows(t, "$ echo one")
	shell.types("\r")
	shell.shows(t, "$ echo one\none\n/tmp $")
	shell.runs(t, "history", "    1  echo one\n    2  echo two\n    3  echo one\n    4  history\n/tmp $")
	shell.runs(t, "history -c; history", "/tmp $")
	shell.types("\x1b[A")
	shell.shows(t, "\n/tmp $ history -c; history\n/tmp $")
	shell.types("exit\r")
	shell.leaves(t, 0)
}

// Tab completes commands, those of ur too, and the network's names.
func TestUrShellCompletes(t *testing.T) {
	registerTestUrShellCommands(t, map[string]func(ctx context.Context, cli *urCli) int{"test-one": nil})
	urCommands["test-one"].usage = "  ur test-one list [--all]\n  ur test-one (send|save) <file>"
	shell := startTestShell(t, 80, nil)
	for _, step := range [][2]string{
		{"cat /evs/no\t", "$ cat /evs/notes/"},
		{"t\t", "$ cat /evs/notes/todo.md"},
		{"\r", "\nfix the gate\n/tmp $"},
		{"cat /evs/\t", "\nmail/   notes/  plum/\n/tmp $ cat /evs/"},
		{"\x15cd /evs/notes\r", "\n/evs/notes $"},
		{"cd \t", "$ cd 2026/"},
		{"\x15cat 20\tm\t", "$ cat 2026/may.md"},
		{"\x15test-\t", "$ test-one"},
		{"\t", "\nlist  save  send\n/evs/notes $ test-one"},
		{"l\t", "$ test-one list"},
		{"\x15md5\t", "$ md5sum"},
		{"\x15help test-\t", "$ help test-one"},
		{"\x15ur bas\t", "$ ur bas"},
		{"\x15", "$"},
	} {
		shell.types(step[0])
		shell.shows(t, step[1])
	}
	shell.types("\x04")
	shell.leaves(t, 0)
}

// A command that has to ask the person can. Their no ends the command, and the next one may ask again. One in the
// background can't, while they type.
func TestUrShellCommandAsksThePerson(t *testing.T) {
	tty, asks := &testTty{}, make(chan struct{})
	registerTestUrShellCommands(t, map[string]func(ctx context.Context, cli *urCli) int{
		"test-later": func(_ context.Context, cli *urCli) int {
			<-asks
			_, err := cli.openTty()
			cli.printf("asked: %v\n", err)
			return 0
		},
	})
	shell := startTestShell(t, 100, func(shell *testShell) {
		for i := range 60 {
			shell.daemon.files["many/"+strings.Repeat("x", i+1)] = "text"
		}
		shell.cli.openTty = func() (urTty, error) { return tty, nil }
	})
	answer := func(line string) {
		tty.stateLock.Lock()
		defer tty.stateLock.Unlock()
		tty.lines = append(tty.lines, line)
	}
	left := func() int {
		shell.daemon.stateLock.Lock()
		defer shell.daemon.stateLock.Unlock()
		count := 0
		for name := range shell.daemon.files {
			if strings.HasPrefix(name, "many/") {
				count += 1
			}
		}
		return count
	}
	answer("no")
	shell.types("rm -r /evs/notes/many; echo and on\r")
	shell.shows(t, "ur bash: stopped, since you said no to replacing or removing so many files\n/tmp $")
	if left() != 60 {
		t.Errorf("%d files left", left())
	}
	answer("yes")
	shell.types("rm -r /evs/notes/many; echo and on\r")
	shell.shows(t, "\nand on\n/tmp $")
	if left() != 0 {
		t.Errorf("%d files left", left())
	}
	if asked := strings.Count(tty.written.String(), "Let it go on?"); asked != 2 {
		t.Errorf("asked %d times", asked)
	}
	shell.runs(t, "test-later &", "/tmp $")
	shell.types("ec")
	shell.shows(t, "$ ec")
	close(asks)
	shell.shows(t, "$ test-later &\nasked: a command in the background can't ask you: run it without &\n/tmp $ ec")
	shell.types("ho x\r")
	shell.shows(t, "$ echo x\nx\n/tmp $")
	shell.types("exit\r")
	shell.leaves(t, 0)
}

// help lists every command that is here in the terminal's width, and has each say what it does by its own help.
func TestUrShellHelp(t *testing.T) {
	shell := startTestShell(t, 80, nil)
	shell.types("clear; help\r")
	shell.shows(t, "\n/tmp $")
	words := strings.Fields(shell.text())
	for name := range urCommands {
		if want := !slices.Contains(urScriptLeftOut, name) && !slices.Contains(urScriptUnixNames, name); want && !slices.Contains(words, name) {
			t.Errorf("help lacks %s", name)
		}
	}
	for _, name := range append(bash.CommandNames(), "buffer", "history", "cd") {
		if !strings.Contains(name, " ") && !slices.Contains(words, name) {
			t.Errorf("help lacks %s", name)
		}
	}
	for _, name := range urShellIntroCommands {
		if !isUrShellCommand(name) {
			t.Errorf("the intro names %s, which isn't here", name)
		}
	}
	for _, one := range [][2]string{
		{"help buffer", "buffer\n    Holds your changes under /evs until sync saves them together.\n/tmp $"},
		{"help cd", "cd: cd [-L|[-P [-e]]] [dir]\n    Change the shell working directory.\n\n/tmp $"},
		{"help nosuch", "help: there is no nosuch here; help lists what is\n/tmp $"},
		{"help daemon", "help: there is no daemon here; help lists what is\n/tmp $"},
	} {
		shell.runs(t, one[0], one[1])
	}
	shell.types("clear; help sort\r")
	shell.shows(t, "\n/tmp $")
	if text := shell.text(); !strings.Contains(text, "sort") || !strings.Contains(text, "-r, --reverse") {
		t.Errorf("help sort shows\n%s", text)
	}
	shell.resize(400)
	for _, command := range []string{"share", "ur share", "calendar list", "mail"} {
		cli, stdout, _ := newTestUrCli("none")
		cli.main(t.Context(), slices.Concat([]string{"ur"}, strings.Fields(strings.TrimPrefix(command, "ur ")), []string{"-h"}))
		lines := strings.Split(strings.TrimRight(stdout.String(), "\n"), "\n")
		for i := range lines {
			lines[i] = strings.TrimRight(lines[i], " ")
		}
		shell.types("clear; help " + command + "\r")
		if shell.shows(t, "\n/tmp $"); stdout.Len() == 0 || shell.text() != strings.Join(lines, "\n")+"\n/tmp $" {
			t.Errorf("help %s shows\n%s\nand ur's own is\n%s", command, shell.text(), stdout)
		}
	}
	shell.types("exit\r")
	shell.leaves(t, 0)
}

// What ends the shell from outside ends what runs in it, and gives the status of its signal.
func TestUrShellEndsFromOutside(t *testing.T) {
	for _, one := range []struct {
		signal syscall.Signal
		runs   string
		shows  string
	}{
		{signal: syscall.SIGTERM, shows: "bye\n"},
		{signal: syscall.SIGHUP, runs: "echo begun; sleep 100000"},
	} {
		shell := startTestShell(t, 80, nil)
		shell.runs(t, "trap 'echo bye' EXIT", "/tmp $")
		if one.runs != "" {
			shell.types(one.runs + "\r")
			await(t, shell, "\nbegun\n")
		}
		shell.end(&urShellSignal{signal: one.signal})
		shell.leaves(t, 128+int(one.signal))
		if !strings.HasSuffix(shell.text(), one.shows) {
			t.Errorf("shows\n%s", shell.text())
		}
	}
}

// What a wrong use of ur bash ends with.
func testUrBashUsage() string {
	return "\n\nUsage:\n" + urHelpCommand("bash").Usage() + "\nur bash -h tells more\n"
}

// ur bash without a script is the shell only where a person has a terminal at both ends. An empty input is an empty
// script, as bash has it.
func TestUrBashWithoutAScript(t *testing.T) {
	for _, one := range []struct {
		stdin, stdout bool
		says          string
		code          int
	}{
		{code: urExitOk},
		{stdout: true, code: urExitOk},
		{stdin: true, says: "ur bash is a shell to type in only where its output is the terminal too: give it a script" + testUrBashUsage(), code: urExitUsage},
		{stdin: true, stdout: true, says: "ur bash: no terminal in this test\n", code: urExitFailed},
	} {
		_, socketPath := startTestScriptDaemon(t)
		cli, stdout, stderr := newTestUrCli(socketPath)
		cli.settings.ScriptTemporary = t.TempDir()
		cli.stdinIsTerminal, cli.stdoutIsTerminal = func() bool { return one.stdin }, func() bool { return one.stdout }
		if code := cli.main(t.Context(), []string{"ur", "bash"}); code != one.code || stdout.String() != "" || stderr.String() != one.says {
			t.Errorf("%+v: exit %d, %q, said %q", one, code, stdout, stderr)
		}
	}
	_, socketPath := startTestScriptDaemon(t)
	name := filepath.Join(t.TempDir(), "empty.sh")
	if err := os.WriteFile(name, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cli, _, stderr := newTestUrCli(socketPath)
	cli.settings.ScriptTemporary = t.TempDir()
	if code := cli.main(t.Context(), []string{"ur", "bash", name}); code != urExitOk || stderr.String() != "" {
		t.Errorf("an empty file: exit %d, said %q", code, stderr)
	}
}
