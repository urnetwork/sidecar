package bash

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// A terminal in memory: what is typed at it, and what it shows.
type testTerminal struct {
	reader io.Reader
	bytes.Buffer
	echoes []bool
}

func (self *testTerminal) Read(data []byte) (int, error) { return self.reader.Read(data) }

// Lines as a terminal gives them, one to a read.
type testLines struct {
	lines []string
}

func (self *testLines) Read(data []byte) (int, error) {
	if len(self.lines) == 0 {
		return 0, io.EOF
	}
	count := copy(data, self.lines[0])
	if self.lines[0] = self.lines[0][count:]; self.lines[0] == "" {
		self.lines = self.lines[1:]
	}
	return count, nil
}

func (self *testTerminal) SetReadDeadline(at time.Time) error {
	if reader, ok := self.reader.(endingInput); ok {
		return reader.SetReadDeadline(at)
	}
	return nil
}

func (self *testTerminal) SetEcho(on bool) error {
	self.echoes = append(self.echoes, on)
	return nil
}

func newTestSession(t *testing.T, change func(args *Args)) (*Session, *testTerminal) {
	t.Helper()
	terminal := &testTerminal{reader: strings.NewReader("")}
	args := &Args{Files: corpusFiles(t), Dir: "/tmp/w", Env: map[string]string{"HOME": "/tmp/w", "PATH": "/usr/bin", "LANG": "C.UTF-8"}, Zone: time.UTC, Stdin: terminal, Stdout: terminal, Stderr: terminal}
	if change != nil {
		change(args)
	}
	session, err := NewSession(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	return session, terminal
}

// Types commands one after another, and answers all that was shown.
func typeAll(t *testing.T, session *Session, terminal *testTerminal, texts ...string) string {
	t.Helper()
	terminal.Reset()
	for _, text := range texts {
		if _, _, err := session.Run(t.Context(), text+"\n"); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
	return terminal.String()
}

// What a command changes of the shell is there for the next, and a mistake ends only the command it is in.
func TestSessionKeepsWhatACommandDoes(t *testing.T) {
	session, terminal := newTestSession(t, nil)
	for _, one := range []struct {
		texts []string
		shows string
	}{
		{texts: []string{"mkdir -p d/e; cd d", "pwd", "cd e; cd ../..; pwd"}, shows: "/tmp/w/d\n/tmp/w\n"},
		{texts: []string{"x=5; y=(a b)", "echo $x ${y[1]}", "x+=1; echo $x"}, shows: "5 b\n51\n"},
		{texts: []string{"f() { echo in $1; }", "f here", "f there"}, shows: "in here\nin there\n"},
		{texts: []string{"alias hi='echo hello'", "hi you"}, shows: "hello you\n"},
		{texts: []string{"set -o noglob", "echo *", "set +o noglob"}, shows: "*\n"},
		{texts: []string{"false", "echo $?", "echo $?"}, shows: "1\n0\n"},
		{texts: []string{"nosuch", "echo $?"}, shows: "bash: nosuch: command not found\n127\n"},
		{texts: []string{"fi", "echo $?"}, shows: "bash: syntax error near unexpected token `fi'\n2\n"},
		{texts: []string{"echo ${none?is not set}", "echo $?"}, shows: "bash: none: is not set\n1\n"},
		{texts: []string{"set -u", "echo $none", "echo $?", "set +u"}, shows: "bash: none: unbound variable\n1\n"},
		{texts: []string{"g() { g; }; g", "echo on"}, shows: "bash: g: maximum nesting level exceeded (1000)\non\n"},
		{texts: []string{"echo {1..99999999}", "echo $?"}, shows: "bash: a range of more than 1048576 words; count in a loop, as for ((i = 0; i < n; i++)), or use seq\n2\n"},
		{texts: []string{"exec 5> five", "echo kept >&5", "exec 5>&-", "cat five"}, shows: "kept\n"},
		{texts: []string{"trap 'echo wrong' ERR", "false", "trap - ERR"}, shows: "wrong\n"},
		{texts: []string{"false | true", "echo ${PIPESTATUS[@]}"}, shows: "1 0\n"},
		{texts: []string{"h() { echo $BASH_LINENO; }", "", "# nothing", "false", "", "echo $?"}, shows: "1\n"},
		{texts: []string{"case $- in *i*) echo typed;; esac"}, shows: "typed\n"},
		{texts: []string{"echo first\necho second"}, shows: "first\nsecond\n"},
	} {
		if shown := typeAll(t, session, terminal, one.texts...); shown != one.shows {
			t.Errorf("%q\nshowed %q\n  want %q", one.texts, shown, one.shows)
		}
	}
}

// exit and set -e leave the shell, with the status and the trap of its end.
func TestSessionIsLeft(t *testing.T) {
	for _, one := range []struct {
		texts  []string
		status int
		shows  string
	}{
		{texts: []string{"trap 'echo bye' EXIT", "exit 3"}, status: 3, shows: "bye\n"},
		{texts: []string{"set -e", "false"}, status: 1},
		{texts: []string{"kill $$"}, status: 143},
		{texts: []string{"echo x; exit; echo y"}, shows: "x\n"},
	} {
		session, terminal := newTestSession(t, nil)
		for i, text := range one.texts {
			_, left, err := session.Run(t.Context(), text+"\n")
			if err != nil || left != (i == len(one.texts)-1) {
				t.Errorf("%q: left %t, %v", text, left, err)
			}
		}
		if status, err := session.Close(t.Context()); status != one.status || err != nil || terminal.String() != one.shows {
			t.Errorf("%q: status %d, want %d, %v, showed %q", one.texts, status, one.status, err, terminal.String())
		}
	}
	session, terminal := newTestSession(t, nil)
	typeAll(t, session, terminal, "trap 'echo bye' EXIT", "false")
	if status, err := session.Close(t.Context()); status != 1 || err != nil || terminal.String() != "bye\n" {
		t.Errorf("left without exit: status %d, %v, showed %q", status, err, terminal.String())
	}
}

// Whether a command goes on in the next line.
func TestSessionNeedsMore(t *testing.T) {
	session, _ := newTestSession(t, nil)
	for text, more := range map[string]bool{
		"echo x": false, "echo 'x": true, "echo \"x": true, "echo $(ls": true, "for i in 1 2": true, "for i in 1 2; do": true, "for i in 1 2; do echo $i; done": false, "if true": true, "ls |": true, "true &&": true,
		"cat << END": true, "cat << END\nx": true, "cat << END\nx\nEND": false, "echo \\": true, "f() {": true, "fi": false, "": false, "# it's": false, "echo ${x": true,
	} {
		if got := session.NeedsMore(text + "\n"); got != more {
			t.Errorf("%q: goes on %t, want %t", text, got, more)
		}
	}
}

// A command that a test ends: it says when it begins, and when it is told to end.
type testHold struct {
	begun, ended, stopped chan struct{}
}

func newTestHold() *testHold {
	return &testHold{begun: make(chan struct{}, 1), ended: make(chan struct{}, 1), stopped: make(chan struct{}, 1)}
}

func (self *testHold) run(ctx context.Context, _ *Call) int {
	self.begun <- struct{}{}
	<-ctx.Done()
	self.ended <- struct{}{}
	return 0
}

// A terminal at which nobody types, whose reads can be told to end.
func (self *testHold) Read([]byte) (int, error) {
	self.begun <- struct{}{}
	<-self.stopped
	return 0, os.ErrDeadlineExceeded
}

func (self *testHold) SetReadDeadline(at time.Time) error {
	select {
	case self.stopped <- struct{}{}:
	default:
	}
	if at.IsZero() {
		<-self.stopped
	}
	return nil
}

// A command that is ended leaves the shell as it was before, with 130 in $?.
func TestSessionGoesOnAfterAnInterrupt(t *testing.T) {
	why := errors.New("the person ended it")
	for _, text := range []string{"f", "hold", "cat", "read y", "hold | cat", "(hold)", "echo $(hold)", "source <(hold)", "for i in 1 2; do hold; done", "trap 'echo wrong' RETURN; f"} {
		hold := newTestHold()
		session, terminal := newTestSession(t, func(args *Args) {
			args.Commands = map[string]Command{"hold": hold.run}
			args.Stdin.(*testTerminal).reader = hold
		})
		typeAll(t, session, terminal, "x=1; f() { local x=2; hold; hold; }")
		ctx, stop := context.WithCancelCause(t.Context())
		go func() {
			<-hold.begun
			stop(why)
		}()
		if status, left, err := session.Run(ctx, text+"\n"); status != StatusInterrupted || left || err != why {
			t.Errorf("%s: status %d, left %t, %v", text, status, left, err)
		}
		if shown := typeAll(t, session, terminal, "echo $? $x; pwd", "echo $?"); shown != "130 1\n/tmp/w\n0\n" {
			t.Errorf("%s: then %q", text, shown)
		}
	}
	// one that never looks up is ended between its commands
	session, _ := newTestSession(t, nil)
	ctx, stop := context.WithCancelCause(t.Context())
	stop(why)
	if status, left, err := session.Run(ctx, "while :; do :; done\n"); status != StatusInterrupted || left || err != why {
		t.Errorf("status %d, left %t, %v", status, left, err)
	}
}

// What runs in the background goes on after its line, whatever ends the next, and ends with the shell.
func TestSessionRunsInTheBackground(t *testing.T) {
	hold := newTestHold()
	session, terminal := newTestSession(t, func(args *Args) { args.Commands = map[string]Command{"hold": hold.run} })
	typeAll(t, session, terminal, "hold & true")
	<-hold.begun
	ctx, stop := context.WithCancel(t.Context())
	stop()
	session.Run(ctx, "echo ended\n")
	if shown := typeAll(t, session, terminal, "jobs"); session.RunningCount() != 1 || !strings.Contains(shown, "hold") {
		t.Errorf("%d run, jobs %q", session.RunningCount(), shown)
	}
	if _, err := session.Close(t.Context()); err != nil {
		t.Error(err)
	}
	<-hold.ended
}

// On a person's terminal: commands read what is typed as they ask for it, read shows its question and hides a secret, and
// ls sets names out in columns.
func TestSessionIsOnATerminal(t *testing.T) {
	session, terminal := newTestSession(t, func(args *Args) {
		args.Columns = func() int { return 30 }
		args.Stdin.(*testTerminal).reader = &testLines{lines: []string{"one\n", "two\n", "three\n", "four\n"}}
	})
	for _, one := range []struct {
		text  string
		shows string
	}{
		{text: "read -p 'Name? ' x; echo $x", shows: "Name? one\n"},
		{text: "read -sp 'Secret? ' x; echo $x", shows: "Secret? two\n"},
		{text: "head -n 1; echo; cat", shows: "three\n\nfour\n"},
		{text: "[ -t 0 ] && [ -t 1 ] && [ -t 2 ]; echo $?; echo x | { [ -t 0 ]; echo $?; }; x=$([ -t 1 ]; echo $?); echo $x", shows: "0\n1\n1\n"},
		{text: "mkdir l; cd l; touch a b c 'd e'; ls; ls | cat; ls > out; cat out", shows: " a   b\t c  'd e'\na\nb\nc\nd e\na\nb\nc\nd e\nout\n"},
		{text: "bash; echo $?", shows: "bash: this is a shell to type in already; exit leaves it\n1\n"},
	} {
		if shown := typeAll(t, session, terminal, one.text); shown != one.shows {
			t.Errorf("%s\nshowed %q\n  want %q", one.text, shown, one.shows)
		}
	}
	if !slices.Equal(terminal.echoes, []bool{false, true}) {
		t.Errorf("the echo was %v", terminal.echoes)
	}
}

// The caller's commands take the place of bash's own, and hear of a crash before it goes on.
func TestSessionTakesTheCallersCommands(t *testing.T) {
	crashed := false
	session, terminal := newTestSession(t, func(args *Args) {
		args.Builtins = map[string]Command{"help": func(_ context.Context, call *Call) int {
			return call.print("help of %s\n", strings.Join(call.Args, " "))
		}}
		args.Commands = map[string]Command{"crash": func(context.Context, *Call) int { panic("it broke") }}
		args.Crashed = func() { crashed = true }
	})
	if shown := typeAll(t, session, terminal, "help sort; type help"); shown != "help of sort\nhelp is a shell builtin\n" {
		t.Errorf("showed %q", shown)
	}
	defer func() {
		if cause := recover(); cause != "it broke" || !crashed {
			t.Errorf("recovered %v, told %t", cause, crashed)
		}
	}()
	session.Run(t.Context(), "crash\n")
}

// What a word may become: a command where one stands, and a name of a file or folder elsewhere, quoted as it was begun.
func TestSessionCompletes(t *testing.T) {
	session, terminal := newTestSession(t, nil)
	typeAll(t, session, terminal, "rm -rf *; mkdir -p docs 'my notes/deep'; touch 'my notes/a b.md' 'my notes/a c.md' plan.md .hidden \"it's\" $'odd\\nname'; myfunction() { :; }")
	for _, one := range []struct {
		text  string
		begin int
		// Each choice's text with what ends it.
		choices []string
	}{
		{text: "myfun", choices: []string{"myfunction "}},
		{text: "ls; md5", begin: 4, choices: []string{"md5sum "}},
		{text: "echo $(md5", begin: 7, choices: []string{"md5sum "}},
		{text: "echo `md5", begin: 6, choices: []string{"md5sum "}},
		{text: "if md5", begin: 3, choices: []string{"md5sum "}},
		{text: "x=1 md5", begin: 4, choices: []string{"md5sum "}},
		{text: "cat pl", begin: 4, choices: []string{"plan.md "}},
		{text: "cat ./pl", begin: 4, choices: []string{"./plan.md "}},
		{text: "cat /tmp/w/pl", begin: 4, choices: []string{"/tmp/w/plan.md "}},
		{text: "cat < pl", begin: 6, choices: []string{"plan.md "}},
		{text: "cat m", begin: 4, choices: []string{`my\ notes/`}},
		{text: `cat my\ notes/a`, begin: 4, choices: []string{`my\ notes/a\ b.md `, `my\ notes/a\ c.md `}},
		{text: `cat "my notes/a`, begin: 4, choices: []string{`"my notes/a b.md" `, `"my notes/a c.md" `}},
		{text: `cat 'my notes/a`, begin: 4, choices: []string{`'my notes/a b.md' `, `'my notes/a c.md' `}},
		{text: "cat it", begin: 4, choices: []string{`it\'s `}},
		{text: "cat 'it"}, {text: "cat od"}, {text: "cat $x"}, {text: "cat x # pl"}, {text: ""}, {text: "nosuchcommand"},
		{text: "ls .h", begin: 3, choices: []string{".hidden "}},
		{text: "cd ", begin: 3, choices: []string{"docs/", `my\ notes/`}},
		{text: "tar --file=pl", begin: 4, choices: []string{"--file=plan.md "}},
		{text: "x=pl", choices: []string{"x=plan.md "}},
		{text: "do", choices: []string{"do ", "done "}},
		{text: "mail li", begin: 5, choices: []string{"list "}},
	} {
		found := session.Complete(t.Context(), one.text, func(before []string) []string {
			if slices.Equal(before, []string{"mail"}) {
				return []string{"list", "send"}
			}
			return nil
		})
		choices := []string{}
		for _, choice := range found.Choices {
			choices = append(choices, choice.Text+choice.Ends)
		}
		if !slices.Equal(choices, one.choices) || 0 < len(choices) && found.Begin != one.begin {
			t.Errorf("%q: at %d, %q\nwant at %d, %q", one.text, found.Begin, choices, one.begin, one.choices)
		}
	}
}

// Each command that is here stands once in a list for a person, and none that isn't.
func TestCommandGroupsHaveEveryCommand(t *testing.T) {
	counts := map[string]int{}
	for _, group := range CommandGroups() {
		if len(group.Names) == 0 {
			t.Errorf("%s has none", group.Name)
		}
		for _, name := range group.Names {
			counts[name] += 1
			if !IsBuiltin(name) && !slices.Contains(CommandNames(), name) {
				t.Errorf("%s is no command", name)
			}
		}
	}
	for _, name := range CommandNames() {
		if counts[name] != 1 && !strings.Contains(name, " ") {
			t.Errorf("%s stands %d times", name, counts[name])
		}
	}
	for _, kind := range commandKinds {
		for _, name := range kind.Names {
			if !slices.Contains(CommandNames(), name) {
				t.Errorf("%s: %s is no command", kind.Name, name)
			}
		}
	}
}

// A command that takes no words answers --help with its help alone.
func TestHelpOfACommandWithoutWords(t *testing.T) {
	session, terminal := newTestSession(t, nil)
	for name, words := range map[string]string{"whoami": "[OPTION]...", "logname": "[OPTION]"} {
		if shown := typeAll(t, session, terminal, name+" --help; echo status $?"); shown != "Usage: "+name+" "+words+"\n\n      --help\n      --version\nstatus 0\n" {
			t.Errorf("%s says %q", name, shown)
		}
	}
}

// Each command says what it does, and an option that it names is one that it takes.
func TestEveryCommandHasHelp(t *testing.T) {
	session, terminal := newTestSession(t, func(args *Args) {
		args.Builtins = map[string]Command{"help": func(ctx context.Context, call *Call) int { return call.Help(ctx, call.Args[0]) }}
	})
	for _, group := range CommandGroups() {
		for _, name := range group.Names {
			shown := typeAll(t, session, terminal, "help "+name+"; echo status $?")
			if !strings.HasSuffix(shown, "\nstatus 0\n") || strings.Count(shown, "\n") < 3 {
				t.Errorf("%s says %q", name, shown)
			}
		}
	}
	for name, text := range commandTexts {
		for line := range strings.SplitSeq(text, "\n") {
			if 80 < len(line) {
				t.Errorf("%s: %q is long", name, line)
			}
			option, isOption := strings.CutPrefix(line, "  -")
			if !isOption {
				continue
			}
			word, _, _ := strings.Cut(option, " ")
			shown := typeAll(t, session, terminal, name+" -"+strings.NewReplacer("=pattern", "=x", "=n", "=1").Replace(word)+" 1 < /dev/null")
			for _, refusal := range []string{"invalid option", "unrecognized option", "Illegal option", "Invalid argument"} {
				if strings.Contains(shown, refusal) {
					t.Errorf("%s -%s: %q", name, word, shown)
				}
			}
		}
	}
}
