package urbash

import (
	"bytes"
	"context"
	"errors"
	"path"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// A shell over a network, in which a test types.
type fakeSession struct {
	*Session
	evs    *fakeEvs
	screen *bytes.Buffer
	now    time.Time
}

func newFakeSession(t *testing.T, mail Mail) *fakeSession {
	t.Helper()
	shell := &fakeSession{evs: newFakeEvs(), screen: &bytes.Buffer{}, now: time.Unix(1700000000, 0)}
	session, err := NewSession(t.Context(), &Args{Evs: shell.evs, Mail: mail, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Dir: "/evs/notes", Now: func() time.Time { return shell.now }, Stdout: shell.screen, Stderr: shell.screen})
	if err != nil {
		t.Fatal(err)
	}
	shell.Session = session
	return shell
}

// Types a command, and answers what it shows and why it was ended.
func (self *fakeSession) types(t *testing.T, text string) (shown string, err error) {
	t.Helper()
	self.screen.Reset()
	ctx, stop := context.WithCancelCause(t.Context())
	defer stop(nil)
	_, _, err = self.Run(ctx, stop, text+"\n")
	return self.screen.String(), err
}

// Each command finds the repositories, folders and mail that are there when it begins, and still writes over nobody's
// newer version of what the shell read.
func TestSessionFindsTheNetworkAsItIs(t *testing.T) {
	mail := &fakeMail{}
	shell := newFakeSession(t, mail)
	theirs := func() { shell.evs.put(notesId, "todo.md", "theirs\n") }
	for _, one := range []struct {
		meanwhile func()
		text      string
		shows     string
	}{
		{text: "ls; ls /evs | wc -l", shows: "2026\ntodo.md\n6\n"},
		{meanwhile: func() { shell.evs.put(notesId, "fresh", "new\n") }, text: "ls; cat fresh", shows: "2026\nfresh\ntodo.md\nnew\n"},
		{meanwhile: func() {
			shell.evs.repos = append(slices.Clone(shell.evs.repos), &Repo{Id: codeId, Name: "code"})
			shell.evs.put(codeId, "main.go", "package main\n")
		}, text: "cat /evs/code/main.go", shows: "package main\n"},
		{text: "cat todo.md", shows: "oil the lamps\nfix the gate\n"},
		{meanwhile: theirs, text: "echo mine > todo.md", shows: "bash: todo.md: someone changed it since it was read, so it wasn't saved\n"},
		{text: "cat todo.md; echo mine > todo.md; cat todo.md", shows: "theirs\nmine\n"},
		{text: "echo more >> todo.md; cat todo.md", shows: "mine\nmore\n"},
		{text: "ls /evs/mail/sam | wc -l", shows: "4\n"},
		{text: "mkdir -p x; cd x", shows: ""},
		{text: "pwd; ls ..", shows: "/evs/notes/x\n2026\nfresh\ntodo.md\nx\n"},
	} {
		if one.meanwhile != nil {
			one.meanwhile()
		}
		if shown, err := shell.types(t, one.text); err != nil || shown != one.shows {
			t.Errorf("%s\nshows %q\n want %q, %v", one.text, shown, one.shows, err)
		}
	}
	// the mailbox is read again once what was read of it is old
	before := fakeMessages
	defer func() { fakeMessages = before }()
	fakeMessages = append([]*Message{{Id: "202612/m7", Thread: "t9", Time: time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC), From: "sam@plum.example", Subject: "Gate", ByteCount: 10}}, before...)
	for i, count := range []string{"4\n", "5\n"} {
		if shown, err := shell.types(t, "ls /evs/mail/sam | wc -l"); err != nil || shown != count {
			t.Errorf("mail, look %d: %q, want %q, %v", i, shown, count, err)
		}
		shell.now = shell.now.Add(DefaultSettings().MailAge)
	}
}

// A buffer stays open from one command to the next, and what it still holds when the shell is left is dropped and said.
func TestSessionKeepsABuffer(t *testing.T) {
	shell := newFakeSession(t, nil)
	for _, one := range []struct {
		text   string
		count  int
		isOpen bool
		pushes []string
	}{
		{text: "buffer", isOpen: true},
		{text: "echo a > a", count: 1, isOpen: true},
		{text: "cat a > b; rm todo.md", count: 3, isOpen: true},
		{text: "sync", pushes: []string{"notes: a b -todo.md"}},
		{text: "echo c > c", pushes: []string{"notes: a b -todo.md", "notes: c"}},
		{text: "buffer; echo d > d; echo e > e", count: 2, isOpen: true, pushes: []string{"notes: a b -todo.md", "notes: c"}},
	} {
		shown, err := shell.types(t, one.text)
		if count, isOpen := shell.Buffered(); err != nil || shown != "" || count != one.count || isOpen != one.isOpen || !slices.Equal(shell.evs.pushes, one.pushes) {
			t.Errorf("%s: holds %d, open %t, pushed %q, shows %q, %v", one.text, count, isOpen, shell.evs.pushes, shown, err)
		}
	}
	shell.screen.Reset()
	if status, err := shell.Close(t.Context()); status != 1 || err != nil || shell.screen.String() != "bash: the shell ended before sync, so 2 changes weren't saved\n" || len(shell.evs.pushes) != 2 {
		t.Errorf("left with %d, %v, %q, pushed %q", status, err, shell.screen, shell.evs.pushes)
	}
}

// A no to replacing many files ends the command that asked, and nothing else. Each command may replace as many by itself
// as a script, and a yes is for one command.
func TestANoEndsTheCommandAlone(t *testing.T) {
	refused := errors.New("the person has to allow this first")
	shell := newFakeSession(t, nil)
	for i := range 160 {
		shell.evs.put(notesId, path.Join("many", strconv.Itoa(100+i)), "text\n")
	}
	for _, one := range []struct {
		text    string
		refuses error
		asked   []int
	}{
		{text: "rm many/1[0-3]?"},
		{text: "rm many/1[4-7]?"},
		{text: "rm many/1[89]? many/2??; echo went on > after", refuses: refused, asked: []int{80}},
		{text: "rm many/1[89]? many/20? many/21? many/22? many/23?", asked: []int{80, 60}},
		{text: "for f in many/*; do echo x > $f; done", asked: []int{80, 60}},
	} {
		shell.evs.refuses = one.refuses
		if shown, err := shell.types(t, one.text); err != one.refuses || !slices.Equal(shell.evs.asked, one.asked) {
			t.Errorf("%s: %v, asked %v, want %v, shows %.200q", one.text, err, shell.evs.asked, one.asked, shown)
		}
	}
	if shell.evs.text(notesId, "after") != "(none)" {
		t.Error("the command went on after a no")
	}
}
