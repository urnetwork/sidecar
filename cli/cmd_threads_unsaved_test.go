package cli

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A daemon that keeps folders of sessions, as the person's terminal asks it.
type testUrKept struct {
	t *testing.T
	// What the daemon answers.
	kept     *sidecar.HarnessKept
	countErr error
	listErr  error
	requests []*sidecar.DaemonApprovalsAppItem
	heldErr  error
	// The daemon answers for the requests and says that it couldn't read them.
	requestsUnread bool

	push    *sidecar.HarnessKeptPush
	refusal *sidecar.GitHostRefusal
	// How often each was asked, and the acts it took: the method, the folder, the repository and the digest.
	asked map[string]int
	acts  [][4]string
	cli   *urCli
	tty   *testTty
}

func newTestUrKept(t *testing.T) *testUrKept {
	self := &testUrKept{t: t, asked: map[string]int{}, kept: &sidecar.HarnessKept{Folders: []*sidecar.HarnessKeptFolder{}}}
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range []string{sidecar.ThreadDaemonList, sidecar.DaemonMethodKeptCount, sidecar.DaemonMethodKeptList,
			sidecar.DaemonMethodKeptPush, sidecar.DaemonMethodKeptSend, sidecar.DaemonMethodKeptDelete, sidecar.DaemonMethodApprovalsAppRequests} {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				return self.answer(name, call)
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	self.cli, _, _ = newTestUrCli(started.socketPath)
	return self
}

func (self *testUrKept) answer(name string, call *sidecar.DaemonCall) (any, error) {
	self.asked[name] += 1
	if name == sidecar.DaemonMethodApprovalsAppRequests {
		return &sidecar.DaemonApprovalsAppReply{Items: self.requests, Unread: self.requestsUnread}, self.heldErr
	}
	params, reply := &sidecar.DaemonKeptParams{}, &sidecar.DaemonKeptReply{}
	act := name == sidecar.DaemonMethodKeptSend || name == sidecar.DaemonMethodKeptDelete
	if act != call.Confirmed {
		return nil, sidecar.ErrHarnessPersonOnly
	}
	switch name {
	case sidecar.ThreadDaemonList:
		return &sidecar.ThreadReview{}, nil
	case sidecar.DaemonMethodKeptCount:
		reply.Count = len(self.kept.Folders)
		return reply, self.countErr
	case sidecar.DaemonMethodKeptList:
		reply.Kept = self.kept
		return reply, self.listErr
	}
	if err := json.Unmarshal(call.Params, params); err != nil {
		return nil, err
	}
	if act {
		self.acts = append(self.acts, [4]string{name, params.Id, params.Directory, params.Digest})
	}
	if reply.Refusal = self.refusal; reply.Refusal == nil && name != sidecar.DaemonMethodKeptDelete {
		reply.Push = self.push
		if name == sidecar.DaemonMethodKeptSend {
			reply.Push = &sidecar.HarnessKeptPush{Removed: true}
		}
	}
	return reply, nil
}

// Runs ur threads with args, the person answering with answer.
func (self *testUrKept) run(answer string, args ...string) (code int, out string, errs string) {
	self.t.Helper()
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	self.cli.stdout, self.cli.stderr = stdout, stderr
	self.tty = &testTty{lines: []string{answer}}
	self.cli.openTty = func() (urTty, error) { return self.tty, nil }
	code = self.cli.main(self.t.Context(), append([]string{"ur", "threads"}, args...))
	return code, stdout.String(), stderr.String()
}

func (self *testUrKept) wants(what string, text string, wants ...string) {
	self.t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			self.t.Errorf("%s doesn't say %q: %q", what, want, text)
		}
	}
}

// Somebody may wipe the computer on the word of ur threads, so it says that nothing is left only where that was read
// (owner decision 1273).
func TestUrThreadsNeverSaysNothingIsLeftUnread(t *testing.T) {
	kept := newTestUrKept(t)
	const nothing = "Nothing left behind"
	if code, out, errs := kept.run(""); code != urExitOk || !strings.Contains(out, nothing) || kept.asked[sidecar.DaemonMethodKeptCount] != 1 {
		t.Fatalf("all saved: %d %q %q", code, out, errs)
	}
	kept.countErr = sidecar.ErrHarnessKeptUnread
	code, out, _ := kept.run("")
	kept.wants("a count that can't be told", out, "Couldn't check for unsaved work")
	if code != urExitOk || strings.Contains(out, nothing) || kept.asked[sidecar.DaemonMethodKeptCount] != 3 {
		t.Errorf("%d %q after %v", code, out, kept.asked)
	}
	kept.countErr = sidecar.ErrDaemonMethodPersonOnly
	if _, out, _ = kept.run(""); strings.Contains(out, nothing) || strings.Contains(out, "nsaved") {
		t.Errorf("an agent's shell reads %q", out)
	}
	kept.countErr, kept.kept.Folders = nil, []*sidecar.HarnessKeptFolder{{Id: "a"}, {Id: "b"}}
	_, out, _ = kept.run("")
	kept.wants("two folders", out, "Unsaved work (2)", "ur threads unsaved")
	if strings.Contains(out, nothing) {
		t.Errorf("two folders: %q", out)
	}
	// a message that a run would send and that waits for the person's yes counts, and another request doesn't
	kept.kept.Folders, kept.requests = nil, []*sidecar.DaemonApprovalsAppItem{{Kind: "bash"}}
	if _, out, _ = kept.run(""); !strings.Contains(out, nothing) {
		t.Errorf("a request that is no message: %q", out)
	}
	if name := protocol.SidecarActionKind_name[int32(sidecar.SidecarActionDeliveryReview)]; name != "SIDECAR_ACTION_KIND_"+strings.ToUpper(urHeldMessageKind) {
		t.Fatalf("a message that waits is a request of the kind %s", name)
	}
	kept.requests = append(kept.requests, &sidecar.DaemonApprovalsAppItem{Kind: urHeldMessageKind})
	_, out, _ = kept.run("")
	kept.wants("a message that waits", out, "1 message", "ur approve")
	if strings.Contains(out, nothing) {
		t.Errorf("a message that waits: %q", out)
	}
	// a daemon that couldn't read them says so in its answer, whose list is empty then
	kept.requests, kept.requestsUnread = nil, true
	_, out, _ = kept.run("")
	kept.wants("requests that the daemon couldn't read", out, "Couldn't check for messages")
	if strings.Contains(out, nothing) {
		t.Errorf("requests that the daemon couldn't read: %q", out)
	}
	kept.requestsUnread, kept.heldErr = false, errors.New("synthetic")
	_, out, _ = kept.run("")
	kept.wants("requests that can't be read", out, "Couldn't check for messages")
	if strings.Contains(out, nothing) {
		t.Errorf("requests that can't be read: %q", out)
	}
	// a list that can't be read is no empty one either
	kept.listErr = sidecar.ErrHarnessKeptUnread
	if code, out, errs := kept.run("", "unsaved"); code == urExitOk || out != "" || !strings.Contains(errs, "couldn't check for unsaved work") {
		t.Errorf("an unread list: %d %q %q", code, out, errs)
	}
}

func testUrKeptFolder() *sidecar.HarnessKeptFolder {
	return &sidecar.HarnessKeptFolder{Id: "run-1", Path: "/home/test/run-1", Name: "Fix the\x1b[2J parser", KeptMs: 1, Unread: true, Repositories: []*sidecar.HarnessKeptRepository{
		{Directory: "app", Remote: "code.example/acme/app", Host: "code.example", CommitCount: 2, FileCount: 1, Way: sidecar.HarnessKeptPushes},
		{Directory: "notes", Remote: "ur://repo/notes", CommitCount: 1, Way: sidecar.HarnessKeptSaves},
		{Directory: ".", FileCount: 3, Way: sidecar.HarnessKeptStays},
	}}
}

// The list says what of each repository isn't saved and what becomes of it, and a delete names all of it before it asks.
func TestUrThreadsUnsavedListsAndDeletes(t *testing.T) {
	kept := newTestUrKept(t)
	if code, out, errs := kept.run("", "unsaved"); code != urExitOk || out != "Everything is saved.\n" {
		t.Fatalf("nothing kept: %d %q %q", code, out, errs)
	}
	kept.kept.Folders, kept.kept.DiskLow = []*sidecar.HarnessKeptFolder{testUrKeptFolder()}, true
	code, out, errs := kept.run("", "unsaved")
	if code != urExitOk || strings.Contains(out, "\x1b") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	repositories := []string{"app  code.example/acme/app: 2 commits, 1 changed file", "notes  ur://repo/notes: 1 commit", ".  made in this session: 3 changed files"}
	kept.wants("the list", out, append(repositories, "run-1", "/home/test/run-1", "little room", "there may be more", "Saves by itself soon", "Only in this folder",
		"ur threads unsaved push run-1 --repo='app'")...)

	for _, answer := range []string{"n", "", "y"} {
		if len(kept.acts) != 0 {
			t.Errorf("before the yes it deleted %v", kept.acts)
		}
		if code, out, errs := kept.run(answer, "unsaved", "delete", "run-1"); code != urExitOk {
			t.Errorf("answered %q: %d %q %q", answer, code, out, errs)
		}
		kept.wants("the question", kept.tty.written.String(), append(repositories, "can't be brought back", "there may be more", "Delete this folder?")...)
	}
	if !slices.Equal(kept.acts, [][4]string{{sidecar.DaemonMethodKeptDelete, "run-1", "", ""}}) {
		t.Errorf("after the yes it deleted %v", kept.acts)
	}
	kept.acts = nil
	kept.cli.openTty = func() (urTty, error) { return nil, errors.New("no terminal") }
	if code := kept.cli.main(t.Context(), []string{"ur", "threads", "unsaved", "delete", "run-1"}); code == urExitOk || len(kept.acts) != 0 {
		t.Errorf("without a terminal: %d %v", code, kept.acts)
	}
	if code, _, errs := kept.run("y", "unsaved", "delete", "run-2"); code == urExitOk || len(kept.acts) != 0 || !strings.Contains(errs, "no unsaved work is kept under that id") {
		t.Errorf("another id: %d %v %q", code, kept.acts, errs)
	}
}

// A push shows every line of its page, sends what was shown by its digest alone, and only after a yes.
func TestUrThreadsUnsavedPushSendsWhatWasShown(t *testing.T) {
	kept := newTestUrKept(t)
	kept.kept.Folders = []*sidecar.HarnessKeptFolder{testUrKeptFolder()}
	value := func(texts ...string) []*sidecar.ApprovalNoteValue {
		values := []*sidecar.ApprovalNoteValue{}
		for _, text := range texts {
			values = append(values, &sidecar.ApprovalNoteValue{Kind: sidecar.ApprovalValueCode, Text: text})
		}
		return values
	}
	kept.push = &sidecar.HarnessKeptPush{Digest: "shown", Page: &sidecar.ApprovalPage{
		Meanings: []*sidecar.ApprovalNote{{Text: "It sends commits to a host outside URnetwork."}},
		Warnings: []*sidecar.ApprovalNote{{Text: "The host runs files of this push."}},
		Lines: []*sidecar.ApprovalLine{
			{Id: sidecar.ApprovalLineRepository, Name: "push.repository", Values: value("code.example/acme/app")},
			{Id: sidecar.ApprovalLineCommits, Name: "push.updates[0].commits", Values: value("Fix it", "Add \x1b[2Ja test"), Outside: true},
			{Name: "push.new_field", Values: value("something new")},
		},
	}}
	shown := []string{"It sends commits to a host outside URnetwork.", "! The host runs files of this push.", "Repository: code.example/acme/app",
		"Their titles (not ur's words):", "    Fix it", "push.new_field: something new", "Push?"}
	if code, out, errs := kept.run("n", "unsaved", "push", "run-1"); code != urExitOk || len(kept.acts) != 0 || !strings.Contains(out, "nothing was pushed") {
		t.Errorf("a no: %d %v %q %q", code, kept.acts, out, errs)
	}
	kept.wants("the terminal", kept.tty.written.String(), shown...)
	if strings.Contains(kept.tty.written.String(), "\x1b") {
		t.Errorf("a commit's title reaches the terminal as it is: %q", kept.tty.written.String())
	}
	code, out, errs := kept.run("y", "unsaved", "push", "run-1", "--repo=app")
	if code != urExitOk || !slices.Equal(kept.acts, [][4]string{{sidecar.DaemonMethodKeptSend, "run-1", "app", "shown"}}) {
		t.Errorf("a yes: %d %v %q", code, kept.acts, errs)
	}
	kept.wants("a push", out, "Pushed code.example/acme/app", "The folder is gone too")

	// what can't be shown whole, what the host has already, and a refusal are never sent
	kept.acts = nil
	kept.push.Page.Reasons = []*sidecar.ApprovalNote{{Text: "a field this version doesn't know"}}
	if code, _, errs := kept.run("y", "unsaved", "push", "run-1"); code == urExitOk || !strings.Contains(errs, "a field this version doesn't know") {
		t.Errorf("a page not whole: %d %q", code, errs)
	}
	kept.push = &sidecar.HarnessKeptPush{Removed: true}
	if code, out, errs := kept.run("y", "unsaved", "push", "run-1"); code != urExitOk || !strings.Contains(out, "already has every commit") {
		t.Errorf("nothing to push: %d %q %q", code, out, errs)
	}
	kept.refusal = &sidecar.GitHostRefusal{Code: sidecar.HarnessKeptCodeNotListed, Message: "Add it under Git and sign-ins first."}
	if code, _, errs := kept.run("y", "unsaved", "push", "run-1"); code == urExitOk || !strings.Contains(errs, "ur git-host allow") {
		t.Errorf("a repository that isn't on the list: %d %q", code, errs)
	}
	for _, directory := range []string{"elsewhere", "../app"} {
		if code, _, errs := kept.run("y", "unsaved", "push", "run-1", "--repo="+directory); code == urExitOk || !strings.Contains(errs, "no such repository") {
			t.Errorf("%s: %d %q", directory, code, errs)
		}
	}
	if len(kept.acts) != 0 {
		t.Errorf("it sent %v", kept.acts)
	}
}
