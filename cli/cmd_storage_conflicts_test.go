package cli

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// storage.conflicts and its two acts, scripted, each call kept.
type testUrStorageConflicts struct {
	stateLock sync.Mutex
	conflicts []*sidecar.DaemonStorageConflict
	calls     []*testUrStorageCall
}

func (self *testUrStorageConflicts) methods() []*sidecar.DaemonMethod {
	method := func(name string, confirm bool, reply func() *sidecar.DaemonStorageConflictsReply) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.calls = append(self.calls, &testUrStorageCall{method: name, confirmed: call.Confirmed, params: append(json.RawMessage{}, call.Params...)})
			return reply(), nil
		}}
	}
	return []*sidecar.DaemonMethod{
		method(sidecar.DaemonMethodStorageConflicts, false, func() *sidecar.DaemonStorageConflictsReply {
			return &sidecar.DaemonStorageConflictsReply{Conflicts: self.conflicts}
		}),
		method(sidecar.DaemonMethodStorageConflictsSave, false, func() *sidecar.DaemonStorageConflictsReply {
			return &sidecar.DaemonStorageConflictsReply{Files: []string{"/saved/mine.md", "/saved/theirs.md"}}
		}),
		method(sidecar.DaemonMethodStorageConflictsTake, true, func() *sidecar.DaemonStorageConflictsReply {
			return &sidecar.DaemonStorageConflictsReply{Path: "docs/plan.md"}
		}),
	}
}

// The params of the calls of method.
func (self *testUrStorageConflicts) paramsOf(t *testing.T, method string) []*sidecar.DaemonStorageConflictParams {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	sent := []*sidecar.DaemonStorageConflictParams{}
	for _, call := range self.calls {
		if call.method == method {
			params := &sidecar.DaemonStorageConflictParams{}
			if err := json.Unmarshal(call.params, params); err != nil {
				t.Fatal(err)
			}
			sent = append(sent, params)
		}
	}
	return sent
}

// ur storage conflicts shows both versions of each file, save names a folder the daemon can find, and take asks with both
// versions and what is given up, sends the version it showed, and sends nothing after a no.
func TestUrStorageConflicts(t *testing.T) {
	queueId, repoId := sidecar.NewId(), sidecar.NewId()
	conflict := &sidecar.DaemonStorageConflict{
		QueueId: queueId, RepoId: repoId, Path: "docs/plan\x1b[2J.md", Reason: sidecar.EvsUnsettledReasonChanged, MadeMs: 1767312000000, ByteCount: 2048,
		Theirs: &sidecar.DaemonStorageConflictTheirs{Version: 7, TimeMs: 1767315600000, Device: "nas"},
	}
	storage := &testUrStorageConflicts{conflicts: []*sidecar.DaemonStorageConflict{conflict}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range storage.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	ur := func(answers []string, args ...string) (int, string, string, string) {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: answers}
		if answers != nil {
			cli.openTty = func() (urTty, error) { return tty, nil }
		}
		code := cli.main(context.Background(), append([]string{"ur", "storage", "conflicts"}, args...))
		return code, stdout.String(), stderr.String(), tty.written.String()
	}

	code, out, _, _ := ur(nil)
	for _, want := range []string{queueId.String(), "docs/plan[2J.md", repoId.String(), "changed here, 2026-01-02 00:00 UTC, 2 KiB", "changed by nas, 2026-01-02 01:00 UTC"} {
		if code != urExitOk || !strings.Contains(out, want) {
			t.Fatalf("exit %d, no %q in %q", code, want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Fatal("a file's name drives the terminal")
	}

	if code, out, stderr, _ := ur(nil, "save", queueId.String(), "here"); code != urExitOk || !strings.Contains(out, "saved /saved/mine.md") {
		t.Fatalf("save: exit %d, %q, %q", code, out, stderr)
	}
	if sent := storage.paramsOf(t, sidecar.DaemonMethodStorageConflictsSave); len(sent) != 1 || sent[0].QueueId != queueId ||
		!strings.HasSuffix(sent[0].Dir, "here") || len(sent[0].Dir) == len("here") {
		t.Fatalf("save sent %+v", sent)
	}

	if code, out, _, asked := ur([]string{"n"}, "take", queueId.String(), "theirs"); code != urExitOk || !strings.Contains(out, "nothing changed") ||
		!strings.Contains(asked, "It is only on this device and can't be brought back.") || !strings.Contains(asked, "changed by nas") {
		t.Fatalf("a no: exit %d, %q, asked %q", code, out, asked)
	}
	if code, _, stderr, _ := ur(nil, "take", queueId.String(), "mine"); code == urExitOk || !strings.Contains(stderr, "terminal") {
		t.Fatalf("no terminal: exit %d, %q", code, stderr)
	}
	if sent := storage.paramsOf(t, sidecar.DaemonMethodStorageConflictsTake); len(sent) != 0 {
		t.Fatalf("sent without a yes: %+v", sent)
	}
	if code, _, stderr, asked := ur([]string{"y"}, "take", queueId.String(), "mine"); code != urExitOk || !strings.Contains(asked, "Theirs stays among the file's old versions.") {
		t.Fatalf("mine: exit %d, %q, asked %q", code, stderr, asked)
	}
	if sent := storage.paramsOf(t, sidecar.DaemonMethodStorageConflictsTake); len(sent) != 1 || sent[0].Take != sidecar.EvsConflictMine ||
		sent[0].QueueId != queueId || sent[0].Version == nil || *sent[0].Version != 7 {
		t.Fatalf("mine sent %+v", sent)
	}

	// a path with no old versions, and a version that can't be read
	func() {
		storage.stateLock.Lock()
		defer storage.stateLock.Unlock()
		conflict.Theirs.Versionless = true
	}()
	if _, _, _, asked := ur([]string{"n"}, "take", queueId.String(), "mine"); !strings.Contains(asked, "theirs can't be brought back") {
		t.Fatalf("a path without old versions: asked %q", asked)
	}
	func() {
		storage.stateLock.Lock()
		defer storage.stateLock.Unlock()
		conflict.Theirs, conflict.HolderOffline = nil, true
	}()
	if code, _, stderr, _ := ur([]string{"y"}, "take", queueId.String(), "mine"); code == urExitOk || !strings.Contains(stderr, "can't be read now") {
		t.Fatalf("mine over an unread version: exit %d, %q", code, stderr)
	}
	if code, _, _, asked := ur([]string{"y"}, "take", queueId.String(), "theirs"); code != urExitOk || !strings.Contains(asked, "without seeing the other") {
		t.Fatalf("theirs unseen: exit %d, asked %q", code, asked)
	}
	if sent := storage.paramsOf(t, sidecar.DaemonMethodStorageConflictsTake); len(sent) != 2 || sent[1].Version != nil {
		t.Fatalf("theirs unseen sent %+v", sent)
	}
}

// A refused change says why, is sent again, saved or deleted, and is never taken: delete asks with what is lost, again only
// where it may arrive twice, and a file with two versions isn't deleted or sent again by them.
func TestUrStorageConflictsOfARefusedChange(t *testing.T) {
	refusedId, changedId, leftId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	refused := &sidecar.DaemonStorageConflict{
		QueueId: refusedId, RepoId: sidecar.NewId(), Path: "shared/plan.md", Reason: sidecar.EvsUnsettledReasonNotAllowed, Code: "SCOPE",
		Kind:    sidecar.EvsUnsettledKindFile,
		Choices: []string{sidecar.EvsConflictAgain, sidecar.EvsConflictDelete}, MadeMs: 1767312000000, ByteCount: 2048,
	}
	left := &sidecar.DaemonStorageConflict{
		QueueId: leftId, RepoId: sidecar.NewId(), Kind: sidecar.EvsUnsettledKindDeposit, Reason: sidecar.EvsUnsettledReasonUncertain,
		Choices: []string{sidecar.EvsConflictAgain, sidecar.EvsConflictDelete}, MadeMs: 1767312000000, ByteCount: 5,
	}
	storage := &testUrStorageConflicts{conflicts: []*sidecar.DaemonStorageConflict{refused, left, {
		QueueId: changedId, RepoId: sidecar.NewId(), Path: "own.md", Reason: sidecar.EvsUnsettledReasonChanged, MadeMs: 1767312000000,
		Theirs: &sidecar.DaemonStorageConflictTheirs{Version: 3},
	}}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range storage.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	ur := func(answer string, args ...string) (int, string, string, string) {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testTty{lines: []string{answer}}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(context.Background(), append([]string{"ur", "storage", "conflicts"}, args...))
		return code, stdout.String(), stderr.String(), tty.written.String()
	}
	if code, out, _, _ := ur(""); code != urExitOk || !strings.Contains(out, "refused: you may not write there any more") ||
		!strings.Contains(out, "something left for somebody else") || !strings.Contains(out, "ur storage conflicts again <id>") ||
		!strings.Contains(out, "ur storage conflicts delete <id>") || !strings.Contains(out, "ur storage conflicts take <id>") {
		t.Fatalf("the list: exit %d, %q", code, out)
	}
	for reason, words := range map[string]string{
		sidecar.EvsUnsettledReasonRepositoryGone: "isn't shared with this device any more", sidecar.EvsUnsettledReasonNoRoom: "no room",
		sidecar.EvsUnsettledReasonNotStorable: "this name in this place", sidecar.EvsUnsettledReasonFailed: "after several tries",
		sidecar.EvsUnsettledReasonRefused: "(VERSIONING)", "one this ur doesn't know": "(VERSIONING)",
	} {
		if line := urStorageConflictRefused(&sidecar.DaemonStorageConflict{Reason: reason, Code: "VERSIONING"}); !strings.Contains(line, words) {
			t.Errorf("%s: %q", reason, line)
		}
	}
	for _, args := range [][]string{{"take", refusedId.String(), "mine"}, {"take", refusedId.String(), "theirs"}, {"take", refusedId.String(), "both"}, {"delete", changedId.String()}, {"again", changedId.String()}} {
		if code, _, _, asked := ur("y", args...); code == urExitOk || asked != "" {
			t.Fatalf("%v: exit %d, asked %q", args, code, asked)
		}
	}
	if code, out, _, asked := ur("n", "delete", refusedId.String()); code != urExitOk || !strings.Contains(out, "nothing changed") ||
		!strings.Contains(asked, "It is only on this device and can't be brought back.") || !strings.Contains(asked, "you may not write there any more") {
		t.Fatalf("a no: exit %d, %q, asked %q", code, out, asked)
	}
	if sent := storage.paramsOf(t, sidecar.DaemonMethodStorageConflictsTake); len(sent) != 0 {
		t.Fatalf("sent without a yes: %+v", sent)
	}
	if code, out, stderr, _ := ur("y", "delete", refusedId.String()); code != urExitOk || !strings.Contains(out, "is deleted") {
		t.Fatalf("a yes: exit %d, %q, %q", code, out, stderr)
	}
	if sent := storage.paramsOf(t, sidecar.DaemonMethodStorageConflictsTake); len(sent) != 1 || sent[0].Take != sidecar.EvsConflictDelete ||
		sent[0].QueueId != refusedId || sent[0].Version != nil {
		t.Fatalf("delete sent %+v", sent)
	}
	if code, _, stderr, asked := ur("n", "again", refusedId.String()); code != urExitOk || asked != "" {
		t.Fatalf("again: exit %d, %q, asked %q", code, stderr, asked)
	}
	if code, out, _, asked := ur("n", "again", leftId.String()); code != urExitOk || !strings.Contains(out, "nothing changed") ||
		!strings.Contains(asked, "It may arrive twice.") {
		t.Fatalf("again for what may have arrived: exit %d, %q, asked %q", code, out, asked)
	}
	if sent := storage.paramsOf(t, sidecar.DaemonMethodStorageConflictsTake); len(sent) != 2 || sent[1].Take != sidecar.EvsConflictAgain ||
		sent[1].QueueId != refusedId || sent[1].Version != nil {
		t.Fatalf("again sent %+v", sent)
	}
}

// Each of the three is refused to an agent's shell by its row.
func TestUrStorageConflictsAreThePersonsAlone(t *testing.T) {
	for name, confirms := range map[string]bool{
		sidecar.DaemonMethodStorageConflicts: false, sidecar.DaemonMethodStorageConflictsSave: false, sidecar.DaemonMethodStorageConflictsTake: true,
	} {
		rule, ok := sidecar.DaemonMethodRuleOf(name)
		if !ok || rule.Confirms() != confirms || !sidecar.DaemonMethodRefusesAgents(name) {
			t.Errorf("%s: %+v", name, rule)
		}
	}
}
