//go:build !ios_extension && !sidecar_http && !js && !windows

// Exercise real worktree operations, the call recorder and the turn
// links without relying on a command string or its printed output.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Record a real tool result under its own call id, as the journal does.
func (self *gitTestToolWorld) recordFiles(id string, redactor func() (*Redactor, error)) *protocol.ToolCallBody {
	self.t.Helper()
	log := newHarnessTestRecordLog()
	recorder := newHarnessRecorder(&harnessRecorderArgs{Writer: func() (RecordWriter, error) { return log, nil }, Redactor: redactor}, &harnessSessionJournal{})
	entry := NewHarnessPiMessageEntry("result", "", time.Time{}, NewHarnessPiToolResultMessage(id, HarnessToolGit, nil, nil, false, 0))
	node := &HarnessJournalNode{RunId: self.run.Id(), AgentId: self.run.AgentId(), Entry: entry, names: &self.workspace.names, Tool: &HarnessJournalTool{files: self.files}}
	recorder.journaled(node, &SessionJournaled{}, nil)
	if err := recorder.wait(self.t.Context(), self.run.Id()); err != nil {
		self.t.Fatal(err)
	}
	drafts, _ := log.ofKind(RecordKindToolCall)
	if len(drafts) != 1 {
		self.t.Fatalf("tool results %d", len(drafts))
	}
	body := drafts[0].Body.(*protocol.ToolCallBody)
	if err := RecordBodyValidate(RecordKindToolCall, body); err != nil {
		self.t.Fatal(err)
	}
	return body
}

// A rename retains the source identity at the new name. A removal
// keeps the last known digest without opening a missing file.
func TestFileLinkGitActivity(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	device := NewId()
	world.workspace.names.setDevice(device)
	world.git("-C", "repo", "init")
	world.write("repo/old.md", "contents")
	world.write("repo/other.md", "second")
	world.git("add", "-A")
	world.git("commit", "-m", "two files")
	original := world.workspace.names.snapshot().paths
	old := original["repo/old.md"].file.FileId
	other := original["repo/other.md"].file.FileId
	check := func(body *protocol.ToolCallBody, i int, kind uint32, from, name, text string, id Id) {
		t.Helper()
		if len(body.Links) <= i || len(body.Paths) <= i || body.Paths[i] != name {
			t.Fatalf("missing git activity %s for kind %d", name, kind)
		}
		link := body.Links[i]
		sum := sha256.Sum256([]byte(text))
		if link.Kind != kind || link.Who != 2 || link.Where != 2 || link.Written != from || link.Path != name || !bytes.Equal(link.SidecarId, device[:]) || !bytes.Equal(link.AgentId, world.run.AgentId().Bytes()) || !bytes.Equal(link.FileId, id[:]) || !bytes.Equal(link.Sha256, sum[:]) || link.Version != 0 {
			t.Fatalf("wrong git activity %v", link)
		}
	}
	if _, result := world.git("mv", "old.md", "other.md"); result.ExitCode == 0 || len(world.recordFiles("c", nil).Links) != 0 {
		t.Fatal("failed move recorded activity")
	}
	if _, result := world.git("mv", "old.md", "new.md"); result.ExitCode != 0 {
		t.Fatal(result)
	}
	after := world.workspace.names.snapshot().paths
	if after["repo/old.md"] != nil || after["repo/new.md"] == nil || after["repo/new.md"].file.FileId != old {
		t.Fatal("move lost source identity")
	}
	if len(world.recordFiles("other", nil).Links) != 0 {
		t.Fatal("another call claimed the move")
	}
	move := world.recordFiles("c", nil)
	check(move, 0, 5, "repo/old.md", "repo/new.md", "contents", old)
	if len(move.Links) != 1 || len(world.recordFiles("c", nil).Links) != 0 {
		t.Fatal("move was attributed twice")
	}
	world.git("commit", "-m", "move")
	if _, result := world.git("rm", "new.md", "other.md"); result.ExitCode != 0 {
		t.Fatal(result)
	}
	remove := world.recordFiles("c", nil)
	check(remove, 0, 6, "repo/new.md", "repo/new.md", "contents", old)
	check(remove, 1, 6, "repo/other.md", "repo/other.md", "second", other)
	if len(remove.Links) != 2 || world.workspace.names.snapshot().paths["repo/new.md"] != nil {
		t.Fatal("removal did not close the name")
	}
}

// An index-only removal never deletes a file. A refused operation, a
// failed redactor and an out-of-scope path cannot supply a record link.
func TestFileLinkGitRefusals(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	world.workspace.names.setDevice(NewId())
	world.git("-C", "repo", "init")
	world.write("repo/one.md", "first")
	world.write("repo/two.md", "second")
	world.git("add", "-A")
	world.git("commit", "-m", "files")
	world.write("repo/one.md", "modified")
	if _, result := world.git("rm", "one.md"); result.ExitCode == 0 || len(world.recordFiles("c", nil).Links) != 0 {
		t.Fatal("failed removal recorded activity")
	}
	if _, result := world.git("rm", "--cached", "two.md"); result.ExitCode != 0 || len(world.recordFiles("c", nil).Links) != 0 || world.workspace.names.snapshot().paths["repo/two.md"] == nil {
		t.Fatal("index-only removal recorded a deletion")
	}
	if _, result := world.git("mv", "one.md", "../outside.md"); result.ExitCode == 0 || len(world.recordFiles("c", nil).Links) != 0 {
		t.Fatal("path outside worktree supplied activity")
	}
	if _, result := world.git("rm", "-f", "one.md"); result.ExitCode != 0 {
		t.Fatal(result)
	}
	body := world.recordFiles("c", func() (*Redactor, error) { return nil, errors.New("no permission") })
	if len(body.Links) != 0 || len(body.Paths) != 0 || len(world.workspace.names.snapshot().turns) != 0 {
		t.Fatal("unavailable redactor exposed a path")
	}
}

// Directory moves keep each file's own identity and the recorder orders
// the operands by path. A later change of device invalidates the result.
func TestFileLinkGitDirectory(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	world.workspace.names.setDevice(NewId())
	world.git("-C", "repo", "init")
	world.write("repo/src/b.md", "b")
	world.write("repo/src/a.md", "a")
	world.git("add", "-A")
	world.git("commit", "-m", "directory")
	original := world.workspace.names.snapshot()
	if _, result := world.git("mv", "src", "dst"); result.ExitCode != 0 {
		t.Fatal(result)
	}
	body := world.recordFiles("c", nil)
	if len(body.Links) != 2 || len(body.Paths) != 2 {
		t.Fatal("directory move omitted files")
	}
	for i, name := range []string{"a.md", "b.md"} {
		old := original.paths["repo/src/"+name].file.FileId
		if link := body.Links[i]; link.Kind != 5 || !bytes.Equal(link.FileId, old[:]) || link.Written != "repo/src/"+name || body.Paths[i] != "repo/dst/"+name {
			t.Fatalf("move %s attributed to %v", name, link)
		}
	}
	activity := &gitFileActivity{workspace: world.workspace, links: body.Links}
	publish := func(id string) {
		call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal, ToolCallId: id, ToolName: HarnessToolGit, Workspace: world.workspace})
		activity.publish(call)
		world.files = call.files.Swap(nil)
	}
	publish("pending")
	world.workspace.names.setDevice(NewId())
	if len(world.recordFiles("pending", nil).Links) != 0 {
		t.Fatal("switched device inherited pending activity")
	}
	publish("another")
	if len(world.recordFiles("another", nil).Links) != 0 {
		t.Fatal("switched device inherited activity")
	}
}

// Simultaneous writes to the same path produce one creation and a write,
// each with its own bytes even when the results are journaled later.
func TestFileLinkLocalMutation(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	world.workspace.names.setDevice(NewId())
	tools := harnessTestFileTools(t)
	ctx := t.Context()
	execute := func(id, name, args string) (*fileCallActivity, error) {
		held := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal, ToolCallId: id, ToolName: name, Workspace: world.workspace})
		if _, err := tools[name].Execute(harnessCallContext(ctx, held), id, []byte(args), nil); err != nil {
			return nil, err
		}
		return held.files.Swap(nil), nil
	}
	// Both writers reach the start gate before either runs. Join them
	// before the test reads any result or reports a worker's error.
	var ready, writers sync.WaitGroup
	start := make(chan struct{})
	texts := [...]string{"first", "second"}
	var writes [len(texts)]*fileCallActivity
	var writeErrors [len(texts)]error
	ready.Add(len(texts))
	for i, text := range texts {
		writers.Go(func() {
			ready.Done()
			<-start
			writes[i], writeErrors[i] = execute(text, "write", `{"path":"same.md","content":"`+text+`"}`)
		})
	}
	ready.Wait()
	close(start)
	writers.Wait()
	for i, err := range writeErrors {
		if err != nil {
			t.Fatalf("%s write failed: %v", texts[i], err)
		}
	}
	created := 0
	var file Id
	var latest string
	for i, text := range texts {
		links := writes[i].take(&world.workspace.names, world.fileKey(text))
		sum := sha256.Sum256([]byte(text))
		if len(links) != 1 || !bytes.Equal(links[0].Sha256, sum[:]) {
			t.Fatalf("incorrect writer digest for %s", text)
		}
		if file != (Id{}) && file != Id(links[0].FileId) {
			t.Fatal("successive writes replaced file identity")
		}
		file = Id(links[0].FileId)
		switch links[0].Kind {
		case 4:
			created++
		case 3:
			latest = text
		default:
			t.Fatal("wrong mutation kind")
		}
	}
	if created != 1 || latest == "" {
		t.Fatal("expected one created file and one overwrite")
	}
	call := func(id, name, args string) *fileCallActivity {
		t.Helper()
		activity, err := execute(id, name, args)
		if err != nil {
			t.Fatal(err)
		}
		return activity
	}
	results := map[string]*fileCallActivity{}
	results["read"] = call("read", "read", `{"path":"same.md"}`)
	results["edit"] = call("edit", "edit", `{"path":"same.md","edits":[{"oldText":"`+latest+`","newText":"edited"}]}`)
	results["overwrite"] = call("overwrite", "write", `{"path":"same.md","content":"next"}`)
	for id, content := range map[string]string{"read": latest, "edit": "edited", "overwrite": "next"} {
		links := results[id].take(&world.workspace.names, world.fileKey(id))
		sum := sha256.Sum256([]byte(content))
		if len(links) != 1 || !bytes.Equal(links[0].Sha256, sum[:]) || Id(links[0].FileId) != file {
			t.Fatalf("%s inherited another call's version", id)
		}
	}
}

// A file the workspace's scan found, a clone's or another program's, has no hash until a tool reads it. The read links
// what it read, however few lines it answered, and so does every later link of that content.
func TestFileLinkOfAScannedFileHoldsWhatWasRead(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	world.workspace.names.setDevice(NewId())
	const content = "one\ntwo\nthree\n"
	if err := world.workspace.root.WriteFile("cloned.md", []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := world.workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	scanned := world.workspace.names.snapshot().paths["cloned.md"]
	if scanned == nil || len(scanned.digest) != 0 {
		t.Fatalf("the scan gives %+v", scanned)
	}
	held := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal, ToolCallId: "read", ToolName: "read", Workspace: world.workspace})
	if _, err := harnessTestFileTools(t)["read"].Execute(harnessCallContext(t.Context(), held), "read", []byte(`{"path":"cloned.md","limit":1}`), nil); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	links := held.files.Swap(nil).take(&world.workspace.names, world.fileKey("read"))
	if len(links) != 1 || links[0].Kind != 2 || !bytes.Equal(links[0].Sha256, sum[:]) || Id(links[0].FileId) != scanned.file.FileId {
		t.Fatalf("the read links %v", links)
	}
	mentions := world.workspace.names.linkIndex().links([]fileWords{{user: true, text: "see cloned.md"}}, nil, 8)
	if len(mentions) != 1 || !bytes.Equal(mentions[0].Sha256, sum[:]) {
		t.Fatalf("a later mention links %v", mentions)
	}
	// what was read is no longer the file's once another program changed it
	if err := world.workspace.root.WriteFile("cloned.md", []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := world.workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	world.workspace.names.noteDigest("cloned.md", scanned.info, sum[:])
	if row := world.workspace.names.snapshot().paths["cloned.md"]; len(row.digest) != 0 {
		t.Fatal("a changed file kept the hash of what it held before")
	}
}

// The journal and tool must agree on the complete identity of a call.
func (self *gitTestToolWorld) fileKey(id string) fileActivityKey {
	return fileActivityKey{agentId: self.run.AgentId(), runId: self.run.Id(), callId: id}
}

// Two agents in a shared workspace can both use the model's call id c.
// A refusal or journal delivery must consume only its own result.
func TestFileLinkSharedWorkspaceCalls(t *testing.T) {
	first := newGitTestToolWorld(t, nil)
	second := newGitTestToolWorld(t, nil)
	second.workspace = first.workspace
	first.workspace.names.setDevice(NewId())
	first.git("-C", "repo", "init")
	first.write("repo/one.md", "first")
	first.write("repo/two.md", "second")
	first.git("add", "-A")
	first.git("commit", "-m", "files")
	move := func(world *gitTestToolWorld, from, to string) {
		t.Helper()
		if _, got := world.git("mv", from, to); got.ExitCode != 0 {
			t.Fatalf("move %s to %s failed", from, to)
		}
	}
	expect := func(world *gitTestToolWorld, path string) {
		t.Helper()
		body := world.recordFiles("c", nil)
		if len(body.Links) != 1 || body.Links[0].Path != path || Id(body.Links[0].AgentId) != world.run.AgentId() {
			t.Fatalf("wrong activity at %s", path)
		}
	}
	move(first, "one.md", "first.md")
	move(second, "two.md", "second.md")
	later := first.fileKey("c")
	later.runId = NewId()
	if len(first.files.take(&first.workspace.names, later)) != 0 {
		t.Fatal("another run consumed an earlier call")
	}
	expect(first, "repo/first.md")
	expect(second, "repo/second.md")
	move(first, "first.md", "one.md")
	move(second, "second.md", "two.md")
	if _, got := second.git("mv", "missing.md", "other.md"); got.ExitCode == 0 {
		t.Fatal("expected refusal")
	}
	if len(second.recordFiles("c", nil).Links) != 0 {
		t.Fatal("failed retry retained stale activity")
	}
	expect(first, "repo/one.md")
	if first.files == nil || !first.files.consumed.Load() || second.files != nil {
		t.Fatal("calls retained after delivery or failure")
	}
}

// A tool can move a just-written tracked file before any rescan has had
// the opportunity to observe the filesystem's timestamp.
func TestFileLinkGitMoveAcrossClocks(t *testing.T) {
	world := newGitTestToolWorld(t, nil)
	world.workspace.names.setDevice(NewId())
	world.workspace.clock = world.tool.settings.Clock
	world.git("-C", "repo", "init")
	world.write("repo/old.md", "draft")
	world.git("add", "-A")
	world.git("commit", "-m", "draft")
	world.write("repo/old.md", "ready")
	before := world.workspace.names.snapshot().paths["repo/old.md"]
	if before == nil || before.info == nil || before.file.ChangedSeconds == before.info.ModTime().Unix() {
		t.Fatal("expected the Git fixture clock to differ from the disk")
	}
	if _, result := world.git("mv", "old.md", "new.md"); result.ExitCode != 0 {
		t.Fatal(result)
	}
	body := world.recordFiles("c", nil)
	sum := sha256.Sum256([]byte("ready"))
	if len(body.Links) != 1 || body.Links[0].Kind != 5 || body.Links[0].Path != "repo/new.md" || !bytes.Equal(body.Links[0].FileId, before.file.FileId.Bytes()) || !bytes.Equal(body.Links[0].Sha256, sum[:]) {
		t.Fatal("git mv did not record the just-written file across clocks")
	}
}
