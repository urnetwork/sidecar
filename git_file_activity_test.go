//go:build !ios_extension && !sidecar_http && !js && !windows

// Exercise real worktree operations, the call recorder and the turn
// links without relying on a command string or its printed output.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Record a real tool result under its own call id, as the journal does.
func (self *gitTestToolWorld) recordFiles(id string, redactor func() (*Redactor, error)) *protocol.ToolCallBody {
	self.t.Helper()
	log := newHarnessTestRecordLog()
	recorder := newHarnessRecorder(&harnessRecorderArgs{Writer: func() (RecordWriter, error) { return log, nil }, Redactor: redactor}, &harnessSessionJournal{})
	node := &HarnessJournalNode{RunId: self.run.Id(), names: &self.workspace.names}
	message := NewHarnessPiToolResultMessage(id, HarnessToolGit, nil, nil, false, 0)
	recorder.writeToolCallWithLock(self.t.Context(), node, &harnessRecordRun{agentId: self.run.AgentId()}, message, &SessionJournaled{})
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
