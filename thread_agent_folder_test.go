//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-10's Finish of a branch that an agent of this device left in its own folder (DESIGN-COMPUTE §36.12): the device's
// Harness merges and publishes it, with no session of another harness.
package sidecar_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A repository in EVS, the person's device, and its agent's clone of it in a folder of the agent's own.
type threadAgentFolderWorld struct {
	world   *evsgit.World
	person  *evsgit.Device
	folders *sidecar.AgentFoldersForTest
	clone   string
}

// That world, with the clone's main checked out.
func newThreadAgentFolderWorld(t *testing.T) *threadAgentFolderWorld {
	t.Helper()
	world, writer, person := newGitWorld(t)
	source := writer.Clone()
	writer.Commit(source, "first", map[string]*string{"README.md": evsgit.Text("original\n")})
	if out, ok := writer.Push(source, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatal(out)
	}
	self := &threadAgentFolderWorld{world: world, person: person,
		folders: sidecar.NewAgentFoldersForTest(t.TempDir(), &sidecar.GitEvsArgs{Evs: person.Client}, person.ClientId)}
	folder := self.folders.Folder(t)
	self.clone = filepath.Join(folder, "book")
	files, closeFiles, err := sidecar.NewGitOsFileSystem(folder, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	if err := files.MkdirAll("book", 0o755); err != nil {
		t.Fatal(err)
	}
	self.git(t, "clone", gitWorldUrl(world), ".")
	return self
}

// The agent's own Git in its clone.
func (self *threadAgentFolderWorld) git(t *testing.T, args ...string) string {
	t.Helper()
	files, closeFiles, err := sidecar.NewGitOsFileSystem(self.clone, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	result := sidecar.GitRun(t.Context(), &sidecar.GitRunArgs{FileSystem: files, Dir: self.clone, Args: args,
		Committer: &sidecar.GitCommitter{ClientId: self.person.ClientId, Name: "agent"},
		Connect: func(context.Context, *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
			return &sidecar.GitEvsArgs{Evs: self.person.Client, Directory: self.clone, Temporary: true}, nil
		}})
	if result.ExitCode != 0 {
		t.Fatalf("git %s: %s", strings.Join(args, " "), result.Stderr)
	}
	return result.Stdout
}

// Writes a file into the clone.
func (self *threadAgentFolderWorld) write(t *testing.T, name string, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(self.clone, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The agent's branch plums with one commit of its own.
func (self *threadAgentFolderWorld) branch(t *testing.T) {
	t.Helper()
	self.git(t, "switch", "-c", "plums")
	self.write(t, "plums.txt", "Plums\n")
	self.git(t, "add", "plums.txt")
	self.git(t, "commit", "-m", "A cake with plums")
}

// Finishes what the agent left of what on plums, and answers what the sheet said and how often a fresh clone of main told
// of untrusted data.
func (self *threadAgentFolderWorld) finish(t *testing.T, what sidecar.ThreadWhat, want map[string]string) (*sidecar.ThreadFinishStep, int) {
	t.Helper()
	filed := self.folders.File(t, self.clone, what, "plums")
	sheet := self.folders.Preview(t, filed)
	if sheet.Blocked != "" || sheet.Plan == nil || len(sheet.Plan.Items) != 1 {
		t.Fatalf("the sheet %+v", sheet)
	}
	step := sheet.Plan.Items[0]
	if step.Destination != gitWorldUrl(self.world) || step.Repository != self.clone || step.Where != "Harness on this device" || step.Target != "main" || step.Session != "" {
		t.Errorf("the step %+v", step)
	}
	if err := self.folders.Apply(t, filed, sheet); err != nil {
		t.Fatal(err)
	}
	if self.folders.Approvals != 1 {
		t.Errorf("the person was asked %d times", self.folders.Approvals)
	}
	if now := self.folders.Now(t, filed); now.State != sidecar.ThreadStateFinished {
		t.Errorf("the thread is left %+v", now)
	}
	_, _, received, recorder := gitWorldClone(t, self.world, self.person, "main", "")
	for name, content := range want {
		if held, err := os.ReadFile(filepath.Join(received, name)); err != nil || string(held) != content {
			t.Errorf("main's %s is %q, %v", name, held, err)
		}
	}
	return &step, recorder.calls
}

// A branch that was never pushed is merged with its commits, and as trusted as the run that left it.
func TestThreadAgentFolderFinishMergesTheBranch(t *testing.T) {
	world := newThreadAgentFolderWorld(t)
	world.branch(t)
	step, untrusted := world.finish(t, sidecar.ThreadWhatUnpushed, map[string]string{"plums.txt": "Plums\n", "README.md": "original\n"})
	if len(step.Commit) != 0 || untrusted != 0 {
		t.Errorf("the step commits %v, and main told of untrusted data %d times", step.Commit, untrusted)
	}
}

// What untrusted data came into is merged as untrusted.
func TestThreadAgentFolderFinishCarriesTheTaint(t *testing.T) {
	world := newThreadAgentFolderWorld(t)
	world.branch(t)
	world.write(t, filepath.Join(".git", "ur", "untrusted"), "untrusted\n")
	if _, untrusted := world.finish(t, sidecar.ThreadWhatUnpushed, map[string]string{"plums.txt": "Plums\n"}); untrusted == 0 {
		t.Error("main says nothing of the untrusted data")
	}
}

// What the person saw uncommitted is committed on the branch, and merged with it.
func TestThreadAgentFolderFinishCommitsWhatThePersonSaw(t *testing.T) {
	world := newThreadAgentFolderWorld(t)
	world.branch(t)
	world.write(t, "plums.txt", "Plums and sugar\n")
	world.write(t, "notes.txt", "Added by nobody yet\n")
	step, _ := world.finish(t, sidecar.ThreadWhatUncommitted, map[string]string{"plums.txt": "Plums and sugar\n", "notes.txt": "Added by nobody yet\n"})
	if len(step.Commit) != 2 || step.Content == "" {
		t.Errorf("the sheet commits %v, content %q", step.Commit, step.Content)
	}
	if status := world.git(t, "status", "--short"); strings.TrimSpace(status) != "" {
		t.Errorf("the clone still has %q uncommitted", status)
	}
}

// A branch that moved after the sheet is not merged, and a repository that is in no network's storage says who merges it.
func TestThreadAgentFolderFinishRefuses(t *testing.T) {
	world := newThreadAgentFolderWorld(t)
	world.branch(t)
	filed := world.folders.File(t, world.clone, sidecar.ThreadWhatUnpushed, "plums")
	sheet := world.folders.Preview(t, filed)
	world.write(t, "plums.txt", "No plums\n")
	world.git(t, "add", "plums.txt")
	world.git(t, "commit", "-m", "Changed after the sheet")
	if err := world.folders.Apply(t, filed, sheet); err == nil {
		t.Error("a branch was merged that the person did not see")
	}
	_, _, received, _ := gitWorldClone(t, world.world, world.person, "main", "")
	if _, err := os.Stat(filepath.Join(received, "plums.txt")); !os.IsNotExist(err) {
		t.Errorf("main has the branch: %v", err)
	}

	alone := filepath.Join(world.folders.Folder(t), "alone")
	gitStock(t, filepath.Dir(alone), "init", "-q", "-b", "main", alone)
	for _, args := range [][]string{{"commit", "-q", "--allow-empty", "-m", "Cake"}, {"switch", "-q", "-c", "pears"}, {"commit", "-q", "--allow-empty", "-m", "Pears"}} {
		gitStock(t, alone, append([]string{"-c", "user.name=agent", "-c", "user.email=agent@example.com"}, args...)...)
	}
	left := world.folders.File(t, alone, sidecar.ThreadWhatUnmerged, "pears")
	if sheet := world.folders.Preview(t, left); sheet.BlockedBy == nil || sheet.BlockedBy.Id != sidecar.ThreadBlockedAgentFolder || sheet.BlockedBy.Text != "alone" || sheet.Digest != "" {
		t.Errorf("the sheet of a repository with no origin: %+v", sheet)
	}
}
