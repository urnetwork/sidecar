//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A confined root on the host's in-memory test fixture. The production
// descriptor is Linux-only and is exercised separately on that leg.
type testHarnessEnclaveFiles struct {
	root   *os.Root
	owner  HarnessContainer
	before func()
	live   bool
	// the lock of the folder behind root, which a workspace of a container has none of
	lock *harnessFolderLock
}

// Only the original serving container is eligible.
func (self *testHarnessEnclaveFiles) belongsTo(owner HarnessContainer) bool {
	return self.live && owner == self.owner
}

// Guard even a find that opens no file.
func (self *testHarnessEnclaveFiles) admit(ctx context.Context) error {
	self.before()
	return ctx.Err()
}

// The workspace owns the test root's lifetime, and its lock's.
func (self *testHarnessEnclaveFiles) Close() error {
	return errors.Join(self.root.Close(), self.lock.release())
}

// Read through the confined root.
func (self *testHarnessEnclaveFiles) openFile(name string) (*os.File, error) {
	self.before()
	return self.root.Open(name)
}

// Serve the workspace traversal.
func (self *testHarnessEnclaveFiles) Open(name string) (fs.File, error) { return self.openFile(name) }

// Resolve metadata inside the same root.
func (self *testHarnessEnclaveFiles) Stat(name string) (fs.FileInfo, error) {
	self.before()
	return self.root.Stat(name)
}

// Enumerate beneath this workspace alone.
func (self *testHarnessEnclaveFiles) ReadDir(name string) ([]fs.DirEntry, error) {
	self.before()
	return fs.ReadDir(self.root.FS(), name)
}

// An editor cannot overwrite a conflicting version.
func (self *testHarnessEnclaveFiles) write(name string, data, expected []byte, createOnly bool) (fs.FileInfo, error) {
	self.before()
	old, err := self.root.ReadFile(name)
	hash := sha256.Sum256(old)
	if createOnly && !errors.Is(err, fs.ErrNotExist) || expected != nil && (err != nil || !bytes.Equal(hash[:], expected)) {
		return nil, ErrFileVersionChanged
	}
	if err := self.root.WriteFile(name, data, 0o600); err != nil {
		return nil, err
	}
	return self.root.Stat(name)
}

// Take one file away inside the same root.
func (self *testHarnessEnclaveFiles) remove(name string) error {
	self.before()
	return self.root.Remove(name)
}

// The same root for another holder.
func (self *testHarnessEnclaveFiles) again() (harnessContainerFiles, error) {
	root, err := self.root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	return &testHarnessEnclaveFiles{root: root, owner: self.owner, before: self.before, live: self.live}, nil
}

// The fixture's own root stands for the repository, and a copy is a folder in it.
func (self *testHarnessEnclaveFiles) follow(folder string) {
	if folder == harnessAttemptSource {
		return
	}
	if root, err := self.root.OpenRoot(strings.TrimPrefix(folder, "/")); err == nil {
		self.root.Close()
		self.root = root
	}
}

// Every tool taints before its first file operation and returns an
// untrusted result, including find over the mutation-side snapshot.
func TestHarnessEnclaveFileToolsResolveInsideRoot(t *testing.T) {
	container := newTestHarnessBashContainer()
	workspace := newHarnessTestWorkspace(t, 1024*1024)
	if err := os.Symlink(filepath.Join(t.TempDir(), "secret"), filepath.Join(workspace.HostPath(), "outside")); err != nil {
		t.Skip(err)
	}
	files := &testHarnessEnclaveFiles{root: workspace.root, lock: workspace.lock, owner: container, live: true}
	workspace.root = nil
	workspace.hostPath = ""
	workspace.container = files
	workspace.names.enclave = true
	workspace.names.setDevice(NewId())
	tools := harnessTestFileTools(t)
	perform := func(name, args string) (string, error) {
		world := newTestHarnessBashWorld(t, nil, nil)
		files.before = func() {
			if !world.run.Tainted() {
				t.Fatal("file opened before taint")
			}
		}
		call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileEnclave, ToolCallId: "file-tool", ToolName: name, Workspace: workspace})
		tool := &harnessEnclaveFileTool{HarnessTool: tools[name], container: container}
		result, err := tool.Execute(harnessCallContext(t.Context(), call), "file-tool", []byte(args), nil)
		if err != nil {
			return "", err
		}
		if result.Trust != HarnessToolUntrusted || !world.run.Tainted() {
			t.Fatal("trusted enclave result")
		}
		if name == "read" || name == "write" || name == "edit" {
			activity := call.files.Swap(nil).take(&workspace.names, call.fileActivityKey())
			if len(activity) != 1 || activity[0].Where != 4 || !bytes.Equal(activity[0].AgentId, world.run.AgentId().Bytes()) {
				t.Fatalf("incorrect enclave activity %v", activity)
			}
		}
		return result.Text, nil
	}
	for _, test := range []struct{ name, args, want string }{
		{name: "write", args: `{"path":"note.txt","content":"one"}`, want: "note.txt"},
		{name: "read", args: `{"path":"note.txt"}`, want: "one"},
		{name: "edit", args: `{"path":"note.txt","edits":[{"oldText":"one","newText":"two"}]}`, want: "note.txt"},
		{name: "ls", args: `{}`, want: "note.txt"},
		{name: "grep", args: `{"pattern":"two","path":"note.txt"}`, want: "two"},
		{name: "find", args: `{"pattern":"*.txt"}`, want: "note.txt"},
	} {
		got, err := perform(test.name, test.args)
		if err != nil || !strings.Contains(got, test.want) {
			t.Fatalf("%s %q %v", test.name, got, err)
		}
	}
	for _, name := range []string{"outside", "../outside", "/etc/passwd", ".git/config"} {
		if _, err := perform("read", `{"path":"`+name+`"}`); err == nil {
			t.Fatal("outside path", name)
		}
	}
	files.live = false
	if _, err := perform("read", `{"path":"note.txt"}`); !errors.Is(err, ErrHarnessContainerUnavailable) {
		t.Fatal("departed role", err)
	}
}

// Model an already verified session, independently of its visible label.
type testFileGuestLink struct {
	*testFileSessionLink
	guest Id
}

// Simulate only the private local session property, never a wire field.
func (self *testFileGuestLink) fileSessionGuest() Id { return self.guest }

// Only a verified guest receives where=4. Names cannot turn a desktop
// into a guest, or redirect a guest's replies to another incarnation.
func TestFileEditorVerifiedEnclaveWorkspace(t *testing.T) {
	owner, workspace, id := testFileEditorHost(t)
	harness, err := owner.Harness()
	if err != nil {
		t.Fatal(err)
	}
	harness.agents[id].profile = HarnessProfileEnclave
	workspace.names.enclave = true
	caller, receiver, _ := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeSession, DefaultHarnessSettings())
	link := &testFileSessionLink{caller: caller, receiver: receiver, handle: owner.FileSessionHandler(id)}
	open := func(transport FileSessionCaller) (fileOpenTarget, *fileEditorVersion, error) {
		detach, err := owner.AttachFileSession("enclave:test", transport)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(detach)
		target, err := owner.fileRouteTarget(fileSaveRoute{Host: "enclave:test"}, "notes.md", DefaultFileEditorSettings())
		if err != nil {
			t.Fatal(err)
		}
		base, err := target.read(t.Context(), "notes.md")
		return target, base, err
	}
	if _, _, err := open(link); !errors.Is(err, ErrHarnessRpcMalformed) {
		t.Fatal("trusted a name", err)
	}
	if _, _, err := open(&testFileGuestLink{testFileSessionLink: link, guest: NewId()}); !errors.Is(err, ErrHarnessRpcMalformed) {
		t.Fatal("wrong guest", err)
	}
	target, base, err := open(&testFileGuestLink{testFileSessionLink: link, guest: owner.Identity().SidecarId})
	if err != nil || base.link.Where != 4 {
		t.Fatal("verified guest refused", err)
	}
	saved, err := target.save(t.Context(), base, []byte("saved"))
	if err != nil || saved.link.Where != 4 || string(saved.data) != "saved" {
		t.Fatal("save scope", err)
	}
	workspace.names.enclave = false
	if _, err := target.read(t.Context(), "notes.md"); !errors.Is(err, ErrHarnessRpcMalformed) {
		t.Fatal("workspace substituted", err)
	}
}

// Ensure the fake never circumvents the context check in the real tool
// when a caller attempts to substitute a local workspace.
func TestHarnessEnclaveFileToolRejectsLocalWorkspace(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1024)
	world := newTestHarnessBashWorld(t, nil, nil)
	call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileEnclave, ToolName: "read", Workspace: workspace})
	tool := &harnessEnclaveFileTool{HarnessTool: &harnessReadTool{settings: DefaultHarnessSettings()}, container: world.container}
	if _, err := tool.Execute(harnessCallContext(context.Background(), call), "read", nil, nil); !errors.Is(err, ErrHarnessContainerUnavailable) {
		t.Fatal(err)
	}
}
