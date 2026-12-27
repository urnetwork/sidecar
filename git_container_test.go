//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The actual porcelain and the worker communicate only on this call's
// synthetic byte stream. No guest, credentials, provider or listener.
func testGitPipe(t *testing.T, dir string, run func(GitFileSystem)) {
	t.Helper()
	testGitPipeStores(t, dir, "", func(files *gitPipeFS) { run(files) })
}

// The same with the container's stores beneath storeRoot, "" for none.
func testGitPipeStores(t *testing.T, dir string, storeRoot string, run func(files *gitPipeFS)) {
	t.Helper()
	worker, closeFiles, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		stores := gitContainerStores(storeRoot)
		if storeRoot == "" {
			stores = nil
		}
		done <- serveGitPipe(worker, stores, server, server)
	}()
	pipe := &gitPipeFS{in: client, out: client, ctx: context.Background(), fileCount: DefaultGitSettings().FileCount, storeRoot: storeRoot}
	run(pipe)
	if err := pipe.send(&gitPipeFrame{Op: "finish"}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestGitContainerPipePorcelain(t *testing.T) {
	dir := t.TempDir()
	author := &GitCommitter{ClientId: NewId(), Name: "worker"}
	run := func(argv ...string) *GitResult {
		t.Helper()
		var result *GitResult
		testGitPipe(t, dir, func(files GitFileSystem) {
			result = GitRun(context.Background(), &GitRunArgs{FileSystem: files, Dir: "/root/sample", Args: argv, Committer: author, RunTainted: true})
			if result.ExitCode != 0 {
				t.Fatalf("%s failed: %v", argv[0], result.Stderr)
			}
		})
		return result
	}
	run("init")
	data := bytes.Repeat([]byte("a line\n"), gitPipeChunk)
	testGitPipe(t, dir, func(files GitFileSystem) {
		if err := gitWriteFile(files, "notes.md", data, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := files.Create("notes.md", 0o644, true); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("lock: %v", err)
		}
		contents, err := gitReadFile(files, "notes.md", int64(len(data)))
		if err != nil || !bytes.Equal(contents, data) {
			t.Fatalf("chunked read: %v", err)
		}
	})
	run("add", "-A")
	run("commit", "-m", "initial")
	run("mv", "notes.md", "more.md")
	status := run("status", "-s")
	if status.Details == nil || status.Stdout == "" {
		t.Fatal("missing status details")
	}
	if _, err := os.Stat(filepath.Join(dir, "more.md")); err != nil {
		t.Fatal(err)
	}
}

func TestGitContainerPipeRootAndFrames(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "checkout")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside")
	if err := os.WriteFile(outside, []byte("elsewhere"), 0o600); err != nil {
		t.Fatal(err)
	}
	testGitPipe(t, root, func(files GitFileSystem) {
		if err := files.Symlink("../outside", "escape"); err != nil {
			t.Fatal(err)
		}
		if _, err := files.Open("escape"); err == nil {
			t.Fatal("link read outside worktree")
		}
		if _, err := files.Create("escape", 0o600, false); err == nil {
			t.Fatal("link write outside worktree")
		}
		if err := files.Remove("escape"); err != nil {
			t.Fatal(err)
		}
	})
	if data, err := os.ReadFile(outside); err != nil || string(data) != "elsewhere" {
		t.Fatal("outer file changed")
	}
	for _, frame := range []*gitPipeFrame{
		{Op: "open", Name: "../other"}, {Op: "remove", Name: "/root"}, {Op: "rename", Name: "a", Other: "../b"},
		{Op: "git.run"}, {Op: "read", Count: gitPipeChunk + 1, Handle: 9}, {Op: "write", Handle: 0, Data: []byte("a")},
	} {
		if frame.valid() {
			t.Fatalf("accepted %s", frame.Op)
		}
	}
	wire := binary.BigEndian.AppendUint32(nil, gitPipeFrameSize+1)
	if _, err := readGitPipe(bytes.NewReader(wire)); !errors.Is(err, errGitPipe) {
		t.Fatal("accepted oversized frame")
	}
	for _, bad := range []*gitPipeFrame{
		{Op: "list", Code: "ok", Info: &gitPipeInfo{Base: "../other"}},
		{Op: "list", Code: "ok", Info: &gitPipeInfo{Base: "."}},
		{Op: "list", Code: "ok", Info: &gitPipeInfo{Base: "a/b"}},
		{Op: "open", Code: "ok", Handle: 3},
	} {
		var frames bytes.Buffer
		if err := writeGitPipe(&frames, bad); err != nil {
			t.Fatal(err)
		}
		pipe := &gitPipeFS{ctx: context.Background(), in: &frames, out: io.Discard, fileCount: 3}
		if _, err := pipe.ReadDir("."); !errors.Is(err, errGitPipe) || !pipe.failed {
			t.Fatalf("bad listing %v", bad)
		}
	}
}

func TestGitContainerWorkerAndCaller(t *testing.T) {
	plan := &EnclaveContainerPlan{Role: EnclaveContainerRoleAgents, UidBase: 524288, UidCount: 65536, UrPath: "/host/bin/ur",
		InitArgv: []string{"/bin/shim"}, Mounts: []*EnclaveContainerMount{{Source: "/host/bin/ur", Target: "/bin/ur", ReadOnly: true}}}
	worker, err := gitContainerWorkerSpec(plan, "/repo", false)
	if err != nil || worker.Argv[0] != "/bin/ur" || worker.Argv[1] != gitContainerWorkerArg || worker.Dir != "" ||
		len(worker.Env) != 1 || worker.Env[0] != "HOME=/root" || worker.Stdin != nil || worker.Stdout != nil {
		t.Fatalf("worker: %+v %v", worker, err)
	}
	plan.Mounts[0].ReadOnly = false
	if _, err := gitContainerWorkerSpec(plan, "/repo", false); err == nil {
		t.Fatal("writable worker")
	}
	plan.Mounts[0].ReadOnly = true
	plan.Role = EnclaveContainerRoleEdit
	if _, err := gitContainerWorkerSpec(plan, "/repo", false); err == nil {
		t.Fatal("edit worker")
	}
	for _, target := range []string{"../outside", "/outside", "c/../x", "."} {
		parsed := &GitParsedArgs{Command: "clone", Args: []string{"clone", "ur://fixture", target}}
		if _, err := gitContainerDir("/root", parsed); err == nil {
			t.Fatalf("accepted %q", target)
		}
	}
	if method := (&Sidecar{}).gitContainerMethod(); method.Name != DaemonMethodGitRun || !method.Long || method.Confirm {
		t.Fatalf("the pipe's method: %+v", method)
	}
	call := &DaemonCall{Hello: &DaemonHello{}}
	if err := json.Unmarshal([]byte(`{"mode":"control","pid":10,"fromContainer":true,"PeerPid":10}`), call.Hello); err != nil {
		t.Fatal(err)
	}
	if gitContainerCaller(call) {
		t.Fatal("forged caller")
	}
	call.Hello.Mode = DaemonModeControl
	call.Hello.fromContainer = true
	call.Hello.PeerPid = 10
	if !gitContainerCaller(call) {
		t.Fatal("socket peer refused")
	}
	call.Confirmed = true
	if gitContainerCaller(call) {
		t.Fatal("accepted a confirmation")
	}
	call.Confirmed = false
	call.Hello.Pid = 11
	if gitContainerCaller(call) {
		t.Fatal("pid substitution")
	}
	tool := &gitContainerTool{GitTool: &GitTool{}}
	if tool.RunTier(nil, nil) != HarnessToolTierWrite {
		t.Fatal("read tier")
	}
	if _, err := tool.Execute(context.Background(), "call", nil, nil); err == nil {
		t.Fatal("no enclosing run")
	}
}

func TestGitContainerHoldAfterTaint(t *testing.T) {
	fixture := newTestHarnessHold()
	view := *fixture.view
	refId := fixture.history.RefId
	hash := sha256.Sum256([]byte("approved statement"))
	refused := sha256.Sum256([]byte("another statement"))
	permitted := true
	guard := &gitContainerGuard{hold: fixture.hold, view: &view, refs: map[Id]*gitContainerRef{refId: {statements: map[[sha256.Size]byte]bool{hash: true}}},
		authorize: func(context.Context, bool) error {
			if !permitted {
				return errGitToolRepoUnlisted
			}
			return nil
		}}
	if !guard.permits(&EvsPushProvenance{State: EvsProvenanceVerified}) {
		t.Fatal("clean history refused")
	}
	for _, item := range []*EvsPushProvenance{nil, {}, {State: EvsProvenanceVerified, Tainted: true}, {State: EvsProvenanceVerified, Refused: true}, {State: EvsProvenanceVerified, LimitedUse: true}} {
		if guard.permits(item) {
			t.Fatal("unproved or held provenance admitted")
		}
	}
	gate := &gitFetchGate{container: guard, tainted: true}
	ctx := context.Background()
	accepted := &EvsStatement{Sha256: hash}
	if err := gate.see(ctx, refId, accepted, nil); err != nil {
		t.Fatal(err)
	}
	if err := gate.see(ctx, refId, &EvsStatement{Sha256: refused}, nil); !errors.Is(err, ErrHarnessHoldUnavailable) {
		t.Fatal("mixed history")
	}
	if err := gate.see(ctx, NewId(), accepted, nil); !errors.Is(err, ErrHarnessHoldUnavailable) {
		t.Fatal("different ref")
	}
	permitted = false
	if err := gate.see(ctx, refId, accepted, nil); !errors.Is(err, ErrHarnessHoldUnavailable) {
		t.Fatal("lost grant")
	}
	permitted = true
	fixture.view.DialsServices = true
	if err := gate.see(ctx, refId, accepted, nil); !errors.Is(err, ErrHarnessHoldUnavailable) {
		t.Fatal("changed reach")
	}
}
