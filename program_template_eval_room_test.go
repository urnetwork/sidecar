//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http

// The room of a measured agent as a command in it finds it (DESIGN-COMPUTE §31.14.1, §41.19): its own tree and home, no
// other room, and no way out. On macOS the host's own sandbox stands in for the container's namespaces.
package sidecar

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestProgramTemplateEvalRoom(t *testing.T) {
	if runtime.GOOS != "darwin" && os.Getuid() != 0 {
		t.Skip("only a container's root makes a room")
	}
	ctx, settings := t.Context(), testTemplateNativeSettings(t)
	sandbox := newProgramTemplateSandbox(NewHarnessProcessContainerForTest(t, t.TempDir()), nil, settings, "")
	tree := map[string]string{"AGENTS.md": "Run make.\n", "api/a.go": "one\n", "run.sh": "#!/bin/sh\necho ran\n"}
	modes := &programTemplateTree{entries: map[string]EvsGitRawEntry{"run.sh": {CanonMode: EvsGitModeExecutable}}}
	// the rooms of a batch are opened at the same time
	rooms, errs := make([]*programTemplateRoom, 2), make([]error, 2)
	var opens sync.WaitGroup
	for slot := range rooms {
		opens.Go(func() {
			rooms[slot], errs[slot] = sandbox.openRoom(ctx, NewId(), slot, tree, modes, map[string]string{"CI": "true"})
		})
	}
	opens.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	one, two := rooms[0], rooms[1]
	if one.name == two.name || one.userId == two.userId || one.guest == two.guest {
		t.Fatalf("two runs share a room: %+v, %+v", one, two)
	}
	run := func(room *programTemplateRoom, script string) (string, int) {
		t.Helper()
		outcome, err := sandbox.exec(ctx, &programTemplateCommand{room: room, argv: []string{"bash", "-c", script}, limit: 1 << 16})
		if err != nil {
			t.Fatal(err)
		}
		return outcome.stdout, outcome.exitCode
	}
	if output, exit := run(one, `./run.sh && cat AGENTS.md && echo "$CI" && ls -A && test ! -e .git && echo two > api/a.go && echo new > api/b.go && touch "$HOME/kept" "$TMPDIR/kept"`); exit != 0 || output != "ran\nRun make.\ntrue\nAGENTS.md\napi\nrun.sh\n" {
		t.Fatalf("the room answers %q, %d", output, exit)
	}
	for _, file := range []string{path.Join(two.folder(), "api", "a.go"), path.Join(sandbox.root, "home"), path.Join("..", "..", two.name, "tree", "AGENTS.md")} {
		if output, exit := run(one, fmt.Sprintf("ls -A %[1]q/ || cat %[1]q", file)); exit == 0 || output != "" {
			t.Errorf("a room reads %s: %q", file, output)
		}
	}
	if output, exit := run(two, "cat api/a.go"); exit != 0 || output != "one\n" {
		t.Fatalf("the second room holds %q, %d", output, exit)
	}
	// a host the machine itself reaches is out of a room's
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dial := fmt.Sprintf("exec 3<>/dev/tcp/127.0.0.1/%d && echo reached", listener.Addr().(*net.TCPAddr).Port)
	if output, _ := run(nil, dial); output != "reached\n" {
		t.Fatalf("the host isn't there to begin with: %q", output)
	}
	if output, exit := run(one, dial); exit == 0 || output != "" {
		t.Fatalf("a room reached a host: %q", output)
	}

	if err := sandbox.writeRoom(ctx, two, "web/AGENTS.md", "Tabs.\n", true); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.writeRoom(ctx, two, "AGENTS.md", "", false); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.writeRoom(ctx, two, "../AGENTS.md", "x", true); err == nil {
		t.Fatal("a file was written outside the tree")
	}
	left, err := sandbox.closeRoom(ctx, two)
	if err != nil || !maps.Equal(left, map[string]string{"api/a.go": "one\n", "run.sh": tree["run.sh"], "web/AGENTS.md": "Tabs.\n"}) {
		t.Fatalf("the second room left %q: %v", left, err)
	}
	if left, err := sandbox.closeRoom(ctx, one); err != nil || left["api/a.go"] != "two\n" || left["api/b.go"] != "new\n" || len(left) != 4 {
		t.Fatalf("the first room left %q: %v", left, err)
	}
	if output, _ := run(nil, "ls"); strings.Contains(output, "room-") {
		t.Fatalf("rooms are left: %q", output)
	}
	settings.TemplateEval.RoomUserId = 0
	if _, err := sandbox.openRoom(ctx, NewId(), 0, tree, modes, nil); err == nil {
		t.Fatal("a room opened without a user of its own")
	}
}

// A probe that says anything but what a room is ends the evaluation, with the reason.
func TestProgramTemplateEvalRoomProved(t *testing.T) {
	sandbox := newProgramTemplateSandbox(&templateAgentTestContainer{tree: map[string]string{}}, nil, testTemplateNativeSettings(t), "")
	_, err := sandbox.openRoom(t.Context(), NewId(), 0, map[string]string{"a.go": "one\n"}, nil, nil)
	if templateEvalProblem(err) != "The agents' enclave can't hold an agent without a network, so nothing was measured." {
		t.Fatalf("a container without namespaces opened a room: %v", err)
	}
	room := &programTemplateRoom{root: "/workspace/ur-template-1", name: "room-3", work: "/workspace", userId: 52001}
	argv := room.argv([]string{"bash", "-c", "make"})
	if !slices.Contains(argv, "--net") || !slices.Contains(argv, "--mount") || !slices.Equal(argv[len(argv)-7:], []string{"/workspace", "/workspace/ur-template-1", "room-3", "52001", "bash", "-c", "make"}) {
		t.Fatalf("the room is entered by %q", argv)
	}
	zero := strings.Repeat("0", 16) + "\n"
	if want := "52001\nlo\n--\nbin\nroom-3\ntools\n--\nur-template-1\n--\n" + zero + zero + zero + "1\n"; room.sealed() != want {
		t.Fatalf("a room is taken for one that says %q", room.sealed())
	}
}

// A repository on a git host gets no reports' branch: its runner keeps each rule's newest report sealed across a
// restart, and a device without it says where it is and what it found.
func TestProgramTemplateEvalHostedReport(t *testing.T) {
	host := newTestTemplateHosted()
	head := host.commit(t, map[string]string{"AGENTS.md": "Run go test.\n"})
	place, before := programTemplatePlace{host: host}, len(host.contents)
	open := func(store SidecarStore) *programTemplateRepositories {
		repositories := newProgramTemplateRepositories(func() *EvsClient { return nil }, testTemplateNativeSettings(t))
		repositories.kept = func() (SidecarStore, error) { return store, nil }
		t.Cleanup(func() { repositories.Close() })
		return repositories
	}
	store := newEvsTestStore(t)
	run := &programTemplateNativeRun{programTemplateNativeGuest: programTemplateNativeGuest{native: &programTemplateNative{repositories: open(store)}, place: place, sandbox: &programTemplateSandbox{}}}
	run.checkout.Scope.Base = head.String()
	ref := &ProgramTemplateEvalRef{Rule: "AGENTS.md", Words: "helps: +14 points", File: templateEvalFolder + "agents.json"}
	for _, text := range []string{`{"format":1}`, `{"format":1,"rule":"AGENTS.md"}`} {
		if commit, err := run.EvalKeep(t.Context(), map[string]string{ref.File: text}, "Report on AGENTS.md"); err != nil || commit != "" {
			t.Fatalf("the report was kept in commit %q: %v", commit, err)
		}
		if got, err := open(store).report(t.Context(), place, ref); err != nil || got != text {
			t.Fatalf("after a restart the report reads %q, want %q: %v", got, text, err)
		}
	}
	if len(host.contents) != before {
		t.Fatal("a report reached the host")
	}
	if _, err := open(newEvsTestStore(t)).report(t.Context(), place, ref); !errors.Is(err, ErrProgramTemplateUnavailable) || !strings.Contains(err.Error(), "AGENTS.md: helps: +14 points") {
		t.Fatalf("a device without the report says: %v", err)
	}
	other := newTestTemplateHosted()
	if _, err := open(store).report(t.Context(), programTemplatePlace{host: other}, ref); !errors.Is(err, ErrProgramTemplateUnavailable) {
		t.Fatalf("another connection read the report: %v", err)
	}
}
