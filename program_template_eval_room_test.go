//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http

// The room of a measured agent as a command in it finds it (DESIGN-COMPUTE §31.14.1, §41.19): its own tree and home, no
// other room, and no way out. On macOS the host's own sandbox stands in for the container's namespaces, and in the
// end-to-end tests' container Landlock does; local/rooms.sh runs these tests where the product's own rooms are made.
package sidecar

import (
	"crypto/sha256"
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

// Set, a test of the rooms fails where the host can't make the product's own, instead of running on what stands in for
// one or skipping (local/rooms.sh).
const testTemplateOwnRoomsEnv = "UR_TEST_OWN_ROOMS"

// Each run of an evaluation has a room of its own with what the suites fetched and nothing they built of the merged
// commits, and no run reaches another's.
func TestProgramTemplateEvalRoom(t *testing.T) {
	if runtime.GOOS != "darwin" && os.Getuid() != 0 {
		t.Skip("only a container's root makes a room")
	}
	if own := runtime.GOOS == "linux" && harnessTestRooms(); !own && os.Getenv(testTemplateOwnRoomsEnv) != "" {
		t.Fatalf("%s asks for the product's own rooms, and this host makes no namespace", testTemplateOwnRoomsEnv)
	}
	ctx, settings := t.Context(), testTemplateNativeSettings(t)
	sandbox := newProgramTemplateSandbox(NewHarnessProcessContainerForTest(t, t.TempDir()), nil, settings, "")
	tree := map[string]string{"AGENTS.md": "Run make.\n", "api/a.go": "one\n", "run.sh": "#!/bin/sh\necho ran\n"}
	modes := &programTemplateTree{entries: map[string]EvsGitRawEntry{"run.sh": {CanonMode: EvsGitModeExecutable}}}
	// what the suites fetched is in every room, and what they built of the merged commits in none
	if err := sandbox.make(ctx); err != nil {
		t.Fatal(err)
	}
	home := path.Join(sandbox.root, "home")
	prepare := fmt.Sprintf("mkdir -p %[1]s/.cache/go-build %[1]s/go/pkg/mod && echo solved > %[1]s/.cache/go-build/a && echo fetched > %[1]s/go/pkg/mod/b", home)
	if outcome, err := sandbox.exec(ctx, &programTemplateCommand{argv: []string{"bash", "-c", prepare}, limit: 1 << 16}); err != nil || outcome.exitCode != 0 {
		t.Fatalf("no home: %+v, %v", outcome, err)
	}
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
	if output, exit := run(two, `cat "$HOME/go/pkg/mod/b" && ls -A "$HOME/.cache"`); exit != 0 || output != "fetched\n" {
		t.Fatalf("the second room's home holds %q, %d", output, exit)
	}
	// what is graded in between leaves nothing for a later room
	run(nil, fmt.Sprintf("echo answer > %s/left", home))
	later, err := sandbox.openRoom(ctx, NewId(), 2, tree, modes, nil)
	if err != nil {
		t.Fatal(err)
	}
	if output, _ := run(later, `ls -A "$HOME"; ls -A "$HOME/go/pkg/mod"`); strings.Contains(output, "left") || strings.Contains(output, "kept") || !strings.HasSuffix(output, "b\n") {
		t.Fatalf("a later room's home holds %q", output)
	}
	if _, err := sandbox.closeRoom(ctx, later); err != nil {
		t.Fatal(err)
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

// A suite of an evaluation runs over its own commit's modes with the merged tests' over them, and the checkout keeps the
// modes that the run's own checks have.
func TestProgramTemplateEvalCheckModes(t *testing.T) {
	tool := &ProgramTemplateTool{Tool: "suite", Version: "1", Sha256: strings.Repeat("ab", 32)}
	pin, ok := tool.digest()
	if !ok {
		t.Fatal("the tool has no digest")
	}
	executable := EvsGitRawEntry{CanonMode: EvsGitModeExecutable}
	own := &programTemplateTree{entries: map[string]EvsGitRawEntry{"api/a.go": executable}}
	run := &programTemplateNativeRun{programTemplateNativeGuest: programTemplateNativeGuest{
		sandbox: newProgramTemplateSandbox(NewHarnessProcessContainerForTest(t, t.TempDir()), nil, testTemplateNativeSettings(t), ""),
		tree:    own, laid: true, used: []*ProgramTemplateTool{tool}, pinned: map[string]*ProgramTemplateTool{templateToolKey(tool.Tool, tool.Version): tool},
	}}
	run.evals.held = []*programTemplateEvalTree{{at: "base", modes: &programTemplateTree{entries: map[string]EvsGitRawEntry{"run.sh": executable, "tests/plain.txt": executable}}}}
	check := ProgramTemplateCheck{Tool: tool.Tool, Version: tool.Version, Whole: true,
		Command: []string{"sh", "-c", "for file in api/a.go run.sh tests/plain.txt tests/run.sh; do if [ -x \"$file\" ]; then echo \"$file\"; fi; done"}}
	output, exit, err := run.EvalCheck(t.Context(), templateEvalModes{commit: "base", tests: map[string]bool{"tests/run.sh": true, "tests/plain.txt": false}},
		map[string]string{"api/a.go": "one\n", "run.sh": "make\n", "tests/plain.txt": "notes\n", "tests/run.sh": "want\n"}, check, pin, nil)
	if err != nil || exit != 0 || string(output) != "run.sh\ntests/run.sh\n" {
		t.Fatalf("the suite may run %q, %d: %v", output, exit, err)
	}
	if run.tree != own {
		t.Fatal("the checkout keeps an evaluation's modes")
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
	// what any user may write to is each command's own, and the image's own files take nothing once all of it is laid
	script := argv[slices.Index(argv, "-c")+1]
	if hides, seals := strings.Index(script, "for hidden in /tmp /var/tmp /dev/shm /dev/mqueue "), strings.Index(script, "mount -o remount,bind,ro /\n"); hides < 0 || seals < strings.LastIndex(script, "mount -t") || seals < strings.LastIndex(script, "mount --move") {
		t.Fatalf("a room leaves something for the next: %s", script)
	}
	zero := strings.Repeat("0", 16) + "\n"
	if want := "52001\nlo\n--\nbin\nroom-3\ntools\n--\nur-template-1\n--\nro\n--\n" + zero + zero + zero + "1\n"; room.sealed() != want {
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
	older := *ref
	for _, text := range []string{`{"format":1}`, `{"format":1,"rule":"AGENTS.md"}`} {
		if commit, err := run.EvalKeep(t.Context(), map[string]string{ref.File: text}, "Report on AGENTS.md"); err != nil || commit != "" {
			t.Fatalf("the report was kept in commit %q: %v", commit, err)
		}
		older, ref.Sha256 = *ref, sha256.Sum256([]byte(text))
		if got, err := open(store).report(t.Context(), place, ref); err != nil || got != text {
			t.Fatalf("after a restart the report reads %q, want %q: %v", got, text, err)
		}
	}
	// a run that measured the rule again and hasn't ended leaves the record's report in words
	if text, err := open(store).report(t.Context(), place, &older); text != "" || !errors.Is(err, ErrProgramTemplateUnavailable) || !strings.Contains(err.Error(), "AGENTS.md: helps: +14 points") {
		t.Fatalf("a report that was replaced reads %q: %v", text, err)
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
