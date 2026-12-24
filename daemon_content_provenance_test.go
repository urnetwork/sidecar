//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// What a push from an agent's shell says of the runs above it (I-7; daemon_content_guard.go's runsProvenance): the
// tainted bit of a file's write, of a git push at once, from the queue and from a conflict branch, the limited_use mark
// of a file's write and the refusal of a git push and an import from a marked run, and a person's push, which says
// neither.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether the newest version of path on the ref of name reads tainted, and marked limited_use, to another device.
func testProvenanceOf(t *testing.T, writer *evsTestWriter, label string, name string, path string) (tainted bool, limitedUse bool) {
	t.Helper()
	info, err := writer.provenanceReader(t, label).client.Repo(writer.world.repoId).ReadHead(
		t.Context(), &EvsReadArgs{RefName: []byte(name), Path: path, Provenance: true, Fresh: true}, io.Discard)
	if err != nil || info.Provenance == nil {
		t.Fatalf("%s: %s on %s: %+v, %v", label, path, name, info, err)
	}
	return info.Provenance.Tainted, info.Provenance.MarksLimitedUse()
}

// A guard says of its caller's runs what the run store holds. An agent no run is known of is tainted and never marked, a
// store that does not read says both, and a person says neither.
func TestContentGuardTellsTheRunsProvenance(t *testing.T) {
	guard, runs, runId := newTestGoneCallerGuard(t, nil)
	expect := func(name string, guard *daemonContentGuard, tainted bool, limitedUse bool) {
		t.Helper()
		if gotTainted, gotLimitedUse := guard.runsProvenance(t.Context()); gotTainted != tainted || gotLimitedUse != limitedUse {
			t.Errorf("%s: tainted %t, limited use %t", name, gotTainted, gotLimitedUse)
		}
	}
	expect("a run that read nothing", guard, false, false)
	if err := runs.Taint(t.Context(), runId, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	expect("the same run, tainted since", guard, true, false)
	if err := runs.Mark(t.Context(), runId, RunMarkLimitedUse); err != nil {
		t.Fatal(err)
	}
	expect("the same run, marked since", guard, true, true)

	expect("an agent known by its harness's name", newTestContentGuard(&testContentRuns{under: true, unknown: true}, nil), true, false)
	unread := newTestContentGuard(&testContentRuns{under: true, limitedUse: true}, nil)
	unread.ancestorsOf = func(ctx context.Context, pid int) ([]runProcess, error) { return nil, ErrProcessAncestryUntold }
	expect("a caller whose programs do not read", unread, true, false)
	locked := newTestContentGuard(&testContentRuns{under: true}, nil)
	sidecars := locked.sidecars
	locked.sidecars = func() []daemonContentRuns { return append(sidecars(), testLockedRuns{}) }
	expect("a network whose runs do not read", locked, true, true)
	expect("a person", newTestContentGuard(&testContentRuns{tainted: true, limitedUse: true}, nil), false, false)
}

// The runs of a network whose store is locked.
type testLockedRuns struct {
	daemonContentRuns
}

func (testLockedRuns) HarnessAncestorOrNamed(ctx context.Context, pid int) bool { return false }

func (testLockedRuns) processRunsProvenance(ctx context.Context, processes []runProcess) (bool, bool, bool) {
	return (&Sidecar{}).processRunsProvenance(ctx, processes)
}

// A file an agent's shell writes carries its runs' bits, by Write and by WritePaths, whatever the caller's own args say.
func TestContentGuardWritesCarryTheRunsProvenance(t *testing.T) {
	for _, test := range []struct {
		name       string
		runs       *testContentRuns
		tainted    bool
		limitedUse bool
	}{
		{name: "a clean run", runs: &testContentRuns{under: true}},
		{name: "a tainted run", runs: &testContentRuns{under: true, tainted: true}, tainted: true},
		{name: "a marked run", runs: &testContentRuns{under: true, limitedUse: true}, limitedUse: true},
		{name: "a person beside a tainted run", runs: &testContentRuns{tainted: true, limitedUse: true}},
	} {
		writer := newEvsTestWriter(t)
		writer.server.know("one.md", "two.md")
		ctx := withEvsContentGuard(t.Context(), newTestContentGuard(test.runs, map[Id]protocol.RepoKind{writer.world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}))
		if _, err := writer.repo.Write(ctx, &EvsWriteArgs{Path: "one.md", Content: strings.NewReader("one\n"), Size: 4}); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		// the effect writes through WritePaths
		if _, err := (&EvsWriteEffect{Repo: writer.repo, Path: "two.md", Content: strings.NewReader("two\n")}).Run(ctx, []byte("effect key")); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		for _, path := range []string{"one.md", "two.md"} {
			if tainted, limitedUse := testProvenanceOf(t, writer, test.name+" "+path, "main", path); tainted != test.tainted || limitedUse != test.limitedUse {
				t.Errorf("%s: %s reads tainted %t, limited use %t", test.name, path, tainted, limitedUse)
			}
		}
	}
}

// On Community a write that waits in the queue is judged when it is asked, since the queue delivers for no call, and is
// delivered with its runs' bits.
func TestContentGuardJudgesAWriteThatQueues(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	writer.commit(t, "seed.md", []byte("seed"))
	writer.holder.goAway()
	writer.server.know("agent.md", "harness/claude/settings.json")
	// one call of an agent whose runs hold both marks, on a repo of the kind
	callOn := func(kind protocol.RepoKind) context.Context {
		return withEvsContentGuard(t.Context(), newTestContentGuard(&testContentRuns{under: true, tainted: true, limitedUse: true}, map[Id]protocol.RepoKind{writer.world.repoId: kind}))
	}
	result, err := writer.repo.Write(callOn(protocol.RepoKind_REPO_KIND_GENERAL), &EvsWriteArgs{Path: "agent.md", Content: strings.NewReader("agent\n"), Size: 6})
	if err != nil || result.Queued == nil || result.Queued.Count != 1 {
		t.Fatalf("a write away from the store: %+v, %v", result, err)
	}
	refused := &EvsWriteArgs{Path: "harness/claude/settings.json", Content: strings.NewReader("{}"), Size: 2}
	if again, err := writer.repo.Write(callOn(protocol.RepoKind_REPO_KIND_VAULT), refused); !errors.Is(err, ErrHarnessGuardRefused) {
		t.Fatalf("a queued write of the vault's harness/: %+v, %v", again, err)
	}
	writer.holder.comeBack()
	writer.deliverAll(t, 4, false)
	writer.requireCommitted(t, result.Queued.QueueId)
	if tainted, limitedUse := testProvenanceOf(t, writer.evsTestWriter, "queue reader", "main", "agent.md"); !tainted || !limitedUse {
		t.Errorf("the delivered write reads tainted %t, limited use %t", tainted, limitedUse)
	}
}

// An agent's `git push` over the daemon's socket carries its runs' tainted bit as they stand at the push, a run that
// read limited-use data pushes and imports nothing, and a person's push from the same clone says nothing.
func TestContentGuardGitPushCarriesTheRunsTaint(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	first := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &first); err != nil {
		t.Fatal(err)
	}
	world := publisher.writer.world
	kinds := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	runs := &testContentRuns{under: true}
	guarded := func(ctx context.Context) context.Context {
		return withEvsContentGuard(ctx, newTestContentGuard(runs, kinds))
	}
	mounts, env := newEvsTestRemoteUnder(t, publisher, guarded)
	dir := filepath.Join(t.TempDir(), "clone")
	if out, ok := evsTestGitWith(t, env, "clone", "-q", "ur://team.test/id:"+world.repoId.String(), dir); !ok {
		t.Fatalf("the clone: %s", out)
	}
	evsTestGit(t, dir, "config", "user.name", "agent one")
	evsTestGit(t, dir, "config", "user.email", publisher.email)
	publisher.writer.server.know("README")
	push := func(content string) (string, bool) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "README"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		evsTestGit(t, dir, "commit", "-q", "-am", strings.TrimSpace(content))
		return evsTestGitWith(t, env, "-C", dir, "push", "origin", "HEAD:refs/heads/main")
	}
	for _, step := range []struct {
		name    string
		runs    testContentRuns
		tainted bool
	}{
		{name: "a clean run", runs: testContentRuns{under: true}},
		{name: "a tainted run", runs: testContentRuns{under: true, tainted: true}, tainted: true},
		{name: "an agent with no known run", runs: testContentRuns{under: true, unknown: true}, tainted: true},
		{name: "a person", runs: testContentRuns{tainted: true, limitedUse: true}},
	} {
		*runs = step.runs
		if out, ok := push(step.name + "\n"); !ok {
			t.Fatalf("%s: the push: %s", step.name, out)
		}
		if tainted, limitedUse := testProvenanceOf(t, publisher.writer, step.name, "main", "README"); tainted != step.tainted || limitedUse {
			t.Errorf("%s: the push reads tainted %t, limited use %t", step.name, tainted, limitedUse)
		}
	}
	mount, ok := mounts.Get(world.repoId)
	if !ok {
		t.Fatal("the session made no mount")
	}
	before, err := mount.localRef(t.Context(), "refs/heads/main")
	if err != nil {
		t.Fatal(err)
	}
	*runs = testContentRuns{under: true, limitedUse: true}
	if out, ok := push("a marked run\n"); ok || !strings.Contains(out, "read data whose use is limited") {
		t.Errorf("a marked run's push: %s", out)
	}
	if after, err := mount.localRef(t.Context(), "refs/heads/main"); err != nil || !evsOidEqual(before, after) {
		t.Errorf("a marked run's push moved main to %v, %v", after, err)
	}
	if _, err := publisher.writer.repo.Import(guarded(t.Context()), &EvsImportArgs{Dir: dir, Target: []byte("imported")}); !errors.Is(err, ErrEvsImportRefused) ||
		!strings.Contains(err.Error(), "read data whose use is limited") {
		t.Errorf("a marked run's import: %v", err)
	}
}

// A push that evs gets later, from the owned ref's queue, is untrusted where any of the pushes it sends together came
// from a tainted run.
func TestEvsLocalReceiveQueueKeepsTheRunsTaint(t *testing.T) {
	for _, taintedAt := range []int{-1, 0, 1} {
		publisher := newEvsTestPublisher(t)
		receiver := newEvsTestReceiver(t, publisher)
		owned := string(EvsOwnedRefName(publisher.writer.test.client.args.Identity().SidecarId, "work"))
		dir := receiver.clone()
		for i, content := range []string{"one\n", "two\n", "three\n"} {
			receiver.runs = func() (bool, bool) { return i == taintedAt, false }
			receiver.commit(dir, map[string]string{"a.txt": content})
			if out, ok := receiver.push(dir, "origin", "HEAD:refs/heads/"+owned); !ok {
				t.Fatalf("tainted at %d: push %d: %s", taintedAt, i, out)
			}
		}
		if err := receiver.mount.receiver.publishQueued(t.Context(), publisher.ref(owned).refId); err != nil {
			t.Fatal(err)
		}
		if version := receiver.headVersion(owned); version != 1 {
			t.Fatalf("tainted at %d: the queue sent %d pushes", taintedAt, version)
		}
		if tainted, _ := testProvenanceOf(t, publisher.writer, "queued", owned, "a.txt"); tainted != (0 <= taintedAt) {
			t.Errorf("tainted at %d: the queue's push reads tainted %t", taintedAt, tainted)
		}
	}
}

// Local commits that move to a conflict branch take their run's bit along, and a branch whose journal went with a crash
// is taken as untrusted.
func TestEvsLocalConflictKeepsTheRunsTaint(t *testing.T) {
	for _, tainted := range []bool{false, true} {
		publisher := newEvsTestPublisher(t)
		c0 := publisher.commit(map[string]string{"a.txt": "zero\n"})
		if _, err := publisher.publish("main", &c0); err != nil {
			t.Fatal(err)
		}
		device := newEvsTestDevice(t, publisher, "device b")
		device.replay("main")
		refId := publisher.ref("main").refId
		diverged := publisher.commit(map[string]string{"a.txt": "local\n"}, c0)
		device.hold(diverged)
		device.moveLocal("refs/heads/main", &diverged)
		journal := &EvsJournalRef{RefName: EvsMainRefName}
		journal.add(&c0, &diverged, EvsJournalLocal, EvsJournalKindReceive, device.test.client.clock.Now()).Tainted = tainted
		if err := device.engine.state.writeJournal(refId, journal); err != nil {
			t.Fatal(err)
		}
		c1 := publisher.commit(map[string]string{"a.txt": "one\n"}, c0)
		if _, err := publisher.publish("main", &c1); err != nil {
			t.Fatal(err)
		}
		device.replay("main")
		branches, err := device.engine.ConflictBranches(t.Context())
		if err != nil || len(branches) != 1 {
			t.Fatalf("conflict branches %q, %v", branches, err)
		}
		branchId, err := device.engine.repo.resolveRefId(t.Context(), branches[0], nil)
		if err != nil {
			t.Fatal(err)
		}
		kept, err := device.engine.state.journal(branchId)
		if err != nil || len(kept.Updates) != 1 || !bytes.Equal(kept.RefName, branches[0]) || kept.Updates[0].Tainted != tainted {
			t.Fatalf("a tainted push %t: the branch's journal %+v, %v", tainted, kept, err)
		}
		// the daemon ended before the branch's journal was kept
		if err := device.engine.state.writeJournal(branchId, &EvsJournalRef{RefName: branches[0]}); err != nil {
			t.Fatal(err)
		}
		if err := device.mount.receiver.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if kept, err = device.engine.state.journal(branchId); err != nil || len(kept.Updates) != 1 || !kept.Updates[0].Tainted {
			t.Fatalf("a tainted push %t: the journal after the crash %+v, %v", tainted, kept, err)
		}
	}
}
