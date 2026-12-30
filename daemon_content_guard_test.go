//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The guard on what an agent's shell takes of the network's repos by calling ur (evs_content_guard.go,
// daemon_content_guard.go, daemon_method_rules.go): the reads, names, exports, git sessions, mounts and git-lfs of a
// code repo that go on as before, each kind and path the agent's own evs tools are refused, the taint before an
// untrusted byte, and a person's calls left as they were.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A caller's runs, as the daemon's hosted Sidecar tells and marks them.
type testContentRuns struct {
	// the caller's process is under a harness of these runs
	under bool
	// what a taint answers, nil for done
	refuse error
	taints int
	marks  []string
	// what those runs say of a push: a run nobody knows of, a tainted one, one with the limited_use mark
	unknown    bool
	tainted    bool
	limitedUse bool
	// their harness's model calls aren't checked against the limited_use mark
	unheld bool
	// how much of what the caller asked for had reached it when the first taint came
	out        *bytes.Buffer
	heldAtMark int
}

func (self *testContentRuns) HarnessAncestorOrNamed(ctx context.Context, pid int) bool {
	return self.under
}

func (self *testContentRuns) taintProcessRuns(ctx context.Context, processes []runProcess) error {
	self.taints += 1
	if self.out != nil {
		self.heldAtMark = self.out.Len()
	}
	return self.refuse
}

func (self *testContentRuns) markProcessRuns(ctx context.Context, processes []runProcess, mark string) error {
	self.marks = append(self.marks, mark)
	return self.refuse
}

func (self *testContentRuns) processRunsProvenance(ctx context.Context, processes []runProcess) (bool, bool, bool) {
	return !self.unknown, self.tainted, self.limitedUse
}

func (self *testContentRuns) processRunsHeld(ctx context.Context, processes []runProcess) (bool, error) {
	if self.unheld {
		return true, ErrShellServiceModel
	}
	return !self.unknown, nil
}

// A call's guard over runs and a network that holds the repos of kinds.
func newTestContentGuard(runs *testContentRuns, kinds map[Id]protocol.RepoKind) *daemonContentGuard {
	network := newHarnessTestNetwork()
	for repoId, kind := range kinds {
		network.repoKinds[repoId] = kind
	}
	return &daemonContentGuard{
		sidecars:  func() []daemonContentRuns { return []daemonContentRuns{runs} },
		networkOf: func(repo *EvsRepo) harnessDesignNetwork { return network },
		ancestorsOf: func(ctx context.Context, pid int) ([]runProcess, error) {
			return []runProcess{{processId: pid, startMillis: 1}}, nil
		},
		pid: 4242,
	}
}

// A guard over a run store that holds the run of a harness that this process stands for. Its caller is gone after the
// guard's first judgement, as a git session's client is by the session's end: from then on its programs do not read.
func newTestGoneCallerGuard(t *testing.T, kinds map[Id]protocol.RepoKind) (*daemonContentGuard, *RunStore, Id) {
	t.Helper()
	// the top of the callers' ancestry (testSettingsProcesses)
	own, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Skipf("this system names no process: %v", err)
	}
	network := testNetworkId
	sidecar := &Sidecar{settings: testDefaultSettings(), networkId: &network}
	sidecar.instance, _, _ = newTestRunStoreOn(t, NewSidecarMemoryBackend())
	runs, err := sidecar.Runs()
	if err != nil {
		t.Fatal(err)
	}
	run := &RunFile{RunId: NewId(), Harness: "claude", ProcessId: own.Identity.Pid, ProcessStartMillis: own.Identity.StartMillis}
	if err := runs.Create(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	guard := newTestContentGuard(nil, kinds)
	guard.sidecars = func() []daemonContentRuns { return []daemonContentRuns{sidecar} }
	guard.pid = os.Getpid()
	read := false
	guard.ancestorsOf = func(ctx context.Context, pid int) ([]runProcess, error) {
		if read {
			return nil, ErrProcessUnknown
		}
		read = true
		ancestors, err := toldProcessAncestors(ctx, sidecar.settings.Ingest.processTable(), pid, sidecar.settings.Ingest.AncestorDepthCount)
		return ancestorRunProcesses(ancestors), err
	}
	return guard, runs, run.RunId
}

// A repo with two versions of one file and a folder an agent's evs tools read nothing of in a vault.
func newTestContentWorld(t *testing.T) *evsTestWorld {
	t.Helper()
	return newTestContentWorldBy(t, false)
}

// newTestContentWorld, by a tainted run or by none: each push says which.
func newTestContentWorldBy(t *testing.T, tainted bool) *evsTestWorld {
	t.Helper()
	return newTestContentWorldOf(t, &protocol.EvsProvenance{Tainted: tainted})
}

// newTestContentWorld, each push of which says provenance.
func newTestContentWorldOf(t *testing.T, provenance *protocol.EvsProvenance) *evsTestWorld {
	t.Helper()
	world := newEvsTestWorld(t)
	push := func(changes ...*evsTestChange) {
		sealed, err := EvsSealMetadata(evsTestKeys(t, world.repoId, world.generation).manifest, &protocol.EvsSealedMetadata{Provenance: provenance})
		if err != nil {
			t.Fatal(err)
		}
		world.nextMetadata = sealed
		world.push(changes...)
	}
	push(&evsTestChange{path: "", children: []string{"drafts", "src"}}, &evsTestChange{path: "drafts", children: []string{"note"}},
		&evsTestChange{path: "src", children: []string{"a.go"}}, &evsTestChange{path: "src/a.go", content: []byte("package a\n")},
		&evsTestChange{path: "drafts/note", content: []byte("a draft\n")})
	push(&evsTestChange{path: "src/a.go", content: []byte("package a // two\n")})
	return world
}

// An agent's shell reads a code repo as before, its own device's push taints nothing, another's taints the runs before
// a byte is given, and a taint that fails gives nothing. A person's calls ask the guard's table nothing.
func TestContentGuardTaintsBeforeAnUntrustedByte(t *testing.T) {
	world := newTestContentWorld(t)
	byTainted := newTestContentWorldBy(t, true)
	kinds := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL, byTainted.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	for _, test := range []struct {
		name     string
		world    *evsTestWorld
		readerId Id
		under    bool
		taints   int
	}{
		{name: "an agent, this device's push", world: world, readerId: world.signer.sidecarId, under: true},
		{name: "an agent, a tainted run's push on this device", world: byTainted, readerId: byTainted.signer.sidecarId, under: true, taints: 1},
		{name: "an agent, another device's push", world: world, readerId: evsTestId("another device"), under: true, taints: 1},
		{name: "a person, another device's push", world: world, readerId: evsTestId("another device")},
	} {
		world := test.world
		repo := world.reader(t, test.readerId).client.Repo(world.repoId)
		out := &bytes.Buffer{}
		runs := &testContentRuns{under: test.under, out: out}
		ctx := withEvsContentGuard(t.Context(), newTestContentGuard(runs, kinds))
		for range 2 {
			if _, err := repo.ReadHead(ctx, &EvsReadArgs{Path: "src/a.go"}, out); err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
		}
		if out.String() != strings.Repeat("package a // two\n", 2) || runs.taints != test.taints || runs.heldAtMark != 0 || len(runs.marks) != 0 {
			t.Errorf("%s: %q, %d taints, %d bytes given by then, marks %v", test.name, out, runs.taints, runs.heldAtMark, runs.marks)
		}
		// an older version is judged as the newest is
		if _, err := repo.ReadHead(ctx, &EvsReadArgs{Path: "src/a.go", Version: 1}, out); err != nil {
			t.Errorf("%s: an older version: %v", test.name, err)
		}
	}
	repo := world.reader(t, evsTestId("another device")).client.Repo(world.repoId)
	out := &bytes.Buffer{}
	runs := &testContentRuns{under: true, refuse: errors.New("the run file does not write")}
	if _, err := repo.ReadHead(withEvsContentGuard(t.Context(), newTestContentGuard(runs, kinds)), &EvsReadArgs{Path: "src/a.go"}, out); err == nil || out.Len() != 0 {
		t.Errorf("a taint that failed gave %d bytes, %v", out.Len(), err)
	}
	// a caller whose process is gone names no run to taint, so it gets nothing untrusted
	gone := &testContentRuns{under: true}
	guard := newTestContentGuard(gone, kinds)
	guard.ancestorsOf = func(ctx context.Context, pid int) ([]runProcess, error) { return nil, ErrProcessUnknown }
	if _, err := repo.ReadHead(withEvsContentGuard(t.Context(), guard), &EvsReadArgs{Path: "src/a.go"}, out); !errors.Is(err, errDaemonContentUntold) || out.Len() != 0 {
		t.Errorf("a caller that is gone: %d bytes, %v", out.Len(), err)
	}
	if gone.taints != 0 {
		t.Errorf("%d taints for a caller whose runs nobody can name", gone.taints)
	}
}

// A file that a run with the limited_use mark wrote marks an agent's runs before a byte of it is given, and stays with ur
// where the harness's model calls aren't checked against the mark (DESIGN-COMPUTE §25.10), also in a tainted run.
func TestContentGuardGivesTheLimitedUseMark(t *testing.T) {
	world := newTestContentWorldOf(t, &protocol.EvsProvenance{LimitedUse: true})
	kinds := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	repo := world.reader(t, world.signer.sidecarId).client.Repo(world.repoId)
	for _, test := range []struct {
		name  string
		runs  *testContentRuns
		taint bool
		want  error
		marks []string
	}{
		{name: "a harness at the gateway", runs: &testContentRuns{under: true}, marks: []string{RunMarkLimitedUse}},
		{name: "the same, tainted", runs: &testContentRuns{under: true}, taint: true, marks: []string{RunMarkLimitedUse}},
		{name: "a harness with its own login", runs: &testContentRuns{under: true, unheld: true}, want: ErrShellServiceModel},
		{name: "the same, tainted", runs: &testContentRuns{under: true, unheld: true}, taint: true, want: ErrShellServiceModel},
		{name: "a harness with no run", runs: &testContentRuns{under: true, unknown: true}, want: ErrShellServiceModel},
		{name: "a person", runs: &testContentRuns{unheld: true}},
	} {
		guard := newTestContentGuard(test.runs, kinds)
		ctx := withEvsContentGuard(t.Context(), guard)
		if test.taint {
			if err := guard.taintContent(ctx); err != nil {
				t.Fatal(err)
			}
		}
		out, want := &bytes.Buffer{}, ""
		for range 2 {
			if _, err := repo.ReadHead(ctx, &EvsReadArgs{Path: "src/a.go"}, out); !errors.Is(err, test.want) {
				t.Errorf("%s: %v", test.name, err)
			}
			if test.want == nil {
				want += "package a // two\n"
			}
		}
		if out.String() != want || !slices.Equal(test.runs.marks, test.marks) {
			t.Errorf("%s: %q, marks %v", test.name, out, test.runs.marks)
		}
	}
	out := &bytes.Buffer{}
	failing := &testContentRuns{under: true, refuse: errors.New("the run file does not write")}
	if _, err := repo.ReadHead(withEvsContentGuard(t.Context(), newTestContentGuard(failing, kinds)), &EvsReadArgs{Path: "src/a.go"}, out); !errors.Is(err, failing.refuse) || out.Len() != 0 {
		t.Errorf("a mark that failed gave %d bytes, %v", out.Len(), err)
	}
}

// An agent's program that its harness no longer stands above, known by the mark alone, gets untrusted content where the
// runs of any hosted network name it, and nothing where none does: then nobody can say whose run to taint.
func TestContentGuardOnAMarkWithoutARun(t *testing.T) {
	world := newTestContentWorld(t)
	kinds := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	repo := world.reader(t, evsTestId("another device")).client.Repo(world.repoId)
	for _, known := range []bool{false, true} {
		first, second := &testContentRuns{under: true, unknown: true}, &testContentRuns{under: true, unknown: !known, tainted: true}
		guard := newTestContentGuard(nil, kinds)
		guard.sidecars = func() []daemonContentRuns { return []daemonContentRuns{first, second} }
		guard.ancestorsOf = func(ctx context.Context, pid int) ([]runProcess, error) {
			return []runProcess{{processId: pid, startMillis: 1}}, ErrProcessAgentUntold
		}
		if tainted, limitedUse := guard.runsProvenance(t.Context()); !tainted || limitedUse {
			t.Errorf("a run known %t: its push says tainted %t, limited use %t", known, tainted, limitedUse)
		}
		out := &bytes.Buffer{}
		_, err := repo.ReadHead(withEvsContentGuard(t.Context(), guard), &EvsReadArgs{Path: "src/a.go"}, out)
		if known && (err != nil || out.Len() == 0 || second.taints != 1) {
			t.Errorf("a run the second network knows: %d bytes, %d taints, %v", out.Len(), second.taints, err)
		}
		if !known && (!errors.Is(err, errDaemonContentUntold) || out.Len() != 0 || first.taints+second.taints != 0) {
			t.Errorf("a run nobody knows: %d bytes, %d taints, %v", out.Len(), first.taints+second.taints, err)
		}
	}
}

// Runs are tainted and marked by the programs that stood above the caller at the first judgement, though the caller has
// ended and its call with it, and another process's run under the same pid is left alone.
func TestContentGuardTaintsTheRunOfACallerThatIsGone(t *testing.T) {
	guard, runs, runId := newTestGoneCallerGuard(t, map[Id]protocol.RepoKind{})
	run, err := runs.Get(runId)
	if err != nil {
		t.Fatal(err)
	}
	other := &RunFile{RunId: NewId(), Harness: "claude", ProcessId: run.ProcessId, ProcessStartMillis: run.ProcessStartMillis + 1}
	if err := runs.Create(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	if !guard.harness(ctx) {
		t.Fatal("a run's program is read as a person's")
	}
	cancel()
	if err := errors.Join(guard.taintContent(ctx), guard.markPrivate(ctx)); err != nil {
		t.Fatalf("the taint and the mark: %v", err)
	}
	run, err = runs.Get(runId)
	if err != nil || !run.Tainted || !slices.Contains(run.Marks, daemonContentPrivateMark) {
		t.Errorf("the run is %+v, %v", run, err)
	}
	if other, err = runs.Get(other.RunId); err != nil || other.Tainted || len(other.Marks) != 0 {
		t.Errorf("another process's run is %+v, %v", other, err)
	}
}

// A version whose read names no path, which the table's rows could not judge, is refused to an agent's shell and read
// for a person.
func TestContentGuardRefusesAVersionWithNoPath(t *testing.T) {
	world := newTestContentWorld(t)
	repo := world.reader(t, world.signer.sidecarId).client.Repo(world.repoId)
	kinds := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	for _, under := range []bool{true, false} {
		ctx := withEvsContentGuard(t.Context(), newTestContentGuard(&testContentRuns{under: under}, kinds))
		result, err := repo.readPaths(ctx, world.refId, []*evsReadPath{{path: "src/a.go"}}, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := repo.versionFields(ctx, result, result.replies[0]); err != nil {
			t.Errorf("under a harness %t, a version with its path: %v", under, err)
		}
		result.paths[0].path = ""
		if _, _, err := repo.versionFields(ctx, result, result.replies[0]); under != errors.Is(err, errDaemonContentUnnamed) || !under && err != nil {
			t.Errorf("under a harness %t, a version without: %v", under, err)
		}
		result.objects.close()
	}
}

// What the agent's evs tools are refused, its shell is refused, by the same row, at each way into a repo: a read of the
// newest and an older version, a list, a history, an export and a write; and a name is left out of a list. The same
// calls of a person pass.
func TestContentGuardKeepsTheTable(t *testing.T) {
	world := newTestContentWorld(t)
	repo := world.reader(t, world.signer.sidecarId).client.Repo(world.repoId)
	type way struct {
		name string
		run  func(ctx context.Context, path string) error
	}
	ways := []way{
		{name: "read", run: func(ctx context.Context, path string) error {
			_, err := repo.ReadHead(ctx, &EvsReadArgs{Path: path}, &bytes.Buffer{})
			return err
		}},
		{name: "read of an older version", run: func(ctx context.Context, path string) error {
			_, err := repo.ReadHead(ctx, &EvsReadArgs{Path: path, Version: 1}, &bytes.Buffer{})
			return err
		}},
		{name: "history", run: func(ctx context.Context, path string) error {
			_, err := repo.History(ctx, &EvsReadArgs{Path: path})
			return err
		}},
		{name: "export", run: func(ctx context.Context, path string) error {
			_, err := repo.Export(ctx, &EvsExportArgs{Dir: filepath.Join(t.TempDir(), "export.git")})
			return err
		}},
	}
	// the vault's export is refused as a whole, before any path of it
	wholeRefused := func(kind protocol.RepoKind, way string, err error) bool {
		return kind == protocol.RepoKind_REPO_KIND_VAULT && way == "export" && errors.Is(err, errDaemonContentVault)
	}
	for _, test := range []struct {
		kind protocol.RepoKind
		path string
		// the ways a row refuses; nil for every one
		refused []string
		row     string
	}{
		{kind: protocol.RepoKind_REPO_KIND_SECRET, path: "src/a.go", row: harnessGuardRowSecret},
		{kind: protocol.RepoKind_REPO_KIND_CONFIG, path: "src/a.go", row: harnessGuardRowConfig},
		{kind: protocol.RepoKind_REPO_KIND_DIRECTORY, path: "src/a.go", row: harnessGuardRowDirectory},
		{kind: protocol.RepoKind_REPO_KIND_UNSPECIFIED, path: "src/a.go", row: harnessGuardRowUnheld},
		{kind: protocol.RepoKind_REPO_KIND_VAULT, path: "drafts/note", row: harnessGuardRowEditorDraft},
		{kind: protocol.RepoKind_REPO_KIND_VAULT, path: "src/a.go", refused: []string{"export"}, row: harnessGuardRowEditorDraft},
		{kind: protocol.RepoKind_REPO_KIND_GENERAL, path: "src/a.go", refused: []string{}},
	} {
		kinds := map[Id]protocol.RepoKind{world.repoId: test.kind}
		for _, way := range ways {
			runs := &testContentRuns{under: true}
			err := way.run(withEvsContentGuard(t.Context(), newTestContentGuard(runs, kinds)), test.path)
			var refusal *HarnessGuardError
			got := errors.As(err, &refusal) && refusal.Row == test.row || wholeRefused(test.kind, way.name, err)
			if want := test.refused == nil || slices.Contains(test.refused, way.name); want != got || !want && err != nil {
				t.Errorf("%s of %s in a %s repo by an agent: %v", way.name, test.path, test.kind, err)
			}
			if test.kind == protocol.RepoKind_REPO_KIND_VAULT && test.path == "src/a.go" && strings.HasPrefix(way.name, "read") && !slices.Equal(runs.marks, []string{"private"}) {
				t.Errorf("%s of the vault marked %v", way.name, runs.marks)
			}
			if err := way.run(withEvsContentGuard(t.Context(), newTestContentGuard(&testContentRuns{}, kinds)), test.path); err != nil {
				t.Errorf("%s of %s in a %s repo by a person: %v", way.name, test.path, test.kind, err)
			}
		}
	}
	names := func(under bool) []string {
		kinds := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_VAULT}
		listing, err := repo.List(withEvsContentGuard(t.Context(), newTestContentGuard(&testContentRuns{under: under}, kinds)), &EvsReadArgs{})
		if err != nil {
			t.Fatal(err)
		}
		names := []string{}
		for _, entry := range listing.Entries {
			names = append(names, string(entry.Name))
		}
		return names
	}
	if agent, person := names(true), names(false); !slices.Equal(agent, []string{"src"}) || !slices.Equal(person, []string{"drafts", "src"}) {
		t.Errorf("the vault's names are %v to an agent and %v to a person", agent, person)
	}
	secret := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_SECRET}
	ctx := withEvsContentGuard(t.Context(), newTestContentGuard(&testContentRuns{under: true}, secret))
	writes := map[string]error{"delete": repo.Delete(ctx, false), "restore": repo.Restore(ctx)}
	_, writes["import"] = repo.Import(ctx, &EvsImportArgs{Dir: t.TempDir()})
	_, writes["write"] = repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{Path: "x", Remove: true}}})
	_, writes["preview of a drop"] = repo.DropHistoryPreview(ctx, &EvsDropPreviewArgs{Paths: []string{"src/a.go"}})
	_, writes["list of the drops"] = repo.Drops(ctx, &EvsDropsArgs{})
	for name, err := range writes {
		if !errors.Is(err, ErrHarnessGuardRefused) {
			t.Errorf("a %s in a secret repo by an agent: %v", name, err)
		}
	}
}

// The vault's rows go by path, and an import, a delete and a restore are asked of the repo alone, so an agent's shell
// is refused each of the vault and of a mailbox, before anything of the directory it names is read.
func TestContentGuardWritesNoRepoWholeWhoseRowsGoByPath(t *testing.T) {
	world := newTestContentWorld(t)
	repo := world.reader(t, world.signer.sidecarId).client.Repo(world.repoId)
	acts := map[string]func(ctx context.Context) error{
		"delete":  func(ctx context.Context) error { return repo.Delete(ctx, false) },
		"restore": repo.Restore,
		"import": func(ctx context.Context) error {
			_, err := repo.Import(ctx, &EvsImportArgs{Dir: t.TempDir()})
			return err
		},
	}
	for kind, refusal := range map[protocol.RepoKind]error{
		protocol.RepoKind_REPO_KIND_VAULT:   errDaemonContentVault,
		protocol.RepoKind_REPO_KIND_MAILBOX: errDaemonContentMailbox,
	} {
		kinds := map[Id]protocol.RepoKind{world.repoId: kind}
		for name, act := range acts {
			err := act(withEvsContentGuard(t.Context(), newTestContentGuard(&testContentRuns{under: true}, kinds)))
			if !errors.Is(err, refusal) && !errors.Is(err, ErrHarnessGuardRefused) {
				t.Errorf("a %s of a %s repo by an agent: %v", name, kind, err)
			}
			// a person's goes on to whatever this world's client lacks for it
			err = act(withEvsContentGuard(t.Context(), newTestContentGuard(&testContentRuns{}, kinds)))
			if errors.Is(err, refusal) || errors.Is(err, ErrHarnessGuardRefused) {
				t.Errorf("a %s of a %s repo by a person: %v", name, kind, err)
			}
		}
	}
}

// An agent's shell takes no mailbox whole, and none of its mail by path; a person's export goes on.
func TestContentGuardKeepsTheMail(t *testing.T) {
	mailbox := newTestMailVaultMailbox(t)
	repo := mailbox.device(t).client.Repo(mailbox.world.repoId)
	kinds := map[Id]protocol.RepoKind{mailbox.world.repoId: protocol.RepoKind_REPO_KIND_MAILBOX}
	agent := withEvsContentGuard(t.Context(), newTestContentGuard(&testContentRuns{under: true}, kinds))
	dir := filepath.Join(t.TempDir(), "mailbox.git")
	if _, err := repo.Export(agent, &EvsExportArgs{Dir: dir}); !errors.Is(err, errDaemonContentMailbox) {
		t.Errorf("an agent's export of a mailbox: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused export left %v", err)
	}
	for _, path := range []string{"m", "m/2026/12/a", "r/a", "i/a", "vault/ab/x", "rcpt/ab"} {
		if _, err := repo.ReadHead(agent, &EvsReadArgs{Path: path}, &bytes.Buffer{}); err == nil {
			t.Errorf("an agent read %s", path)
		}
		if _, err := repo.List(agent, &EvsReadArgs{Path: path}); !errors.Is(err, ErrHarnessGuardRefused) {
			t.Errorf("an agent's list of %s: %v", path, err)
		}
	}
	if _, err := repo.Export(withEvsContentGuard(t.Context(), newTestContentGuard(&testContentRuns{}, kinds)), &EvsExportArgs{Dir: dir}); err != nil {
		t.Errorf("a person's export of a mailbox: %v", err)
	}
}

// An export by an agent's shell of a repo it may read is made, and taints its runs before anything is written, whoever
// pushed.
func TestContentGuardExportIsAllowedAndTaints(t *testing.T) {
	world := newTestContentWorld(t)
	repo := world.reader(t, world.signer.sidecarId).client.Repo(world.repoId)
	kinds := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	runs := &testContentRuns{under: true}
	dir := filepath.Join(t.TempDir(), "export.git")
	if _, err := repo.Export(withEvsContentGuard(t.Context(), newTestContentGuard(runs, kinds)), &EvsExportArgs{Dir: dir}); err != nil || runs.taints != 1 {
		t.Fatalf("an agent's export: %v, %d taints", err, runs.taints)
	}
	if content := evsTestGit(t, dir, "show", "main:src/a.go"); content != "package a // two\n" {
		t.Errorf("it holds %q", content)
	}
	runs = &testContentRuns{under: true, refuse: errors.New("the run file does not write")}
	dir = filepath.Join(t.TempDir(), "export.git")
	if _, err := repo.Export(withEvsContentGuard(t.Context(), newTestContentGuard(runs, kinds)), &EvsExportArgs{Dir: dir}); err == nil {
		t.Error("an export went on past a taint that failed")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("it left %v", err)
	}
}

// The daily work of Claude Code or Codex in a code repo, with stock git: a clone, a commit pushed and a fetch through
// git-remote-ur, and a mount, all untainted while the pushes are the member's own; then a fetch that brings a tainted
// run's push taints the runs. A repo the table refuses gets one sentence and no byte.
func TestContentGuardLeavesGitToACodeRepo(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	first := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &first); err != nil {
		t.Fatal(err)
	}
	world, client := publisher.writer.world, publisher.writer.test.client
	kinds := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	runs := &testContentRuns{under: true}
	guarded := func(ctx context.Context) context.Context {
		return withEvsContentGuard(ctx, newTestContentGuard(runs, kinds))
	}
	mounts, env := newEvsTestRemoteUnder(t, publisher, guarded)
	url := "ur://team.test/id:" + world.repoId.String()
	dir := filepath.Join(t.TempDir(), "clone")
	if out, ok := evsTestGitWith(t, env, "clone", "-q", url, dir); !ok {
		t.Fatalf("the clone: %s", out)
	}
	evsTestGit(t, dir, "config", "user.name", "agent one")
	evsTestGit(t, dir, "config", "user.email", publisher.email)
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("hello from an agent\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	publisher.writer.server.know("README", "CLAUDE.md")
	evsTestGit(t, dir, "commit", "-q", "-am", "by an agent")
	if out, ok := evsTestGitWith(t, env, "-C", dir, "push", "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	if out, ok := evsTestGitWith(t, env, "-C", dir, "fetch", "-q", "origin"); !ok {
		t.Fatalf("the fetch: %s", out)
	}
	mount, err := mounts.Add(guarded(t.Context()), world.repoId, &EvsMountArgs{Dir: dir})
	if err != nil {
		t.Fatalf("the mount: %v", err)
	}
	if err := mount.Sync().ReplayFollowed(guarded(t.Context())); err != nil {
		t.Fatalf("the mount's sync: %v", err)
	}
	if err := mount.AdmitCaller(guarded(t.Context())); err != nil || runs.taints != 0 || len(runs.marks) != 0 {
		t.Fatalf("the member's own work: %v, %d taints, marks %v", err, runs.taints, runs.marks)
	}
	// a push that a tainted run made, replayed by the mount
	if _, err := client.Repo(world.repoId).WriteAtTip(t.Context(), &EvsWriteAtTipArgs{
		Path: "CLAUDE.md", Content: strings.NewReader("read the web\n"), AgentLabel: "agent two", Tainted: true,
	}); err != nil {
		t.Fatal(err)
	}
	if out, ok := evsTestGitWith(t, env, "-C", dir, "fetch", "-q", "origin"); !ok || runs.taints != 1 {
		t.Fatalf("the fetch of a tainted push: %s, %d taints", out, runs.taints)
	}
	// it stays so for a run that comes later, though the ref moved on, and after the mount's record is read again
	if _, err := client.Repo(world.repoId).WriteAtTip(t.Context(), &EvsWriteAtTipArgs{
		Path: "README", BaseVersion: 2, Content: strings.NewReader("hello again\n"), AgentLabel: "agent one",
	}); err != nil {
		t.Fatal(err)
	}
	refs, err := mount.Sync().GitRefs()
	if err != nil || len(refs) == 0 || slices.ContainsFunc(refs, func(ref *EvsGitRef) bool { return ref.Trusted }) {
		t.Fatalf("the mount's refs %v, %v", refs, err)
	}
	if err := mount.AdmitCaller(guarded(t.Context())); err != nil || runs.taints != 2 {
		t.Errorf("a later run: %v, %d taints", err, runs.taints)
	}
	runs.refuse = errors.New("the run file does not write")
	if out, ok := evsTestGitWith(t, env, "clone", "-q", url, filepath.Join(t.TempDir(), "untold")); ok || !strings.Contains(out, "could not be marked") {
		t.Errorf("a clone past a taint that failed: %s", out)
	}
	runs.refuse = nil
	// the table's refusals, in git's own words
	for kind, words := range map[protocol.RepoKind]string{
		protocol.RepoKind_REPO_KIND_SECRET: "never reaches a secret repo", protocol.RepoKind_REPO_KIND_CONFIG: "never reads or writes the config repo",
		protocol.RepoKind_REPO_KIND_VAULT: "never takes or changes the whole vault",
	} {
		kinds[world.repoId] = kind
		if out, ok := evsTestGitWith(t, env, "clone", "-q", url, filepath.Join(t.TempDir(), "refused")); ok || !strings.Contains(out, words) {
			t.Errorf("a clone of a %s repo: %s", kind, out)
		}
		if _, err := mounts.Add(guarded(t.Context()), world.repoId, &EvsMountArgs{Dir: dir}); err == nil {
			t.Errorf("a mount of a %s repo", kind)
		}
		// nor does it bring anything in: the session is asked of the repo alone, and no hook asks of a path
		if out, ok := evsTestGitWith(t, env, "-C", dir, "push", "origin", "HEAD:refs/heads/by-an-agent"); ok || !strings.Contains(out, words) {
			t.Errorf("a push into a %s repo: %s", kind, out)
		}
	}
	// and a person's session is served whatever stands on the repo
	runs.under, runs.taints = false, 0
	if out, ok := evsTestGitWith(t, env, "clone", "-q", url, filepath.Join(t.TempDir(), "person")); !ok || runs.taints != 0 {
		t.Errorf("a person's clone: %s, %d taints", out, runs.taints)
	}
}

// A guard that says when it tainted.
type testTellingGuard struct {
	evsContentGuard
	told chan error
}

func (self *testTellingGuard) taintContent(ctx context.Context) error {
	err := self.evsContentGuard.taintContent(ctx)
	self.told <- err
	return err
}

// An untrusted push that a replay brings after a session's check and before git reads the refs is given to the agent's
// clone, and taints its run at the session's end, when the clone's process is gone.
func TestContentGuardTaintsASessionsRunAtItsEnd(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	first := publisher.commit(map[string]string{"README": "hello\n"})
	if _, err := publisher.publish("main", &first); err != nil {
		t.Fatal(err)
	}
	world, client := publisher.writer.world, publisher.writer.test.client
	guard, runs, runId := newTestGoneCallerGuard(t, map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL})
	telling := &testTellingGuard{evsContentGuard: guard, told: make(chan error, 4)}

	// a git that says when upload-pack starts, which is after the check, and starts it once it is told to
	gitPath := evsTestGitRunner(t).Path()
	bin := t.TempDir()
	started, goOn := filepath.Join(bin, "started"), filepath.Join(bin, "go-on")
	pipes := map[string]*os.File{}
	for _, name := range []string{started, goOn} {
		if err := syscall.Mkfifo(name, 0o600); err != nil {
			t.Fatal(err)
		}
		// open for both ends, so that neither side waits to open its own
		pipe, err := os.OpenFile(name, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pipe.Close() })
		pipes[name] = pipe
	}
	script := "#!/bin/sh\nif [ \"$1\" = upload-pack ]; then echo started > '" + started + "'; read -r line < '" + goOn + "'; fi\nexec '" + gitPath + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	runner, err := NewEvsGitRunner(t.Context(), filepath.Join(bin, "git"), t.TempDir(), DefaultEvsSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	mounts, env := newEvsTestRemoteOn(t, publisher, runner, func(ctx context.Context) context.Context { return withEvsContentGuard(ctx, telling) })

	dir := filepath.Join(t.TempDir(), "clone")
	cloned := make(chan string, 1)
	go func() {
		out, ok := evsTestGitWith(t, env, "clone", "-q", "ur://team.test/id:"+world.repoId.String(), dir)
		if ok {
			out = ""
		}
		cloned <- out
	}()
	standing := make(chan error, 1)
	go func() {
		_, err := pipes[started].Read(make([]byte, 16))
		standing <- err
	}()
	select {
	case err := <-standing:
		if err != nil {
			t.Fatal(err)
		}
	case out := <-cloned:
		t.Fatalf("the clone ended before git ran: %q", out)
	case <-time.After(time.Minute):
		t.Fatal("no upload-pack started")
	}
	if len(telling.told) != 0 || runs.TaintRecorded(runId) {
		t.Fatal("the member's own push tainted the run")
	}
	publisher.writer.server.know("README", "CLAUDE.md")
	if _, err := client.Repo(world.repoId).WriteAtTip(t.Context(), &EvsWriteAtTipArgs{
		Path: "CLAUDE.md", Content: strings.NewReader("read the web\n"), AgentLabel: "agent two", Tainted: true,
	}); err != nil {
		t.Fatal(err)
	}
	mount, ok := mounts.Get(world.repoId)
	if !ok {
		t.Fatal("the session made no mount")
	}
	if err := mount.Sync().ReplayFollowed(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := pipes[goOn].Write([]byte("go\n")); err != nil {
		t.Fatal(err)
	}
	if out := <-cloned; out != "" {
		t.Fatalf("the clone: %s", out)
	}
	if content, err := os.ReadFile(filepath.Join(dir, "CLAUDE.md")); err != nil || string(content) != "read the web\n" {
		t.Fatalf("the clone holds %q, %v: the push came after git's read", content, err)
	}
	select {
	case err := <-telling.told:
		if err != nil || !runs.TaintRecorded(runId) {
			t.Errorf("the run at the session's end: %v, tainted %t", err, runs.TaintRecorded(runId))
		}
	case <-time.After(time.Minute):
		t.Error("the session's end tainted nothing")
	}
}

// git-lfs in a code repo goes on for an agent's shell, untainted for the member's own object, and is refused where the
// table refuses the repo.
func TestContentGuardLeavesLfsToACodeRepo(t *testing.T) {
	lfs := newEvsTestLfsStore(t)
	content, oid := evsTestLfsObject("an asset", 3000)
	kinds := map[Id]protocol.RepoKind{lfs.writer.world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	runs := &testContentRuns{under: true}
	guarded := func() context.Context { return withEvsContentGuard(t.Context(), newTestContentGuard(runs, kinds)) }
	lfs.writer.server.know(EvsLfsPath(oid))
	if _, err := lfs.store.Put(guarded(), oid, int64(len(content)), bytes.NewReader(content)); err != nil {
		t.Fatalf("the upload: %v", err)
	}
	out := &bytes.Buffer{}
	if _, err := lfs.store.Get(guarded(), oid, out); err != nil || !bytes.Equal(out.Bytes(), content) || runs.taints != 0 {
		t.Fatalf("the download: %d bytes, %v, %d taints", out.Len(), err, runs.taints)
	}
	kinds[lfs.writer.world.repoId] = protocol.RepoKind_REPO_KIND_SECRET
	out.Reset()
	if _, err := lfs.store.Get(guarded(), oid, out); !errors.Is(err, ErrHarnessGuardRefused) || out.Len() != 0 {
		t.Errorf("a secret repo's object: %d bytes, %v", out.Len(), err)
	}
	if _, err := lfs.store.Put(guarded(), oid, int64(len(content)), bytes.NewReader(content)); !errors.Is(err, ErrHarnessGuardRefused) {
		t.Errorf("an upload to a secret repo: %v", err)
	}
}

// The dispatch over the daemon's socket: an agent's shell exports a code repo and taints its runs, is refused a
// secret one by the table's sentence, is refused what is the person's alone and what no row judges, and is marked
// before a handler that gives private or untrusted content runs. The person's calls of each go through.
func TestDaemonDispatchKeepsTheRules(t *testing.T) {
	world := newTestContentWorld(t)
	repo := world.reader(t, world.signer.sidecarId).client.Repo(world.repoId)
	kinds := map[Id]protocol.RepoKind{world.repoId: protocol.RepoKind_REPO_KIND_GENERAL}
	runs := &testContentRuns{}
	held := daemonContentGuardOf
	daemonContentGuardOf = func(daemon *Daemon, hello *DaemonHello) daemonCallGuard { return newTestContentGuard(runs, kinds) }
	t.Cleanup(func() { daemonContentGuardOf = held })
	started := startTestDaemon(t, nil)
	ran := map[string]int{}
	type params struct {
		Dir string `json:"dir,omitempty"`
	}
	for name, handler := range map[string]func(ctx context.Context, call *DaemonCall) (any, error){
		"evs.export": func(ctx context.Context, call *DaemonCall) (any, error) {
			args := &params{}
			if err := json.Unmarshal(call.Params, args); err != nil {
				return nil, err
			}
			return repo.Export(ctx, &EvsExportArgs{Dir: args.Dir})
		},
		"mail.vault.get": nil, "status": nil, "harness.events": nil, "a.method.with.no.row": nil,
	} {
		// as ur registers it: an export ends when the disk holds it, which on a busy one takes longer than a call may
		isLong := name == "evs.export"
		if err := started.daemon.RegisterMethod(&DaemonMethod{Name: name, Long: isLong, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			ran[name] += 1
			if name == "harness.events" && runs.under && (runs.taints == 0 || !slices.Equal(runs.marks, []string{"private"})) {
				t.Errorf("harness.events ran at %d taints and marks %v", runs.taints, runs.marks)
			}
			if handler == nil {
				return true, nil
			}
			return handler(ctx, call)
		}}); err != nil {
			t.Fatal(err)
		}
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	call := func(name string) error {
		return client.Call(t.Context(), name, &params{Dir: filepath.Join(t.TempDir(), "export.git")}, true, nil)
	}
	for _, name := range []string{"evs.export", "mail.vault.get", "status", "harness.events", "a.method.with.no.row"} {
		if err := call(name); err != nil || ran[name] != 1 {
			t.Errorf("a person's %s: %v", name, err)
		}
	}
	if runs.taints != 0 || len(runs.marks) != 0 {
		t.Errorf("a person's calls tainted %d and marked %v", runs.taints, runs.marks)
	}
	runs.under = true
	if err := call("status"); err != nil || runs.taints != 0 {
		t.Errorf("an agent's status: %v, %d taints", err, runs.taints)
	}
	if err := call("evs.export"); err != nil || runs.taints != 1 {
		t.Errorf("an agent's export: %v, %d taints", err, runs.taints)
	}
	if err := call("harness.events"); err != nil || ran["harness.events"] != 2 {
		t.Errorf("an agent's harness.events: %v", err)
	}
	kinds[world.repoId] = protocol.RepoKind_REPO_KIND_SECRET
	for name, words := range map[string]string{
		"evs.export": "never reaches a secret repo", "mail.vault.get": ErrDaemonMethodPersonOnly.Error(), "a.method.with.no.row": ErrDaemonMethodUnruled.Error(),
	} {
		var refused *DaemonRpcError
		if err := call(name); !errors.As(err, &refused) || !strings.Contains(refused.Message, words) {
			t.Errorf("an agent's %s: %v", name, err)
		}
	}
	if ran["mail.vault.get"] != 1 || ran["a.method.with.no.row"] != 1 {
		t.Errorf("a refused call ran its handler: %v", ran)
	}
	// ur git, whose handler judges each push itself, asks for the repo before it fetches
	if err := (&DaemonCall{daemon: started.daemon, Hello: &DaemonHello{PeerPid: 4242}}).admitRepo(t.Context(), repo); !errors.Is(err, ErrHarnessGuardRefused) {
		t.Errorf("ur git of a secret repo: %v", err)
	}
}

// A daemon whose peer cannot be named treats it as an agent's, and one that hosts no network has no run a named one could
// be of.
func TestContentGuardReadsAnUnknownCallerAsAnAgent(t *testing.T) {
	kinds := map[Id]protocol.RepoKind{}
	unknown := newTestContentGuard(&testContentRuns{}, kinds)
	unknown.pid = 0
	if !unknown.harness(t.Context()) {
		t.Error("a caller without a pid is read as a person")
	}
	if err := unknown.taintContent(t.Context()); !errors.Is(err, errDaemonContentUntold) {
		t.Errorf("its taint: %v", err)
	}

	// the same over the dispatch, for a method that is the person's alone: only a caller whose programs all read, and
	// none of them a run's, is the person
	const goneProcess = 1 << 30
	const line = `{"jsonrpc":"2.0","id":1,"method":"history.cancel"}`
	call := func(daemon *Daemon, pid int) *daemonRpcResponse {
		return dispatchTestFrom(daemon, DaemonModeControl, line, pid)
	}
	for _, stored := range []bool{true, false} {
		network := testNetworkId
		sidecar := &Sidecar{settings: testDefaultSettings(), networkId: &network}
		if stored {
			// what keeps the runs; without it nobody can say whose the caller is, so each is an agent's (decision 1408)
			sidecar.instance, _, _ = newTestRunStoreOn(t, NewSidecarMemoryBackend())
		}
		daemon := newDispatchTestDaemon(t)
		if err := daemon.AddSidecar(network, sidecar); err != nil {
			t.Fatal(err)
		}
		ran := 0
		if err := daemon.RegisterMethod(&DaemonMethod{Name: "history.cancel", Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			ran += 1
			return map[string]bool{"ok": true}, nil
		}}); err != nil {
			t.Fatal(err)
		}
		for name, pid := range map[string]int{"no pid": 0, "a pid below any": -1, "a process that is gone": goneProcess} {
			response := call(daemon, pid)
			if response.Error == nil || !strings.Contains(response.Error.Message, ErrDaemonMethodPersonOnly.Error()) || ran != 0 {
				t.Errorf("stored %t, a caller with %s: %+v, ran %d times", stored, name, response.Error, ran)
			}
		}
		own, err := SystemProcessTable().Process(os.Getpid())
		if err != nil {
			t.Logf("this system names no process: %v", err)
			continue
		}
		passes := 0
		if stored {
			passes = 1
		}
		if response := call(daemon, os.Getpid()); (response.Error == nil) != stored || ran != passes ||
			!stored && !strings.Contains(response.Error.Message, ErrDaemonMethodPersonOnly.Error()) {
			t.Fatalf("stored %t, this process, no run above it: %+v, ran %d times", stored, response.Error, ran)
		}
		// the same pid, which another process had when it connected
		other := &DaemonHello{UrLocal: 1, Mode: DaemonModeControl, Version: "synthetic-version"}
		other.setPeer(ProcessIdentity{Pid: os.Getpid(), StartMillis: daemonPeerEnded})
		if response := daemon.dispatch([]byte(line), &daemonSession{hello: other}, runUnbounded); response.Error == nil || ran != passes {
			t.Errorf("stored %t, a caller whose pid was handed on was let through, ran %d times", stored, ran)
		}
		if !stored {
			continue
		}
		// the same process once it is a run's
		runs, err := sidecar.Runs()
		if err != nil {
			t.Fatal(err)
		}
		if err := runs.Create(t.Context(), &RunFile{
			RunId: NewId(), Harness: "claude", ProcessId: own.Identity.Pid, ProcessStartMillis: own.Identity.StartMillis,
		}); err != nil {
			t.Fatal(err)
		}
		if response := call(daemon, os.Getpid()); response.Error == nil || ran != 1 {
			t.Errorf("a run's program was let through, ran %d times", ran)
		}
		// a hosted Sidecar that keeps no runs beside it changes nothing
		if err := daemon.AddSidecar(NewId(), newSidecarBase(nil, cheapKeychainSettings())); err != nil {
			t.Fatal(err)
		}
		if response := call(daemon, os.Getpid()); response.Error == nil || ran != 1 {
			t.Errorf("a Sidecar with no store beside it let a run's program through, ran %d times", ran)
		}
	}

	idle := newTestContentGuard(&testContentRuns{under: true}, kinds)
	idle.sidecars = func() []daemonContentRuns { return nil }
	if idle.harness(t.Context()) {
		t.Error("a daemon with no network read a caller as an agent's")
	}
	unnamed := newTestContentGuard(nil, kinds)
	unnamed.sidecars, unnamed.pid = idle.sidecars, 0
	if !unnamed.harness(t.Context()) {
		t.Error("a daemon with no network read a caller without a pid as a person")
	}
}

// While a hosted network's keys are lost, a person works on in the other networks as before, and an agent's shell is
// known by its harness's program above it. What would have to taint the lost network's runs is refused to it.
func TestContentGuardWhileANetworksKeysAreLost(t *testing.T) {
	table := testProcessTable{}
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "claude")
	table.add(30, 20, 300, "bash")
	table.add(40, 30, 400, "git")
	table.add(50, 10, 500, "git")
	// behind more shells than the walk reads
	table.add(1000, 20, 600, "bash")
	for i := range DefaultSidecarSettings().Ingest.AncestorDepthCount {
		table.add(1001+i, 1000+i, 600, "bash")
	}
	deep := 1000 + DefaultSidecarSettings().Ingest.AncestorDepthCount
	ingest := *DefaultSidecarSettings().Ingest
	ingest.Processes = table
	for pid, under := range map[int]bool{50: false, 40: true, 20: true, 999: true, 0: true, deep: true} {
		if agentAboveOn(t.Context(), table, &ingest, pid) != under {
			t.Errorf("process %d is under a harness: %v", pid, !under)
		}
	}

	world := newStartOverTestWorld(t)
	world.sidecar.settings.Ingest = &ingest
	guardOf := func(pid int) *daemonContentGuard {
		guard := newTestContentGuard(&testContentRuns{}, map[Id]protocol.RepoKind{})
		guard.pid = pid
		healthy := guard.sidecars
		guard.sidecars = func() []daemonContentRuns { return append(healthy(), world.sidecar) }
		return guard
	}
	if !world.sidecar.HarnessAncestor(t.Context(), 50) {
		t.Fatal("the lost network's runs read")
	}
	person := guardOf(50)
	if person.harness(t.Context()) {
		t.Error("a person is read as an agent while another network's keys are lost")
	}
	if err := person.taintContent(t.Context()); err != nil {
		t.Errorf("a person's fetch: %v", err)
	}
	agent := guardOf(40)
	if !agent.harness(t.Context()) {
		t.Error("an agent's shell is read as a person")
	}
	if err := agent.taintContent(t.Context()); !errors.Is(err, ErrSidecarKeystoreLost) {
		t.Errorf("an agent's fetch: %v", err)
	}
}

// A daemon that hosts no network, as the one the first network is started or recovered on, knows an agent's shell by its
// harness's program above it or by the mark that the harness gave it: every method that is the person's alone, each that
// takes a confirmation among them but those of daemonAgentConfirms, is refused to it before its handler runs, and the
// person in their own terminal reaches each. A program of a harness that isn't listed and gives no mark passes. Where a
// hosted network has no store, nobody can say whose a caller is, and every one counts as an agent (decision 1408).
func TestContentGuardWithNoNetworkHosted(t *testing.T) {
	for _, storeless := range []bool{false, true} {
		testContentGuardByMarks(t, storeless)
	}
}

func testContentGuardByMarks(t *testing.T, storeless bool) {
	t.Helper()
	table := &testMarkTable{testProcessTable: testProcessTable{}, marks: map[int]string{20: "", 40: "", 50: "", 70: "", 80: "CLAUDE_CODE_CHILD_SESSION"}}
	table.add(10, 1, 100, "zsh")
	table.add(20, 10, 200, "claude")
	table.add(30, 20, 300, "bash")
	table.add(40, 30, 400, "ur")
	table.add(50, 10, 500, "ur")
	table.add(60, 10, 600, "renamed")
	table.add(70, 60, 700, "ur")
	table.add(80, 60, 800, "ur")
	daemon := newDispatchTestDaemon(t)
	daemon.settings.Ingest.Processes = table
	if storeless {
		if err := daemon.AddSidecar(NewId(), &Sidecar{}); err != nil {
			t.Fatal(err)
		}
	}
	ran := map[string]int{}
	names := []string{}
	for name, rule := range daemonMethodRules {
		if rule&(methodPersonOnly|methodConfirm) == 0 {
			continue
		}
		names = append(names, name)
		if err := daemon.RegisterMethod(&DaemonMethod{Name: name, Confirm: rule.Confirms(), Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			ran[name] += 1
			return nil, nil
		}}); err != nil {
			t.Fatal(err)
		}
	}
	if len(names) == 0 {
		t.Fatal("no method is the person's alone")
	}
	for _, name := range names {
		line := `{"jsonrpc":"2.0","id":1,"method":"` + name + `","ur_confirmed":true}`
		agents, people := []int{40, 20, 80, 0, 999}, []int{50, 70}
		if storeless {
			agents, people = append(agents, people...), nil
		}
		// how often an agent's confirmed call reaches the handler, which judges it itself: never, but for daemonAgentConfirms
		reached := 0
		for _, pid := range agents {
			response := dispatchTestFrom(daemon, DaemonModeControl, line, pid)
			if daemonAgentConfirms[name] != "" {
				reached += 1
			} else if response.Error == nil || !strings.HasPrefix(response.Error.Message, ErrDaemonMethodPersonOnly.Error()) {
				t.Fatalf("%s from process %d: %v", name, pid, response.Error)
			}
			if ran[name] != reached {
				t.Fatalf("%s from process %d ran %d times, want %d", name, pid, ran[name], reached)
			}
		}
		for _, pid := range people {
			if response := dispatchTestFrom(daemon, DaemonModeControl, line, pid); response.Error != nil {
				t.Fatalf("%s from process %d: %v", name, pid, response.Error)
			}
		}
		if ran[name] != reached+len(people) {
			t.Errorf("%s ran %d times", name, ran[name])
		}
	}
}

// ur's own reads during a guarded call pass the guard only where their content reaches no caller. A name added here
// is a decision: it says that what the function reads goes to nobody who called.
func TestContentGuardIsLeftAsideByTheseAlone(t *testing.T) {
	want := []string{
		"daemon_content_guard.go admitContent", // the mail settings the table itself asks
		"evs_config_head.go",                   // the config head's own files
		"evs_content_guard.go versionPush",     // a push's provenance
		"evs_index_writer.go Prepare",          // the index that a push updates, which no caller sees
		"evs_local_serve.go ReplayFollowed",    // a replay, which fills the disk; AdmitCaller asks before a caller has it
		"evs_local_serve.go ServeGit",          // the same, after it asked
		"evs_plan.go planPath",                 // the index file that a push's own one replaces
		"skill_library.go PersonRepoNames",     // the person's names of their repositories, as evs_repos gives them
		"skill_library.go openOwn",             // a skill's file, whose reader Open taints before an untrusted one is given
		"skill_library.go own",                 // the person's skills for every caller to come; each is judged as it is opened
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(function, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				if name, ok := call.Fun.(*ast.Ident); ok && name.Name == "withoutEvsContentGuard" {
					caller := file + " " + function.Name.Name
					if file == "evs_config_head.go" {
						caller = file
					}
					got = append(got, caller)
				}
				return true
			})
		}
	}
	slices.Sort(got)
	if got = slices.Compact(got); !slices.Equal(got, want) {
		t.Errorf("the guard is left aside by %q", got)
	}
}

// A daemon whose guard judges every call by runs, one entry a hosted network's.
func newTestRuledDaemon(t *testing.T, runs ...*testContentRuns) *Daemon {
	t.Helper()
	held := daemonContentGuardOf
	daemonContentGuardOf = func(daemon *Daemon, hello *DaemonHello) daemonCallGuard {
		guard := newTestContentGuard(nil, map[Id]protocol.RepoKind{})
		guard.sidecars = func() []daemonContentRuns {
			all := []daemonContentRuns{}
			for _, network := range runs {
				all = append(all, network)
			}
			return all
		}
		return guard
	}
	t.Cleanup(func() { daemonContentGuardOf = held })
	return newDispatchTestDaemon(t)
}

// Every method that needs a confirmation is refused to an agent's shell that sends one, before its handler runs, but
// for those daemonAgentConfirms names; the person's confirmed call runs it. An unconfirmed call is refused to both as it
// was. The cli's TestDaemonMethodsHaveTheirRules holds each method's row to its registration.
func TestAnAgentsShellConfirmsNothing(t *testing.T) {
	runs := &testContentRuns{}
	daemon := newTestRuledDaemon(t, runs)
	ran := map[string]int{}
	names := []string{}
	register := func(name string, confirm bool) {
		if err := daemon.RegisterMethod(&DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			ran[name] += 1
			return map[string]bool{"confirmed": call.Confirmed}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	}
	for name, rule := range daemonMethodRules {
		if rule.Confirms() {
			names = append(names, name)
			register(name, true)
		}
	}
	if len(names) < 200 {
		t.Fatalf("only %d rows confirm", len(names))
	}
	call := func(name string, confirmed bool) *daemonRpcResponse {
		return dispatchTestFrom(daemon, DaemonModeControl, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"ur_confirmed":%t}`, name, confirmed), 4242)
	}
	refused := func(response *daemonRpcResponse) bool {
		return response.Error != nil && response.Error.Code == DaemonRpcFailed && strings.HasPrefix(response.Error.Message, ErrDaemonMethodPersonOnly.Error())
	}
	for _, name := range names {
		runs.under = false
		if response := call(name, true); response.Error != nil || ran[name] != 1 {
			t.Errorf("a person's confirmed %s: %+v, ran %d times", name, response.Error, ran[name])
		}
		for _, runs.under = range []bool{false, true} {
			if response := call(name, false); response.Error == nil || response.Error.Code != DaemonRpcConfirmationRequired || ran[name] != 1 {
				t.Errorf("an unconfirmed %s, under a harness %t: %+v, ran %d times", name, runs.under, response.Error, ran[name])
			}
		}
		if response := call(name, true); refused(response) != (daemonAgentConfirms[name] == "") || (ran[name] == 1) != refused(response) {
			t.Errorf("an agent's confirmed %s: %+v, ran %d times: refuse it, or name it in daemonAgentConfirms with the reason", name, response.Error, ran[name])
		}
	}
	// the registration is what counts: a method whose row forgot that it confirms, and one whose act takes two calls
	for _, name := range []string{"status", "devices.revoke.begin", "devices.revoke.finish", "keychain.recovery_bind"} {
		if name == "status" {
			register(name, true)
			ran[name] = 1
		}
		if response := call(name, true); !refused(response) || ran[name] != 1 {
			t.Errorf("an agent's confirmed %s: %+v, ran %d times", name, response.Error, ran[name])
		}
	}
	for name, why := range daemonAgentConfirms {
		if rule, ruled := DaemonMethodRuleOf(name); why == "" || !ruled || !rule.Confirms() {
			t.Errorf("%s is no Confirm method an agent may call for a reason", name)
		}
	}
}

// TUNE-15. A tuning is the person's to start, to pay for, to take over, to send and to forget: a call from below an
// agent's harness is refused although it says that it is confirmed. Reading one is open to an agent.
func TestAnAgentsShellTunesNothing(t *testing.T) {
	runs := &testContentRuns{}
	daemon := newTestRuledDaemon(t, runs)
	ran := map[string]int{}
	acts := []string{"tune.start", "tune.stop", "tune.go", "tune.use", "tune.back", "tune.send", "tune.forget"}
	reads := []string{"tune.models", "tune.estimate", "tune.status", "tune.file"}
	for _, name := range slices.Concat(acts, reads) {
		if err := daemon.RegisterMethod(&DaemonMethod{Name: name, Confirm: slices.Contains(acts, name), Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			ran[name] += 1
			return true, nil
		}}); err != nil {
			t.Fatal(err)
		}
	}
	call := func(name string, confirmed bool, pid int) *daemonRpcResponse {
		return dispatchTestFrom(daemon, DaemonModeControl, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"ur_confirmed":%t}`, name, confirmed), pid)
	}
	for _, name := range acts {
		runs.under = false
		if response := call(name, true, 4242); response.Error != nil || ran[name] != 1 {
			t.Errorf("a person's confirmed %s: %+v, ran %d times", name, response.Error, ran[name])
		}
		runs.under = true
		if response := call(name, true, 4242); response.Error == nil || response.Error.Message != ErrDaemonMethodPersonOnly.Error() || ran[name] != 1 {
			t.Errorf("an agent's confirmed %s: %+v, ran %d times", name, response.Error, ran[name])
		}
	}
	for _, name := range reads {
		if response := call(name, false, 4242); response.Error != nil || ran[name] != 1 {
			t.Errorf("an agent's %s: %+v, ran %d times", name, response.Error, ran[name])
		}
	}
}

// A confirmation that a method takes without needing it: an agent's counts for nothing, so a program method refuses it
// as it refuses the unconfirmed call, and a person's counts as before.
func TestAnAgentsConfirmationCountsForNothing(t *testing.T) {
	runs := &testContentRuns{}
	daemon := newTestRuledDaemon(t, runs)
	for _, name := range []string{DaemonMethodProgramFavorite, "record.export"} {
		if err := daemon.RegisterMethod(&DaemonMethod{Name: name, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			return call.Confirmed, nil
		}}); err != nil {
			t.Fatal(err)
		}
		for _, runs.under = range []bool{false, true} {
			for _, confirmed := range []bool{false, true} {
				response := dispatchTestFrom(daemon, DaemonModeControl, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"ur_confirmed":%t}`, name, confirmed), 4242)
				if response.Error != nil || string(response.Result) != strconv.FormatBool(confirmed && !runs.under) {
					t.Errorf("%s, confirmed %t, under a harness %t: the handler saw %s, %+v", name, confirmed, runs.under, response.Result, response.Error)
				}
			}
		}
	}
	// the handler's own refusal, for the call as the dispatch hands it on
	source := &programDaemonSource{underHarness: func(ctx context.Context, call *DaemonCall) bool { return true }}
	call := &DaemonCall{daemon: daemon, Hello: &DaemonHello{PeerPid: 4242}, Confirmed: true}
	if _, err := daemon.ruledContext(t.Context(), &DaemonMethod{Name: DaemonMethodProgramFavorite}, call); err != nil {
		t.Fatal(err)
	}
	if err := programPersonAct(t.Context(), call, source); !errors.Is(err, ErrProgramPersonAct) {
		t.Errorf("an agent's confirmed star: %v", err)
	}
}

// The person's mail by ur and the apps goes to no agent's shell, which is told of its own tools.
func TestAnAgentsShellReadsAndSendsNoMail(t *testing.T) {
	runs := &testContentRuns{}
	daemon := newTestRuledDaemon(t, runs)
	for _, name := range []string{"mail.list", "mail.read", "mail.send"} {
		ran := 0
		if err := daemon.RegisterMethod(&DaemonMethod{Name: name, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			ran += 1
			return true, nil
		}}); err != nil {
			t.Fatal(err)
		}
		line := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q}`, name)
		runs.under = false
		if response := dispatchTestFrom(daemon, DaemonModeControl, line, 4242); response.Error != nil || ran != 1 {
			t.Errorf("a person's %s: %+v", name, response.Error)
		}
		runs.under = true
		response := dispatchTestFrom(daemon, DaemonModeControl, line, 4242)
		if want := ErrDaemonMethodPersonOnly.Error() + "; " + daemonMailOwnWay; response.Error == nil || response.Error.Message != want || ran != 1 {
			t.Errorf("an agent's %s: %+v, ran %d times", name, response.Error, ran)
		}
	}
	if runs.taints != 0 || len(runs.marks) != 0 {
		t.Errorf("a refused read tainted %d and marked %v", runs.taints, runs.marks)
	}
}

// One network that knows the caller as an agent's is enough, whatever the others say: a network whose keys are lost
// judges by programs and marks alone and finds none. Without the first, the person gets back to the keys.
func TestOneNetworkIsEnoughToRefuseAConfirmation(t *testing.T) {
	lost, other := &testContentRuns{}, &testContentRuns{under: true}
	daemon := newTestRuledDaemon(t, lost, other)
	ran := 0
	if err := daemon.RegisterMethod(&DaemonMethod{Name: "recovery.recover", Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		ran += 1
		return true, nil
	}}); err != nil {
		t.Fatal(err)
	}
	const line = `{"jsonrpc":"2.0","id":1,"method":"recovery.recover","ur_confirmed":true}`
	if response := dispatchTestFrom(daemon, DaemonModeControl, line, 4242); response.Error == nil || ran != 0 {
		t.Errorf("a caller that the other network knows as an agent's: %+v, ran %d times", response.Error, ran)
	}
	other.under = false
	if response := dispatchTestFrom(daemon, DaemonModeControl, line, 4242); response.Error != nil || ran != 1 {
		t.Errorf("the person, while one network's keys are lost: %+v, ran %d times", response.Error, ran)
	}
}

// Of the methods that give a secret made for one caller, an agent's shell gets those its own run is meant to have: the
// invite's code, the app's forwarding token, a saved login and an edge login's signature are the person's alone, while
// the gateway's proof key, a token for a harness it starts and its own token (gateway_token.go) are the run's.
func TestAnAgentsShellGetsNoSecretButItsOwnRuns(t *testing.T) {
	runs := &testContentRuns{under: true}
	guard := newTestContentGuard(runs, map[Id]protocol.RepoKind{})
	for name, own := range map[string]bool{
		DaemonMethodBridgeInvite: false, DaemonMethodForwardingSetup: false, DaemonMethodTlsEdgeLoginSign: false,
		"mail.vault.get": false, "mail.vault.put": false, "mail.vault.ls": false, "mail.codes": false,
		DaemonMethodGatewayKey: true, DaemonMethodGatewayRunToken: true, DaemonMethodGatewayToken: true,
	} {
		rule, ruled := DaemonMethodRuleOf(name)
		if !ruled || rule&(methodSecret|methodContent) == 0 {
			t.Errorf("%s has no row that says what it gives", name)
			continue
		}
		if _, err := ruledCallContext(t.Context(), rule, ruled, guard); own != (err == nil) || !own && !errors.Is(err, ErrDaemonMethodPersonOnly) {
			t.Errorf("an agent's %s: %v", name, err)
		}
		if _, err := ruledCallContext(t.Context(), rule, ruled, newTestContentGuard(&testContentRuns{}, map[Id]protocol.RepoKind{})); err != nil {
			t.Errorf("a person's %s: %v", name, err)
		}
	}
	// a login's secrets refuse an agent themselves, before a prompt: their check has no way by a program's name
	for _, name := range []string{DaemonMethodMailSecretReveal, "mail.vault.passkey.create", "mail.vault.passkey.assert"} {
		if rule, ruled := DaemonMethodRuleOf(name); !ruled || rule&methodAsksAncestry == 0 || rule&methodUnlock == 0 || rule&methodSecret == 0 {
			t.Errorf("%s: its row doesn't say that it refuses an agent and takes the unlock", name)
		}
	}
}
