//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-03's push tests on evsgit's world (DESIGN-COMPUTE §13.4's push row, R-GIT-2; owner decisions 81, 141): the
// bundled git's push is read back by a stock git device with equal oids and a clean fsck; a stale tip is refused as
// stock git refuses one and commits nothing; a foreign committer and an agents' inbox are refused before any evs
// write; the push's provenance carries the run's tainted bit and agent; and WriteAtTip on a device with no local tier
// commits through the bundled git.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// One file of a test tree: its mode and blob.
type gitTestFile struct {
	mode uint32
	oid  sidecar.EvsGitOid
}

// Every file of a tree, by path.
func gitTestFiles(t *testing.T, objects *sidecar.GitObjectStore, tree sidecar.EvsGitOid) map[string]gitTestFile {
	t.Helper()
	files := map[string]gitTestFile{}
	var walk func(prefix string, oid sidecar.EvsGitOid)
	walk = func(prefix string, oid sidecar.EvsGitOid) {
		entries, err := objects.ReadTree(t.Context(), oid)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.CanonMode == sidecar.EvsGitModeDirectory {
				walk(prefix+string(entry.Name)+"/", entry.Oid)
				continue
			}
			files[prefix+string(entry.Name)] = gitTestFile{mode: entry.CanonMode, oid: entry.Oid}
		}
	}
	walk("", tree)
	return files
}

// The tree of files, its directories nested as git builds them.
func gitTestTree(t *testing.T, objects *sidecar.GitObjectStore, files map[string]gitTestFile) sidecar.EvsGitOid {
	t.Helper()
	var build func(prefix string) sidecar.EvsGitOid
	build = func(prefix string) sidecar.EvsGitOid {
		tree := &sidecar.EvsGitTree{Entries: []sidecar.EvsGitTreeEntry{}}
		directories := []string{}
		for path, file := range files {
			rest, found := strings.CutPrefix(path, prefix)
			if !found {
				continue
			}
			if name, _, nested := strings.Cut(rest, "/"); nested {
				if !slices.Contains(directories, name) {
					directories = append(directories, name)
				}
				continue
			}
			tree.Entries = append(tree.Entries, sidecar.EvsGitTreeEntry{Mode: file.mode, Name: []byte(rest), Oid: file.oid})
		}
		for _, name := range directories {
			tree.Entries = append(tree.Entries, sidecar.EvsGitTreeEntry{Mode: sidecar.EvsGitModeDirectory, Name: []byte(name), Oid: build(prefix + name + "/")})
		}
		oid, err := objects.WriteTree(tree)
		if err != nil {
			t.Fatal(err)
		}
		return oid
	}
	return build("")
}

// Commits files on the branch's tip in the bundled git's store, a nil content removing its path, as name <email>:
// what GIT-M13-05's commit builds, made here through the store alone.
func gitTestCommit(t *testing.T, repository *sidecar.GitRepository, branch string, message string, name string, email string, files map[string]*string) sidecar.EvsGitOid {
	t.Helper()
	objects := repository.Objects()
	tip, err := repository.Refs().Read(sidecar.GitBranchPrefix + branch)
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]gitTestFile{}
	parents := []sidecar.EvsGitOid{}
	if tip != nil {
		commit, err := objects.ReadCommit(t.Context(), *tip)
		if err != nil {
			t.Fatal(err)
		}
		held = gitTestFiles(t, objects, commit.TreeOid)
		parents = []sidecar.EvsGitOid{*tip}
	}
	for path, content := range files {
		if content == nil {
			delete(held, path)
			continue
		}
		oid, err := objects.WriteBlob(strings.NewReader(*content), int64(len(*content)))
		if err != nil {
			t.Fatal(err)
		}
		held[path] = gitTestFile{mode: sidecar.EvsGitModeFile, oid: oid}
	}
	ident, err := (&sidecar.EvsGitIdent{Name: []byte(name), Email: []byte(email), TimeSeconds: 1767225600, TimeZone: "+0000"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	oid, err := objects.WriteCommit(&sidecar.EvsGitCommit{
		TreeOid: gitTestTree(t, objects, held), ParentOids: parents, Author: ident, Committer: ident, Message: []byte(message + "\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.Refs().Update(sidecar.GitBranchPrefix+branch, oid, tip); err != nil {
		t.Fatal(err)
	}
	return oid
}

// Counts the writes evs is asked for: segment uploads and push posts.
type gitWriteCounter struct {
	stateLock sync.Mutex
	writes    int
}

func (self *gitWriteCounter) before(request *http.Request) (*http.Response, error) {
	if (request.Method == http.MethodPut && strings.Contains(request.URL.Path, "/segments/")) ||
		(request.Method == http.MethodPost && strings.Contains(request.URL.Path, "/push")) {
		self.stateLock.Lock()
		self.writes += 1
		self.stateLock.Unlock()
	}
	return nil, nil
}

func (self *gitWriteCounter) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.writes
}

// The writer pushes main; the bundled git clones it, commits on it, pushes, and makes a branch it pushes with -u; a
// second device's stock git fetches both with the bundled git's oids, and its fsck is clean.
func TestBundledPushReadByStockGit(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"README.md": evsgit.Text("# readme\n"), "docs/plan.md": evsgit.Text("plan\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	repository, _, _, _ := gitWorldClone(t, world, bundled, "main", "")
	commit := gitTestCommit(t, repository, "main", "the bundled git's commit", "bundled", bundled.Email(), map[string]*string{
		"docs/plan.md": evsgit.Text("plan, revised by an agent\n"), "src/agent.go": evsgit.Text("package agent\n"), "README.md": nil,
	})
	result, err := repository.Push(t.Context(), &sidecar.GitPushArgs{RunTainted: false})
	if err != nil {
		t.Fatalf("the bundled push: %v", err)
	}
	if result.UpToDate || result.Created || result.Version == 0 || len(result.Commits) != 1 || result.Commits[0] != commit {
		t.Fatalf("the push committed %+v", result)
	}
	if result.RefetchErr != nil {
		t.Fatalf("the fetch after the push: %v", result.RefetchErr)
	}
	if tracked, err := repository.Refs().Read(sidecar.GitRemotePrefix + "main"); err != nil || tracked == nil || *tracked != commit {
		t.Fatalf("origin/main reads %v, %v", tracked, err)
	}
	// nothing more to push, and the next push builds on the version the fetch passed
	if again, err := repository.Push(t.Context(), &sidecar.GitPushArgs{}); err != nil || !again.UpToDate {
		t.Fatalf("a push with nothing new: %+v, %v", again, err)
	}
	second := gitTestCommit(t, repository, "main", "a second commit", "bundled", bundled.Email(), map[string]*string{"src/agent.go": evsgit.Text("package agent // two\n")})
	if _, err := repository.Push(t.Context(), &sidecar.GitPushArgs{}); err != nil {
		t.Fatalf("a push after the bundled git's own: %v", err)
	}
	// a new branch over main, pushed with -u: the base search names main
	if err := repository.Refs().Update(sidecar.GitBranchPrefix+"feature", second, nil); err != nil {
		t.Fatal(err)
	}
	feature := gitTestCommit(t, repository, "feature", "work on a branch", "bundled", bundled.Email(), map[string]*string{"notes/branch.txt": evsgit.Text("branch work\n")})
	created, err := repository.Push(t.Context(), &sidecar.GitPushArgs{Branch: "feature", SetUpstream: true})
	if err != nil || !created.Created {
		t.Fatalf("the new branch's push: %+v, %v", created, err)
	}
	upstreams := repository.Branches()
	if !slices.ContainsFunc(upstreams, func(branch sidecar.GitConfigBranch) bool {
		return branch.Name == "feature" && branch.Merge == sidecar.GitBranchPrefix+"feature"
	}) {
		t.Fatalf("feature's upstream after -u: %+v", upstreams)
	}

	// a stock git device reads both back
	reader := world.Device("reader", nil)
	for _, branch := range []string{"main", "feature"} {
		if err := reader.Replay(branch); err != nil {
			t.Fatalf("the reader's replay of %s: %v", branch, err)
		}
	}
	if err := reader.Fsck(); err != nil {
		t.Fatal(err)
	}
	readerDir := reader.Clone()
	reader.MustGit(readerDir, "fetch", "-q", "origin")
	if got := strings.TrimSpace(reader.MustGit(readerDir, "rev-parse", "origin/main")); got != second.String() {
		t.Fatalf("stock git's main is %s, the bundled git pushed %s", got, second)
	}
	if got := strings.TrimSpace(reader.MustGit(readerDir, "rev-parse", "origin/feature")); got != feature.String() {
		t.Fatalf("stock git's feature is %s, the bundled git pushed %s", got, feature)
	}
	gitStock(t, readerDir, "fsck", "--strict", "--no-dangling")
	if content := reader.MustGit(readerDir, "show", "origin/main:docs/plan.md"); content != "plan, revised by an agent\n" {
		t.Fatalf("stock git reads docs/plan.md as %q", content)
	}
	if out, ok := reader.GitIn(readerDir, nil, "show", "origin/main:README.md"); ok {
		t.Fatalf("README.md stands after the bundled git removed it: %s", out)
	}
	committer := strings.TrimSpace(reader.MustGit(readerDir, "log", "-1", "--format=%cn <%ce>", "origin/main"))
	if committer != "bundled <"+bundled.Email()+">" {
		t.Fatalf("the commit's committer reads %q", committer)
	}
}

// A push on a tip evs has moved past is refused as stock git refuses it, `(fetch first)`, committing nothing and
// leaving no attempt journaled; once the bundled git fetches, a branch that does not descend from the remote's tip is
// refused `(non-fast-forward)` before anything is sent.
func TestPushRefusedAtStaleTip(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's first push: %s", out)
	}
	repository, _, _, _ := gitWorldClone(t, world, bundled, "main", "")
	writer.Commit(dir, "second", map[string]*string{"a.txt": evsgit.Text("a, the writer's\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's second push: %s", out)
	}
	writersTip := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "HEAD"))
	gitTestCommit(t, repository, "main", "the agent's", "bundled", bundled.Email(), map[string]*string{"b.txt": evsgit.Text("b\n")})
	_, err := repository.Push(t.Context(), &sidecar.GitPushArgs{})
	rejected := (*sidecar.GitPushRejectedError)(nil)
	if !errors.As(err, &rejected) || rejected.Reason != sidecar.GitPushFetchFirst || !errors.Is(err, sidecar.ErrGitPushRejected) {
		t.Fatalf("a push at a stale tip: %v", err)
	}
	lines := sidecar.GitPushLines("ur://world/id:repo", nil, err)
	if !slices.Contains(lines, " ! [rejected]        main -> main (fetch first)") {
		t.Fatalf("the rejection prints %q", lines)
	}
	if pending, err := repository.PendingPushes(); err != nil || len(pending) != 0 {
		t.Fatalf("a refused push left %d attempts, %v", len(pending), err)
	}
	if err := writer.Replay("main"); err != nil {
		t.Fatal(err)
	}
	if tip := writer.LocalRef("refs/heads/main"); tip != writersTip {
		t.Fatalf("evs's main moved to %s, past the writer's %s", tip, writersTip)
	}
	// fetched, the remote's tip is known and the agent's branch does not descend from it
	if _, err := repository.Fetch(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	counter := &gitWriteCounter{}
	world.SetIntercept(counter.before, nil)
	defer world.SetIntercept(nil, nil)
	_, err = repository.Push(t.Context(), &sidecar.GitPushArgs{})
	if !errors.As(err, &rejected) || rejected.Reason != sidecar.GitPushNonFastForward || counter.count() != 0 {
		t.Fatalf("a push that does not descend from the fetched tip: %v, %d writes", err, counter.count())
	}
}

// A new commit whose committer is not this sidecar's client is refused before any evs write (owner decision 81),
// as is one whose committer names another device's client.
func TestCommitterRule(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	repository, _, _, _ := gitWorldClone(t, world, bundled, "main", "")
	counter := &gitWriteCounter{}
	world.SetIntercept(counter.before, nil)
	defer world.SetIntercept(nil, nil)
	for _, email := range []string{"agent@example.com", writer.Email()} {
		tip, err := repository.Refs().Read(sidecar.GitBranchPrefix + "main")
		if err != nil {
			t.Fatal(err)
		}
		gitTestCommit(t, repository, "main", "a foreign committer", "someone", email, map[string]*string{"b.txt": evsgit.Text(email + "\n")})
		if _, err := repository.Push(t.Context(), &sidecar.GitPushArgs{}); !errors.Is(err, sidecar.ErrEvsGitUpdateInvalid) {
			t.Fatalf("%s as committer: %v", email, err)
		}
		if counter.count() != 0 {
			t.Fatalf("%s as committer: %d writes reached evs", email, counter.count())
		}
		if err := repository.Refs().Set(sidecar.GitBranchPrefix+"main", *tip); err != nil {
			t.Fatal(err)
		}
	}
	// this sidecar's own client passes
	gitTestCommit(t, repository, "main", "the sidecar's own", "bundled", bundled.Email(), map[string]*string{"b.txt": evsgit.Text("b\n")})
	if _, err := repository.Push(t.Context(), &sidecar.GitPushArgs{}); err != nil {
		t.Fatalf("the sidecar's own committer: %v", err)
	}
}

// The push's sealed provenance carries the writing run's tainted bit and agent id, and an untainted push's says so.
func TestPushCarriesTaintedBit(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	taint := &gitTaintRecorder{}
	dirs, fileSystem := gitWorldWorktree(t)
	taint.dir = dirs
	repository, _, err := sidecar.GitClone(t.Context(), &sidecar.GitCloneArgs{
		Url: gitWorldUrl(world), FileSystem: fileSystem, Evs: &sidecar.GitEvsArgs{Evs: bundled.Client, Taint: taint.taint},
	})
	if err != nil {
		t.Fatal(err)
	}
	agentId := sidecar.NewId()
	repo := bundled.Client.Repo(world.RepoId())
	for _, tainted := range []bool{true, false} {
		path := "tainted.txt"
		if !tainted {
			path = "untainted.txt"
		}
		gitTestCommit(t, repository, "main", "a run's commit", "bundled", bundled.Email(), map[string]*string{path: evsgit.Text("x\n")})
		if _, err := repository.Push(t.Context(), &sidecar.GitPushArgs{RunTainted: tainted, AgentId: &agentId}); err != nil {
			t.Fatalf("tainted %v: %v", tainted, err)
		}
		provenance, err := repo.Provenance(t.Context(), &sidecar.EvsReadArgs{RefName: []byte("main"), Path: path, Fresh: true})
		if err != nil {
			t.Fatal(err)
		}
		if provenance.Tainted != tainted || provenance.AgentId == nil || *provenance.AgentId != agentId {
			t.Fatalf("tainted %v: the provenance reads %+v", tainted, provenance)
		}
	}
}

// In an agents' repo a push whose net change writes under inbox/ is refused by AgentsInboxGuard before any evs write.
func TestPushUnderInboxRefused(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	settings := evsgit.DefaultWorldSettings()
	settings.HookCommand = []string{binary, "-test.run=^TestGitHookHelperProcess$", "--"}
	settings.RepoKind = protocol.RepoKind_REPO_KIND_AGENTS
	world := evsgit.NewWorld(t, settings)
	world.Device("writer", nil)
	bundled := world.Device("bundled", nil)
	repository, _, _, _ := gitWorldClone(t, world, bundled, "main", "")
	counter := &gitWriteCounter{}
	world.SetIntercept(counter.before, nil)
	defer world.SetIntercept(nil, nil)
	gitTestCommit(t, repository, "main", "a message by git", "bundled", bundled.Email(), map[string]*string{
		"inbox/0123456789abcdef0123456789abcdef/0123456789abcdef0123456789abcdef.json": evsgit.Text("{}\n"),
	})
	if _, err := repository.Push(t.Context(), &sidecar.GitPushArgs{}); !errors.Is(err, sidecar.ErrEvsInboxMessagesOnly) {
		t.Fatalf("a push under inbox/: %v", err)
	}
	if counter.count() != 0 {
		t.Fatalf("a push under inbox/ reached evs with %d writes", counter.count())
	}
}

// A device with no local tier commits WriteAtTip's path through the bundled git: on the tip, its committer the agent
// label at its client, its provenance the run's; a stock git device reads it back, and a write over a moved path is
// refused.
func TestWriteAtTipWithoutLocalTier(t *testing.T) {
	world, writer, _ := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n"), "docs/plan.md": evsgit.Text("plan\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	headless := world.Device("headless", &evsgit.DeviceSettings{NoLocalTier: true})
	repo := headless.Client.Repo(world.RepoId())
	agentId := sidecar.NewId()
	written, err := repo.WriteAtTip(t.Context(), &sidecar.EvsWriteAtTipArgs{
		Path: "notes/agent.md", Content: strings.NewReader("an agent's note\n"), AgentLabel: "agent one", Message: "a note",
		Tainted: true, AgentId: &agentId,
	})
	if err != nil {
		t.Fatalf("WriteAtTip with no local tier: %v", err)
	}
	if errors.Is(err, sidecar.ErrEvsGitRef) || written.PathVersion == 0 {
		t.Fatalf("the write: %+v, %v", written, err)
	}
	if err := writer.Replay("main"); err != nil {
		t.Fatal(err)
	}
	writer.MustGit(dir, "pull", "-q", "--ff-only", "origin", "main")
	if got := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "HEAD")); got != written.Commit.String() {
		t.Fatalf("the writer's main is %s, the write committed %s", got, written.Commit)
	}
	if content := writer.MustGit(dir, "show", "HEAD:notes/agent.md"); content != "an agent's note\n" {
		t.Fatalf("the note reads %q", content)
	}
	if committer := strings.TrimSpace(writer.MustGit(dir, "log", "-1", "--format=%an <%ae>|%cn <%ce>|%s")); committer != "agent one <"+headless.Email()+">|agent one <"+headless.Email()+">|a note" {
		t.Fatalf("the commit reads %q", committer)
	}
	if err := writer.Fsck(); err != nil {
		t.Fatal(err)
	}
	provenance, err := repo.Provenance(t.Context(), &sidecar.EvsReadArgs{Path: "notes/agent.md", Fresh: true})
	if err != nil || !provenance.Tainted || provenance.AgentId == nil || *provenance.AgentId != agentId {
		t.Fatalf("the write's provenance: %+v, %v", provenance, err)
	}
	// a removal on the tip, then a write held to a base the path has moved past
	removed, err := repo.WriteAtTip(t.Context(), &sidecar.EvsWriteAtTipArgs{Path: "a.txt", BaseVersion: 1, Remove: true, AgentLabel: "agent one"})
	if err != nil {
		t.Fatalf("the removal: %v", err)
	}
	if removed.Version <= written.Version {
		t.Fatalf("the removal committed at %d, after %d", removed.Version, written.Version)
	}
	if _, err := repo.WriteAtTip(t.Context(), &sidecar.EvsWriteAtTipArgs{Path: "notes/agent.md", BaseVersion: 0, Content: strings.NewReader("x\n"), AgentLabel: "agent one"}); !errors.Is(err, sidecar.ErrEvsPathMoved) {
		t.Fatalf("a write on a moved path: %v", err)
	}
	if _, err := repo.WriteAtTip(t.Context(), &sidecar.EvsWriteAtTipArgs{Path: "docs/plan.md", BaseVersion: 1, Content: strings.NewReader("plan\n"), AgentLabel: "agent one"}); !errors.Is(err, sidecar.ErrEvsGitWriteUnchanged) {
		t.Fatalf("a write that changes nothing: %v", err)
	}
	if err := writer.Replay("main"); err != nil {
		t.Fatal(err)
	}
	writer.MustGit(dir, "pull", "-q", "--ff-only", "origin", "main")
	if out, ok := writer.GitIn(dir, nil, "show", "HEAD:a.txt"); ok {
		t.Fatalf("a.txt stands after its removal: %s", out)
	}
}

// The kill between a push's POST and its answer: the attempt stays journaled, and the next fetch, in a repository
// opened again as after a restart, finds it committed and fetches it; a lost POST stays pending until another device's
// push passes its base, and is then dead.
func TestJournalResolvesAfterKill(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	repository, _, _, _ := gitWorldClone(t, world, bundled, "main", "")
	committed := gitTestCommit(t, repository, "main", "sent before the kill", "bundled", bundled.Email(), map[string]*string{"b.txt": evsgit.Text("b\n")})

	// the answer is lost and the process dies: the push's context ends as its POST's answer comes back
	ctx, kill := context.WithCancel(t.Context())
	world.SetIntercept(nil, func(request *http.Request) error {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") {
			kill()
			return context.Canceled
		}
		return nil
	})
	if _, err := repository.Push(ctx, &sidecar.GitPushArgs{}); err == nil {
		t.Fatal("a push whose answer was lost answered")
	}
	world.SetIntercept(nil, nil)
	pending, err := repository.PendingPushes()
	if err != nil || len(pending) != 1 || pending[0].New == nil || *pending[0].New != committed {
		t.Fatalf("the journal after the kill holds %+v, %v", pending, err)
	}

	// a restart: the worktree opened again, and its next fetch resolves the attempt
	reopened := gitReopen(t, repository, bundled)
	fetched, err := reopened.Fetch(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fetched.Resolved) != 1 || fetched.Resolved[0].Outcome != sidecar.GitJournalCommitted || fetched.Resolved[0].Version == 0 {
		t.Fatalf("the fetch resolved %+v", fetched.Resolved)
	}
	if left, _ := reopened.PendingPushes(); len(left) != 0 {
		t.Fatalf("%d attempts left after the resolve", len(left))
	}
	if tracked, err := reopened.Refs().Read(sidecar.GitRemotePrefix + "main"); err != nil || tracked == nil || *tracked != committed {
		t.Fatalf("origin/main reads %v after the resolve, %v", tracked, err)
	}

	// a POST that never reached evs: pending while the head holds, dead once another device's push passes its base
	gitTestCommit(t, reopened, "main", "lost before evs", "bundled", bundled.Email(), map[string]*string{"c.txt": evsgit.Text("c\n")})
	lostCtx, lose := context.WithCancel(t.Context())
	world.SetIntercept(func(request *http.Request) (*http.Response, error) {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") {
			lose()
			return nil, context.Canceled
		}
		return nil, nil
	}, nil)
	if _, err := reopened.Push(lostCtx, &sidecar.GitPushArgs{}); err == nil {
		t.Fatal("a push whose POST was lost answered")
	}
	world.SetIntercept(nil, nil)
	again := gitReopen(t, reopened, bundled)
	fetched, err = again.Fetch(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fetched.Resolved) != 1 || fetched.Resolved[0].Outcome != sidecar.GitJournalPending {
		t.Fatalf("a lost POST resolved %+v", fetched.Resolved)
	}
	if left, _ := again.PendingPushes(); len(left) != 1 {
		t.Fatalf("a pending attempt was dropped: %d left", len(left))
	}
	if err := writer.Replay("main"); err != nil {
		t.Fatal(err)
	}
	writer.MustGit(dir, "pull", "-q", "--ff-only", "origin", "main")
	writer.Commit(dir, "the writer's, past the lost one's base", map[string]*string{"d.txt": evsgit.Text("d\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	fetched, err = again.Fetch(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fetched.Resolved) != 1 || fetched.Resolved[0].Outcome != sidecar.GitJournalDead {
		t.Fatalf("a passed attempt resolved %+v", fetched.Resolved)
	}
	if left, _ := again.PendingPushes(); len(left) != 0 {
		t.Fatalf("%d attempts left once the base passed", len(left))
	}
}

// A push whose link goes right after evs answered it has committed, and the fetch after it fails. Its attempt stays in the
// journal, so the next push fetches that commit first and stands on it: a branch only this worktree pushes to is never
// refused as one somebody else moved.
func TestPushAfterOneWhoseFetchFailed(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	repository, _, _, _ := gitWorldClone(t, world, bundled, "main", "")
	first := gitTestCommit(t, repository, "main", "pushed as the link goes", "bundled", bundled.Email(), map[string]*string{"b.txt": evsgit.Text("b\n")})
	isLost := atomic.Bool{}
	world.SetIntercept(func(request *http.Request) (*http.Response, error) {
		if isLost.Load() {
			return nil, errors.New("the link is gone")
		}
		return nil, nil
	}, func(request *http.Request) error {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") {
			isLost.Store(true)
		}
		return nil
	})
	result, err := repository.Push(t.Context(), &sidecar.GitPushArgs{})
	world.SetIntercept(nil, nil)
	if err != nil || result.Version == 0 || result.RefetchErr == nil {
		t.Fatalf("the push whose link went answered %+v, %v", result, err)
	}

	reopened := gitReopen(t, repository, bundled)
	second := gitTestCommit(t, reopened, "main", "the next one", "bundled", bundled.Email(), map[string]*string{"c.txt": evsgit.Text("c\n")})
	next, err := reopened.Push(t.Context(), &sidecar.GitPushArgs{})
	if err != nil {
		t.Fatalf("the next push: %v", err)
	}
	if len(next.Resolved) != 1 || next.Resolved[0].Outcome != sidecar.GitJournalCommitted || next.Resolved[0].Version != result.Version {
		t.Fatalf("the next push resolved %+v, and the first committed at %d", next.Resolved, result.Version)
	}
	if next.OldTip == nil || *next.OldTip != first || next.RefetchErr != nil {
		t.Fatalf("the next push stands on %v, %v", next.OldTip, next.RefetchErr)
	}
	if tracked, err := reopened.Refs().Read(sidecar.GitRemotePrefix + "main"); err != nil || tracked == nil || *tracked != second {
		t.Fatalf("origin/main reads %v after the next push, %v", tracked, err)
	}
	if left, err := reopened.PendingPushes(); err != nil || len(left) != 0 {
		t.Fatalf("%d attempts left, %v", len(left), err)
	}
}

// The repository opened again on its worktree, as after a restart, connected to the device's evs and to the store it
// borrows.
func gitReopen(t *testing.T, repository *sidecar.GitRepository, device *evsgit.Device) *sidecar.GitRepository {
	t.Helper()
	reopened, err := sidecar.OpenGitRepository(t.Context(), &sidecar.GitOpenArgs{FileSystem: repository.FileSystem()})
	if err != nil {
		t.Fatal(err)
	}
	borrowed := struct {
		Directory string `json:"directory"`
	}{}
	file, err := repository.FileSystem().Open(".git/ur/store")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := json.NewDecoder(file).Decode(&borrowed); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	if err := reopened.Connect(&sidecar.GitEvsArgs{Evs: device.Client, Directory: borrowed.Directory, Taint: func(ctx context.Context) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	return reopened
}

// `git push origin <branch>` sends a branch to its own name, as stock git does: a new one with no upstream, whose
// upstream it does not set, and one whose upstream has another name.
func TestGitPushNamedBranch(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	porcelain := gitWorldPorcelain(t, bundled)
	porcelain.run("clone", gitWorldUrl(world))
	for _, name := range []string{"topic", "other"} {
		porcelain.run("switch", "-c", name)
		porcelain.write("a.txt", name+"\n")
		porcelain.run("commit", "-a", "-m", name)
		if name == "other" {
			porcelain.run("push", "-u", "origin", "other:kept")
		}
		if pushed := porcelain.run("push", "origin", name); !strings.Contains(pushed.Stderr, " * [new branch]      "+name+" -> "+name) {
			t.Fatalf("the push of %s said %q", name, pushed.Stderr)
		}
		if err := writer.Replay(name); err != nil {
			t.Fatal(err)
		}
		if tip := writer.LocalRef("refs/heads/" + name); tip == "" || tip != strings.TrimSpace(gitStock(t, porcelain.dir, "rev-parse", name)) {
			t.Fatalf("the store has %s at %q", name, tip)
		}
	}
	// what stock git takes for a deletion moves nothing
	for _, name := range []string{":topic", "topic:"} {
		if refused := porcelain.try("push", "origin", name); refused.ExitCode != 128 || !strings.Contains(refused.Stderr, "deletes none") {
			t.Fatalf("the push of %s: %d %q", name, refused.ExitCode, refused.Stderr)
		}
	}
	if err := writer.Replay("topic"); err != nil || writer.LocalRef("refs/heads/topic") == writer.LocalRef("refs/heads/other") {
		t.Fatalf("topic moved to the current branch, %v", err)
	}
	porcelain.run("switch", "topic")
	if bare := porcelain.try("push"); bare.ExitCode != 128 || !strings.Contains(bare.Stderr, "has no upstream branch") {
		t.Fatalf("a push of no name after it: %d %q", bare.ExitCode, bare.Stderr)
	}
}
