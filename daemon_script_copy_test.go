//go:build unix && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The test network with a git repo beside the others.
type scriptGitNetwork struct {
	harnessDesignNetwork
	gitId Id
	// one that was made for Git and holds nothing yet, and how often that was asked
	emptyId Id
	asked   int
	// those that say no mode, as an empty one does
	unset map[Id]bool
}

func (self *scriptGitNetwork) madeForGit(ctx context.Context) map[Id]bool {
	self.asked += 1
	return map[Id]bool{self.emptyId: true}
}

func (self *scriptGitNetwork) EvsRepoRemotes(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
	remotes := map[Id]EvsRepoRemote{}
	for repoId := range kinds {
		remotes[repoId] = EvsRepoRemote{Url: "ur://test/id:" + repoId.String(), RefMode: "file"}
		if self.unset[repoId] {
			remotes[repoId] = EvsRepoRemote{Url: remotes[repoId].Url}
		}
	}
	if _, ok := kinds[self.gitId]; ok {
		remotes[self.gitId] = EvsRepoRemote{Url: "ur://test/id:" + self.gitId.String(), RefMode: scriptRefModeGit}
	}
	return remotes
}

// A repository that was made for Git counts as one before anything is in it, so what is written there first goes into a
// working copy, for a script and for the Harness's own tools. Where a repository says itself what it holds, nobody asks
// what it was made for.
func TestEmptyRepositoryMadeForGit(t *testing.T) {
	network := newHarnessTestNetwork()
	emptyId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	plainId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	made := &scriptGitNetwork{harnessDesignNetwork: network, emptyId: emptyId, unset: map[Id]bool{emptyId: true, plainId: true}}
	files := &scriptFiles{network: made, clock: RealClock{}, settings: DefaultScriptSettings(), copies: t.TempDir()}
	for _, repo := range files.repos(t.Context()).Repos {
		if repo.Git != (repo.RepoId == emptyId) {
			t.Errorf("the list has %+v", repo)
		}
	}
	if made.asked != 1 {
		t.Errorf("a list of two asked %d times", made.asked)
	}
	change := func(repoId Id) string {
		saved, err := files.save(t.Context(), &ScriptSaveParams{RepoId: repoId, Changes: []*ScriptChange{{Path: "a.md", Content: []byte("words\n")}}})
		if err != nil {
			t.Fatal(err)
		}
		if saved.Refusal == nil {
			return ""
		}
		return saved.Refusal.Kind
	}
	if empty, plain := change(emptyId), change(plainId); empty != ScriptUncopied || plain == ScriptUncopied {
		t.Errorf("a change is answered with %q where Git was said, and %q where nothing was", empty, plain)
	}
	if empty, plain := harnessRepoMode(t.Context(), made, emptyId), harnessRepoMode(t.Context(), made, plainId); empty != scriptRefModeGit || plain != "" {
		t.Errorf("the tools take them as %q and %q", empty, plain)
	}
	made.unset, made.asked = nil, 0
	if mode := harnessRepoMode(t.Context(), made, emptyId); mode != scriptRefModeFile || made.asked != 0 || files.isGit(t.Context(), emptyId) {
		t.Errorf("once it holds files it is %q, after %d questions", mode, made.asked)
	}
}

// A git repo's folder is its main branch until something is changed there. Then it is a working copy on this device: what
// a script changes is in it and in nothing that evs has, git's own files are git's, and no link leads out of it.
func TestScriptChangesAGitRepoInItsWorkingCopy(t *testing.T) {
	network := newHarnessTestNetwork()
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	repo.put("main.go", "package main\n", NewId(), &EvsPushProvenance{})
	files := &scriptFiles{network: &scriptGitNetwork{harnessDesignNetwork: network, gitId: repoId}, clock: RealClock{}, settings: DefaultScriptSettings(), copies: t.TempDir()}
	ctx := t.Context()
	place := func(name string) ScriptPlace { return ScriptPlace{RepoId: repoId, Path: name} }
	read := func(name string) string {
		reply, err := files.read(ctx, &ScriptReadParams{ScriptPlace: place(name)})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if reply.Refusal != nil {
			return "(" + reply.Refusal.Kind + ")"
		}
		return string(reply.Content)
	}
	if repos := files.repos(t.Context()).Repos; len(repos) != 1 || !repos[0].Git || repos[0].ReadOnly != "" {
		t.Errorf("the repo: %+v", repos)
	}
	if head, config := read(".git/HEAD"), read(".git/config"); head != "ref: refs/heads/main\n" || !strings.Contains(config, "url = ") {
		t.Errorf("before a copy: %q, %q", head, config)
	}
	change := &ScriptSaveParams{RepoId: repoId, Changes: []*ScriptChange{{Path: "docs/new.md", Content: []byte("words\n")}}}
	if saved, err := files.save(ctx, change); err != nil || saved.Refusal == nil || saved.Refusal.Kind != ScriptUncopied {
		t.Fatalf("a change before a copy: %+v, %v", saved, err)
	}
	way, err := files.copy(ctx, &ScriptCopyParams{RepoId: repoId})
	if err != nil || !way.Clone || way.History || filepath.Dir(way.Directory) != files.copies {
		t.Fatalf("the way for a clone: %+v, %v", way, err)
	}
	// what git.run's clone leaves
	outside := filepath.Join(t.TempDir(), "theirs")
	for name, content := range map[string]string{filepath.Join(way.Directory, ".git", "HEAD"): "ref: refs/heads/topic\n", filepath.Join(way.Directory, "main.go"): "package copied\n", outside: "outside-marker"} {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(way.Directory, "link")); err != nil {
		t.Fatal(err)
	}
	if again, err := files.copy(ctx, &ScriptCopyParams{RepoId: repoId}); err != nil || again.Clone || again.Directory != way.Directory {
		t.Errorf("a copy that stands: %+v, %v", again, err)
	}
	if got := read("main.go") + read(".git/HEAD"); got != "package copied\nref: refs/heads/topic\n" {
		t.Errorf("the copy reads %q", got)
	}
	if leaked, err := files.read(ctx, &ScriptReadParams{ScriptPlace: place("link")}); err == nil && strings.Contains(string(leaked.Content), "outside-marker") {
		t.Error("a link led out of the copy")
	}
	saved, err := files.save(ctx, change)
	if err != nil || saved.Refusal != nil || !saved.Copied || len(saved.Versions) != 1 || read("docs/new.md") != "words\n" || len(repo.written()) != 0 {
		t.Fatalf("a change in the copy: %+v, %d pushes, %v", saved, len(repo.written()), err)
	}
	// on the version it read alone, and never in git's own files
	stale := &ScriptSaveParams{RepoId: repoId, Changes: []*ScriptChange{{Path: "docs/new.md", Content: []byte("x"), BaseVersion: 1}}}
	if saved, err := files.save(ctx, stale); err != nil || saved.Refusal == nil || saved.Refusal.Kind != ScriptChanged {
		t.Errorf("a change on another version: %+v, %v", saved, err)
	}
	if saved, err := files.save(ctx, &ScriptSaveParams{RepoId: repoId, Changes: []*ScriptChange{{Path: ".git/HEAD", Content: []byte("x")}}}); err != nil || saved.Refusal == nil || saved.Refusal.Kind != ScriptDenied {
		t.Errorf("a change in .git: %+v, %v", saved, err)
	}
	// nor by a link that the repository brought
	for name, target := range map[string]string{"g": ".git", "docs/head": "../.git/HEAD"} {
		if err := os.Symlink(target, filepath.Join(way.Directory, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
	for _, change := range []*ScriptChange{{Path: "g/new", Content: []byte("x")}, {Path: "docs/head", Content: []byte("x")}, {Path: "g/HEAD", Remove: true}} {
		stands, err := files.stat(ctx, &ScriptStatParams{ScriptPlace: place(change.Path)})
		if err != nil {
			t.Fatal(err)
		}
		if stands.Version != nil {
			change.BaseVersion = stands.Version.Version
		}
		if saved, err := files.save(ctx, &ScriptSaveParams{RepoId: repoId, Changes: []*ScriptChange{change}}); err != nil || saved.Refusal == nil || saved.Refusal.Kind != ScriptDenied {
			t.Errorf("a change of %s, which leads into .git: %+v, %v", change.Path, saved, err)
		}
	}
	if got := read("docs/head"); got != "ref: refs/heads/topic\n" {
		t.Errorf("read through a link, git's HEAD holds %q", got)
	}
	for _, name := range []string{"g", "docs/head"} {
		if err := os.Remove(filepath.Join(way.Directory, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
	if listed, err := files.list(ctx, &ScriptPlace{RepoId: repoId, Path: "docs/new.md"}); err != nil || listed.Refusal == nil || listed.Refusal.Kind != ScriptNotFolder {
		t.Errorf("a listing of a file: %+v, %v", listed, err)
	}
	// the folder goes with its last file, whether the script says so or not
	removed := &ScriptSaveParams{RepoId: repoId, Changes: []*ScriptChange{{Path: "docs", Remove: true, Folder: true}, {Path: "docs/new.md", Remove: true, BaseVersion: saved.Versions[0].Version}}}
	if saved, err := files.save(ctx, removed); err != nil || saved.Refusal != nil || len(saved.Versions) != 2 {
		t.Fatalf("a removed folder: %+v, %v", saved, err)
	}
	if listed, err := files.list(ctx, &ScriptPlace{RepoId: repoId}); err != nil || len(listed.Entries) != 3 || listed.Entries[0].Name != ".git" || !listed.Entries[0].Generated || listed.Entries[1].Name != "link" {
		t.Errorf("the copy's root: %+v, %v", listed, err)
	}
	// another branch is evs's as before
	if other, err := files.read(ctx, &ScriptReadParams{ScriptPlace: ScriptPlace{RepoId: repoId, Ref: "main", Path: "main.go"}}); err != nil || string(other.Content) != "package main\n" {
		t.Errorf("a named branch: %+v, %v", other, err)
	}
}

// SHL-14. A repository whose mode isn't known now is one that git writes where its folder is a clone, and where a save was
// refused for it. The history that is kept for one of files says nothing of the kind.
func TestScriptKnowsAGitRepoByItsClone(t *testing.T) {
	for name, one := range map[string]struct {
		stands  map[string]string
		read    string
		isClone bool
	}{
		"nothing":   {read: "on main\n"},
		"a clone":   {stands: map[string]string{".git/HEAD": "ref: refs/heads/main\n", "a.txt": "in the clone\n"}, read: "in the clone\n", isClone: true},
		"a history": {stands: map[string]string{".git/HEAD": "ref: refs/heads/main\n", ".git/" + scriptHistoryName: "1", "a.txt": "older\n"}, read: "on main\n"},
	} {
		network := newHarnessTestNetwork()
		repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
		repo.put("a.txt", "on main\n", NewId(), &EvsPushProvenance{})
		files := &scriptFiles{network: &scriptGitNetwork{harnessDesignNetwork: network, unset: map[Id]bool{repoId: true}}, clock: RealClock{}, settings: DefaultScriptSettings(), copies: t.TempDir(), kept: t.TempDir()}
		for path, content := range one.stands {
			held := filepath.Join(files.copies, repoId.String(), filepath.FromSlash(path))
			if err := os.MkdirAll(filepath.Dir(held), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(held, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		read, err := files.read(t.Context(), &ScriptReadParams{ScriptPlace: ScriptPlace{RepoId: repoId, Path: "a.txt"}})
		if err != nil || string(read.Content) != one.read || files.repos(t.Context()).Repos[0].Git != one.isClone {
			t.Errorf("%s: read %+v, %v", name, read, err)
		}
		if way, err := files.copy(t.Context(), &ScriptCopyParams{RepoId: repoId, Git: true}); err != nil || way.Refusal != nil || way.History || way.Clone == one.isClone {
			t.Errorf("%s: the way after a refused save: %+v, %v", name, way, err)
		}
		saved, err := files.save(t.Context(), &ScriptSaveParams{RepoId: repoId, Changes: []*ScriptChange{{Path: "b.txt", Content: []byte("new\n")}}})
		if err != nil || saved.Refusal != nil || saved.Copied != one.isClone || (len(repo.written()) == 0) != one.isClone {
			t.Errorf("%s: a save: %+v, %d pushes, %v", name, saved, len(repo.written()), err)
		}
	}
}

// SHL-14. A folder of files that git writes since makes room for the clone, and nothing of it is lost: a commit, a branch and
// a file that only it holds are where the answer says, also after old copies were let go.
func TestScriptSetsAsideWhatStoodInAGitReposFolder(t *testing.T) {
	network := newHarnessTestNetwork()
	repoId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	base := t.TempDir()
	files := &scriptFiles{network: &scriptGitNetwork{harnessDesignNetwork: network, gitId: repoId}, clock: RealClock{}, settings: DefaultScriptSettings(), copies: filepath.Join(base, "scripts", "person")}
	held := map[string]string{
		".git/HEAD": "ref: refs/heads/main\n", ".git/" + scriptHistoryName: "1", "a.txt": "changed and not saved\n", "new.txt": "only here\n",
		".git/refs/heads/mine": strings.Repeat("ab", 20) + "\n", ".git/objects/ab/" + strings.Repeat("ab", 19): "a commit",
	}
	for name, content := range held {
		held := filepath.Join(files.copies, repoId.String(), filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(held), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(held, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stands := func(directory string) {
		t.Helper()
		for name, content := range held {
			if got, err := os.ReadFile(filepath.Join(directory, filepath.FromSlash(name))); err != nil || string(got) != content {
				t.Errorf("%s holds %q, %v", name, got, err)
			}
		}
	}
	params := &ScriptCopyParams{RepoId: repoId, Git: true}
	// with no place to move it to, all stays where it is
	if way, err := files.copy(t.Context(), params); err == nil {
		t.Errorf("without a place for it: %+v", way)
	}
	stands(filepath.Join(files.copies, repoId.String()))
	files.kept = filepath.Join(base, "scripts-kept", "person")
	way, err := files.copy(t.Context(), params)
	if err != nil || !way.Clone || way.History || way.Kept == "" {
		t.Fatalf("the way for a clone: %+v, %v", way, err)
	}
	if _, err := os.Lstat(way.Directory); !os.IsNotExist(err) {
		t.Errorf("the clone's place isn't free: %v", err)
	}
	pruneScriptCopies(t.Context(), filepath.Dir(files.copies), time.Now().Add(time.Hour), func(string) bool { return true })
	stands(way.Kept)
	if again, err := files.copy(t.Context(), params); err != nil || !again.Clone || again.Kept != "" {
		t.Errorf("the way once more: %+v, %v", again, err)
	}
}

// A copy that git.run marked as holding an untrusted push taints an agent's runs before a byte of it is given.
func TestScriptCopyKeepsItsMark(t *testing.T) {
	network := newHarnessTestNetwork()
	repoId, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	files := &scriptFiles{network: &scriptGitNetwork{harnessDesignNetwork: network, gitId: repoId}, clock: RealClock{}, settings: DefaultScriptSettings(), copies: t.TempDir()}
	directory := filepath.Join(files.copies, repoId.String())
	for name, content := range map[string]string{".git/HEAD": "ref: refs/heads/main\n", "a.txt": "theirs\n", gitUntrustedName: "untrusted\n"} {
		if err := os.MkdirAll(filepath.Join(directory, filepath.Dir(name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runs := &testContentRuns{under: true, out: &bytes.Buffer{}}
	guarded := withEvsContentGuard(t.Context(), newTestContentGuard(runs, map[Id]protocol.RepoKind{repoId: protocol.RepoKind_REPO_KIND_GENERAL}))
	for _, one := range []struct {
		ctx    context.Context
		taints int
	}{{ctx: t.Context(), taints: 0}, {ctx: guarded, taints: 1}} {
		read, err := files.read(one.ctx, &ScriptReadParams{ScriptPlace: ScriptPlace{RepoId: repoId, Path: "a.txt"}})
		if err != nil || string(read.Content) != "theirs\n" || runs.taints != one.taints {
			t.Errorf("%d taints, want %d: %+v, %v", runs.taints, one.taints, read, err)
		}
	}
}

// Any other repo's .git is its history, a commit for each version, made again only once the repo has moved.
func TestScriptHistoryIsTheReposVersions(t *testing.T) {
	world := newTestContentWorld(t)
	files := newTestScriptFiles(world.repoId, world.reader(t, world.signer.sidecarId).client.Repo(world.repoId))
	files.copies = t.TempDir()
	params := &ScriptCopyParams{RepoId: world.repoId}
	first, err := files.copy(t.Context(), params)
	if err != nil || first.Refusal != nil || !first.History || !first.Reset || first.Clone {
		t.Fatalf("a history: %+v, %v", first, err)
	}
	if head, err := os.ReadFile(filepath.Join(first.Directory, ".git", "HEAD")); err != nil || !strings.HasPrefix(string(head), "ref: refs/heads/") {
		t.Errorf("its HEAD: %q, %v", head, err)
	}
	if again, err := files.copy(t.Context(), params); err != nil || again.Reset {
		t.Errorf("a repo that stands still: %+v, %v", again, err)
	}
	// its files are evs's all the same
	if read, err := files.read(t.Context(), &ScriptReadParams{ScriptPlace: ScriptPlace{RepoId: world.repoId, Path: "src/a.go"}}); err != nil || string(read.Content) != "package a // two\n" {
		t.Errorf("its file: %+v, %v", read, err)
	}
}
