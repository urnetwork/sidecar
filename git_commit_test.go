//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-05's commit and init tests (DESIGN-COMPUTE §13.5's commit and init rows; owner decision 81): commits carry
// this sidecar's client as committer and read back in stock git; an amend is refused once the commit is pushed; init
// of a new repo is the person's alone; and commit's own lines read as stock git's.

package sidecar_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A porcelain run in a worktree, as the git tool and ur git run it, committing as clientId and named agent.
type gitPorcelain struct {
	t          *testing.T
	dir        string
	fileSystem sidecar.GitFileSystem
	settings   *sidecar.GitSettings
	committer  *sidecar.GitCommitter
	connect    func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error)
}

// A porcelain over a fresh worktree, its clock fixed at the corpus's time.
func newGitPorcelain(t *testing.T) *gitPorcelain {
	t.Helper()
	dir, fileSystem := gitWorldWorktree(t)
	settings := sidecar.DefaultGitSettings()
	settings.Clock = sidecartest.NewFakeClock(time.Unix(1767225600, 0))
	return &gitPorcelain{
		t: t, dir: dir, fileSystem: fileSystem, settings: settings,
		committer: &sidecar.GitCommitter{ClientId: sidecar.NewId(), Name: "agent one"},
	}
}

// Runs argv, failing the test where git would exit nonzero.
func (self *gitPorcelain) run(args ...string) *sidecar.GitResult {
	self.t.Helper()
	result := self.try(args...)
	if result.ExitCode != 0 {
		self.t.Fatalf("git %s: %d: %s%s", strings.Join(args, " "), result.ExitCode, result.Stdout, result.Stderr)
	}
	return result
}

// Runs argv, answering whatever it answers.
func (self *gitPorcelain) try(args ...string) *sidecar.GitResult {
	self.t.Helper()
	return sidecar.GitRun(self.t.Context(), self.args(args))
}

// try with -q.
func (self *gitPorcelain) quiet(args ...string) *sidecar.GitResult {
	self.t.Helper()
	runArgs := self.args(args)
	runArgs.Quiet = true
	return sidecar.GitRun(self.t.Context(), runArgs)
}

func (self *gitPorcelain) args(args []string) *sidecar.GitRunArgs {
	return &sidecar.GitRunArgs{
		FileSystem: self.fileSystem, Dir: self.dir, Settings: self.settings, Args: args, Committer: self.committer,
		Connect: self.connect,
	}
}

// Stock git's amend of the branch's commit, committed as the porcelain commits.
func (self *gitPorcelain) stockAmend(args ...string) {
	self.t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		self.t.Skip("no git on this host")
	}
	command := exec.Command(gitPath, append([]string{"commit", "--amend"}, args...)...)
	command.Dir = self.dir
	command.Env = []string{
		"HOME=" + self.t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH"),
		"GIT_COMMITTER_NAME=" + self.committer.Name, "GIT_COMMITTER_EMAIL=" + sidecar.SidecarCommitterEmail(self.committer.ClientId),
		fmt.Sprintf("GIT_COMMITTER_DATE=@%d +0000", self.settings.Clock.Now().Unix()),
	}
	if out, err := command.CombinedOutput(); err != nil {
		self.t.Fatalf("git commit --amend: %v: %s", err, out)
	}
}

// Writes a worktree file.
func (self *gitPorcelain) write(path string, content string) {
	self.t.Helper()
	full := filepath.Join(self.dir, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		self.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		self.t.Fatal(err)
	}
}

// Commits are this sidecar's: committer the agent's name at <client_id>@ur.invalid, the author user.* where the
// config sets it, every -m a paragraph; commit's lines are git's; stock git reads the commits and fsck passes.
func TestCommitCarriesTheCommitterRule(t *testing.T) {
	porcelain := newGitPorcelain(t)
	porcelain.run("init")
	porcelain.write("a.txt", "one\n")
	porcelain.write("run.sh", "#!/bin/sh\n")
	porcelain.run("add", "-A")
	first := porcelain.run("commit", "-m", "first", "-m", "second paragraph  ")
	if !strings.HasPrefix(first.Stdout, "[main (root-commit) ") || !strings.Contains(first.Stdout, "] first\n 2 files changed, 2 insertions(+)\n create mode 100644 a.txt\n create mode 100644 run.sh\n") {
		t.Fatalf("commit printed %q", first.Stdout)
	}
	committer := strings.TrimSpace(gitStock(t, porcelain.dir, "log", "-1", "--format=%cn <%ce>|%an <%ae>|%B"))
	want := "agent one <" + sidecar.SidecarCommitterEmail(porcelain.committer.ClientId) + ">|agent one <" + sidecar.SidecarCommitterEmail(porcelain.committer.ClientId) + ">|first\n\nsecond paragraph"
	if committer != want {
		t.Fatalf("the commit reads %q, want %q", committer, want)
	}
	gitStock(t, porcelain.dir, "fsck", "--strict", "--no-dangling")
	// nothing to commit: the long status and exit status 1
	nothing := porcelain.try("commit", "-m", "again")
	if nothing.ExitCode != 1 || !strings.Contains(nothing.Stdout, "nothing to commit, working tree clean") {
		t.Fatalf("an empty commit: %d %q", nothing.ExitCode, nothing.Stdout)
	}
	if empty := porcelain.run("commit", "--allow-empty", "-m", "empty"); !strings.Contains(empty.Stdout, "] empty\n") {
		t.Fatalf("--allow-empty printed %q", empty.Stdout)
	}
	// -a stages the tracked change; user.* names the author
	porcelain.write("a.txt", "one, changed\n")
	if err := os.WriteFile(filepath.Join(porcelain.dir, ".git", "config"), []byte("[user]\n\tname = A Person\n\temail = person@example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	porcelain.run("commit", "-a", "-m", "by a person")
	author := strings.TrimSpace(gitStock(t, porcelain.dir, "log", "-1", "--format=%an <%ae>|%cn"))
	if author != "A Person <person@example.com>|agent one" {
		t.Fatalf("the author reads %q", author)
	}
	if status := gitStock(t, porcelain.dir, "status", "--porcelain"); status != "" {
		t.Fatalf("stock git's status after commit -a: %q", status)
	}
	// with no committer the bundled git commits nothing
	porcelain.committer = nil
	porcelain.write("a.txt", "one, changed again\n")
	if refused := porcelain.try("commit", "-a", "-m", "no one"); refused.ExitCode == 0 {
		t.Fatal("a commit with no committer was made")
	}
}

// An amend replaces a commit not pushed yet, and is refused once the push put it in the remote's history.
func TestAmendRefusedAfterPush(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	_, _, worktree, _ := gitWorldClone(t, world, bundled, "main", "")
	fileSystem, closeFileSystem, err := sidecar.NewGitOsFileSystem(worktree, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	porcelain := &gitPorcelain{
		t: t, dir: worktree, fileSystem: fileSystem, settings: sidecar.DefaultGitSettings(),
		committer: &sidecar.GitCommitter{ClientId: bundled.ClientId, Name: "bundled"},
		connect: func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
			return &sidecar.GitEvsArgs{Evs: bundled.Client, Directory: worktree, Taint: func(ctx context.Context) error { return nil }}, nil
		},
	}
	porcelain.write("b.txt", "b\n")
	porcelain.run("add", "b.txt")
	porcelain.run("commit", "-m", "not pushed yet")
	porcelain.run("commit", "--amend", "-m", "amended before the push")
	if subject := strings.TrimSpace(gitStock(t, worktree, "log", "-1", "--format=%s")); subject != "amended before the push" {
		t.Fatalf("the amend left %q", subject)
	}
	porcelain.run("push")
	refused := porcelain.try("commit", "--amend", "-m", "amended after the push")
	if refused.ExitCode != 128 || !strings.Contains(refused.Stderr, "amend only commits not yet pushed") {
		t.Fatalf("an amend after the push: %d %q", refused.ExitCode, refused.Stderr)
	}
}

// The object bytes of the branch's commit.
func (self *gitPorcelain) headCommit() string {
	self.t.Helper()
	return gitStock(self.t, self.dir, "cat-file", "commit", "HEAD")
}

// Points main at a commit another tool wrote over the index's tree: its author, and headers and message as they are.
func (self *gitPorcelain) foreignCommit(author string, headers string, message string) string {
	self.t.Helper()
	repository, err := sidecar.OpenGitRepository(self.t.Context(), &sidecar.GitOpenArgs{FileSystem: self.fileSystem, Settings: self.settings})
	if err != nil {
		self.t.Fatal(err)
	}
	tree := strings.TrimSpace(gitStock(self.t, self.dir, "write-tree"))
	content := "tree " + tree + "\nauthor " + author + " <person@example.com> 1700000000 +0100\n" +
		"committer A Person <person@example.com> 1700000000 +0100\n" + headers + "\n" + message
	oid, err := repository.Objects().WriteGitObject("commit", []byte(content))
	if err != nil {
		self.t.Fatal(err)
	}
	if err := repository.Refs().Set(sidecar.GitBranchPrefix+"main", oid); err != nil {
		self.t.Fatal(err)
	}
	return oid.String()
}

// The headers a commit another tool made carries (jj's change-id, a signature, a legacy encoding) go through an amend
// as stock git's amend takes them, to the same oid: kept in their order and bytes, the signatures dropped, and a
// commit in another encoding re-encoded as UTF-8 with its encoding header gone (D-JJ-6; JJ-9).
func TestAmendKeepsExtraHeaders(t *testing.T) {
	change := "change-id kkmpptxzrspxrzommnulwmwkkqwworpl\n"
	signature := "gpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lH\n \n -----END SSH SIGNATURE-----\n"
	signature256 := "gpgsig-sha256 -----BEGIN PGP SIGNATURE-----\n iHUEABYK\n -----END PGP SIGNATURE-----\n"
	mergeTag := "mergetag object 0123456789012345678901234567890123456789\n type commit\n tag v1\n \n a tag\n"
	trees := "jj:trees 0123456789012345678901234567890123456789\n"
	for _, c := range []struct {
		name    string
		author  string
		headers string
		message string
		args    []string
		want    string
	}{
		{name: "a jj commit", author: "A Person", headers: change, message: "work\n", want: change},
		{name: "a jj commit, signed", author: "A Person", headers: signature + change + signature256 + trees, message: "work\n",
			args: []string{"-m", "reworded"}, want: change + trees},
		{name: "a merged tag", author: "A Person", headers: mergeTag + change, message: "work\n", want: mergeTag + change},
		{name: "signed alone", author: "A Person", headers: signature, message: "work\n", want: ""},
		{name: "a legacy encoding", author: "J\xf6rg", headers: "encoding ISO-8859-1\n" + change, message: "K\xf6nig\n", want: change},
		{name: "a legacy encoding, reworded", author: "J\xf6rg", headers: change + "encoding ISO-8859-1\n", message: "K\xf6nig\n",
			args: []string{"-m", "K\u00f6nig, reworded"}, want: change},
		{name: "an encoding nothing names", author: "A Person", headers: "encoding x-no-such\n" + change, message: "work\n", want: change},
	} {
		porcelain := newGitPorcelain(t)
		porcelain.run("init")
		porcelain.write("a.txt", "one\n")
		porcelain.run("add", "-A")
		foreign := porcelain.foreignCommit(c.author, c.headers, c.message)
		// stock git's own amend of the same commit, by the same committer at the same time
		porcelain.stockAmend(append([]string{"--no-edit"}, c.args...)...)
		want := porcelain.headCommit()
		gitStock(t, porcelain.dir, "update-ref", "refs/heads/main", foreign)

		porcelain.run(append([]string{"commit", "--amend"}, c.args...)...)
		got := porcelain.headCommit()
		if got != want {
			t.Errorf("%s: the amend wrote\n%q\nstock git's wrote\n%q", c.name, got, want)
		}
		head, _, _ := strings.Cut(got, "\n\n")
		_, committed, _ := strings.Cut(head+"\n", "\ncommitter ")
		_, headers, _ := strings.Cut(committed, "\n")
		if headers != c.want {
			t.Errorf("%s: the amend kept %q, want %q", c.name, headers, c.want)
		}
		gitStock(t, porcelain.dir, "fsck", "--strict", "--no-dangling")
	}
}

// init of a new repo is refused where the caller makes none, before anything is written; else the repo it made is the
// worktree's remote; init of an existing repo takes its remote only through the caller's resolution, which refuses
// one evs_repos does not list, and with none is refused, before anything is written; anything but ur:// is refused.
func TestInitNewRepoNeedsPerson(t *testing.T) {
	porcelain := newGitPorcelain(t)
	refused := porcelain.try("init", "ur://network.example")
	if refused.ExitCode != 128 || !strings.Contains(refused.Stderr, "ur repo create") {
		t.Fatalf("init of a new repo by nobody who may: %d %q", refused.ExitCode, refused.Stderr)
	}
	if entries, _ := os.ReadDir(porcelain.dir); len(entries) != 0 {
		t.Fatalf("a refused init wrote %d entries", len(entries))
	}
	made := sidecar.NewId()
	result := sidecar.GitRun(t.Context(), &sidecar.GitRunArgs{
		FileSystem: porcelain.fileSystem, Dir: porcelain.dir, Args: []string{"init", "ur://network.example"},
		CreateRepo: func(ctx context.Context, network string) (sidecar.Id, error) {
			if network != "network.example" {
				return sidecar.Id{}, errors.New("another network")
			}
			return made, nil
		},
	})
	if result.ExitCode != 0 || !strings.HasPrefix(result.Stdout, "Initialized empty Git repository in ") {
		t.Fatalf("init by the person: %d %q %q", result.ExitCode, result.Stdout, result.Stderr)
	}
	repository, err := sidecar.OpenGitRepository(t.Context(), &sidecar.GitOpenArgs{FileSystem: porcelain.fileSystem})
	if err != nil || repository.Remote() != "ur://network.example/id:"+made.String() {
		t.Fatalf("the new repo's remote: %q, %v", repository.Remote(), err)
	}
	existingId := sidecar.NewId()
	existing := "ur://network.example/id:" + existingId.String()
	unresolved := newGitPorcelain(t)
	if refused := unresolved.try("init", existing); refused.ExitCode != 128 || !strings.Contains(refused.Stderr, "no evs client") {
		t.Fatalf("init of an existing repo with no resolution: %d %q", refused.ExitCode, refused.Stderr)
	}
	unlisted := newGitPorcelain(t)
	unlisted.connect = func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
		return nil, errors.New("not a repo evs_repos lists")
	}
	if refused := unlisted.try("init", existing); refused.ExitCode != 128 || !strings.Contains(refused.Stderr, "evs_repos") {
		t.Fatalf("init of a repo the resolution refuses: %d %q", refused.ExitCode, refused.Stderr)
	}
	for _, refused := range []*gitPorcelain{unresolved, unlisted} {
		if entries, _ := os.ReadDir(refused.dir); len(entries) != 0 {
			t.Fatalf("a refused init of an existing repo wrote %d entries", len(entries))
		}
	}
	listed := newGitPorcelain(t)
	listed.connect = func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
		if remote.Network != "network.example" || remote.RepoId != existingId {
			return nil, errors.New("another repo")
		}
		return &sidecar.GitEvsArgs{}, nil
	}
	listed.run("init", existing)
	if repository, err := sidecar.OpenGitRepository(t.Context(), &sidecar.GitOpenArgs{FileSystem: listed.fileSystem}); err != nil || repository.Remote() != existing {
		t.Fatalf("an existing repo's remote: %v", err)
	}
	if https := newGitPorcelain(t).try("init", "https://git.example/repo.git"); https.ExitCode != 128 || !strings.Contains(https.Stderr, "not supported by ur git") {
		t.Fatalf("an https remote: %d %q", https.ExitCode, https.Stderr)
	}
}

// The porcelain end to end through GitRun on evsgit's world: clone, a commit, a push stock git reads back, a second
// push refused at a stale tip as `(fetch first)`, then fetch, a reset onto the fetched tip and status.
func TestRunCloneCommitPush(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	worktree, fileSystem := gitWorldWorktree(t)
	porcelain := &gitPorcelain{
		t: t, dir: worktree, fileSystem: fileSystem, settings: sidecar.DefaultGitSettings(),
		committer: &sidecar.GitCommitter{ClientId: bundled.ClientId, Name: "bundled"},
		connect: func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
			if remote.RepoId != world.RepoId() {
				return nil, errors.New("another repo")
			}
			return &sidecar.GitEvsArgs{Evs: bundled.Client, Taint: func(ctx context.Context) error { return nil }}, nil
		},
	}
	cloned := porcelain.run("clone", gitWorldUrl(world), "worktree")
	if cloned.Stderr != "Cloning into 'worktree'...\n" {
		t.Fatalf("clone printed %q", cloned.Stderr)
	}
	porcelain.write("b.txt", "b from the bundled git\n")
	porcelain.run("add", "b.txt")
	porcelain.run("commit", "-m", "the bundled git's")
	pushed := porcelain.run("push")
	if !strings.HasPrefix(pushed.Stderr, "To "+gitWorldUrl(world)+"\n   ") || !strings.HasSuffix(pushed.Stderr, "  main -> main\n") {
		t.Fatalf("push printed %q", pushed.Stderr)
	}
	if err := writer.Replay("main"); err != nil {
		t.Fatal(err)
	}
	writer.MustGit(dir, "pull", "-q", "--ff-only", "origin", "main")
	if content := writer.MustGit(dir, "show", "HEAD:b.txt"); content != "b from the bundled git\n" {
		t.Fatalf("stock git reads b.txt as %q", content)
	}
	writer.Commit(dir, "the writer's", map[string]*string{"c.txt": evsgit.Text("c\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's second push: %s", out)
	}
	porcelain.write("d.txt", "d\n")
	porcelain.run("add", "d.txt")
	porcelain.run("commit", "-m", "on a stale tip")
	rejected := porcelain.try("push")
	if rejected.ExitCode != 1 || !strings.Contains(rejected.Stderr, " ! [rejected]        main -> main (fetch first)\n") {
		t.Fatalf("a push at a stale tip: %d %q", rejected.ExitCode, rejected.Stderr)
	}
	porcelain.run("fetch")
	status := porcelain.run("status", "-sb")
	if !strings.HasPrefix(status.Stdout, "## main...origin/main [ahead 1, behind 1]\n") {
		t.Fatalf("status after the fetch: %q", status.Stdout)
	}
	porcelain.run("reset", "--hard", "origin/main")
	if status := porcelain.run("status", "-sb"); status.Stdout != "## main...origin/main\n" {
		t.Fatalf("status after the reset: %q", status.Stdout)
	}
	if porcelain.read("c.txt") != "c\n" || porcelain.read("d.txt") != "<missing>" {
		t.Fatalf("after the reset: c %q, d %q", porcelain.read("c.txt"), porcelain.read("d.txt"))
	}
}
