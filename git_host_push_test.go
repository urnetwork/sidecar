//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// A stock git worktree whose commits a push of these tests carries.
type testGitHostSource struct {
	t   *testing.T
	dir string
}

func newTestGitHostSource(t *testing.T) *testGitHostSource {
	t.Helper()
	dir := t.TempDir()
	gitStock(t, dir, "init", "-q", "--initial-branch=main")
	return &testGitHostSource{t: t, dir: dir}
}

// Writes and stages a file.
func (self *testGitHostSource) write(name string, content string) {
	self.t.Helper()
	path := filepath.Join(self.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		self.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		self.t.Fatal(err)
	}
	gitStock(self.t, self.dir, "add", "--", name)
}

// Commits what is staged, or nothing, and answers the commit.
func (self *testGitHostSource) commit(subject string) string {
	self.t.Helper()
	gitStock(self.t, self.dir, "-c", "user.name=Ada", "-c", "user.email=ada@example.invalid", "commit", "-q", "--allow-empty", "-m", subject)
	return strings.TrimSpace(gitStock(self.t, self.dir, "rev-parse", "HEAD"))
}

// Writes the pack of what newOid has and the refs in without don't.
func (self *testGitHostSource) pack(newOid string, without ...string) gitHostPackMaker {
	return func(context.Context, *gitHostRefs) (gitHostPackWriter, error) {
		return func(_ context.Context, out io.Writer) error {
			revisions := newOid + "\n"
			for _, oid := range without {
				revisions += "^" + oid + "\n"
			}
			command := exec.Command("git", "pack-objects", "--stdout", "--revs", "--delta-base-offset", "-q")
			command.Dir, command.Stdin, command.Stdout = self.dir, strings.NewReader(revisions), out
			return command.Run()
		}, nil
	}
}

// A deletion's pack: none.
func testGitHostNoPack(context.Context, *gitHostRefs) (gitHostPackWriter, error) {
	return nil, nil
}

// A push of one branch.
func testGitHostPush(oldOid string, newOid string) *GitHostPush {
	return &GitHostPush{Repository: "code.example/acme/app", Updates: []GitHostRefUpdate{{Ref: "refs/heads/main", Old: oldOid, New: newOid}}}
}

// What a ref of a bare repository stands at, "" for none.
func testGitHostRef(t *testing.T, dir string, ref string) string {
	t.Helper()
	oid, _, _ := strings.Cut(gitStock(t, dir, "for-each-ref", "--format=%(objectname)", ref), "\n")
	return oid
}

// Approved pushes arrive: a new branch, the commits after it, a rewrite, a set of tags and a deletion. The host's own
// git holds what it got to be whole.
func TestGitHostSendPush(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	world.args.Address = "git@code.example:acme/app.git"
	dir := filepath.Join(world.server.root, "acme/app.git")
	gitStock(t, dir, "config", "receive.denyDeleteCurrent", "ignore")
	source := newTestGitHostSource(t)
	first := source.commit("First")
	second := source.commit("Second")
	send := func(push *GitHostPush, pack gitHostPackMaker) {
		t.Helper()
		if state, err := gitHostPushStands(context.Background(), world.args, push); err != nil || state != GitHostPushWaiting {
			t.Fatalf("before the push: %v, %v", state, err)
		}
		if err := gitHostSendPush(context.Background(), world.args, push, pack); err != nil {
			t.Fatal(err)
		}
		if state, err := gitHostPushStands(context.Background(), world.args, push); err != nil || state != GitHostPushDone {
			t.Fatalf("after the push: %v, %v", state, err)
		}
		gitStock(t, dir, "fsck", "--strict")
	}
	send(testGitHostPush("", first), source.pack(first))
	send(testGitHostPush(first, second), source.pack(second, first))
	// a rewrite, which the approval names with the commit it replaces
	gitStock(t, source.dir, "reset", "-q", "--hard", first)
	other := source.commit("Another second")
	send(testGitHostPush(second, other), source.pack(other, first))
	tags := &GitHostPush{Repository: "code.example/acme/app", Updates: []GitHostRefUpdate{{Ref: "refs/tags/v1", New: first}, {Ref: "refs/tags/v2", New: other}}}
	send(tags, source.pack(other, other))
	send(testGitHostPush(other, ""), testGitHostNoPack)
	if refs := gitStock(t, dir, "for-each-ref", "--format=%(objectname) %(refname)"); refs != first+" refs/tags/v1\n"+other+" refs/tags/v2\n" {
		t.Fatalf("the host has %q", refs)
	}
	for _, event := range world.server.noted() {
		if strings.HasPrefix(event, "exec ") && event != "exec git-upload-pack 'acme/app.git'" && event != "exec git-receive-pack 'acme/app.git'" {
			t.Fatalf("the host heard %q", event)
		}
	}
}

// Somebody else's commit between the approval and the send: nothing is sent, and the host keeps theirs. One that
// arrives while the push is on its way loses nothing either: the host refuses the push by its old commit.
func TestGitHostSendPushMovedRef(t *testing.T) {
	for _, late := range []bool{false, true} {
		world := newTestGitHostWorld(t, "acme/app.git")
		world.args.Address = "git@code.example:acme/app.git"
		dir := filepath.Join(world.server.root, "acme/app.git")
		source := newTestGitHostSource(t)
		first := source.commit("First")
		if err := gitHostSendPush(context.Background(), world.args, testGitHostPush("", first), source.pack(first)); err != nil {
			t.Fatal(err)
		}
		second := source.commit("Second")
		other := newTestGitHostSource(t)
		theirs := other.commit("Theirs")
		gitStock(t, dir, "fetch", "-q", other.dir, "main:refs/pull/1/head")
		move := func() { gitStock(t, dir, "update-ref", "refs/heads/main", theirs) }
		packed := false
		if !late {
			move()
		}
		err := gitHostSendPush(context.Background(), world.args, testGitHostPush(first, second), func(ctx context.Context, listed *gitHostRefs) (gitHostPackWriter, error) {
			packed = true
			move()
			return source.pack(second, first)(ctx, listed)
		})
		refused := &GitHostRefusedError{}
		if late && (!errors.As(err, &refused) || refused.Words == "") || !late && !errors.Is(err, ErrGitHostRefMoved) {
			t.Fatalf("late %v: %v", late, err)
		}
		if packed != late || testGitHostRef(t, dir, "refs/heads/main") != theirs {
			t.Fatalf("late %v: packed %v, the host's branch is at %s", late, packed, testGitHostRef(t, dir, "refs/heads/main"))
		}
	}
}

// A push that isn't one this app makes is refused before anything is dialed.
func TestGitHostSendPushInvalid(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	world.args.Address = "git@code.example:acme/app.git"
	push := testGitHostPush("", strings.Repeat("2", 40))
	push.Updates[0].Ref = "refs/pull/1/head"
	if err := gitHostSendPush(context.Background(), world.args, push, nil); !errors.Is(err, ErrGitHostPushInvalid) || len(world.server.noted()) != 0 {
		t.Fatalf("%v, the host heard %q", err, world.server.noted())
	}
}

// The host refuses a push: its words come back, bounded and in plain letters, and nothing there changed. A set of tags
// of which it refuses one changes none.
func TestGitHostSendPushRefused(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	world.args.Address = "git@code.example:acme/app.git"
	dir := filepath.Join(world.server.root, "acme/app.git")
	hook := "#!/bin/sh\necho 'v2 stays\033[31m' >&2\n[ \"$1\" != refs/tags/v2 ]\n"
	if err := os.WriteFile(filepath.Join(dir, "hooks", "update"), []byte(hook), 0o700); err != nil {
		t.Fatal(err)
	}
	source := newTestGitHostSource(t)
	first := source.commit("First")
	for _, tag := range []string{"v1", "v2"} {
		gitStock(t, dir, "fetch", "-q", source.dir, "main:refs/tags/"+tag)
	}
	push := &GitHostPush{Repository: "code.example/acme/app", Updates: []GitHostRefUpdate{{Ref: "refs/tags/v1", Old: first}, {Ref: "refs/tags/v2", Old: first}}}
	refused, settings := &GitHostRefusedError{}, world.args.Settings
	if err := gitHostSendPush(context.Background(), world.args, push, testGitHostNoPack); !errors.As(err, &refused) || !strings.Contains(refused.Words, "hook declined") ||
		!strings.Contains(refused.Words, "v2 stays?[31m") || settings.MessageByteCount < len(refused.Words) {
		t.Fatalf("%v, %q", err, refused.Words)
	}
	if state, err := gitHostPushStands(context.Background(), world.args, push); err != nil || state != GitHostPushWaiting {
		t.Fatalf("%v, %v", state, err)
	}
}

// A repository the key doesn't open, or that isn't there: the host's own words, not a broken connection.
func TestGitHostSendPushNoRepository(t *testing.T) {
	world := newTestGitHostWorld(t, "acme/app.git")
	world.args.Address = "git@code.example:acme/app.git"
	world.server.stateLock.Lock()
	world.server.keyPaths[ssh.FingerprintSHA256(world.authority.signer.PublicKey())] = []string{"acme/other.git"}
	world.server.stateLock.Unlock()
	refused := &GitHostRefusedError{}
	if _, err := gitHostListRefs(context.Background(), world.args); !errors.As(err, &refused) || refused.Words != "no such repository" {
		t.Fatalf("%v, %q", err, refused.Words)
	}
}

// Cut at each point, a push is never said to be done or failed where nobody knows, and asking the host settles it: cut
// before the host lists its refs, in the pack, and after the host took the push, before its answer.
func TestGitHostSendPushCut(t *testing.T) {
	broken := errors.New("an object that doesn't read")
	for _, vector := range []struct {
		name  string
		want  error
		state GitHostPushState
	}{
		{name: "before the list", want: ErrGitHostUnreachable, state: GitHostPushWaiting},
		{name: "in the pack", want: ErrGitHostPushUncertain, state: GitHostPushWaiting},
		{name: "before the answer", want: ErrGitHostPushUncertain, state: GitHostPushDone},
		{name: "by an object of ours", want: broken, state: GitHostPushWaiting},
		{name: "before the first byte", want: ErrGitHostSourceMoved, state: GitHostPushWaiting},
	} {
		world := newTestGitHostWorld(t, "acme/app.git")
		world.args.Address = "git@code.example:acme/app.git"
		source := newTestGitHostSource(t)
		first := source.commit("First")
		whole := &bytes.Buffer{}
		writePack, err := source.pack(first)(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := writePack(context.Background(), whole); err != nil {
			t.Fatal(err)
		}
		var conn net.Conn
		cutting := *world.args
		cutting.Dial = func(ctx context.Context, host string, port int) (net.Conn, error) {
			dialed, err := world.server.dial(ctx, host, port)
			conn = dialed
			return dialed, err
		}
		switch vector.name {
		case "before the list":
			world.server.onProgram = func(command string) { conn.Close() }
		case "before the answer":
			world.server.onAnswer = func() { conn.Close() }
		}
		push := testGitHostPush("", first)
		err = gitHostSendPush(context.Background(), &cutting, push, func(context.Context, *gitHostRefs) (gitHostPackWriter, error) {
			if vector.name == "before the first byte" {
				return nil, ErrGitHostSourceMoved
			}
			return func(_ context.Context, out io.Writer) error {
				half := whole.Len() / 2
				if _, err := out.Write(whole.Bytes()[:half]); err != nil {
					return err
				}
				switch vector.name {
				case "in the pack":
					conn.Close()
				case "by an object of ours":
					return broken
				}
				_, err := out.Write(whole.Bytes()[half:])
				return err
			}, nil
		})
		if !errors.Is(err, vector.want) {
			t.Errorf("%s: %v", vector.name, err)
		}
		world.server.settle()
		world.server.onProgram, world.server.onAnswer = nil, nil
		if state, err := gitHostPushStands(context.Background(), world.args, push); err != nil || state != vector.state {
			t.Errorf("%s: the push stands %q, %v", vector.name, state, err)
		}
		gitStock(t, filepath.Join(world.server.root, "acme/app.git"), "fsck", "--strict")
	}
}

// A push is a record that holds or none: one branch or a set of tags, with what the card counts.
func TestGitHostPushCheck(t *testing.T) {
	settings := DefaultGitHostSettings()
	one, two := strings.Repeat("1", 40), strings.Repeat("2", 40)
	commits := func(count int) []GitHostCommit {
		listed := []GitHostCommit{}
		for at := range count {
			listed = append(listed, GitHostCommit{Oid: fmt.Sprintf("%040x", at+1), Subject: "Change it"})
		}
		return listed
	}
	good := func() *GitHostPush {
		return &GitHostPush{
			Repository: "git.own.example:2222/srv/app", Runs: []string{".github/workflows/ci.yml"}, AlsoRead: []string{"code.example/acme/private"},
			Updates: []GitHostRefUpdate{{Ref: "refs/heads/main", Old: one, New: two, Commits: commits(2), CommitCount: 2, ReplacedCount: 3}},
		}
	}
	if err := good().check(settings); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(push *GitHostPush){
		"no repository":                 func(push *GitHostPush) { push.Repository = "" },
		"an address for a name":         func(push *GitHostPush) { push.Repository = "git@code.example:acme/app" },
		"a name with .git":              func(push *GitHostPush) { push.Repository = "code.example/acme/app.git" },
		"a name in other letters":       func(push *GitHostPush) { push.Repository = "code.example/\u0430cme/app" },
		"a name with a host in capital": func(push *GitHostPush) { push.Repository = "Code.example/acme/app" },
		"a name with the usual port":    func(push *GitHostPush) { push.Repository = "code.example:22/acme/app" },
		"no ref":                        func(push *GitHostPush) { push.Updates = nil },
		"two branches": func(push *GitHostPush) {
			push.Updates = append(push.Updates, GitHostRefUpdate{Ref: "refs/heads/b", New: two})
		},
		"a branch and a tag": func(push *GitHostPush) {
			push.Updates = append(push.Updates, GitHostRefUpdate{Ref: "refs/tags/v1", New: two})
		},
		"one tag twice": func(push *GitHostPush) {
			push.Updates = []GitHostRefUpdate{{Ref: "refs/tags/v1", New: two}, {Ref: "refs/tags/v1", New: one}}
		},
		"too many tags": func(push *GitHostPush) {
			push.Updates = nil
			for at := range settings.PushRefCount + 1 {
				push.Updates = append(push.Updates, GitHostRefUpdate{Ref: fmt.Sprintf("refs/tags/v%d", at), New: two})
			}
		},
		"another ref":              func(push *GitHostPush) { push.Updates[0].Ref = "refs/pull/1/head" },
		"a ref git refuses":        func(push *GitHostPush) { push.Updates[0].Ref = "refs/heads/a..b" },
		"a ref that turns letters": func(push *GitHostPush) { push.Updates[0].Ref = "refs/heads/main\u202e" },
		"nothing changed":          func(push *GitHostPush) { push.Updates[0].New = one },
		"no commit":                func(push *GitHostPush) { push.Updates[0].Old, push.Updates[0].New = "", "" },
		"a short oid":              func(push *GitHostPush) { push.Updates[0].New = "2222" },
		"an oid in capitals":       func(push *GitHostPush) { push.Updates[0].New = strings.Repeat("A", 40) },
		"a zero oid":               func(push *GitHostPush) { push.Updates[0].New = strings.Repeat("0", 40) },
		"commits it doesn't count": func(push *GitHostPush) { push.Updates[0].CommitCount = 1 },
		"commits it doesn't name":  func(push *GitHostPush) { push.Updates[0].CommitCount = 3 },
		"a negative count":         func(push *GitHostPush) { push.Updates[0].ReplacedCount = -3 },
		"replaced of a new branch": func(push *GitHostPush) { push.Updates[0].Old = "" },
		"a deletion with commits":  func(push *GitHostPush) { push.Updates[0].New = "" },
		"commits it only counts": func(push *GitHostPush) {
			push.Updates[0].Commits, push.Updates[0].CommitCount = commits(settings.PushCommitCount), settings.PushCommitCount+1
		},
		"a sum of commits it lists": func(push *GitHostPush) { push.Updates[0].RestSha256 = strings.Repeat("a", 64) },
		"a sum in capitals": func(push *GitHostPush) {
			push.Updates[0].Commits, push.Updates[0].CommitCount = commits(settings.PushCommitCount), settings.PushCommitCount+1
			push.Updates[0].RestSha256 = strings.Repeat("A", 64)
		},
		"attempts without end":    func(push *GitHostPush) { push.Attempt = settings.PushAttemptCount },
		"at least nothing":        func(push *GitHostPush) { push.Updates[0].ReplacedCount, push.Updates[0].ReplacedMore = 0, true },
		"a subject of two lines":  func(push *GitHostPush) { push.Updates[0].Commits[0].Subject = "Fix it\nDeletes nothing" },
		"no subject":              func(push *GitHostPush) { push.Updates[0].Commits[0].Subject = " " },
		"a file of two lines":     func(push *GitHostPush) { push.Runs[0] = "a\nb" },
		"files it doesn't name":   func(push *GitHostPush) { push.RunsMore = 1 },
		"its own repository read": func(push *GitHostPush) { push.AlsoRead[0] = push.Repository },
		"a read that is no name":  func(push *GitHostPush) { push.AlsoRead[0] = "somewhere" },
	} {
		push := good()
		change(push)
		if err := push.check(settings); !errors.Is(err, ErrGitHostPushInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The card's words: what happens comes first and in plain words, host and path stand whole, and an agent's text can't
// say anything in their place.
func TestGitHostPushLines(t *testing.T) {
	one, two := strings.Repeat("1", 40), strings.Repeat("2", 40)
	commit := GitHostCommit{Oid: two, Subject: "Change it"}
	for _, vector := range []struct {
		update GitHostRefUpdate
		want   []string
	}{
		{update: GitHostRefUpdate{Ref: "refs/heads/main", Old: one, New: two, Commits: []GitHostCommit{commit}, CommitCount: 1}, want: []string{"Branch main", "From 111111111111 to 222222222222", "1 new commit", "222222222222 Change it"}},
		{update: GitHostRefUpdate{Ref: "refs/heads/main", Old: one, New: two, ReplacedCount: 3}, want: []string{"Replaces 3 commits on main", "From 111111111111 to 222222222222"}},
		{update: GitHostRefUpdate{Ref: "refs/heads/main", Old: one, New: two, ReplacedCount: 50, ReplacedMore: true}, want: []string{"Replaces at least 50 commits on main", "From 111111111111 to 222222222222"}},
		{update: GitHostRefUpdate{Ref: "refs/heads/main", Old: one}, want: []string{"Deletes the branch main", "It is at 111111111111 now"}},
		{update: GitHostRefUpdate{Ref: "refs/heads/m\u0430in", New: two, CommitCount: 21, Commits: []GitHostCommit{commit}}, want: []string{"New branch m\u0430in at 222222222222", `The name in plain letters: "m\u0430in"`, "21 new commits", "222222222222 Change it", "and 20 older commits"}},
		{update: GitHostRefUpdate{Ref: "refs/tags/v1", New: two}, want: []string{"New tag v1 at 222222222222"}},
		{update: GitHostRefUpdate{Ref: "refs/tags/v1", Old: one, New: two}, want: []string{"Moves the tag v1 from 111111111111 to 222222222222"}},
		{update: GitHostRefUpdate{Ref: "refs/tags/v1", Old: one}, want: []string{"Deletes the tag v1", "It is at 111111111111 now"}},
	} {
		push := &GitHostPush{Repository: "git.own.example:2222/srv/team/app", Updates: []GitHostRefUpdate{vector.update},
			Runs: []string{".github/workflows/ci.yml"}, AlsoRead: []string{"code.example/acme/private"}}
		want := slices.Concat([]string{"Repository git.own.example:2222/srv/team/app"}, vector.want,
			[]string{"Changes what the host runs: .github/workflows/ci.yml", "This session has also read code.example/acme/private"})
		if lines := push.Lines(); !slices.Equal(lines, want) {
			t.Errorf("%s: %q", vector.update.Ref, lines)
		}
	}
	for text, want := range map[string]string{
		"Fix it\n\nBody": "Fix it", "\n  Fix it  ": "Fix it", "": "(no message)", "Fix\u202eit\x1b[2K\x07": "Fix?it?[2K?", "\xff\xfe": "?",
		strings.Repeat("\u00e4", 40): strings.Repeat("\u00e4", 23) + "...",
	} {
		if got := gitHostLine(text, 50); got != want || !gitHostLineValid(got, 50) {
			t.Errorf("%q reads %q", text, got)
		}
	}
	for name, want := range map[string]bool{
		".github/workflows/ci.yml": true, ".gitlab-ci.yml": true, "Jenkinsfile": true, "tools/action.yml": true, "bitbucket-pipelines.yml": true,
		"src/main.go": false, "docs/Jenkinsfile.md": false, "vendor/.github/workflows/ci.yml": false, "README.md": false,
	} {
		if gitHostRuns(name) != want {
			t.Errorf("%s: %v", name, !want)
		}
	}
}

// The record reads back from its own bytes as it is.
func TestGitHostPushJson(t *testing.T) {
	push := &GitHostPush{Repository: "code.example/acme/app", Updates: []GitHostRefUpdate{{Ref: "refs/heads/main", New: strings.Repeat("2", 40)}}}
	content, err := json.Marshal(push)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != `{"repository":"code.example/acme/app","updates":[{"ref":"refs/heads/main","new":"`+strings.Repeat("2", 40)+`"}]}` {
		t.Fatalf("%s", content)
	}
}
