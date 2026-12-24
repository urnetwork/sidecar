//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The push a worktree's refs make, as the host stands now.
func (self *testGitHostDevice) push(name string, read []string, refs ...gitHostPushRef) (*GitHostPush, error) {
	self.t.Helper()
	repository := self.open(name)
	listed, err := gitHostListRefs(context.Background(), &repository.host.open)
	if err != nil {
		self.t.Fatal(err)
	}
	self.defaultRef = listed.Head
	return repository.makeHostPush(context.Background(), "code.example/acme/app", &gitHostPushAsk{Refs: refs, DefaultRef: listed.Head}, listed, read)
}

// Sends a push of a worktree, the last one made.
func (self *testGitHostDevice) send(name string, push *GitHostPush, refs ...gitHostPushRef) error {
	self.t.Helper()
	repository := self.open(name)
	return gitHostSendPush(context.Background(), &repository.host.open, push, func(ctx context.Context, listed *gitHostRefs) (gitHostPackWriter, error) {
		return repository.prepareHostPush(ctx, push, &gitHostPushAsk{Refs: refs, DefaultRef: self.defaultRef}, listed)
	})
}

// A commit in a worktree by stock git, and its oid.
func (self *testGitHostDevice) commit(name string, file string, content string, subject string) *EvsGitOid {
	self.t.Helper()
	worktree := &testGitHostSource{t: self.t, dir: filepath.Join(self.root, name)}
	worktree.write(file, content)
	oid, err := evsGitOidDecodeHex([]byte(worktree.commit(subject)))
	if err != nil {
		self.t.Fatal(err)
	}
	return &oid
}

// A push says what it changes as the host has it: the commits a branch gets and loses, the files that tell a host what
// to run, the other repositories the session has read. What it sends is taken by the host whole, and leaves out the
// files that never came to this device.
func TestGitHostMakePush(t *testing.T) {
	device := newTestGitHostDevice(t, true)
	gitStock(t, device.hosted(), "config", "uploadpack.allowFilter", "true")
	device.source.write("README.md", "one\n")
	device.source.write("docs/plan.md", "plan\n")
	first := device.source.commit("First")
	device.source.write("README.md", "two\n")
	second := device.source.commit("Second")
	device.publish("main:main")
	repository, _, err := device.clone("work", "")
	if err != nil {
		t.Fatal(err)
	}
	repository.Close()
	firstOid, err := evsGitOidDecodeHex([]byte(first))
	if err != nil {
		t.Fatal(err)
	}
	// nothing new is no push
	secondOid, err := evsGitOidDecodeHex([]byte(second))
	if err != nil {
		t.Fatal(err)
	}
	if push, err := device.push("work", nil, gitHostPushRef{Ref: "refs/heads/main", Source: &secondOid}); err != nil || push != nil {
		t.Fatalf("%+v, %v", push, err)
	}
	// the old README is on the host alone, and this commit names it again
	device.commit("work", "README.md", "one\n", "Back to one")
	third := device.commit("work", ".github/workflows/build.yml", "on: push\n", "Build it\n\nWith more behind.")
	forward := gitHostPushRef{Ref: "refs/heads/main", Source: third}
	push, err := device.push("work", []string{"code.example/acme/site", "code.example/acme/app"}, forward)
	if err != nil {
		t.Fatal(err)
	}
	if update := push.Updates[0]; len(push.Updates) != 1 || update.Old != second || update.New != third.String() || update.CommitCount != 2 || update.ReplacedCount != 0 ||
		len(update.Commits) != 2 || update.Commits[0].Subject != "Build it" || update.Commits[1].Subject != "Back to one" ||
		!slices.Equal(push.Runs, []string{".github/workflows/build.yml"}) || !slices.Equal(push.AlsoRead, []string{"code.example/acme/site"}) {
		t.Errorf("%+v", push)
	}
	if err := device.send("work", push, forward); err != nil {
		t.Fatal(err)
	}
	if head := strings.TrimSpace(gitStock(t, device.hosted(), "rev-parse", "main")); head != third.String() {
		t.Errorf("the host stands at %s", head)
	}
	gitStock(t, device.hosted(), "fsck", "--strict", "--full")

	// a branch that would lose commits is refused, unless the agent asked for it
	back := gitHostPushRef{Ref: "refs/heads/main", Source: &firstOid}
	if _, err := device.push("work", nil, back); !errors.Is(err, ErrGitHostNotForward) {
		t.Error(err)
	}
	back.Force = true
	if push, err = device.push("work", nil, back); err != nil || push.Updates[0].ReplacedCount != 3 || push.Updates[0].CommitCount != 0 {
		t.Errorf("%+v, %v", push, err)
	}
	if err := device.send("work", push, back); err != nil {
		t.Error(err)
	}
	// a new branch and a set of tags, then a deletion
	feature := gitHostPushRef{Ref: "refs/heads/feature", Source: third}
	if push, err = device.push("work", nil, feature); err != nil || push.Updates[0].Old != "" || push.Updates[0].CommitCount != 3 {
		t.Errorf("%+v, %v", push, err)
	}
	if err := device.send("work", push, feature); err != nil {
		t.Error(err)
	}
	gitStock(t, filepath.Join(device.root, "work"), "-c", "user.name=a", "-c", "user.email=a@people.example", "tag", "-a", "-m", "One", "v1", third.String())
	tagOid, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(gitStock(t, filepath.Join(device.root, "work"), "rev-parse", "refs/tags/v1"))))
	if err != nil {
		t.Fatal(err)
	}
	tags := []gitHostPushRef{{Ref: "refs/tags/v1", Source: &tagOid}, {Ref: "refs/tags/v0", Source: &firstOid}}
	if push, err = device.push("work", nil, tags...); err != nil || len(push.Updates) != 2 {
		t.Fatalf("%+v, %v", push, err)
	}
	if err := device.send("work", push, tags...); err != nil {
		t.Error(err)
	}
	if _, err := device.push("work", nil, gitHostPushRef{Ref: "refs/tags/v1", Source: third}); !errors.Is(err, ErrGitHostNotForward) {
		t.Error(err)
	}
	feature.Source = nil
	if push, err = device.push("work", nil, feature); err != nil || push.Updates[0].New != "" || push.Updates[0].ReplacedCount != 0 {
		t.Errorf("%+v, %v", push, err)
	}
	if err := device.send("work", push, feature); err != nil {
		t.Error(err)
	}
	if refs := gitStock(t, device.hosted(), "for-each-ref", "--format=%(refname)"); refs != "refs/heads/main\nrefs/tags/v0\nrefs/tags/v1\n" {
		t.Errorf("%q", refs)
	}
	gitStock(t, device.hosted(), "fsck", "--strict", "--full")
}

// A branch whose commit on the host was never fetched can't be pushed over, by force either: nobody could say what
// the push replaces.
func TestGitHostMakePushFetchFirst(t *testing.T) {
	device := newTestGitHostDevice(t, false)
	device.source.commit("First")
	device.publish("main:main")
	repository, _, err := device.clone("work", "")
	if err != nil {
		t.Fatal(err)
	}
	repository.Close()
	mine := device.commit("work", "mine", "mine\n", "Mine")
	device.source.commit("Theirs")
	device.publish("main:main")
	for _, force := range []bool{false, true} {
		if _, err := device.push("work", nil, gitHostPushRef{Ref: "refs/heads/main", Source: mine, Force: force}); !errors.Is(err, ErrGitHostFetchFirst) {
			t.Errorf("force %v: %v", force, err)
		}
	}
}

// Only the approved push goes out, commit for commit. A branch that moved here since, a commit of the approval that
// isn't what the push carries, and a host whose other branches changed what a new branch brings each send nothing.
func TestGitHostPrepareHoldsTheApproval(t *testing.T) {
	device := newTestGitHostDevice(t, false)
	device.source.commit("First")
	device.publish("main:main")
	device.publish("main:side")
	repository, _, err := device.clone("work", "")
	if err != nil {
		t.Fatal(err)
	}
	repository.Close()
	branch := func() gitHostPushRef {
		oid, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(gitStock(t, filepath.Join(device.root, "work"), "rev-parse", "main"))))
		if err != nil {
			t.Fatal(err)
		}
		return gitHostPushRef{Ref: "refs/heads/new", Source: &oid, Branch: "main", Local: "refs/heads/main"}
	}
	// more commits than a card lists
	for at := range DefaultGitHostSettings().PushCommitCount + 2 {
		device.commit("work", "mine", fmt.Sprintf("%d\n", at), fmt.Sprintf("Mine %d", at))
	}
	ref := branch()
	push, err := device.push("work", nil, ref)
	if err != nil || push.Updates[0].CommitCount != DefaultGitHostSettings().PushCommitCount+2 || push.Updates[0].RestSha256 == "" {
		t.Fatalf("%+v, %v", push, err)
	}
	altered := *push
	altered.Updates = slices.Clone(push.Updates)
	altered.Updates[0].RestSha256 = strings.Repeat("0", 64)
	if err := device.send("work", &altered, ref); !errors.Is(err, ErrGitHostPushDiffers) {
		t.Errorf("a counted commit is another one: %v", err)
	}
	device.commit("work", "mine", "later\n", "After the approval")
	if err := device.send("work", push, ref); !errors.Is(err, ErrGitHostSourceMoved) {
		t.Errorf("the branch moved here: %v", err)
	}
	if err := device.send("work", push, branch()); !errors.Is(err, ErrGitHostPushDiffers) {
		t.Errorf("a later commit under the approval: %v", err)
	}
	gitStock(t, filepath.Join(device.root, "work"), "reset", "-q", "--hard", "HEAD~1")
	// the host has some of it by now, on another branch: the card's count is another one
	gitStock(t, device.hosted(), "fetch", "-q", filepath.Join(device.root, "work"), "main~3:refs/heads/side")
	if err := device.send("work", push, ref); !errors.Is(err, ErrGitHostPushDiffers) {
		t.Errorf("the host changed: %v", err)
	}
	if refs := gitStock(t, device.hosted(), "for-each-ref", "--format=%(refname)"); refs != "refs/heads/main\nrefs/heads/side\n" {
		t.Errorf("%q", refs)
	}
	if push, err = device.push("work", nil, ref); err != nil || push.Updates[0].CommitCount != 3 {
		t.Fatalf("%+v, %v", push, err)
	}
	if err := device.send("work", push, ref); err != nil {
		t.Error(err)
	}
}

// The oid a name stands at in a worktree.
func (self *testGitHostDevice) oid(name string, revision string) *EvsGitOid {
	self.t.Helper()
	oid, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(gitStock(self.t, filepath.Join(self.root, name), "rev-parse", revision))))
	if err != nil {
		self.t.Fatal(err)
	}
	return &oid
}

// A device whose worktree has both of a host's branches, main and an unmerged one with a changed workflow, apart since
// their first commit.
func newTestGitHostTwoBranches(t *testing.T) *testGitHostDevice {
	t.Helper()
	device := newTestGitHostDevice(t, false)
	device.source.write(".github/workflows/build.yml", "one\n")
	device.source.commit("First")
	gitStock(t, device.source.dir, "checkout", "-q", "-b", "theirs")
	device.source.write(".github/workflows/build.yml", "two\n")
	device.source.commit("Another build")
	gitStock(t, device.source.dir, "checkout", "-q", "main")
	device.source.write("README.md", "one\n")
	device.source.commit("Second")
	device.publish("main:main", "theirs:theirs")
	repository, _, err := device.clone("work", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Fetch(context.Background(), []string{"theirs"}); err != nil {
		t.Fatal(err)
	}
	if err := repository.Close(); err != nil {
		t.Fatal(err)
	}
	return device
}

// A host runs the files of a tag's own commit, so a tag says what a branch would: a new one against the host's default
// branch, and one that moves against the commit it stood on, whatever the default branch has.
func TestGitHostMakePushTagRuns(t *testing.T) {
	device := newTestGitHostTwoBranches(t)
	workflow := []string{".github/workflows/build.yml"}
	same := device.commit("work", "README.md", "two\n", "Third")
	changed := device.commit("work", ".github/workflows/build.yml", "two\n", "Build it")
	gitStock(t, filepath.Join(device.root, "work"), "-c", "user.name=a", "-c", "user.email=a@people.example", "tag", "-a", "-m", "One", "v1", changed.String())
	gitStock(t, device.hosted(), "tag", "moved", "theirs")
	for _, tag := range []struct {
		name   string
		ref    string
		source *EvsGitOid
		want   []string
	}{
		{name: "a new tag that changes nothing", ref: "refs/tags/v0", source: same},
		{name: "a new tag", ref: "refs/tags/v1", source: changed, want: workflow},
		{name: "a new annotated tag", ref: "refs/tags/v1", source: device.oid("work", "refs/tags/v1"), want: workflow},
		{name: "a moved tag that changes nothing", ref: "refs/tags/moved", source: changed},
		{name: "a moved tag", ref: "refs/tags/moved", source: same, want: workflow},
	} {
		ref := gitHostPushRef{Ref: tag.ref, Source: tag.source, Force: true}
		push, err := device.push("work", nil, ref)
		if err != nil || !slices.Equal(push.Runs, tag.want) {
			t.Errorf("%s: %+v, %v", tag.name, push, err)
		}
	}
	tags := []gitHostPushRef{{Ref: "refs/tags/v0", Source: same}, {Ref: "refs/tags/moved", Source: same, Force: true}}
	push, err := device.push("work", nil, tags...)
	if err != nil || !slices.Equal(push.Runs, workflow) {
		t.Fatalf("%+v, %v", push, err)
	}
	if err := device.send("work", push, tags...); err != nil {
		t.Error(err)
	}
}

// A new branch that stands on somebody's unmerged branch brings what that one changed, and the card says so: the host's
// default branch is what it's held against. The program that takes the push doesn't name that branch, and the push made
// again there is still the approved one.
func TestGitHostMakePushRunsOnAnUnmergedBranch(t *testing.T) {
	device := newTestGitHostTwoBranches(t)
	gitStock(t, filepath.Join(device.root, "work"), "checkout", "-q", "-b", "mine", "origin/theirs")
	ref := gitHostPushRef{Ref: "refs/heads/mine", Source: device.commit("work", "README.md", "mine\n", "Mine")}
	push, err := device.push("work", nil, ref)
	if err != nil || push.Updates[0].CommitCount != 1 || !slices.Equal(push.Runs, []string{".github/workflows/build.yml"}) {
		t.Fatalf("%+v, %v", push, err)
	}
	if err := device.send("work", push, ref); err != nil {
		t.Error(err)
	}
}

// A new branch that merges two of the host's histories says what it changes for either, whichever is merged into the
// other, also where the host's default branch has a commit this device doesn't have.
func TestGitHostMakePushRunsOfAMerge(t *testing.T) {
	device := newTestGitHostTwoBranches(t)
	dir := filepath.Join(device.root, "work")
	sources := map[string]*EvsGitOid{}
	for name, sides := range map[string][2]string{"into-main": {"origin/main", "origin/theirs"}, "into-theirs": {"origin/theirs", "origin/main"}} {
		gitStock(t, dir, "checkout", "-q", "-b", name, sides[0])
		gitStock(t, dir, "-c", "user.name=a", "-c", "user.email=a@people.example", "merge", "-q", "--no-ff", "-m", "Merge", sides[1])
		sources[name] = device.oid("work", name)
	}
	for _, unfetched := range []bool{false, true} {
		if unfetched {
			// main's old commit is still listed, as a branch of its own
			gitStock(t, device.hosted(), "branch", "before", "main")
			device.source.write("README.md", "theirs\n")
			device.source.commit("Not fetched")
			device.publish("main:main")
		}
		for name, source := range sources {
			ref := gitHostPushRef{Ref: "refs/heads/" + name, Source: source}
			push, err := device.push("work", nil, ref)
			if err != nil || push.Updates[0].CommitCount != 1 || !slices.Equal(push.Runs, []string{".github/workflows/build.yml"}) {
				t.Errorf("%s, unfetched %v: %+v, %v", name, unfetched, push, err)
			}
		}
	}
}
