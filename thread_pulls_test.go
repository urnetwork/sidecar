//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// What a scan makes of a branch, its pull request and its host over time (THR-7, THR-8): one thread for the two, the
// close that names the commit, who closed one unmerged, the work's own age, and a host ahead of the last fetch.
package sidecar

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A repository of one person's, scanned against what its host says.
type threadPullsWorld struct {
	t        *testing.T
	remote   string
	work     string
	store    *ThreadStore
	clock    *harnessTestClock
	snapshot *ThreadRemoteSnapshot
}

// One commit on main, pushed, and a clone to work in.
func newThreadPullsWorld(t *testing.T) *threadPullsWorld {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	fixture := &threadPullsWorld{t: t, remote: filepath.Join(root, "remote.git"), work: filepath.Join(root, "work"), store: store, clock: clock}
	threadTestGit(t, root, "init", "--bare", "-b", "main", fixture.remote)
	threadTestGit(t, root, "clone", "-q", fixture.remote, fixture.work)
	fixture.commit("base.txt", "base\n", clock.Now())
	fixture.git("push", "-q", "origin", "main")
	fixture.git("remote", "set-head", "origin", "main")
	return fixture
}

// Runs git in the clone.
func (self *threadPullsWorld) git(args ...string) string {
	self.t.Helper()
	return strings.TrimSpace(threadTestGit(self.t, self.work, args...))
}

// Commits one file on the branch checked out, at a time of the test's clock.
func (self *threadPullsWorld) commit(name string, content string, at time.Time) string {
	self.t.Helper()
	threadTestWrite(self.t, self.work, name, content)
	self.git("add", name)
	threadTestGitAt(self.t, self.work, at, "commit", "-q", "-m", name)
	return self.git("rev-parse", "HEAD")
}

// A new branch off main holding one commit made at at, main checked out again.
func (self *threadPullsWorld) branch(name string, at time.Time) string {
	self.t.Helper()
	self.git("checkout", "-q", "-b", name)
	tip := self.commit(name+".txt", name+"\n", at)
	self.git("checkout", "-q", "main")
	return tip
}

// A commit's id as the scan holds it.
func (self *threadPullsWorld) oid(text string) EvsGitOid {
	self.t.Helper()
	oid, err := evsGitOidDecodeHex([]byte(text))
	if err != nil {
		self.t.Fatal(err)
	}
	return oid
}

// One scan with its evidence and findings applied, as the monitor does it.
func (self *threadPullsWorld) scan() *ThreadReconcileResult {
	self.t.Helper()
	versions, err := self.store.List(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	tips := []EvsGitOid{}
	for _, version := range versions {
		if thread := version.Thread; thread.State.Counted() && thread.Where.Oid != nil {
			tips = append(tips, *thread.Where.Oid)
		}
	}
	scan, err := ThreadScanRepository(context.Background(), &ThreadScanArgs{Path: self.work, Tips: tips, Remote: self.snapshot, Settings: self.store.Settings()})
	if err != nil || scan.Unverified != nil {
		self.t.Fatalf("scan: %+v %v", scan, err)
	}
	result, err := ThreadReconcile(context.Background(), &ThreadReconcileArgs{Store: self.store, Scan: scan, Source: ThreadSource{Kind: ThreadSourceFolder, Folder: self.work}})
	if err != nil {
		self.t.Fatal(err)
	}
	return result
}

// The one thread of a branch, counted or closed.
func (self *threadPullsWorld) thread(branch string) *Thread {
	self.t.Helper()
	versions, err := self.store.List(context.Background())
	if err != nil {
		self.t.Fatal(err)
	}
	var found *Thread
	for _, version := range versions {
		if version.Thread.Where.Branch != branch {
			continue
		}
		if found != nil {
			self.t.Fatalf("%s has two threads: %+v and %+v", branch, found, version.Thread)
		}
		found = version.Thread
	}
	if found == nil {
		self.t.Fatalf("%s has no thread", branch)
	}
	return found
}

// A branch filed before its pull request was opened stays one thread, which becomes the pull request's and waits on
// whom it waits on. New commits the host has not seen bring it back to the person.
func TestThreadPullRequestAndItsBranchAreOneThread(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	tip := fixture.oid(fixture.branch("fix-login", fixture.clock.Now()))
	fixture.git("push", "-q", "-u", "origin", "fix-login")
	fixture.scan()
	filed := fixture.thread("fix-login")
	if filed.What != ThreadWhatUnmerged || filed.WaitsOn != ThreadWaitsOnPerson {
		t.Fatalf("the pushed branch: %+v", filed)
	}
	main := fixture.oid(fixture.git("rev-parse", "main"))
	updated := fixture.clock.Now().Add(-time.Minute)
	fixture.snapshot = &ThreadRemoteSnapshot{DefaultBranch: "main", Heads: map[string]EvsGitOid{"main": main, "fix-login": tip},
		PullRequests: []ThreadPullRequest{{Id: "#12", Title: "Fix the login", Branch: "fix-login", Tip: tip, WaitsOn: ThreadWaitsOnReviewer, Next: "wait for the review", ActivityMillis: updated.UnixMilli()}}}
	for range 2 {
		fixture.scan()
		pull := fixture.thread("fix-login")
		if pull.Id != filed.Id || pull.What != ThreadWhatPullRequest || pull.WaitsOn != ThreadWaitsOnReviewer ||
			pull.Where.PullRequest != "#12" || pull.Title != "#12: Fix the login" || pull.Next != "wait for the review" {
			t.Fatalf("the branch with a pull request: %+v", pull)
		}
	}
	// with the host out of reach the branch alone is seen, and the thread keeps what the host last said
	held := fixture.snapshot
	fixture.snapshot = nil
	fixture.scan()
	if pull := fixture.thread("fix-login"); pull.What != ThreadWhatPullRequest || pull.WaitsOn != ThreadWaitsOnReviewer {
		t.Fatalf("away from the host: %+v", pull)
	}
	fixture.snapshot = held
	fixture.git("checkout", "-q", "fix-login")
	fixture.commit("more.txt", "more\n", fixture.clock.Now())
	fixture.git("checkout", "-q", "main")
	fixture.scan()
	if pull := fixture.thread("fix-login"); pull.What != ThreadWhatPullRequest || pull.WaitsOn != ThreadWaitsOnPerson || pull.Next != "push fix-login" {
		t.Fatalf("a commit the host has not seen: %+v", pull)
	}
}

// A colleague closing the pull request makes its thread gone unmerged, by name, though the branch still stands. It
// stays so through every later scan and comes back open only with the pull request.
func TestThreadPullRequestClosedUnmergedStaysUntilConfirmed(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	tip := fixture.oid(fixture.branch("export", fixture.clock.Now()))
	fixture.git("push", "-q", "-u", "origin", "export")
	main := fixture.oid(fixture.git("rev-parse", "main"))
	fixture.snapshot = &ThreadRemoteSnapshot{Repository: "acme/app", DefaultBranch: "main", Heads: map[string]EvsGitOid{"main": main, "export": tip},
		PullRequests: []ThreadPullRequest{{Id: "#7", Branch: "export", Tip: tip, WaitsOn: ThreadWaitsOnReviewer}}}
	fixture.scan()
	opened := fixture.thread("export")
	closed := &fixture.snapshot.PullRequests[0]
	closed.Closed, closed.By, closed.Who = true, ThreadCloserSomeoneElse, "marc"
	if result := fixture.scan(); len(result.Gone) != 1 || len(result.Closed) != 0 {
		t.Fatalf("closed by a colleague: %+v", result)
	}
	for range 2 {
		gone := fixture.thread("export")
		if gone.Id != opened.Id || gone.State != ThreadStateGoneUnmerged || !gone.State.Counted() || gone.WaitsOn != ThreadWaitsOnPerson ||
			gone.Close == nil || gone.Close.By != ThreadCloserSomeoneElse || gone.Close.Who != "marc" {
			t.Fatalf("gone unmerged: %+v", gone)
		}
		if view := harnessThreadViewOf(&ThreadVersion{Thread: gone}); view.State != "gone unmerged" || view.Closed != "pull request closed without merging, by marc" {
			t.Fatalf("shown as %+v", view)
		}
		if result := fixture.scan(); len(result.Gone)+len(result.Closed) != 0 {
			t.Fatalf("a later scan changed it: %+v", result)
		}
	}
	closed.Closed, closed.By, closed.Who = false, 0, ""
	fixture.scan()
	if again := fixture.thread("export"); again.Id != opened.Id || again.State != ThreadStateOpen || again.Close != nil {
		t.Fatalf("reopened on its host: %+v", again)
	}
}

// What the person dropped stays dropped while its branch stands unmoved, with its pull request on the host or without.
// Another pull request of the branch is not what they dropped, and opens a thread.
func TestThreadDroppedStaysUntilAnotherPullRequest(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	tip := fixture.oid(fixture.branch("export", fixture.clock.Now()))
	fixture.git("push", "-q", "-u", "origin", "export")
	main := fixture.oid(fixture.git("rev-parse", "main"))
	host := &ThreadRemoteSnapshot{DefaultBranch: "main", Heads: map[string]EvsGitOid{"main": main, "export": tip}}
	counted := func() []*Thread {
		t.Helper()
		fixture.scan()
		versions, err := fixture.store.List(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		open := []*Thread{}
		for _, version := range versions {
			if version.Thread.State.Counted() {
				open = append(open, version.Thread)
			}
		}
		return open
	}
	for _, pull := range []string{"", "#7", "#8"} {
		// the last drop is the one that counts
		fixture.clock.Advance(time.Minute)
		if pull != "" {
			host.PullRequests = []ThreadPullRequest{{Id: pull, Branch: "export", Tip: tip, WaitsOn: ThreadWaitsOnReviewer}}
			fixture.snapshot = host
		}
		open := counted()
		if len(open) != 1 || open[0].Where.PullRequest != pull {
			t.Fatalf("the branch with pull request %q left %+v", pull, open)
		}
		drop := &ThreadClose{By: ThreadCloserPerson, Evidence: ThreadEvidenceDropped, AtMillis: 1}
		if _, err := fixture.store.Close(context.Background(), open[0].Id, ThreadStateDropped, drop, RecordSourceApprover); err != nil {
			t.Fatal(err)
		}
		if again := counted(); len(again) != 0 {
			t.Fatalf("dropped with pull request %q, and back unmoved: %+v", pull, again[0])
		}
		// out of the host's reach the scan sees the branch alone
		fixture.snapshot = nil
		if again := counted(); len(again) != 0 {
			t.Fatalf("dropped with pull request %q, and back as its branch: %+v", pull, again[0])
		}
	}
}

// A branch that was pushed, proposed and refused between two scans was never a pull request here, and its thread still
// says who closed it.
func TestThreadBranchWhosePullRequestWasClosedBetweenScans(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	tip := fixture.oid(fixture.branch("export", fixture.clock.Now()))
	fixture.git("push", "-q", "-u", "origin", "export")
	fixture.scan()
	main := fixture.oid(fixture.git("rev-parse", "main"))
	fixture.snapshot = &ThreadRemoteSnapshot{DefaultBranch: "main", Heads: map[string]EvsGitOid{"main": main, "export": tip},
		PullRequests: []ThreadPullRequest{{Id: "#7", Branch: "export", Tip: tip, Closed: true, By: ThreadCloserSomeoneElse, Who: "marc"}}}
	fixture.scan()
	fixture.scan()
	if gone := fixture.thread("export"); gone.State != ThreadStateGoneUnmerged || gone.Where.PullRequest != "#7" || gone.Close.Who != "marc" {
		t.Fatalf("closed between two scans: %+v", gone)
	}
}

// Each close names the commit that holds the work: the branch's own, the rebase's, the squash's and the host's merge.
func TestThreadClosesNameTheCommit(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	now := fixture.clock.Now()
	forwarded := fixture.branch("forwarded", now)
	fixture.branch("rebased", now)
	fixture.branch("squashed", now)
	fixture.git("checkout", "-q", "squashed")
	fixture.commit("squashed.txt", "squashed\ntwice\n", now)
	fixture.git("checkout", "-q", "main")
	pulled := fixture.branch("pulled", now)
	fixture.git("push", "-q", "origin", "forwarded", "rebased", "squashed", "pulled")
	fixture.scan()
	fixture.git("merge", "-q", "--ff-only", "forwarded")
	fixture.git("cherry-pick", "rebased")
	rebased := fixture.git("rev-parse", "HEAD")
	fixture.git("merge", "-q", "--squash", "squashed")
	fixture.git("commit", "-q", "-m", "squash")
	squashed := fixture.git("rev-parse", "HEAD")
	fixture.git("push", "-q", "origin", "main")
	merge := fixture.oid(squashed)
	fixture.snapshot = &ThreadRemoteSnapshot{DefaultBranch: "main", Heads: map[string]EvsGitOid{"main": merge},
		PullRequests: []ThreadPullRequest{{Id: "#3", Branch: "pulled", Tip: fixture.oid(pulled), Merged: true, Base: "main", MergeCommit: &merge}}}
	fixture.scan()
	for branch, want := range map[string]*ThreadClose{
		"forwarded": {Evidence: ThreadEvidenceReachable, Text: "merged as " + forwarded[:7] + " into main"},
		"rebased":   {Evidence: ThreadEvidencePatchIds, Text: "merged as " + rebased[:7] + " into main"},
		"squashed":  {Evidence: ThreadEvidenceDiffPatchId, Text: "merged as " + squashed[:7] + " into main"},
		"pulled":    {Evidence: ThreadEvidenceMergedPullRequest, Text: "merged as " + squashed[:7] + " into main"},
	} {
		if thread := fixture.thread(branch); thread.State != ThreadStateFinished || thread.Close.By != ThreadCloserEvidence ||
			thread.Close.Evidence != want.Evidence || thread.Close.Text != want.Text {
			t.Errorf("%s closed %+v on %+v, want %q", branch, thread, thread.Close, want.Text)
		}
	}
}

// A branch squashed into main and deleted with its remote closes as merged, one deleted alone does not, and one moved
// onto main leaves the work its thread names behind.
func TestThreadDeletedAndMovedBranches(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	now := fixture.clock.Now()
	for _, name := range []string{"squashed", "lost", "moved"} {
		fixture.branch(name, now)
	}
	fixture.git("checkout", "-q", "squashed")
	fixture.commit("squashed.txt", "squashed\ntwice\n", now)
	fixture.git("checkout", "-q", "main")
	fixture.scan()
	fixture.git("merge", "-q", "--squash", "squashed")
	fixture.git("commit", "-q", "-m", "squash")
	commit := fixture.git("rev-parse", "HEAD")
	fixture.git("push", "-q", "origin", "main")
	fixture.git("branch", "-q", "-D", "squashed", "lost")
	fixture.git("branch", "-q", "-f", "moved", "main")
	fixture.scan()
	if merged := fixture.thread("squashed"); merged.State != ThreadStateFinished || merged.Close.Evidence != ThreadEvidenceDiffPatchId ||
		merged.Close.Text != "merged as "+commit[:7]+" into main" {
		t.Fatalf("squashed and deleted: %+v %+v", merged, merged.Close)
	}
	for _, name := range []string{"lost", "moved"} {
		if gone := fixture.thread(name); gone.State != ThreadStateGoneUnmerged || !gone.State.Counted() {
			t.Fatalf("%s: %+v", name, gone)
		}
	}
	// the person confirms it, with nothing left to remove, and may take that back
	h := &Harness{threads: &harnessThreads{store: fixture.store}}
	choose := func(verb string) *ThreadPreview {
		t.Helper()
		choice := &ThreadChoice{Verb: verb, Id: threadReviewId(fixture.thread("lost").Id)}
		preview, err := h.PreviewThread(t.Context(), choice)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		return preview
	}
	tip := fixture.thread("lost").Where.Oid.String()
	if preview := choose(ThreadDrop); !strings.Contains(strings.Join(preview.Lines, "\n"), "nothing is removed") || !slices.Contains(preview.Lines, "Last commit "+tip) {
		t.Fatalf("the sheet of a drop of gone work: %q", preview.Lines)
	}
	fixture.scan()
	if dropped := fixture.thread("lost"); dropped.State != ThreadStateDropped || dropped.Close.By != ThreadCloserPerson {
		t.Fatalf("dropped: %+v", dropped)
	}
	choose(ThreadRestore)
	if restored := fixture.thread("lost"); !restored.State.Counted() {
		t.Fatalf("restored: %+v", restored)
	}
	fixture.scan()
	if gone := fixture.thread("lost"); gone.State != ThreadStateGoneUnmerged {
		t.Fatalf("still gone after its restore: %+v", gone)
	}
}

// A branch whose remote branch is gone says so, and stays open on that alone.
func TestThreadGoneRemoteBranchIsAHint(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	fixture.branch("hinted", fixture.clock.Now())
	fixture.git("push", "-q", "-u", "origin", "hinted")
	fixture.scan()
	if thread := fixture.thread("hinted"); strings.Contains(thread.Next, "gone") {
		t.Fatalf("its remote branch stands: %q", thread.Next)
	}
	fixture.git("push", "-q", "origin", "--delete", "hinted")
	fixture.git("fetch", "-q", "--prune", "origin")
	fixture.scan()
	if thread := fixture.thread("hinted"); thread.State != ThreadStateOpen || thread.Next != "push hinted (origin/hinted is gone)" {
		t.Fatalf("its remote branch is gone: %+v", thread)
	}
}

// The age is the work's: from its last commit, whenever the scan came by, and begun again by a new one.
func TestThreadAgeCountsFromTheLastCommit(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	now := fixture.clock.Now()
	settings := fixture.store.Settings()
	fixture.branch("waiting", now.Add(-8*24*time.Hour))
	fixture.scan()
	if thread := fixture.thread("waiting"); thread.Age(now) != 8*24*time.Hour || !thread.Amber(now, settings) {
		t.Fatalf("eight days after its last commit: %v", thread.Age(now))
	}
	fixture.git("checkout", "-q", "waiting")
	fixture.commit("again.txt", "again\n", now.Add(-time.Hour))
	fixture.git("checkout", "-q", "main")
	fixture.scan()
	if thread := fixture.thread("waiting"); thread.Age(now) != time.Hour || thread.Amber(now, settings) {
		t.Fatalf("an hour after a new commit: %v", thread.Age(now))
	}
	// a clock ahead of this device's puts no work in the future
	fixture.branch("ahead", now.Add(time.Hour))
	fixture.scan()
	if thread := fixture.thread("ahead"); thread.ActivityMillis != now.UnixMilli() {
		t.Fatalf("a commit from ahead: %d, now %d", thread.ActivityMillis, now.UnixMilli())
	}
}

// A host ahead of the last fetch is read as far as this repository can: a head it has not fetched is judged by the
// remote-tracking ref, and the thread carries that ref's age.
func TestThreadScanHostAheadOfTheLastFetch(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	fixture.branch("feature", fixture.clock.Now())
	fixture.git("push", "-q", "origin", "feature")
	other := filepath.Join(t.TempDir(), "other")
	threadTestGit(t, filepath.Dir(other), "clone", "-q", fixture.remote, other)
	threadTestWrite(t, other, "theirs.txt", "theirs\n")
	threadTestGit(t, other, "add", "theirs.txt")
	threadTestGit(t, other, "commit", "-q", "-m", "theirs")
	ahead := strings.TrimSpace(threadTestGit(t, other, "rev-parse", "HEAD"))
	tip := fixture.oid(fixture.git("rev-parse", "feature"))
	fixture.snapshot = &ThreadRemoteSnapshot{DefaultBranch: "main", Heads: map[string]EvsGitOid{"main": fixture.oid(ahead), "feature": tip, "theirs-alone": fixture.oid(ahead)}}
	fixture.scan()
	if thread := fixture.thread("feature"); thread.What != ThreadWhatUnmerged || thread.Where.Count != 1 || thread.Where.RefsReadMillis == 0 {
		t.Fatalf("a branch beside an unfetched main: %+v", thread)
	}
}

// A thread's word for a pull request names one at one repository.
func TestThreadPullIs(t *testing.T) {
	for _, pull := range []string{"12", "#12", "acme/app#12", "Acme/App#12", "https://git.example/acme/app/pulls/12", "https://github.example/acme/app/pull/12"} {
		if threadPullNumber(pull) != "12" || !threadPullIs(pull, "acme/app", "12") {
			t.Errorf("%q is not #12 of acme/app", pull)
		}
	}
	for _, pull := range []string{"", "#112", "acme/other#12", "other-acme/app#12", "https://git.example/acme/other/pulls/12"} {
		if threadPullIs(pull, "acme/app", "12") {
			t.Errorf("%q reads as #12 of acme/app", pull)
		}
	}
	if !threadPullIs("#12", "", "12") || threadPullIs("acme/app#12", "", "12") {
		t.Error("without the host's name only a bare number is its pull request")
	}
}

// A config's first url of each remote, and what each branch follows, as written.
func TestGitConfigRemotesAndUpstreams(t *testing.T) {
	read, err := gitParseConfig([]byte("[remote \"origin\"]\n\turl = https://git.example/acme/app.git\n\turl = https://mirror.example/acme/app.git\n" +
		"\tfetch = +refs/heads/*:refs/remotes/origin/*\n[remote \"Up.Stream\"]\n\turl = git@git.example:acme/app\n[branch \"fix/Login\"]\n\tremote = origin\n\tmerge = refs/heads/fix/Login\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(read.remoteUrls) != 2 || read.remoteUrls["origin"] != "https://git.example/acme/app.git" || read.remoteUrls["Up.Stream"] != "git@git.example:acme/app" {
		t.Fatalf("the remotes: %v", read.remoteUrls)
	}
	if upstream := read.upstreams["fix/Login"]; len(read.upstreams) != 1 || upstream == nil || *upstream != (gitConfigUpstream{remote: "origin", merge: "refs/heads/fix/Login"}) {
		t.Fatalf("the upstreams: %v", read.upstreams)
	}
}
