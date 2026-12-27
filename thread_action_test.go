//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// THR-8 through THR-11. The same actions as the daemon over sealed-shaped records and a synthetic host.
package sidecar

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func threadActionFixture(t *testing.T, store *ThreadStore, thread *Thread) *ThreadVersion {
	t.Helper()
	filed, err := store.File(t.Context(), &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved})
	if err != nil {
		t.Fatal(err)
	}
	return filed.Version
}

func TestThreadReviewDecisionRequiresExactCurrentPerson(t *testing.T) {
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	h := &Harness{threads: &harnessThreads{store: store}}
	ctx := t.Context()
	waiting := threadActionFixture(t, store, &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Title: "Should we update?", Source: ThreadSource{Kind: ThreadSourceRun}})
	threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "A branch", Where: ThreadWhere{Repository: "app", Branch: "work"}, WaitsOn: ThreadWaitsOnReviewer})
	clock.Advance(8 * 24 * time.Hour)
	review, err := h.ThreadReview(ctx)
	if err != nil || !review.Amber || review.Questions != 1 || review.Work != 1 || len(review.Groups) != 2 || review.Groups[1].Rows[0].Amber {
		t.Fatalf("review %#v %v", review, err)
	}
	choice := &ThreadChoice{Verb: ThreadDrop, Id: threadReviewId(waiting.Thread.Id)}
	preview, err := h.PreviewThread(ctx, choice)
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := h.ApplyThread(ctx, choice, preview.Digest, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("origin %d: %v", origin, err)
		}
	}
	if _, err := store.Change(ctx, waiting.Thread.Id, RecordSourceObserved, func(t *Thread) error { t.Title = "Different question"; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); !errors.Is(err, ErrThreadReviewChanged) {
		t.Fatalf("stale approval: %v", err)
	}
	preview, err = h.PreviewThread(ctx, choice)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); err == nil {
		t.Fatal("replay")
	}
	review, err = h.ThreadReview(ctx)
	if err != nil || review.Amber || review.Questions != 0 || review.Work != 1 || review.Groups[1].Kind != "dropped" {
		t.Fatalf("after drop %#v %v", review, err)
	}
	choice.Verb = ThreadRestore
	clock.Advance(10 * 24 * time.Hour)
	preview, err = h.PreviewThread(ctx, choice)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(20 * 24 * time.Hour)
	if err := h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); !errors.Is(err, ErrThreadNotFound) {
		t.Fatalf("restore exactly at expiry: %v", err)
	}
}

func TestThreadReviewShowsWholeRecommendedAnswer(t *testing.T) {
	n := 1
	q := &HarnessQuestionRequest{Id: NewId(), RunId: NewId(), AgentId: NewId(), AskedAt: time.Now(), Tainted: true,
		Questions: []HarnessQuestion{{Question: "Which?", Header: "Pick", Recommended: &n, Options: []HarnessQuestionOption{{Label: "A", Description: "First"}, {Label: "B", Description: "Full answer", Preview: "Visible detail"}}}}}
	d := &threadDecision{}
	c := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(q.Id), Recommended: true}
	if err := d.liveQuestion(q, c); err != nil {
		t.Fatal(err)
	}
	if !d.preview.Untrusted || !slices.Equal(d.preview.Lines, []string{"Which?", "B", "Full answer", "Visible detail"}) || len(d.preview.Answers) != 1 ||
		!slices.Equal(d.preview.Answers[0].Choices, []int{1}) {
		t.Fatalf("incomplete recommendation %#v", d.preview)
	}
	q.Questions[0].Recommended = nil
	if err := d.liveQuestion(q, c); !errors.Is(err, ErrHarnessQuestionAnswer) {
		t.Fatalf("invented answer: %v", err)
	}
}

// Even a live grant cannot be widened by aliases, repeated arguments or shell syntax.
func TestThreadFinishHookRequiresBoundLiteralCommand(t *testing.T) {
	step := testingThreadFinishStep()
	commands := step.Commands()
	ctx, cancel := context.WithCancel(t.Context())
	permit := newThreadFinishPermit(ctx, step, commands)
	run, _ := threadReviewParseId(step.Run)
	if permit.Allow(NewId(), step.Session, step.Repository, commands[0]) || permit.Allow(run, "another", step.Repository, commands[0]) ||
		permit.Allow(run, step.Session, step.Repository+"/.", commands[0]) || permit.Allow(run, step.Session, step.Repository, commands[1]) ||
		permit.Allow(run, step.Session, step.Repository, []string{strings.Join(commands[0], " ")}) ||
		permit.Allow(run, step.Session, step.Repository, append(slices.Clone(commands[0]), "--force")) {
		t.Fatal("broadened hook grant")
	}
	if !permit.Allow(run, step.Session, step.Repository, commands[0]) || permit.Allow(run, step.Session, step.Repository, commands[0]) {
		t.Fatal("missing single use")
	}
	cancel()
	if permit.Allow(run, step.Session, step.Repository, commands[1]) {
		t.Fatal("permit survived cancellation")
	}
}

// Inspect records no effect, and the runner exercises the same permits an authenticated attached session uses.
type threadRecordedRunner struct {
	stateLock sync.Mutex
	calls     map[string][]string
	fail      string
	missing   bool
	started   chan string
	proceed   chan struct{}
}

func (self *threadRecordedRunner) note(s ThreadFinishStep, what string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.calls[s.Repository] = append(self.calls[s.Repository], s.Branch+" "+what)
}
func (self *threadRecordedRunner) Inspect(ctx context.Context, v *ThreadVersion, practice string) (*ThreadFinishStep, error) {
	if self.missing {
		return nil, ErrThreadNoSession
	}
	s := testingThreadFinishStep()
	s.Thread, s.Version, s.Run = threadReviewId(v.Thread.Id), threadReviewId(v.EntryId), threadReviewId(v.Thread.Id)
	s.Repository, s.Branch = v.Thread.Where.Repository, v.Thread.Where.Branch
	s.Destination = "git.example/" + s.Repository
	s.Conflict = s.Branch == "second"
	if practice != "" {
		s.Practice = practice
	}
	return &s, nil
}
func (self *threadRecordedRunner) Prepare(ctx context.Context, step ThreadFinishStep, permit *ThreadFinishPermit) error {
	self.note(step, "prepare")
	run, _ := threadReviewParseId(step.Run)
	if !permit.Allow(run, step.Session, step.Repository, step.Commands()[0]) {
		return ErrThreadInvalid
	}
	if self.started != nil && step.Branch == "first" {
		self.started <- step.Repository
		select {
		case <-self.proceed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
func (self *threadRecordedRunner) Check(ctx context.Context, step ThreadFinishStep) (int, error) {
	self.note(step, "check")
	if step.Branch == self.fail {
		return 2, nil
	}
	return 0, nil
}
func (self *threadRecordedRunner) Publish(ctx context.Context, step ThreadFinishStep, permit *ThreadFinishPermit) (*ThreadFinishEvidence, error) {
	self.note(step, "publish")
	run, _ := threadReviewParseId(step.Run)
	for _, argv := range step.Commands()[1:] {
		if !permit.Allow(run, step.Session, step.Repository, argv) {
			return nil, ErrThreadInvalid
		}
	}
	if step.Practice == ThreadFinishPull {
		return &ThreadFinishEvidence{PullRequest: "example/23"}, nil
	}
	oid := EvsGitOid{1, 2, 3}
	return &ThreadFinishEvidence{Commit: &oid, Merged: true}, nil
}

func threadTestGate(calls *int) func(context.Context, *SidecarAction) error {
	return func(ctx context.Context, action *SidecarAction) error {
		*calls++
		if action.Kind != SidecarActionThreadsFinish || action.RunId != nil || action.AgentId != nil {
			return ErrThreadInvalid
		}
		approval := NewId()
		key := ApprovalEffectKey(approval, ApprovalActionId(approval, action.Canonical))
		ctx = withApprovalSpend(ctx, &ApprovalSpend{ApprovalId: approval, Action: action.Canonical})
		ref, err := action.Effect.Run(ctx, key[:])
		if err != nil {
			return err
		}
		action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}
		return nil
	}
}

func TestThreadFinishBatchChecksEveryBranchUnderOneApproval(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	clock := newHarnessTestClock()
	store, log := newThreadTestStore(clock)
	log.held = true
	approvals := 0
	runner := &threadRecordedRunner{calls: map[string][]string{}, started: make(chan string, 2), proceed: make(chan struct{}), fail: "second"}
	h := &Harness{threads: &harnessThreads{store: store, work: threadWorkHost{runner: runner, approve: threadTestGate(&approvals)}}}
	file := func(repo, branch string) *ThreadVersion {
		clock.Advance(time.Second)
		return threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "Branch " + branch, Where: ThreadWhere{Repository: repo, Branch: branch}})
	}
	file("app", "first")
	second := file("app", "second")
	file("api", "first")
	all := &ThreadChoice{Verb: ThreadFinish, All: true}
	preview, err := h.PreviewThread(ctx, all)
	if err != nil || preview.Plan == nil || len(preview.Plan.Items) != 3 || !preview.Plan.Items[1].Conflict || len(runner.calls) != 0 {
		t.Fatalf("preview %+v %v", preview, err)
	}
	complete := make(chan error, 1)
	go func() { complete <- h.ApplyThread(ctx, all, preview.Digest, SidecarActConfirmed) }()
	for range 2 {
		select {
		case <-runner.started:
		case err := <-complete:
			t.Fatalf("returned before both repositories started: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("two repositories did not run concurrently")
		}
	}
	close(runner.proceed)
	if err := <-complete; err == nil || !strings.Contains(err.Error(), "tests fail: 2") {
		t.Fatalf("failure lost: %v", err)
	}
	if approvals != 1 || !slices.Equal(runner.calls["app"], []string{"first prepare", "first check", "first publish", "first check", "second prepare", "second check"}) {
		t.Fatalf("approvals %d calls %v", approvals, runner.calls)
	}
	held, err := store.Get(ctx, second.Thread.Id)
	if err != nil || held.Thread.State != ThreadStateOpen || held.Thread.Next != "tests fail: 2" {
		t.Fatalf("failed thread %+v %v", held, err)
	}
}

// Finds some repositories' work not finishable now.
type threadPartRunner struct {
	*threadRecordedRunner
	refuses map[string]error
	// nothing says how work here is merged
	unknown string
}

// Fails for a repo that refuses, and otherwise inspects as recorded.
func (self *threadPartRunner) Inspect(ctx context.Context, v *ThreadVersion, practice string) (*ThreadFinishStep, error) {
	if err := self.refuses[v.Thread.Where.Repository]; err != nil {
		return nil, err
	}
	step, err := self.threadRecordedRunner.Inspect(ctx, v, practice)
	if err == nil && practice == "" && v.Thread.Where.Repository == self.unknown {
		step.Practice = ""
	}
	return step, err
}

// Finish all finishes what can be finished and says of each other thread why it stays open. One repository with no
// session once kept the whole list from being finished.
func TestThreadFinishAllLeavesOutWhatCannotBeFinished(t *testing.T) {
	ctx := t.Context()
	clock := newHarnessTestClock()
	store, _ := newThreadTestStore(clock)
	approvals := 0
	runner := &threadPartRunner{threadRecordedRunner: &threadRecordedRunner{calls: map[string][]string{}}, unknown: "docs",
		refuses: map[string]error{"api": ErrThreadNoSession, "web": ErrThreadSessionBusy, "old": ErrThreadReviewChanged}}
	h := &Harness{threads: &harnessThreads{store: store, work: threadWorkHost{runner: runner, approve: threadTestGate(&approvals)}}}
	filed := map[string]*ThreadVersion{}
	for _, repository := range []string{"api", "web", "old", "docs", "app"} {
		clock.Advance(time.Second)
		filed[repository] = threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: repository, Where: ThreadWhere{Repository: repository, Branch: "first"}})
	}
	all := &ThreadChoice{Verb: ThreadFinish, All: true}
	sheet, err := h.PreviewThread(ctx, all)
	if err != nil || sheet.Blocked != "" || sheet.Need != "" || sheet.Digest == "" || sheet.Plan == nil || len(sheet.Plan.Items) != 1 || sheet.Plan.Items[0].Repository != "app" {
		t.Fatalf("the sheet %+v, %v", sheet, err)
	}
	for _, want := range []string{
		"Stays open: api  first. Open Claude Code or another harness with sidecar on the device holding api to finish this",
		"Stays open: web  first. The harness on the device holding web is still finishing other work in this repository",
		"Stays open: old  first. This work changed since it was found. Review it by itself",
		"Stays open: docs  first. Merge into main and push, or open a pull request?",
	} {
		if !slices.Contains(sheet.Lines, want) {
			t.Errorf("the sheet does not say %q:\n%s", want, strings.Join(sheet.Lines, "\n"))
		}
	}
	if err := h.ApplyThread(ctx, all, sheet.Digest, SidecarActConfirmed); err != nil || approvals != 1 {
		t.Fatalf("finish: %v after %d approvals", err, approvals)
	}
	for repository, version := range filed {
		held, err := store.Get(ctx, version.Thread.Id)
		if err != nil || (held.Thread.State == ThreadStateFinished) != (repository == "app") || repository != "app" && held.EntryId != version.EntryId {
			t.Errorf("%s is left %+v, %v", repository, held, err)
		}
	}
	// with none left that can be, the sheet says what stands in the way and offers no act
	if sheet, err := h.PreviewThread(ctx, all); err != nil || sheet.Digest != "" || sheet.Need != "" || !strings.HasPrefix(sheet.Blocked, "Open Claude Code") {
		t.Errorf("the sheet of nothing that can be finished %+v, %v", sheet, err)
	}
	// and one repository's own batch still asks how its work is merged
	if sheet, err := h.PreviewThread(ctx, &ThreadChoice{Verb: ThreadFinish, All: true, Repository: "docs"}); err != nil || sheet.Need != "practice" || sheet.Digest != "" {
		t.Errorf("the sheet of docs %+v, %v", sheet, err)
	}
}

// With no session to take the work up, or none installed, the sheet names the device to open one on and offers no act.
func TestThreadFinishNamesTheDeviceWithoutASession(t *testing.T) {
	h, store, archive := threadDropFixture(t, t.TempDir())
	work := &h.threads.work
	version := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "work", Where: ThreadWhere{Repository: "/src/app", Branch: "work"}})
	choice := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(version.Thread.Id)}
	for _, runner := range []ThreadFinishRunner{nil, &threadRecordedRunner{missing: true}} {
		work.runner = runner
		for name, where := range map[string]string{"dana-laptop": "dana-laptop", "": "the device holding /src/app"} {
			work.drops.name = func(device Id) string {
				if device != archive.place.Holder {
					t.Errorf("the sheet asked for the name of %s", device)
				}
				return name
			}
			sheet, err := h.PreviewThread(t.Context(), choice)
			if err != nil || sheet.Digest != "" || sheet.Blocked != "Open Claude Code or another harness with sidecar on "+where+" to finish this" {
				t.Errorf("runner %T on %q: the sheet %+v, %v", runner, name, sheet, err)
			}
			// an app says it in words of its own, of the device and never of the repository
			if err == nil && (sheet.BlockedBy == nil || *sheet.BlockedBy != ThreadBlock{Id: ThreadBlockedOpenHarness, Text: name}) {
				t.Errorf("runner %T on %q: the sheet waits for %+v", runner, name, sheet.BlockedBy)
			}
		}
	}
	if held, err := store.Get(t.Context(), version.Thread.Id); err != nil || held.Thread.State != ThreadStateOpen || held.Thread.WaitsOn == ThreadWaitsOnReviewer {
		t.Fatalf("the thread after the sheets: %+v, %v", held, err)
	}
}

func TestThreadFinishStandingScopePullAndRevoke(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	ctx := t.Context()
	approvals := 0
	runner := &threadRecordedRunner{calls: map[string][]string{}}
	h := &Harness{threads: &harnessThreads{store: store, work: threadWorkHost{runner: runner, approve: threadTestGate(&approvals)}}}
	file := func(branch string) *ThreadChoice {
		v := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: branch, Where: ThreadWhere{Repository: "web", Branch: branch}})
		return &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(v.Thread.Id)}
	}
	first := file("one")
	first.Always = true
	runner.missing = true
	if p, err := h.PreviewThread(ctx, first); err != nil || p.Blocked == "" || p.Digest != "" {
		t.Fatalf("no session %v %v", p, err)
	}
	runner.missing = false
	apply := func(choice *ThreadChoice) {
		t.Helper()
		p, err := h.PreviewThread(ctx, choice)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.ApplyThread(ctx, choice, p.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
	}
	apply(first)
	apply(file("two"))
	if approvals != 1 {
		t.Fatalf("standing decision lost after %d approvals", approvals)
	}
	policies, err := h.ThreadFinishPolicies()
	if err != nil || len(policies) != 1 {
		t.Fatalf("policies: %#v %v", policies, err)
	}
	if err := h.RevokeThreadFinish(policies[0], SidecarActHook); err == nil {
		t.Fatal("hook revoked approval")
	}
	if err := h.RevokeThreadFinish(policies[0], SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	after, err := h.ThreadFinishPolicies()
	if err != nil || len(after) != 1 || after[0].Standing || after[0].Repository != policies[0].Repository || after[0].Practice != policies[0].Practice {
		t.Fatalf("practice after revocation %v %v", after, err)
	}
	third := file("three")
	third.Practice = ThreadFinishPull
	apply(third)
	if approvals != 2 {
		t.Fatal("revoked standing approval still in effect")
	}
	id, _ := threadReviewParseId(third.Id)
	held, err := store.Get(ctx, id)
	if err != nil || held.Thread.WaitsOn != ThreadWaitsOnReviewer || held.Thread.State != ThreadStateFinishing ||
		held.Thread.Where.PullRequest != "example/23" || held.Thread.Age(store.Now()) != 0 {
		t.Fatalf("waiting pull %#v %v", held, err)
	}
}

func TestThreadProblemReviewPreservesRunIdsAndNeedsPerson(t *testing.T) {
	ctx := t.Context()
	store, _ := newThreadTestStore(nil)
	h := &Harness{threads: &harnessThreads{store: store}}
	first, second := NewId(), NewId()
	problem := func(run Id) *ThreadVersion {
		return threadActionFixture(t, store, &Thread{Kind: ThreadKindProblem, Title: "Retry needed", Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run}, Where: ThreadWhere{Message: "program"}})
	}
	problem(first)
	p := problem(second)
	review, err := h.ThreadReview(ctx)
	if err != nil || review.Problems != 1 || len(review.Groups) != 1 {
		t.Fatalf("review %#v %v", review, err)
	}
	row := review.Groups[0].Rows[0]
	if !slices.Equal(row.ProblemRunIds, []string{threadReviewId(second), threadReviewId(first)}) || row.Count != 2 {
		t.Fatalf("run scope %#v", row)
	}
	c := &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(p.Thread.Id)}
	preview, err := h.PreviewThread(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, c, preview.Digest, SidecarActMcp); err == nil {
		t.Fatal("MCP closed a problem")
	}
	if err := h.ApplyThread(ctx, c, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if current, err := store.Get(ctx, p.Thread.Id); err != nil || current.Thread.State != ThreadStateFinished || current.Thread.Close.By != ThreadCloserPerson {
		t.Fatal("the person could not mark a grouped problem fixed")
	}
}

func TestThreadDaemonRequiresPersonForEveryBoundary(t *testing.T) {
	world := newHarnessThreadTestWorld(t, true)
	methods := newTestHarnessDaemonMethods(world.world, map[int64]bool{11: true})
	user := &testHarnessCaller{pid: 17}
	harness := &testHarnessCaller{pid: 11, confirmed: true}
	for _, name := range []string{ThreadDaemonList, ThreadDaemonWatch, ThreadDaemonPreview, ThreadDaemonApply, ThreadDaemonFolder, ThreadDaemonFolders, ThreadDaemonFolderCoverage, ThreadDaemonPolicies, ThreadDaemonRevoke, ThreadDaemonWeekly, ThreadDaemonAck} {
		method := methods[name]
		if method == nil || !method.Network {
			t.Fatalf("missing network method %s", name)
		}
		if err := harness.call(method, &ThreadDaemonParams{}, nil); !errors.Is(err, ErrHarnessPersonOnly) {
			t.Fatalf("harness crossed %s: %v", name, err)
		}
	}
	v := threadActionFixture(t, world.store, &Thread{Kind: ThreadKindQuestion, What: ThreadWhatProse, Title: "Release now?", Source: ThreadSource{Kind: ThreadSourceRun}})
	request := &ThreadDaemonParams{Choice: &ThreadChoice{Id: threadReviewId(v.Thread.Id), Verb: ThreadDrop}}
	sheet := &ThreadPreview{}
	if err := user.call(methods[ThreadDaemonPreview], request, sheet); err != nil || sheet.Digest == "" {
		t.Fatalf("preview %v %v", sheet, err)
	}
	request.Digest = sheet.Digest
	if err := user.call(methods[ThreadDaemonApply], request, nil); !errors.Is(err, ErrHarnessPersonOnly) {
		t.Fatalf("unconfirmed %v", err)
	}
	user.confirmed = true
	if err := user.call(methods[ThreadDaemonApply], request, nil); err != nil {
		t.Fatal(err)
	}
	if err := user.call(methods[ThreadDaemonApply], request, nil); err == nil {
		t.Fatal("replayed")
	}
	review := &ThreadReview{}
	if err := user.call(methods[ThreadDaemonList], &ThreadDaemonParams{}, review); err != nil || review.Questions != 0 || len(review.Groups) != 1 || review.Groups[0].Kind != "dropped" {
		t.Fatalf("review %v %v", review, err)
	}
}

// An unborn branch can gain a HEAD between indexing and review. A later
// matching branch name cannot supply the missing version of the saved work.
func TestThreadFinishRequiresTheRecordedWorktreeHead(t *testing.T) {
	ctx := t.Context()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fs, release, err := NewGitOsFileSystem(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	repo, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fs, Branch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	version := &ThreadVersion{EntryId: NewId(), Thread: &Thread{Id: NewId(), Kind: ThreadKindWork,
		State: ThreadStateOpen, What: ThreadWhatUncommitted, Title: "Uncommitted files",
		Source: ThreadSource{Kind: ThreadSourceFolder, Folder: root},
		Where:  ThreadWhere{Repository: root, Worktree: root, Branch: "topic"}}}
	location := &ThreadFinishLocation{Run: NewId(), Checkout: root, Target: "main"}
	result, err := repo.Commit(ctx, &GitCommitArgs{Messages: []string{"later"}, AllowEmpty: true, Committer: &GitCommitter{ClientId: NewId(), Name: "recorded"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Switch(ctx, "topic", true, ""); err != nil {
		t.Fatal(err)
	}
	threadTestWrite(t, root, "draft.txt", "local\n")
	for _, what := range []ThreadWhat{ThreadWhatUncommitted, ThreadWhatWorktree} {
		version.Thread.What = what
		if step, err := ThreadInspectFinish(ctx, version, location, ThreadFinishMerge, nil); step != nil || !errors.Is(err, ErrThreadReviewChanged) {
			t.Fatalf("missing saved tip admitted for %v, step %v, err %v", what, step, err)
		}
	}
	version.Thread.What = ThreadWhatUncommitted
	version.Thread.Where.Oid = &result.Oid
	step, err := ThreadInspectFinish(ctx, version, location, ThreadFinishMerge, nil)
	if err != nil || step == nil || step.Tip != result.Oid.String() || !slices.Equal(step.Commit, []string{"draft.txt"}) {
		t.Fatal("recorded head", step, err)
	}
}

// The review puts a thread away and brings it back where the work itself is kept elsewhere: a change in jj, and what a
// run left of its own in the run's record. It finishes none of them.
func TestThreadReviewPutsAwayWhatIsKeptElsewhere(t *testing.T) {
	oid := EvsGitOid{1}
	for _, left := range []struct {
		what  ThreadWhat
		where ThreadWhere
		line  string
		note  string
	}{
		{what: ThreadWhatChange, where: ThreadWhere{Repository: "app", Message: strings.Repeat("k", 32), Oid: &oid},
			line: "Drop only this thread. The work stays in jj. Restore the thread within 30 days.", note: ThreadNoteChangeDropped},
		{what: ThreadWhatJobResult, where: ThreadWhere{Message: "job 1"},
			line: "Discard this result. Restore within 30 days.", note: ThreadNotePullDropped},
	} {
		store, _ := newThreadTestStore(nil)
		h := &Harness{threads: &harnessThreads{store: store}}
		filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: left.what, Title: "left behind", Where: left.where})
		// jj alone finishes a change, and a job's result goes on in its run, which isn't open here
		finish, err := h.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, Id: threadReviewId(filed.Thread.Id)})
		if left.what == ThreadWhatChange && !errors.Is(err, ErrThreadNeedsOwner) ||
			left.what == ThreadWhatJobResult && (err != nil || finish.Digest != "" || finish.BlockedBy == nil || finish.BlockedBy.Id != ThreadBlockedNoSession) {
			t.Fatalf("the review finished work %d: %+v, %v", left.what, finish, err)
		}
		for _, step := range []struct {
			verb  string
			line  string
			note  ThreadNote
			state ThreadState
		}{
			{verb: ThreadDrop, line: left.line, note: ThreadNote{Id: left.note, Count: 30}, state: ThreadStateDropped},
			{verb: ThreadRestore, line: "Reopen this thread", note: ThreadNote{Id: ThreadNoteReopened}, state: ThreadStateOpen},
		} {
			choice := &ThreadChoice{Verb: step.verb, Id: threadReviewId(filed.Thread.Id)}
			preview, err := h.PreviewThread(t.Context(), choice)
			// the note is what an app says it by: with none, an app can't show the review and never lets it be confirmed
			if err != nil || !slices.Contains(preview.Lines, step.line) || !slices.Contains(preview.Notes, step.note) {
				t.Fatalf("the preview is %+v, %v", preview, err)
			}
			if err := h.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
				t.Fatal(err)
			}
			versions, err := store.List(t.Context())
			if err != nil || len(versions) != 1 || versions[0].Thread.State != step.state {
				t.Fatalf("the thread is %+v, %v", versions, err)
			}
		}
	}
}

// A waiting action is dropped in the review and let go ahead only by its request's own approval. Once dropped it is not
// restored: its request was taken back.
func TestThreadReviewDropsAWaitingAction(t *testing.T) {
	store, _ := newThreadTestStore(nil)
	h := &Harness{threads: &harnessThreads{store: store}}
	filed := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatParkedCall, Title: "Action waiting for your decision",
		Where: ThreadWhere{Message: NewId().String(), ApprovalIds: []Id{NewId()}}})
	id := threadReviewId(filed.Thread.Id)
	h.parked = newHarnessParkedCalls(h)
	if _, err := h.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, Id: id}); !errors.Is(err, ErrThreadReviewChanged) {
		t.Fatalf("the review let the action go ahead: %v", err)
	}
	choice := &ThreadChoice{Verb: ThreadDrop, Id: id}
	preview, err := h.PreviewThread(t.Context(), choice)
	if err != nil || preview.Blocked != "" || !slices.Equal(preview.Notes, []ThreadNote{{Id: ThreadNoteActionDropped}}) ||
		!slices.Contains(preview.Lines, "An approval given later does nothing. The agent has to ask again.") {
		t.Fatalf("the preview is %+v, %v", preview, err)
	}
	if err := h.ApplyThread(t.Context(), choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	versions, err := store.List(t.Context())
	if err != nil || len(versions) != 1 || versions[0].Thread.State != ThreadStateDropped {
		t.Fatalf("the thread is %+v, %v", versions, err)
	}
	if row := threadReviewOf(versions[0], store.Now(), store.Settings()); row == nil || row.RestoreUntilMillis != 0 || row.ClosedMillis == 0 {
		t.Fatalf("the dropped action's row is %+v", row)
	}
	if _, err := h.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadRestore, Id: id}); !errors.Is(err, ErrThreadNotFound) {
		t.Fatalf("a dropped action was restored: %v", err)
	}
}

// A yes to a Finish can be spent while the Sidecar's Harness runs: its kind has a lookup then, which claims nothing of a
// use whose outcome was lost.
func TestAFinishHasItsLookupWhileItsHarnessRuns(t *testing.T) {
	core := testComputeSidecar()
	threads := newHarnessThreads(&Harness{clock: RealClock{}}, newHarnessSidecarThreads(core, nil, RealClock{}))
	lookup := core.effectLookup(SidecarActionThreadsFinish)
	if lookup == nil {
		t.Fatal("an approved Finish is refused before it runs")
	}
	// an action that doesn't read is refused, and still claims nothing
	if outcome, err := lookup(t.Context(), nil, nil); err == nil || outcome.State != ApprovalOutcomeUncertain {
		t.Errorf("a lost outcome: %+v, %v", outcome, err)
	}
	threads.close()
	if core.effectLookup(SidecarActionThreadsFinish) != nil {
		t.Error("the lookup outlived its Harness")
	}
}

// Work that is gone from its branch can still be dropped, though nothing is left to archive or remove: the sheet says that
// only the thread closes, and the Restore of a thread closed so says that its work does not come back. The review shows
// that nobody knows who took the work away.
func TestThreadDropOfWorkAlreadyGone(t *testing.T) {
	fixture := newThreadPullsWorld(t)
	tip := fixture.branch("lost", fixture.clock.Now())
	fixture.scan()
	fixture.git("branch", "-q", "-D", "lost")
	fixture.scan()
	gone := fixture.thread("lost")
	if view := harnessThreadViewOf(&ThreadVersion{Thread: gone}); view.State != "gone unmerged" || !strings.HasSuffix(view.Closed, ", by unknown") {
		t.Fatalf("shown as %+v", view)
	}
	h := &Harness{clock: fixture.clock, threads: &harnessThreads{store: fixture.store}}
	decide := func(verb string, want ...string) {
		t.Helper()
		choice := &ThreadChoice{Verb: verb, Id: threadReviewId(gone.Id)}
		sheet, err := h.PreviewThread(t.Context(), choice)
		if err != nil || sheet.Blocked != "" {
			t.Fatalf("the sheet of %s: %+v, %v", verb, sheet, err)
		}
		for _, line := range want {
			if !slices.Contains(sheet.Lines, line) {
				t.Fatalf("the sheet of %s says %q, not %q", verb, sheet.Lines, line)
			}
		}
		if err := h.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
	}
	decide(ThreadDrop, "Drop only this thread. Its work is already gone from the branch, so nothing is removed. Restore the thread within 30 days.",
		"Last commit "+tip)
	if dropped := fixture.thread("lost"); dropped.State != ThreadStateDropped || dropped.Close == nil || dropped.Close.Text != "Dropped, its work already gone" {
		t.Fatalf("dropped as %+v", dropped)
	}
	decide(ThreadRestore, "Reopen this thread. Its work is not brought back.")
	if again := fixture.thread("lost"); again.State != ThreadStateOpen {
		t.Fatalf("restored as %+v", again)
	}
}
