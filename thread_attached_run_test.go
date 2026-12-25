//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// Verify the preview, confirmation and publication of attached work.
package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Only the isolated temporary repository is reachable. No model, shell,
// credential helper or outside destination participates in this fixture.
type testThreadAttachedAdapter struct {
	heads                                       threadAttachedHeads
	afterFirst                                  func() error
	resolved                                    EvsGitOid
	beforePush                                  func() error
	repo, destination, change                   string
	git                                         *GitRepository
	identity                                    *GitCommitter
	published                                   EvsGitOid
	generation                                  Id
	starts, stops, pushes, approvals, checksRun int
	commands                                    [][]string
	spent                                       func(ProcessIdentity, Id, string, string, []string) (bool, error)
	proof                                       attachedFinishProof
}

func (self *testThreadAttachedAdapter) inspectSite(ctx context.Context, target attachedFinishTarget, binding attachedFinishBinding) (*threadAttachedSite, error) {
	if target.Repository != self.repo || self.change == "offline" {
		return nil, ErrThreadNoSession
	}
	site := &threadAttachedSite{Heads: self.heads, Binding: binding, Session: binding.Session, Process: binding.Process, Revision: self.generation, Where: "recorded session",
		Branch: "main", Remote: "origin", Destination: self.destination, CanOpenPull: true, Checks: []string{"verified local outcome"}}
	if binding.Fresh && self.change != "busy" {
		site.Session = "fresh-session"
		site.Process.StartMillis++
	}
	return site, nil
}

func (self *testThreadAttachedAdapter) start(ctx context.Context, proof attachedFinishProof, site threadAttachedSite, step ThreadFinishStep) error {
	if proof.Session != site.Session || proof.Directory != self.repo || step.Run != threadReviewId(proof.Run) {
		return ErrThreadReviewChanged
	}
	if self.heads != site.Heads || self.starts != self.stops {
		return ErrThreadReviewChanged
	}
	if step.After != "" {
		if self.checksRun != 2 || self.pushes != 1 || self.published != self.heads.Target.Commit || step.Branch != "follow" {
			return ErrThreadReviewChanged
		}
		if err := self.git.refs.SetHead(&GitHead{Symbolic: GitBranchPrefix + step.Branch}); err != nil {
			return err
		}
	}
	self.proof = proof
	self.starts++
	return ctx.Err()
}

func (self *testThreadAttachedAdapter) command(ctx context.Context, proof attachedFinishProof, step ThreadFinishStep, operation threadAttachedCommand, authorize func(ProcessIdentity, Id, string, string, []string) (bool, error)) error {
	args := operation.Args
	process := proof.Source.Process
	if proof.Source.Fresh {
		process.StartMillis++
	}
	if proof != self.proof || len(args) < 2 || args[0] != "git" {
		return ErrThreadReviewChanged
	}
	if self.change == "missing hook" {
		return nil
	}
	if self.change == "different process" {
		process.StartMillis++
	}
	if self.change == "extra argument" {
		args = append(args, "other")
	}
	if self.change == "changed owner" {
		self.generation = NewId()
	}
	if args[1] == "push" && self.beforePush != nil {
		if err := self.beforePush(); err != nil {
			return err
		}
	}
	if step.After != "" && self.change == "redirected target" && args[1] == "merge" && len(args) == 4 {
		base, err := evsGitOidDecodeHex([]byte(step.Base))
		if err != nil {
			return err
		}
		if err := self.git.refs.Update(GitBranchPrefix+step.Target, base, &self.heads.Target.Commit); err != nil {
			return err
		}
	}
	automatic, err := authorize(process, proof.Run, proof.Session, proof.Directory, args)
	if err != nil {
		return err
	}
	if self.change == "duplicate hook" {
		_, err = authorize(process, proof.Run, proof.Session, proof.Directory, args)
		return err
	}
	self.spent = authorize
	if !automatic {
		self.approvals++
		if args[1] != "push" || self.change == "refused prompt" {
			return ErrSidecarApprovalAuthority
		}
	}
	if operation.Before != self.heads {
		return ErrThreadReviewChanged
	}
	if self.change == "no merge" && args[1] == "merge" {
		return nil
	}
	self.commands = append(self.commands, slices.Clone(args))
	repo := self.git
	switch args[1] {
	case "add":
		return repo.Add(ctx, &GitAddArgs{Paths: slices.Clone(args[3:])})
	case "commit":
		_, err := repo.Commit(ctx, &GitCommitArgs{Messages: []string{"Finish " + step.Branch}, Committer: self.identity})
		return err
	case "switch":
		return repo.refs.SetHead(&GitHead{Symbolic: GitBranchPrefix + step.Target})
	case "merge":
		current, err := repo.refs.Head()
		if err != nil || current == nil {
			return ErrThreadReviewChanged
		}
		update := current.Symbolic == GitBranchPrefix+step.Branch
		name := step.Branch
		if update {
			name = step.Target
		}
		from, err := repo.refs.Read(GitBranchPrefix + name)
		if err != nil || from == nil {
			return ErrThreadReviewChanged
		}
		to, err := repo.refs.ResolveHead()
		if err != nil || to == nil {
			return ErrThreadReviewChanged
		}
		_, conflict, tree, err := threadMergeResult(ctx, repo, *from, *to)
		if err != nil {
			return ErrThreadReviewChanged
		}
		if conflict {
			if !update || !step.Conflict {
				return ErrThreadReviewChanged
			}
			// A recorded local resolution. Its independent human decision is checked below.
			solved, err := repo.objects.ReadCommit(ctx, *to)
			if err != nil {
				return err
			}
			tree = solved.TreeOid
			self.resolved = tree
		}
		if self.change == "wrong content" {
			previous, err := repo.objects.ReadCommit(ctx, *to)
			if err != nil {
				return err
			}
			tree = previous.TreeOid
		}
		oid, err := repo.writeMergeCommit(tree, []EvsGitOid{*to, *from}, "local synthetic merge", self.identity)
		if err != nil {
			return err
		}
		return repo.refs.Update(current.Symbolic, oid, to)
	case "push":
		head, err := repo.refs.ResolveHead()
		if err != nil || head == nil {
			return ErrThreadReviewChanged
		}
		if self.change == "destination CAS" && step.After != "" {
			self.heads.Target.Revision = NewId()
		}
		if self.destination != "repo.invalid/example" || self.pushes+1 != self.starts || self.heads != operation.Before || operation.Push != *head {
			return ErrThreadReviewChanged
		}
		self.pushes++
		accepted := threadAttachedHead{Commit: *head, Revision: NewId()}
		if step.Practice == ThreadFinishPull {
			self.heads.Branch = accepted
		} else {
			self.heads.Target = accepted
		}
		self.published = *head
		return nil
	default:
		return ErrThreadReviewChanged
	}
}

func (self *testThreadAttachedAdapter) confirmResolution(ctx context.Context, proof attachedFinishProof, step ThreadFinishStep, tip, tree EvsGitOid) error {
	if proof != self.proof || tip == (EvsGitOid{}) || tree != self.resolved || self.change == "refused resolution" {
		return ErrThreadReviewChanged
	}
	return nil
}

func (self *testThreadAttachedAdapter) checks(ctx context.Context, proof attachedFinishProof, step ThreadFinishStep) (int, error) {
	if proof != self.proof || len(step.Checks) != 1 {
		return 0, ErrThreadReviewChanged
	}
	self.checksRun++
	if self.checksRun == 2 && self.afterFirst != nil {
		if err := self.afterFirst(); err != nil {
			return 0, err
		}
	}
	if self.change == "failed" || self.change == "failed recheck" && self.checksRun == 2 {
		return 2, nil
	}
	tip, err := self.git.refs.ResolveHead()
	if err != nil || tip == nil {
		return 0, ErrThreadReviewChanged
	}
	_, err = self.git.objects.ReadCommit(ctx, *tip)
	return 0, err
}

func (self *testThreadAttachedAdapter) publish(ctx context.Context, proof attachedFinishProof, step ThreadFinishStep) (*ThreadFinishEvidence, error) {
	if self.change == "lost response" {
		return nil, errors.New("unconfirmed publication")
	}
	if proof != self.proof || self.pushes != self.starts {
		return nil, ErrThreadReviewChanged
	}
	if step.Practice == ThreadFinishPull {
		if self.change == "decline connection" {
			return nil, ErrSidecarApprovalAuthority
		}
		self.approvals++
		return &ThreadFinishEvidence{PullRequest: "repo.invalid/example/24"}, nil
	}
	oid := self.published
	if self.change == "wrong merge" {
		oid[0] ^= 1
	}
	return &ThreadFinishEvidence{Commit: &oid, Merged: true}, nil
}

func (self *testThreadAttachedAdapter) stop(proof attachedFinishProof) {
	if proof == self.proof {
		self.stops++
	}
}

// The registered host and signed offer are real. Its local adapter can
// update only a private bundled Git fixture and an in-memory destination.
func newThreadAttachedCheckout(t *testing.T, change string) (*Harness, *ThreadStore, *ThreadVersion, *testThreadAttachedAdapter, *int) {
	t.Helper()
	dispatch, target := testAttachedFinishHost(t, change != "busy" && change != "fresh")
	root, err := filepath.EvalSymlinks(dispatch.session.hook.Directory)
	if err != nil {
		t.Fatal(err)
	}
	dispatch.session.hook.Directory = root
	fs, release, err := NewGitOsFileSystem(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	ctx := t.Context()
	repo, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fs, Branch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	adapter := &testThreadAttachedAdapter{repo: root, git: repo, identity: &GitCommitter{ClientId: NewId(), Name: "recorded"},
		destination: "repo.invalid/example", generation: NewId(), change: change}
	commit := func(name string) EvsGitOid {
		threadTestWrite(t, root, name, name+"\n")
		if err := repo.Add(ctx, &GitAddArgs{Paths: []string{name}}); err != nil {
			t.Fatal(err)
		}
		result, err := repo.Commit(ctx, &GitCommitArgs{Messages: []string{name}, Committer: adapter.identity})
		if err != nil {
			t.Fatal(err)
		}
		return result.Oid
	}
	commit("base")
	if _, err := repo.Switch(ctx, "work", true, ""); err != nil {
		t.Fatal(err)
	}
	oid := commit("feature")
	if change == "drifted" {
		if _, err := repo.Switch(ctx, "main", false, ""); err != nil {
			t.Fatal(err)
		}
		commit("more")
		if _, err := repo.Switch(ctx, "work", false, ""); err != nil {
			t.Fatal(err)
		}
	}
	if change == "save changes" {
		threadTestWrite(t, root, "draft.txt", "reviewed\n")
	}
	main, err := repo.refs.Read(GitBranchPrefix + "main")
	if err != nil || main == nil {
		t.Fatal(err)
	}
	adapter.heads = threadAttachedHeads{Target: threadAttachedHead{Commit: *main, Revision: NewId()}, Branch: threadAttachedHead{Revision: NewId()}}
	runner, err := newThreadAttachedRunner(dispatch.host, adapter, DefaultThreadSettings())
	if err != nil {
		t.Fatal(err)
	}
	store, log := newThreadTestStore(dispatch.host.clock)
	log.writer, log.held = target.Device, true
	approvals := new(int)
	h := &Harness{threads: &harnessThreads{store: store, work: threadWorkHost{runner: runner, approve: threadTestGate(approvals)}}}
	source := ThreadSource{Kind: ThreadSourceSession, Session: target.Session, Harness: target.Harness, Folder: root}
	if change == "folder" {
		source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
	}
	if change == "run" {
		run, agent := NewId(), NewId()
		source = ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent, SidecarId: &target.Device, Harness: "ur"}
	}
	thread := &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "work", Source: source, OpenedMillis: store.Now().UnixMilli() - 1,
		Where: ThreadWhere{Repository: root, Branch: "work", Oid: &oid}}
	if change == "save changes" {
		thread.What = ThreadWhatUncommitted
		thread.Where.Worktree = root
	}
	version := threadActionFixture(t, store, thread)
	return h, store, version, adapter, approvals
}

// Check the complete command sequence for one confirmed merge.
func TestThreadAttachedFinish(t *testing.T) {
	checkThreadAttachedFinish(t, "single")
}

// A batch confirmation covers the reviewed sequence of commands.
func TestThreadAttachedFinishBatch(t *testing.T) {
	checkThreadAttachedFinish(t, "batch")
}

// Exercise a verified merge from the recorded folder.
func TestThreadAttachedFinishFolder(t *testing.T) {
	checkThreadAttachedFinish(t, "folder")
}

// A fresh session still has to complete the approved command sequence.
func TestThreadAttachedFinishOfARunsBranch(t *testing.T) {
	checkThreadAttachedFinish(t, "run")
}

// A run's work with no folder of this device behind it has no session to go to.
func TestThreadAttachedTargetOfARun(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	run, agent, device, other := NewId(), NewId(), NewId(), NewId()
	oid, err := evsGitOidDecodeHex([]byte(strings.Repeat("a", 40)))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		repository string
		holder     Id
		err        error
	}{
		{name: "a folder of this device", repository: root, holder: device},
		{name: "a folder that is gone", repository: filepath.Join(root, "gone"), holder: device, err: ErrThreadNoSession},
		{name: "a repository in EVS", repository: "ur://home/app", holder: device, err: ErrThreadNoSession},
		{name: "another device's folder", repository: root, holder: other, err: ErrThreadNoSession},
	} {
		target, err := threadAttachedTarget(&ThreadVersion{EntryId: NewId(), WriterSidecarId: device, Thread: &Thread{Id: NewId(), Kind: ThreadKindWork,
			What: ThreadWhatUnmerged, State: ThreadStateOpen, Title: "work",
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent, SidecarId: &test.holder, Harness: "ur"},
			Where:  ThreadWhere{Repository: test.repository, Branch: "work", Oid: &oid}}})
		if !errors.Is(err, test.err) || err == nil && (target.Repository != root || target.Session != "" || target.Harness != "" || target.Device != device) {
			t.Errorf("%s: %+v, %v", test.name, target, err)
		}
	}
}

func TestThreadAttachedFinishFreshSession(t *testing.T) {
	checkThreadAttachedFinish(t, "fresh")
}

// Report branch drift in the preview before executing the reviewed merge.
func TestThreadAttachedFinishDriftedBranch(t *testing.T) {
	checkThreadAttachedFinish(t, "drifted")
}

// Include the save step when the reviewed checkout has local edits.
func TestThreadAttachedFinishSaveChanges(t *testing.T) {
	checkThreadAttachedFinish(t, "save changes")
}

// Leave a published pull request open for review.
func TestThreadAttachedFinishPullRequest(t *testing.T) {
	checkThreadAttachedFinish(t, "pull")
}

// Declining the connection must stop publication.
func TestThreadAttachedFinishConnectionDeclined(t *testing.T) {
	checkThreadAttachedFinish(t, "decline connection")
}

// Leave the work open when the required checks fail.
func TestThreadAttachedFinishChecksFail(t *testing.T) {
	checkThreadAttachedFinish(t, "failed")
}

// Refuse execution without the expected hook.
func TestThreadAttachedFinishMissingHook(t *testing.T) {
	checkThreadAttachedFinish(t, "missing hook")
}

// A different process cannot reuse the hook.
func TestThreadAttachedFinishDifferentProcess(t *testing.T) {
	checkThreadAttachedFinish(t, "different process")
}

// Reject a command with an unreviewed argument.
func TestThreadAttachedFinishExtraArgument(t *testing.T) {
	checkThreadAttachedFinish(t, "extra argument")
}

// Refuse a hook whose owner changed after review.
func TestThreadAttachedFinishChangedOwner(t *testing.T) {
	checkThreadAttachedFinish(t, "changed owner")
}

// A second hook cannot reuse a consumed approval.
func TestThreadAttachedFinishDuplicateHook(t *testing.T) {
	checkThreadAttachedFinish(t, "duplicate hook")
}

// A refused prompt leaves the thread open.
func TestThreadAttachedFinishPromptRefused(t *testing.T) {
	checkThreadAttachedFinish(t, "refused prompt")
}

// Require evidence that the merge actually ran.
func TestThreadAttachedFinishMissingMerge(t *testing.T) {
	checkThreadAttachedFinish(t, "no merge")
}

// Reject a result whose contents differ from the reviewed work.
func TestThreadAttachedFinishWrongContent(t *testing.T) {
	checkThreadAttachedFinish(t, "wrong content")
}

// Respect a claim withdrawal immediately before publication.
func TestThreadAttachedFinishRevokedClaim(t *testing.T) {
	checkThreadAttachedFinish(t, "revoked claim")
}

// A lost reply must not trigger a second publication.
func TestThreadAttachedFinishLostResponse(t *testing.T) {
	checkThreadAttachedFinish(t, "lost response")
}

// Verify the actual merge before marking the work finished.
func TestThreadAttachedFinishWrongMerge(t *testing.T) {
	checkThreadAttachedFinish(t, "wrong merge")
}

// Compare the approved plan, observed commands and durable thread state.
func checkThreadAttachedFinish(t *testing.T, name string) {
	t.Helper()
	ctx := t.Context()
	h, store, v, driver, approvals := newThreadAttachedCheckout(t, name)
	choice := &ThreadChoice{Verb: ThreadFinish, Practice: ThreadFinishMerge, Id: threadReviewId(v.Thread.Id)}
	if name == "batch" {
		choice.All = true
		choice.Repository = v.Thread.Where.Repository
		choice.Id = ""
	}
	if name == "pull" || name == "decline connection" {
		choice.Practice = ThreadFinishPull
	}
	preview, err := h.PreviewThread(ctx, choice)
	if err != nil || preview.Plan == nil || len(preview.Plan.Items) != 1 {
		t.Fatal("recorded preview unavailable", err)
	}
	again, err := h.PreviewThread(ctx, choice)
	if err != nil || again.Digest != preview.Digest || driver.starts != 0 || *approvals != 0 {
		t.Fatal("unstable or active preview", err)
	}
	step := preview.Plan.Items[0]
	if (name == "drifted") != step.Update || (name == "fresh") != (step.Session == "fresh-session") {
		t.Fatal("location or drift mismatch")
	}
	if h.threads.work.runner.Prepare(ctx, step, nil) == nil || driver.starts != 0 {
		t.Fatal("unconfirmed execution")
	}
	if name == "revoked claim" {
		driver.beforePush = func() error {
			_, err := store.Change(ctx, v.Thread.Id, RecordSourceApprover, func(row *Thread) error {
				row.State = ThreadStateOpen
				row.Next = "withdrawn by owner"
				return nil
			})
			return err
		}
	}
	err = h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed)
	final, getErr := store.Get(ctx, v.Thread.Id)
	if getErr != nil || final == nil || *approvals != 1 || driver.starts != 1 || driver.stops != 1 {
		t.Fatal("missing guarded execution", getErr, *approvals, driver.starts, driver.stops, err)
	}
	switch name {
	case "single", "batch", "folder", "run", "fresh", "drifted", "save changes":
		if err != nil || final.Thread.State != ThreadStateFinished || driver.pushes != 1 || driver.checksRun != 2 ||
			(driver.approvals == 0) != (name == "batch") || len(driver.commands) != len(step.Commands()) {
			t.Fatal("unverified finish", driver.pushes, driver.checksRun, driver.approvals, err)
		}
		for i, args := range step.Commands() {
			if !slices.Equal(driver.commands[i], args) {
				t.Fatal("command order")
			}
		}
	case "pull":
		if err != nil || final.Thread.WaitsOn != ThreadWaitsOnReviewer || final.Thread.Where.PullRequest == "" || driver.pushes != 1 || driver.approvals != 2 {
			t.Fatal("pull not held for review", err)
		}
	default:
		if err == nil || final.Thread.State != ThreadStateOpen {
			t.Fatal("failure not left open", err)
		}
		if (driver.pushes == 1) != (name == "lost response" || name == "wrong merge" || name == "decline connection") {
			t.Fatal("wrong publication count", driver.pushes)
		}
		if name == "revoked claim" && final.Thread.Next != "withdrawn by owner" {
			t.Fatal("new decision overwritten")
		}
		if name == "failed" && final.Thread.Next != "tests fail: 2" {
			t.Fatal("missing check failure")
		}
	}
	if driver.spent != nil {
		proof := driver.proof
		if allowed, err := driver.spent(proof.Source.Process, proof.Run, proof.Session, proof.Directory, step.Commands()[0]); allowed || err == nil {
			t.Fatal("hook survived")
		}
	}
	if h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed) == nil || driver.starts != 1 {
		t.Fatal("replayed the old operation")
	}
}

// An unavailable host cannot honor a stale preview.
func TestThreadAttachedChangedPreview(t *testing.T) {
	checkThreadAttachedPreview(t, "offline")
}

// A busy session cannot start the reviewed work.
func TestThreadAttachedChangedPreviewBusy(t *testing.T) {
	checkThreadAttachedPreview(t, "busy")
}

// Replacing the approved folder invalidates the preview.
func TestThreadAttachedChangedPreviewReplacedFolder(t *testing.T) {
	checkThreadAttachedPreview(t, "replaced")
}

// A path alias cannot stand in for the reviewed folder.
func TestThreadAttachedChangedPreviewFolderAlias(t *testing.T) {
	checkThreadAttachedPreview(t, "alias")
}

// Recheck authority when applying an earlier preview.
func TestThreadAttachedChangedPreviewAuthority(t *testing.T) {
	checkThreadAttachedPreview(t, "authority")
}

// A changed destination requires another review.
func TestThreadAttachedChangedPreviewDestination(t *testing.T) {
	checkThreadAttachedPreview(t, "destination")
}

// A moved branch tip invalidates the confirmed plan.
func TestThreadAttachedChangedPreviewBranchTip(t *testing.T) {
	checkThreadAttachedPreview(t, "changed tip")
}

// Reject a changed attachment to the work source.
func TestThreadAttachedChangedPreviewDetachedSource(t *testing.T) {
	checkThreadAttachedPreview(t, "detached source")
}

// The preview belongs to the original holder.
func TestThreadAttachedChangedPreviewWrongHolder(t *testing.T) {
	checkThreadAttachedPreview(t, "wrong holder")
}

// Confirm a preview after one of its inputs has changed.
func checkThreadAttachedPreview(t *testing.T, name string) {
	t.Helper()
	ctx := t.Context()
	h, store, v, driver, approvals := newThreadAttachedCheckout(t, name)
	choice := &ThreadChoice{Verb: ThreadFinish, Practice: ThreadFinishMerge, Id: threadReviewId(v.Thread.Id)}
	preview, err := h.PreviewThread(ctx, choice)
	if name == "offline" || name == "busy" {
		if err != nil || preview == nil || preview.Plan != nil || preview.Blocked == "" || driver.starts != 0 {
			t.Fatal("an unavailable session was offered", err)
		}
		return
	}
	if err != nil || preview.Plan == nil {
		t.Fatal("preview", err)
	}
	switch name {
	case "wrong holder", "detached source":
		bad := v.clone()
		if name == "wrong holder" {
			bad.WriterSidecarId = NewId()
		} else {
			bad.Thread.Source.Session = "other"
		}
		if _, err := h.threads.work.runner.Inspect(ctx, bad, ThreadFinishMerge); err == nil {
			t.Fatal("foreign producer")
		}
		return
	case "authority":
		driver.generation = NewId()
	case "destination":
		driver.destination = "repo.invalid/changed"
	case "changed tip":
		if _, err := driver.git.Commit(ctx, &GitCommitArgs{Messages: []string{"changed"}, Committer: driver.identity, AllowEmpty: true}); err != nil {
			t.Fatal(err)
		}
	case "alias", "replaced":
		old := filepath.Join(t.TempDir(), "prior")
		if err := os.Rename(driver.repo, old); err != nil {
			t.Fatal(err)
		}
		if name == "alias" {
			if err := os.Symlink(old, driver.repo); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.Mkdir(driver.repo, 0700); err != nil {
				t.Fatal(err)
			}
		}
	}
	if h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed) == nil || *approvals != 0 || driver.starts != 0 {
		t.Fatal("stale preview spent")
	}
	item, err := store.Get(ctx, v.Thread.Id)
	if err != nil || item.Thread.State != ThreadStateOpen {
		t.Fatal("stale preview lost work", err)
	}
}

// A second branch is approved against the initial target, then checked
// against exactly the first branch's verified merge. The adapter never
// contacts a host or runs the displayed commands outside this process.
func TestThreadAttachedOrderedBatch(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "ordered")
}

// Include the reviewed conflict resolution in the follow-up merge.
func TestThreadAttachedOrderedBatchKnownConflict(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "known conflict")
}

// A refused resolution must stop the second publication.
func TestThreadAttachedOrderedBatchRefusedResolution(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "refused resolution")
}

// A conflict discovered after review requires a new decision.
func TestThreadAttachedOrderedBatchNewConflict(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "new conflict")
}

// Recheck the first thread's closure before starting the next merge.
func TestThreadAttachedOrderedBatchChangedClosure(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "changed closure")
}

// Stop the batch when the next preflight check fails.
func TestThreadAttachedOrderedBatchFailedRecheck(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "failed recheck")
}

// Require the previous publication to match the reviewed sequence.
func TestThreadAttachedOrderedBatchChangedPublication(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "changed publication")
}

// A redirected target cannot receive the follow-up merge.
func TestThreadAttachedOrderedBatchRedirectedTarget(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "redirected target")
}

// A competing destination update must prevent the final write.
func TestThreadAttachedOrderedBatchDestinationRace(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "destination CAS")
}

// Reject a source replacement between successive merges.
func TestThreadAttachedOrderedBatchReplacedSource(t *testing.T) {
	checkThreadAttachedOrderedBatch(t, "replaced source")
}

// Verify the second merge against the first publication and the confirmed plan.
func checkThreadAttachedOrderedBatch(t *testing.T, name string) {
	t.Helper()
	ctx := t.Context()
	h, store, first, driver, approvals := newThreadAttachedCheckout(t, name)
	repo := driver.git
	switchTo := func(branch string, newBranch bool) {
		t.Helper()
		if _, err := repo.Switch(ctx, branch, newBranch, ""); err != nil {
			t.Fatal(err)
		}
	}
	save := func(file, content string) EvsGitOid {
		t.Helper()
		threadTestWrite(t, driver.repo, file, content+"\n")
		if err := repo.Add(ctx, &GitAddArgs{Paths: []string{file}}); err != nil {
			t.Fatal(err)
		}
		result, err := repo.Commit(ctx, &GitCommitArgs{Messages: []string{"change"}, Committer: driver.identity})
		if err != nil {
			t.Fatal(err)
		}
		return result.Oid
	}
	switchTo("main", false)
	switchTo("follow", true)
	file := "next"
	if name == "new conflict" {
		file = "feature"
	}
	follow := save(file, "different")
	known := name == "known conflict" || name == "refused resolution"
	if known {
		switchTo("main", false)
		base := save("next", "reviewed conflict")
		driver.heads.Target = threadAttachedHead{Commit: base, Revision: NewId()}
	}
	switchTo("work", false)
	second := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "follow", Source: first.Thread.Source,
		Where: ThreadWhere{Repository: driver.repo, Branch: "follow", Oid: &follow}})
	choice := &ThreadChoice{Verb: ThreadFinish, All: true, Repository: driver.repo, Practice: ThreadFinishMerge}
	preview, err := h.PreviewThread(ctx, choice)
	if err != nil || preview == nil || preview.Plan == nil || len(preview.Plan.Items) != 2 {
		t.Fatal("missing batch", err)
	}
	initial, next := preview.Plan.Items[0], preview.Plan.Items[1]
	if initial.Thread != threadReviewId(first.Thread.Id) || next.Thread != threadReviewId(second.Thread.Id) || !next.follows(initial) ||
		!slices.Equal(next.Commands()[0], []string{"git", "merge", "--no-edit", "refs/heads/main"}) || next.Conflict != known || initial.Conflict {
		t.Fatal("invalid order or reviewed sequence")
	}
	driver.afterFirst = func() error {
		switch name {
		case "changed closure":
			_, err := store.Change(ctx, first.Thread.Id, RecordSourceApprover, func(t *Thread) error {
				t.Next = "later decision"
				return nil
			})
			return err
		case "changed publication":
			driver.heads.Target.Revision = NewId()
		case "replaced source":
			return repo.refs.Update(GitBranchPrefix+"follow", driver.heads.Target.Commit, &follow)
		}
		return nil
	}
	err = h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed)
	one, err1 := store.Get(ctx, first.Thread.Id)
	two, err2 := store.Get(ctx, second.Thread.Id)
	if err1 != nil || err2 != nil || *approvals != 1 || driver.stops != driver.starts || driver.approvals != 0 ||
		one.Thread.State != ThreadStateFinished || one.Thread.Close == nil || driver.pushes < 1 {
		t.Fatal("first merge", err1, err2, *approvals, driver.starts, driver.stops, driver.pushes, err)
	}
	if name == "ordered" || name == "known conflict" {
		if err != nil || two.Thread.State != ThreadStateFinished || driver.starts != 2 || driver.pushes != 2 || driver.checksRun != 4 || driver.heads.Target.Commit != driver.published ||
			two.Thread.Close == nil || two.Thread.Close.Text != "Merged "+driver.published.String() {
			t.Fatal("missing linked merge", driver.starts, driver.pushes, driver.checksRun, err)
		}
		merge, err := repo.objects.ReadCommit(ctx, driver.published)
		if err != nil || len(merge.ParentOids) != 2 || one.Thread.Close.Text != "Merged "+merge.ParentOids[0].String() {
			t.Fatal("wrong predecessor", err)
		}
		updated, err := repo.objects.ReadCommit(ctx, merge.ParentOids[1])
		if err != nil || len(updated.ParentOids) != 2 || updated.ParentOids[0] != follow || updated.ParentOids[1] != merge.ParentOids[0] {
			t.Fatal("wrong update", err)
		}
	} else if err == nil || driver.pushes != 1 || two.Thread.State != ThreadStateOpen || name == "failed recheck" && driver.starts != 1 {
		t.Fatal("unsafe linked merge", driver.starts, driver.pushes, err)
	}
	if name != "ordered" && name != "known conflict" {
		starts, checks := 1, 2
		if name == "refused resolution" || name == "redirected target" || name == "destination CAS" {
			starts = 2
		}
		if name == "destination CAS" {
			checks = 3
		}
		if driver.starts != starts || driver.checksRun != checks {
			t.Fatal("wrong refusal stage", driver.starts, driver.checksRun, err)
		}
	}
	started := driver.starts
	if h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed) == nil || started != driver.starts || *approvals != 1 {
		t.Fatal("batch replay")
	}
}

// A session's branch with commits and with uncommitted files: the batch merges the older of the two threads and says that
// the other stays open. The two once had the sheet of all the person's work refused.
func TestThreadAttachedBatchOfABranchWithUncommittedFiles(t *testing.T) {
	h, store, first, driver, _ := newThreadAttachedCheckout(t, "batch")
	threadTestWrite(t, driver.repo, "draft.txt", "added by nobody yet\n")
	threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUncommitted, Title: "files", Source: first.Thread.Source,
		Where: ThreadWhere{Repository: driver.repo, Branch: "work", Worktree: driver.repo, Oid: first.Thread.Where.Oid}})
	sheet, err := h.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, All: true, Repository: driver.repo, Practice: ThreadFinishMerge})
	if err != nil || sheet.Blocked != "" || sheet.Digest == "" || sheet.Plan == nil || len(sheet.Plan.Items) != 1 ||
		sheet.Plan.Items[0].Thread != threadReviewId(first.Thread.Id) || sheet.Plan.Items[0].After != "" {
		t.Fatalf("the sheet %+v, %v", sheet, err)
	}
	if want := "Stays open: " + driver.repo + "  work. Other work is merged into main first. Finish this after it"; !slices.Contains(sheet.Lines, want) {
		t.Errorf("the sheet does not say %q:\n%s", want, strings.Join(sheet.Lines, "\n"))
	}
}

// Work that a session never takes, a linked worktree's changes, files uncommitted on the default branch and a repository
// outside the source's folder, stays open with a line of its own, and the rest is finished. Each once had the sheet of
// all the person's work refused.
func TestThreadAttachedBatchLeavesOutWorkNoSessionTakes(t *testing.T) {
	h, store, first, driver, approvals := newThreadAttachedCheckout(t, "batch")
	base := driver.heads.Target.Commit
	left := []*ThreadVersion{}
	for _, work := range []*Thread{
		{What: ThreadWhatWorktree, Title: "worktree side", Where: ThreadWhere{Branch: "side", Worktree: driver.repo + "-side", Oid: first.Thread.Where.Oid}},
		{What: ThreadWhatUncommitted, Title: "main", Where: ThreadWhere{Branch: "main", Worktree: driver.repo, Oid: &base}},
		{What: ThreadWhatUnmerged, Title: "elsewhere", Where: ThreadWhere{Branch: "elsewhere", Oid: first.Thread.Where.Oid}},
	} {
		work.Kind, work.Source, work.Where.Repository = ThreadKindWork, first.Thread.Source, driver.repo
		if work.Title == "elsewhere" {
			work.Source.Folder = t.TempDir()
		}
		left = append(left, threadActionFixture(t, store, work))
	}
	choice := &ThreadChoice{Verb: ThreadFinish, All: true, Repository: driver.repo, Practice: ThreadFinishMerge}
	sheet, err := h.PreviewThread(t.Context(), choice)
	if err != nil || sheet.Blocked != "" || sheet.Digest == "" || sheet.Plan == nil || len(sheet.Plan.Items) != 1 ||
		sheet.Plan.Items[0].Thread != threadReviewId(first.Thread.Id) {
		t.Fatalf("the sheet %+v, %v", sheet, err)
	}
	for branch, why := range map[string]string{
		"side":      "Commit this on a branch of its own in " + driver.repo + "-side, then finish that branch",
		"main":      "Commit this on a branch of its own in " + driver.repo + ", then finish that branch",
		"elsewhere": "This work can't be finished from here now",
	} {
		if want := "Stays open: " + driver.repo + "  " + branch + ". " + why; !slices.Contains(sheet.Lines, want) {
			t.Errorf("the sheet does not say %q:\n%s", want, strings.Join(sheet.Lines, "\n"))
		}
		// finished on its own, the sheet says the same, where it once was refused with an error; what no words of its own
		// are for is still refused
		i := slices.IndexFunc(left, func(version *ThreadVersion) bool { return version.Thread.Where.Branch == branch })
		alone, err := h.PreviewThread(t.Context(), &ThreadChoice{Verb: ThreadFinish, Practice: ThreadFinishMerge, Id: threadReviewId(left[i].Thread.Id)})
		if branch == "elsewhere" {
			if !errors.Is(err, ErrThreadFolderRefused) {
				t.Errorf("%s alone: %+v, %v", branch, alone, err)
			}
		} else if err != nil || alone.Blocked != why || alone.Plan != nil {
			t.Errorf("%s alone: %+v, %v; want %q", branch, alone, err, why)
		}
	}
	if err := h.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err != nil || *approvals != 1 {
		t.Fatalf("finish: %v after %d approvals", err, *approvals)
	}
	if held, err := store.Get(t.Context(), first.Thread.Id); err != nil || held.Thread.State != ThreadStateFinished {
		t.Errorf("the branch is left %+v, %v", held, err)
	}
	for _, version := range left {
		if held, err := store.Get(t.Context(), version.Thread.Id); err != nil || held.EntryId != version.EntryId {
			t.Errorf("%s is left %+v, %v", version.Thread.Title, held, err)
		}
	}
}

// A sheet opened for other work of the repository while a Finish still holds its session: the first row closed on its
// evidence, and its run checks the merge once more. The sheet waits for the session, and where the run keeps it, it says
// so and not that the person should open a harness, since one is open.
func TestThreadAttachedPreviewWhileFinishing(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	h, store, first, driver, _ := newThreadAttachedCheckout(t, "folder")
	clock := newHarnessTestClock()
	runner := h.threads.work.runner.(*threadAttachedRunner)
	runner.clock = clock
	repo := driver.git
	if _, err := repo.Switch(ctx, "follow", true, ""); err != nil {
		t.Fatal(err)
	}
	threadTestWrite(t, driver.repo, "next", "different\n")
	if err := repo.Add(ctx, &GitAddArgs{Paths: []string{"next"}}); err != nil {
		t.Fatal(err)
	}
	follow, err := repo.Commit(ctx, &GitCommitArgs{Messages: []string{"change"}, Committer: driver.identity})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Switch(ctx, "work", false, ""); err != nil {
		t.Fatal(err)
	}
	second := threadActionFixture(t, store, &Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged, Title: "follow", Source: first.Thread.Source,
		Where: ThreadWhere{Repository: driver.repo, Branch: "follow", Oid: &follow.Oid}})
	type sheet struct {
		preview *ThreadPreview
		err     error
	}
	open := func() <-chan sheet {
		opened := make(chan sheet, 1)
		go func() {
			preview, err := h.PreviewThread(ctx, &ThreadChoice{Verb: ThreadFinish, Practice: ThreadFinishMerge, Id: threadReviewId(second.Thread.Id)})
			opened <- sheet{preview: preview, err: err}
		}()
		return opened
	}
	var kept sheet
	var waiting <-chan sheet
	driver.afterFirst = func() error {
		if closed, err := store.Get(ctx, first.Thread.Id); err != nil || closed.Thread.State != ThreadStateFinished {
			return errors.Join(errors.New("the row is not closed before the last check"), err)
		}
		opened := open()
		if err := clock.AwaitTimers(ctx, 1); err != nil {
			return err
		}
		clock.Advance(runner.settings.SessionReleaseWait)
		kept = <-opened
		waiting = open()
		return clock.AwaitTimers(ctx, 1)
	}
	choice := &ThreadChoice{Verb: ThreadFinish, Practice: ThreadFinishMerge, Id: threadReviewId(first.Thread.Id)}
	preview, err := h.PreviewThread(ctx, choice)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, choice, preview.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if want := "The harness on the device holding " + driver.repo + " is still finishing other work in this repository"; kept.err != nil ||
		kept.preview.Blocked != want || kept.preview.Digest != "" {
		t.Fatalf("a sheet of a session that stays at other work: %+v, %v", kept.preview, kept.err)
	}
	if freed := <-waiting; freed.err != nil || freed.preview.Blocked != "" || freed.preview.Plan == nil || len(freed.preview.Plan.Items) != 1 {
		t.Fatalf("a sheet that waited for the session: %+v, %v", freed.preview, freed.err)
	}
}
