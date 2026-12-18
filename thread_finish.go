//go:build !ios_extension && !sidecar_http

// One confirmed plan across repositories (§36.12). A changed checkout, unverified caller or missing session
// leaves the thread counted. One worker owns each repository, checking before and after each merge.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// The trusted host resolves a stable run, authenticated session, verified branch tips, remote, checkout
// contents and outcome checks. Inspect never starts work. Revalidate every binding before any outward step.
type ThreadFinishRunner interface {
	Inspect(ctx context.Context, version *ThreadVersion, practice string) (*ThreadFinishStep, error)
	Prepare(ctx context.Context, step ThreadFinishStep, permit *ThreadFinishPermit) error
	Check(ctx context.Context, step ThreadFinishStep) (failed int, err error)
	Publish(ctx context.Context, step ThreadFinishStep, permit *ThreadFinishPermit) (*ThreadFinishEvidence, error)
}

// A verified host write. An open pull waits, and a merged one carries its merge commit.
type ThreadFinishEvidence struct {
	Commit      *EvsGitOid
	PullRequest string
	Merged      bool
}

// Runners get no archive keys, journal or choice of approval scope.
type threadWorkHost struct {
	runner  ThreadFinishRunner
	member  func() ThreadFinishRunner
	policy  threadFinishPolicies
	drops   *threadDrops
	approve func(ctx context.Context, action *SidecarAction) error
}

// The exact versions that produced this preview. A device never accepts this map over a wire.
type threadWorkDecision struct {
	versions map[string]*ThreadVersion
	runners  map[string]ThreadFinishRunner
	standing map[string]bool
	drop     *threadDropDecision
}

// Neither a question nor an editor draft, job or parked call can become a work command.
func threadFinishable(t *Thread) bool {
	if t.Kind != ThreadKindWork || !t.State.Counted() || t.State == ThreadStateFinishing || t.Unverified {
		return false
	}
	switch t.What {
	case ThreadWhatWorktree, ThreadWhatUncommitted, ThreadWhatUnmerged, ThreadWhatUnpushed, ThreadWhatChildBranch, ThreadWhatWorkspace, ThreadWhatStash:
		return true
	default:
		return false
	}
}

// Only a vault thread can name the repository. The trusted runner verifies registration and source device.
func (self *Harness) threadPreviewWork(ctx context.Context, choice *ThreadChoice, d *threadDecision, versions []*ThreadVersion) error {
	host := &self.threads.work
	d.work = &threadWorkDecision{versions: map[string]*ThreadVersion{}, runners: map[string]ThreadFinishRunner{}, standing: map[string]bool{}}
	if choice.Verb != ThreadFinish {
		if err := host.previewDrop(ctx, d, choice); err != nil {
			return err
		}
		if choice.Verb == ThreadDrop && d.work.drop != nil && d.version.Thread.Where.PullRequest != "" {
			return host.previewPullClose(ctx, d, choice, d.work.drop.journal.Receipt.Label.Place)
		}
		return nil
	}
	if choice.Practice != "" && choice.Practice != ThreadFinishMerge && choice.Practice != ThreadFinishPull {
		return ErrThreadInvalid
	}
	plan := &ThreadFinishPlan{Always: choice.Always}
	slices.SortStableFunc(versions, func(a, b *ThreadVersion) int {
		if a.Thread.OpenedMillis < b.Thread.OpenedMillis {
			return -1
		}
		if a.Thread.OpenedMillis > b.Thread.OpenedMillis {
			return 1
		}
		return a.Thread.Id.Cmp(b.Thread.Id)
	})
	for _, v := range versions {
		t := v.Thread
		if !threadFinishable(t) || choice.Repository != "" && threadRepositoryKey(choice.Repository) != threadRepositoryKey(t.Where.Repository) {
			continue
		}
		if v.Forked || v.Pending {
			return ErrThreadReviewChanged
		}
		if v.Flagged {
			if choice.Always {
				return ErrSidecarApprovalAuthority
			}
			d.preview.Untrusted = true
		}
		practice, err := host.policy.practice(ctx, t.Where.Repository)
		if err != nil {
			return err
		}
		if choice.Practice != "" {
			if choice.All && choice.Repository == "" {
				return ErrThreadInvalid
			}
			practice = choice.Practice
		}
		runner := host.runner
		if t.What == ThreadWhatWorkspace && host.member != nil {
			runner = host.member()
		}
		if runner == nil {
			d.preview.Blocked = ErrThreadNoSession.Error()
			return nil
		}
		step, err := runner.Inspect(ctx, v.clone(), practice)
		if errors.Is(err, ErrThreadNoSession) {
			d.preview.Blocked = fmt.Sprintf("Open Claude Code or another harness with sidecar on the device holding %s to finish this", t.Where.Repository)
			return nil
		}
		if err != nil {
			return err
		}
		if step == nil || step.Thread != threadReviewId(t.Id) || step.Version != threadReviewId(v.EntryId) ||
			step.Repository != t.Where.Repository || t.Where.Branch != "" && t.Where.Branch != step.Branch ||
			t.Source.Kind == ThreadSourceSession && step.Session == "" ||
			t.Where.Oid != nil && t.What != ThreadWhatStash && step.Tip != t.Where.Oid.String() {
			return ErrThreadReviewChanged
		}
		if step.Practice == "" {
			d.preview.Need = "practice"
			d.preview.Blocked = fmt.Sprintf("Merge into %s and push, or open a pull request?", step.Target)
			return nil
		}
		if err := GitCheckRefName(GitBranchPrefix + step.Target); err != nil {
			return err
		}
		if err := GitCheckRefName(GitBranchPrefix + step.Branch); err != nil {
			return err
		}
		covered, err := host.policy.standing(*step)
		if err != nil {
			return err
		}
		if covered && !v.Flagged && !choice.Always {
			d.work.standing[step.Thread] = true
			d.preview.Lines = append(d.preview.Lines, step.Repository+" — Finish without asking")
		}
		d.work.versions[step.Thread] = v
		d.work.runners[step.Thread] = runner
		plan.Items = append(plan.Items, *step)
	}
	if len(plan.Items) == 0 {
		return ErrThreadNeedsOwner
	}
	if !plan.valid() {
		return ErrThreadInvalid
	}
	d.preview.Title = "Finish work"
	d.preview.Plan = plan
	d.preview.Lines = append(d.preview.Lines, plan.Lines()...)
	return nil
}

// One person-originated approval for all steps without standing authority.
func (self *threadDecision) applyWork(ctx context.Context, h *Harness, choice *ThreadChoice) error {
	host := &h.threads.work
	if choice.Verb != ThreadFinish {
		if err := host.applyDrop(ctx, self, choice); err != nil {
			return err
		}
		if self.pull != nil {
			return self.pull.request(ctx, self.work.drop.journal.DroppedRevision)
		}
		return nil
	}
	plan := self.preview.Plan
	approval := &ThreadFinishPlan{Always: plan.Always}
	for _, item := range plan.Items {
		if !self.work.standing[item.Thread] {
			approval.Items = append(approval.Items, item)
		}
	}
	if len(approval.Items) == 0 {
		return self.finishRepositories(ctx, host)
	}
	if host.approve == nil {
		return ErrSidecarApprovalAuthority
	}
	stored, err := NewThreadFinishAction(approval)
	if err != nil {
		return err
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, SidecarRiskNormal, nil, nil)
	if err != nil {
		return err
	}
	action.Summary = stored.Action.DeviceAction.Title
	action.Effect = &threadFinishEffect{canonical: bytes.Clone(stored.Bytes), decision: self, host: host}
	if err := host.approve(ctx, action); err != nil {
		return err
	}
	if action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
		if action.Outcome != nil && action.Outcome.Err != nil {
			return action.Outcome.Err
		}
		return ErrSidecarEffectNotDone
	}
	return nil
}

// A spent exact kind-32 action. A second attempt cannot claim any version the first attempt advanced.
type threadFinishEffect struct {
	canonical []byte
	decision  *threadDecision
	host      *threadWorkHost
}

// The spend and effect key must both belong to the canonical approved action.
func (self *threadFinishEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || !bytes.Equal(spend.Action, self.canonical) {
		return nil, ErrSidecarEffectNotDone
	}
	key := ApprovalEffectKey(spend.ApprovalId, ApprovalActionId(spend.ApprovalId, self.canonical))
	if !bytes.Equal(key[:], effectKey) {
		return nil, ErrSidecarEffectNotDone
	}
	if err := self.decision.finishRepositories(ctx, self.host); err != nil {
		return nil, err
	}
	return bytes.Clone(effectKey), nil
}

// A bounded worker group. An unsuccessful check stops only that repository.
func (self *threadDecision) finishRepositories(ctx context.Context, host *threadWorkHost) error {
	plan := self.preview.Plan
	groups := map[string][]ThreadFinishStep{}
	for _, step := range plan.Items {
		key := threadRepositoryKey(step.Repository)
		groups[key] = append(groups[key], step)
		if self.work.standing[step.Thread] {
			if covered, err := host.policy.standing(step); err != nil || !covered {
				return ErrThreadReviewChanged
			}
		}
	}
	if err := host.policy.remember(ctx, plan); err != nil {
		return err
	}
	slots := make(chan struct{}, max(1, self.store.Settings().FinishParallel))
	failures := make(chan error, len(groups))
	var wg sync.WaitGroup
	for _, steps := range groups {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			for _, step := range steps {
				if err := self.finishOne(ctx, host, step); err != nil {
					if !errors.Is(err, errThreadWaitingReview) {
						failures <- err
					}
					return
				}
			}
		})
	}
	wg.Wait()
	close(failures)
	var result error
	for err := range failures {
		result = errors.Join(result, err)
	}
	return result
}

// Staged permits are disjoint. No outward command is authorized before checks pass.
func threadFinishPrepare(ctx context.Context, runner ThreadFinishRunner, step ThreadFinishStep) error {
	var permit *ThreadFinishPermit
	if step.Update {
		permit = newThreadFinishPermit(ctx, step, step.Commands()[:1])
	}
	defer permit.close()
	return runner.Prepare(ctx, step, permit)
}

// Only the remaining approved commands are available during publication.
func threadFinishPublish(ctx context.Context, runner ThreadFinishRunner, step ThreadFinishStep) (*ThreadFinishEvidence, error) {
	commands := step.Commands()
	if step.Update {
		commands = commands[1:]
	}
	permit := newThreadFinishPermit(ctx, step, commands)
	defer permit.close()
	return runner.Publish(ctx, step, permit)
}

// An incomplete check or any failed case keeps the thread counted.
func threadFinishChecks(ctx context.Context, runner ThreadFinishRunner, step ThreadFinishStep) error {
	failed, err := runner.Check(ctx, step)
	if err != nil {
		return err
	}
	if failed != 0 {
		return fmt.Errorf("tests fail: %d", failed)
	}
	return nil
}

// Claim the reviewed revision before starting. Failures leave it visible. A pending pull waits without aging.
func (self *threadDecision) finishOne(ctx context.Context, host *threadWorkHost, step ThreadFinishStep) error {
	v := self.work.versions[step.Thread]
	runner := self.work.runners[step.Thread]
	if v == nil || runner == nil {
		return ErrThreadInvalid
	}
	if self.work.standing[step.Thread] {
		if covered, err := host.policy.standing(step); err != nil || !covered {
			return ErrThreadReviewChanged
		}
	}
	local := &threadDecision{store: self.store, version: v}
	claimed, err := local.mark(ctx, ThreadStateFinishing, 0, "")
	if err != nil {
		return err
	}
	local.version = claimed
	fail := func(cause error) error {
		_, err := self.store.changeReviewed(context.WithoutCancel(ctx), v.Thread.Id, &claimed.EntryId, RecordSourceApprover, func(t *Thread) error {
			t.State = ThreadStateOpen
			t.Next = "Finish stopped. Review this work again."
			if strings.HasPrefix(cause.Error(), "tests fail: ") {
				t.Next = threadTextCut(cause.Error(), self.store.Settings().NextMaxCharCount)
			}
			return nil
		})
		return errors.Join(cause, err)
	}
	if err := threadFinishPrepare(ctx, runner, step); err != nil {
		return fail(err)
	}
	if err := threadFinishChecks(ctx, runner, step); err != nil {
		return fail(err)
	}
	if self.work.standing[step.Thread] {
		if covered, err := host.policy.standing(step); err != nil || !covered {
			return fail(ErrThreadReviewChanged)
		}
	}
	versions, syncErr, err := self.store.newest(ctx)
	if err != nil || syncErr != nil {
		return fail(errors.Join(err, syncErr))
	}
	current := versions[v.Thread.Id]
	if current == nil || current.Forked || current.Pending || current.Flagged != v.Flagged || current.EntryId != claimed.EntryId || current.Thread.State != ThreadStateFinishing {
		return fail(ErrThreadReviewChanged)
	}
	evidence, err := threadFinishPublish(ctx, runner, step)
	if err != nil {
		return fail(err)
	}
	if evidence == nil {
		return fail(ErrThreadReviewChanged)
	}
	if step.Practice == ThreadFinishPull && evidence.PullRequest != "" && !evidence.Merged {
		_, err = self.store.changeReviewed(ctx, v.Thread.Id, &claimed.EntryId, RecordSourceApprover, func(t *Thread) error {
			t.WaitsOn = ThreadWaitsOnReviewer
			t.What = ThreadWhatPullRequest
			t.Where.PullRequest = evidence.PullRequest
			t.Next = "Waiting for review"
			return nil
		})
		if err != nil {
			return err
		}
		return errThreadWaitingReview
	}
	if !evidence.Merged || evidence.Commit == nil || *evidence.Commit == (EvsGitOid{}) {
		return fail(ErrThreadReviewChanged)
	}
	proof := ThreadEvidenceReachable
	if step.Practice == ThreadFinishPull {
		proof = ThreadEvidenceMergedPullRequest
	}
	if _, err := local.mark(ctx, ThreadStateFinished, proof, "Merged "+evidence.Commit.String()); err != nil {
		return err
	}
	return threadFinishChecks(ctx, runner, step)
}

var errThreadWaitingReview = errors.New("waiting for pull request review")
