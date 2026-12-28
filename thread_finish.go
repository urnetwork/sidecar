//go:build !ios_extension && !sidecar_http

// One confirmed plan across repositories (§36.12). A changed checkout, unverified caller or missing session
// leaves the thread counted. One worker owns each repository, checking before and after each merge.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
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

// A runner whose work lies on another machine of the person's, which hears of the merge once the vault says that the
// thread is finished: before that, what it then files of the same work would stand beside the person's close.
type threadFinishSettler interface {
	settle(ctx context.Context, version *ThreadVersion)
}

// A verified host write. An open pull waits, and a merged one carries its merge commit.
type ThreadFinishEvidence struct {
	Commit      *EvsGitOid
	PullRequest string
	Merged      bool
}

// Runners get no archive keys, journal or choice of approval scope.
type threadWorkHost struct {
	// the person's connections to hosts, for a scan; nil for none
	reader ThreadRepositoryReader
	runner ThreadFinishRunner
	member func() ThreadFinishRunner
	policy threadFinishPolicies
	drops  *threadDrops
	// the files of the enclave of the person's that writes as holder, nil where none does (thread_container_work.go)
	container func(ctx context.Context, holder Id) *threadContainerFiles
	// the merge of a branch such a container holds (thread_finish_container.go)
	branch func(files *threadContainerFiles) ThreadFinishRunner
	// the folder of an agent of this device that the work is in, and its merge; nil for any other (thread_agent_folder.go)
	folder  func(v *ThreadVersion) (*threadAgentFolder, ThreadFinishRunner)
	approve func(ctx context.Context, action *SidecarAction) error
	// takes Harness.threadFinishLookup from the gate again; nil where none was put there
	unregister func()
	// where a request for the person's approval stands, by the clock of those approvals; nil refuses to wait for one
	approvals HarnessApprovals
	clock     Clock
	carries   threadCarries
	// cancels a request the person withdrew here, by their own signed cancel; nil where this device takes no approval
	cancel func(ctx context.Context, approvalId Id) error
}

// The exact versions that produced this preview. A device never accepts this map over a wire.
type threadWorkDecision struct {
	batch    bool
	versions map[string]*ThreadVersion
	runners  map[string]ThreadFinishRunner
	standing map[string]bool
	// the items whose work an enclave or an agent's own folder holds
	held map[string]bool
	drop *threadDropDecision
}

// What a sheet says where no session can take the work up: what to open, and on which device (§36.12).
func (self *threadWorkHost) noSession(v *ThreadVersion) string {
	return fmt.Sprintf("Open Claude Code or another harness with sidecar on %s to finish this", self.holderName(v))
}

// What a sheet says where the repository's session is open and at another Finish: opening one more would not help.
func (self *threadWorkHost) sessionBusy(v *ThreadVersion) string {
	return fmt.Sprintf("The harness on %s is still finishing other work in this repository", self.holderName(v))
}

// The name of the device that holds the thread's work, "" for one that has none here: what an app puts in its own words.
func (self *threadWorkHost) holderDevice(v *ThreadVersion) string {
	if holder := threadHolder(v); holder != (Id{}) && self.drops != nil && self.drops.name != nil {
		return HarnessSanitizeLine(self.drops.name(holder))
	}
	return ""
}

// The same as a sheet of the terminal says it.
func (self *threadWorkHost) holderName(v *ThreadVersion) string {
	return cmp.Or(self.holderDevice(v), "the device holding "+v.Thread.Where.Repository)
}

// The container that holds v's work, nil for a folder of a device and for a workspace, which EVS holds.
func (self *threadWorkHost) containerOf(ctx context.Context, v *ThreadVersion) *threadContainerFiles {
	if self.container == nil || v.Thread.What == ThreadWhatWorkspace || !path.IsAbs(v.Thread.Where.Repository) {
		return nil
	}
	return self.container(ctx, threadHolder(v))
}

// The folder of an agent of this device that holds v's work, and what merges it there; nil for any other work.
func (self *threadWorkHost) folderOf(v *ThreadVersion) (*threadAgentFolder, ThreadFinishRunner) {
	if self.folder == nil || v.Thread.What == ThreadWhatWorkspace {
		return nil, nil
	}
	return self.folder(v)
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

// The order a batch merges in: oldest first, but for two kinds of work that depend on other work of the batch. What a run
// saved goes before what an enclave holds, whose merge marks the repository's default branch untrusted, and a saved
// branch is merged only into one no reader mistrusts. A branch's uncommitted files go after its commits, which they were
// made on.
func threadFinishOrder(versions []*ThreadVersion) {
	type threadFinishBranch struct {
		holder     Id
		repository string
		name       string
	}
	branchOf := func(v *ThreadVersion) threadFinishBranch {
		return threadFinishBranch{holder: threadHolder(v), repository: threadRepositoryKey(v.Thread.Where.Repository), name: v.Thread.Where.Branch}
	}
	commits := map[threadFinishBranch]int64{}
	for _, v := range versions {
		switch v.Thread.What {
		case ThreadWhatUnmerged, ThreadWhatUnpushed, ThreadWhatChildBranch:
			if threadFinishable(v.Thread) {
				commits[branchOf(v)] = max(commits[branchOf(v)], v.Thread.OpenedMillis)
			}
		}
	}
	saved := func(v *ThreadVersion) int {
		if v.Thread.What == ThreadWhatWorkspace {
			return 0
		}
		return 1
	}
	opened := func(v *ThreadVersion) (millis int64, files int) {
		if v.Thread.What != ThreadWhatUncommitted {
			return v.Thread.OpenedMillis, 0
		}
		return max(v.Thread.OpenedMillis, commits[branchOf(v)]), 1
	}
	slices.SortStableFunc(versions, func(a *ThreadVersion, b *ThreadVersion) int {
		aMillis, aFiles := opened(a)
		bMillis, bFiles := opened(b)
		return cmp.Or(cmp.Compare(saved(a), saved(b)), cmp.Compare(aMillis, bMillis), cmp.Compare(aFiles, bFiles), a.Thread.Id.Cmp(b.Thread.Id))
	})
}

// Only a vault thread can name the repository. The trusted runner verifies registration and source device.
func (self *Harness) threadPreviewWork(ctx context.Context, choice *ThreadChoice, d *threadDecision, versions []*ThreadVersion) error {
	host := &self.threads.work
	d.work = &threadWorkDecision{batch: choice.All, versions: map[string]*ThreadVersion{}, runners: map[string]ThreadFinishRunner{}, standing: map[string]bool{}, held: map[string]bool{}}
	if choice.Verb != ThreadFinish {
		err := host.previewDrop(ctx, d, choice)
		if choice.Verb == ThreadDrop && errors.Is(err, ErrThreadReviewChanged) && host.refreshDrop(ctx, d) {
			err = host.previewDrop(ctx, d, choice)
		}
		if err != nil {
			return err
		}
		if choice.Verb == ThreadDrop && d.work.drop != nil && !d.work.drop.gone && d.version.Thread.Where.PullRequest != "" {
			return host.previewPullClose(ctx, d, choice, d.work.drop.journal.Receipt.Label.Place)
		}
		return nil
	}
	if choice.Practice != "" && choice.Practice != ThreadFinishMerge && choice.Practice != ThreadFinishPull {
		return ErrThreadInvalid
	}
	plan := &ThreadFinishPlan{Always: choice.Always}
	previous := map[string]ThreadFinishStep{}
	// Why an item can't be finished now. Alone, it is what the sheet says. Among others it is left out with a line of
	// its own and stays open, and nothing waits on it.
	blocked := func(v *ThreadVersion, need string, by ThreadBlock, why string) bool {
		if d.preview.Blocked == "" {
			d.preview.Need = need
			d.preview.block(by.Id, by.Text, why)
		}
		if choice.All {
			d.preview.note(ThreadNote{Id: ThreadNoteStaysOpen, Text: threadLeftOutName(v.Thread)}, threadLeftOutLine(v.Thread, why))
		}
		return choice.All
	}
	threadFinishOrder(versions)
	for _, v := range versions {
		t := v.Thread
		if !threadFinishable(t) || choice.Repository != "" && threadRepositoryKey(choice.Repository) != threadRepositoryKey(t.Where.Repository) {
			continue
		}
		if v.Forked {
			settled, err := d.store.settle(ctx, v)
			if err != nil {
				return err
			}
			if v, t = settled, settled.Thread; !threadFinishable(t) {
				return ErrThreadReviewChanged
			}
		}
		if v.Pending {
			landed, err := d.store.land(ctx, t.Id, v.EntryId)
			if err != nil {
				return err
			}
			v, t = landed, landed.Thread
		}
		if v.Flagged {
			if choice.Always {
				return ErrSidecarApprovalAuthority
			}
			d.preview.Untrusted = true
		}
		held, practice := host.containerOf(ctx, v), ""
		var folder *threadAgentFolder
		var merger ThreadFinishRunner
		if held == nil {
			folder, merger = host.folderOf(v)
		}
		if held == nil && folder == nil {
			// a container's path is one many enclaves have, and an agent's folder goes with its run, so no practice is kept
			// under either: the merges tell it
			var err error
			if practice, err = host.policy.practice(ctx, t.Where.Repository); err != nil {
				return err
			}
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
		if held != nil {
			if choice.Always {
				// what an enclave holds is always looked at first
				return ErrSidecarApprovalAuthority
			}
			runner = host.branch(held)
		}
		if folder != nil {
			if choice.Always {
				// nor does a repository's standing approval say anything of an agent's own clone
				return ErrSidecarApprovalAuthority
			}
			runner = merger
		}
		if runner == nil {
			if blocked(v, "", ThreadBlock{Id: ThreadBlockedOpenHarness, Text: host.holderDevice(v)}, host.noSession(v)) {
				continue
			}
			return nil
		}
		step, err := runner.Inspect(ctx, v.clone(), practice)
		look := (func(ctx context.Context, thread *Thread) error)(nil)
		switch {
		case held != nil:
			look = held.look
		case folder != nil:
			look = folder.look
		}
		if look != nil && errors.Is(err, ErrThreadReviewChanged) {
			if again := host.lookAgain(ctx, d.store, look, v); again != nil {
				v, t = again, again.Thread
				d.preview.Untrusted = d.preview.Untrusted || v.Flagged
				if !choice.All {
					d.renew(v)
				}
				step, err = runner.Inspect(ctx, v.clone(), practice)
			}
		}
		if held != nil {
			if why := held.finishBlocked(err); why != "" {
				need, by := "", ThreadBlock{Id: ThreadBlockedEnclave, Text: held.name}
				if errors.Is(err, errThreadContainerPull) {
					need, by = "practice", ThreadBlock{Id: ThreadBlockedPractice}
				}
				if blocked(v, need, by, why) {
					continue
				}
				return nil
			}
		}
		if folder != nil {
			if need, by, why := folder.finishBlocked(err); why != "" {
				if blocked(v, need, by, why) {
					continue
				}
				return nil
			}
		}
		if errors.Is(err, ErrThreadNoSession) {
			if blocked(v, "", ThreadBlock{Id: ThreadBlockedOpenHarness, Text: host.holderDevice(v)}, host.noSession(v)) {
				continue
			}
			return nil
		}
		if errors.Is(err, ErrThreadSessionBusy) {
			if blocked(v, "", ThreadBlock{Id: ThreadBlockedRunBusy}, host.sessionBusy(v)) {
				continue
			}
			return nil
		}
		if errors.Is(err, errThreadContainerBranch) {
			// a linked worktree's changes, or files uncommitted on the default branch
			folder := HarnessSanitizeLine(cmp.Or(t.Where.Worktree, t.Where.Repository))
			if blocked(v, "", ThreadBlock{Id: ThreadBlockedNeedsBranch, Text: folder}, threadNeedsBranch(folder)) {
				continue
			}
			return nil
		}
		if choice.All && err != nil && ctx.Err() == nil {
			// nothing takes it from here, as its repository can't be read: no one item keeps the others from being finished
			why, by := "This work can't be finished from here now", ThreadBlock{Id: ThreadBlockedUnreadable}
			if errors.Is(err, ErrThreadReviewChanged) {
				// its branch moved, or is merged already: its own sheet, or the next scan, says which
				why, by = "This work changed since it was found. Review it by itself", ThreadBlock{Id: ThreadBlockedChanged}
			}
			blocked(v, "", by, why)
			continue
		}
		if err != nil {
			return err
		}
		if step == nil || step.After != "" || step.Thread != threadReviewId(t.Id) || step.Version != threadReviewId(v.EntryId) ||
			step.Repository != t.Where.Repository || t.Where.Branch != "" && t.Where.Branch != step.Branch ||
			t.Source.Kind == ThreadSourceSession && step.Session == "" ||
			t.Where.Oid != nil && t.What != ThreadWhatStash && step.Tip != t.Where.Oid.String() {
			return ErrThreadReviewChanged
		}
		if step.Practice == "" {
			ask, by := fmt.Sprintf("Merge into %s and push, or open a pull request?", step.Target), ThreadBlock{Id: ThreadBlockedPractice, Text: step.Target}
			if choice.All && choice.Repository == "" {
				// a practice is chosen for one repository, and the whole list has many
				blocked(v, "", by, ask)
				continue
			}
			d.preview.Need = "practice"
			d.preview.block(by.Id, by.Text, ask)
			return nil
		}
		if err := GitCheckRefName(GitBranchPrefix + step.Target); err != nil {
			return err
		}
		if err := GitCheckRefName(GitBranchPrefix + step.Branch); err != nil {
			return err
		}
		covered := false
		if held == nil && folder == nil {
			if covered, err = host.policy.standing(ctx, *step); err != nil {
				return err
			}
		}
		if covered && !v.Flagged && !choice.Always {
			d.work.standing[step.Thread] = true
			d.preview.note(ThreadNote{Id: ThreadNoteStanding, Text: step.Repository}, step.Repository+" — Finish without asking")
		}
		prior, found := previous[step.lane()]
		if session, ok := runner.(threadSessionExecution); found && ok && choice.All && step.Practice == ThreadFinishMerge {
			if choice.Always || covered || d.work.standing[prior.Thread] || v.Flagged || d.work.versions[prior.Thread].Flagged {
				return ErrThreadNeedsOwner
			}
			if step.Target == prior.Target && step.repeats(plan.Items) {
				// a branch's commits and its uncommitted files are two threads of one checkout, whose session merges a
				// branch once: the sheet says that the later one waits, and is not refused for it
				blocked(v, "", ThreadBlock{Id: ThreadBlockedOtherFirst, Text: HarnessSanitizeLine(step.Target)}, fmt.Sprintf("Other work is merged into %s first. Finish this after it", HarnessSanitizeLine(step.Target)))
				continue
			}
			step.After = prior.Thread
			step.Update = true
			if !step.follows(prior) || !session.linkableThreadFinish(prior, *step) {
				return ErrThreadReviewChanged
			}
		} else if merger, ok := runner.(threadFinishMerger); found && ok && choice.All && !choice.Always && !covered && !d.work.standing[prior.Thread] {
			linked := *step
			linked.After, linked.Update = prior.Thread, true
			if !linked.repeats(plan.Items) && linked.follows(prior) && merger.linkableThreadFinish(prior, linked) {
				*step = linked
			}
		}
		previous[step.lane()] = *step
		d.work.versions[step.Thread] = v
		d.work.runners[step.Thread] = runner
		d.work.held[step.Thread] = held != nil || folder != nil
		plan.Items = append(plan.Items, *step)
	}
	if len(plan.Items) == 0 {
		if d.preview.Blocked != "" {
			// nothing is left to finish, so the sheet says what stands in the way, and which practice to choose where
			// the choice is one repository's
			if choice.Repository == "" {
				d.preview.Need = ""
			}
			return nil
		}
		return ErrThreadNeedsOwner
	}
	d.preview.Blocked, d.preview.BlockedBy, d.preview.Need = "", nil, ""
	if !plan.valid() {
		return ErrThreadInvalid
	}
	d.preview.Title = "Finish work"
	d.preview.Plan = plan
	d.preview.Lines = append(d.preview.Lines, plan.Lines()...)
	return nil
}

// The line of a batch's sheet for work that stays open.
func threadLeftOutLine(t *Thread, why string) string {
	return fmt.Sprintf("Stays open: %s. %s", threadLeftOutName(t), why)
}

// Such work by its repository and branch.
func threadLeftOutName(t *Thread) string {
	what := t.Where.Repository
	if t.Where.Branch != "" {
		what += "  " + t.Where.Branch
	}
	return HarnessSanitizeLine(what)
}

// Rebuild the exact ordered personal scope before any effect. A standing
// entry can never supply the predecessor of a personally approved merge.
func (self *threadDecision) personalFinishPlan() *ThreadFinishPlan {
	plan := self.preview.Plan
	approval := &ThreadFinishPlan{Always: plan.Always}
	for _, item := range plan.Items {
		if !self.work.standing[item.Thread] {
			approval.Items = append(approval.Items, item)
		}
	}
	return approval
}

// One person-originated approval for all steps without standing authority. tell hears that it waits for one.
func (self *threadDecision) applyWork(ctx context.Context, h *Harness, choice *ThreadChoice, tell func(error)) error {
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
	approval := self.personalFinishPlan()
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
	if err := host.authorize(ctx, action, tell); err != nil {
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
	approved, err := NewThreadFinishAction(self.decision.personalFinishPlan())
	if err != nil || !bytes.Equal(approved.Bytes, self.canonical) {
		return nil, ErrThreadReviewChanged
	}
	if err := self.decision.finishRepositories(ctx, self.host); err != nil {
		return nil, err
	}
	return bytes.Clone(effectKey), nil
}

// How a Finish ended whose use the gate reserved, read from the approved plan and its threads' versions alone, so a
// restart settles that use with no caller alive (§16.6). finishOne has the vault take a thread's claim before the first
// effect, so with every thread still as it was reviewed nothing ran. It is done where each claim was followed by the
// merge or the pull request it was for. Anything between stays uncertain, and the review shows how each thread stands.
func (self *Harness) threadFinishLookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	uncertain := &SidecarOutcome{State: ApprovalOutcomeUncertain}
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return uncertain, err
	}
	plan, err := readThreadFinishAction(stored.Action.GetDeviceAction())
	if err != nil {
		return uncertain, err
	}
	store, err := self.threadDecisionStore()
	if err != nil {
		return uncertain, err
	}
	versions, syncErr, err := store.versions(ctx, nil)
	if err := errors.Join(err, syncErr); err != nil {
		return uncertain, err
	}
	nexts := map[Id][]*ThreadVersion{}
	for _, version := range versions {
		if version.Replaces != nil {
			nexts[*version.Replaces] = append(nexts[*version.Replaces], version)
		}
	}
	untouched, finished := 0, 0
	for _, step := range plan.Items {
		reviewed, err := threadReviewParseId(step.Version)
		if err != nil {
			return uncertain, err
		}
		claims := nexts[reviewed]
		if versions[reviewed] != nil && len(claims) == 0 {
			untouched++
		}
		if len(claims) != 1 || claims[0].Thread.State != ThreadStateFinishing {
			continue
		}
		if ends := nexts[claims[0].EntryId]; len(ends) == 1 && threadFinishEnded(ends[0].Thread) {
			finished++
		}
	}
	switch len(plan.Items) {
	case finished:
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: bytes.Clone(effectKey)}, nil
	case untouched:
		if plan.Always {
			// the standing approval itself is kept before the first claim
			if kept, err := self.threads.work.policy.standing(ctx, plan.Items[0]); err != nil || kept {
				return uncertain, err
			}
		}
		return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
	}
	return uncertain, nil
}

// Whether the version that followed a claim is what a Finish leaves: the work merged, or its pull request open.
func threadFinishEnded(t *Thread) bool {
	if t.State == ThreadStateFinishing {
		return t.What == ThreadWhatPullRequest && t.Where.PullRequest != ""
	}
	return t.State == ThreadStateFinished && t.Close != nil && t.Close.By == ThreadCloserPerson &&
		(t.Close.Evidence == ThreadEvidenceReachable || t.Close.Evidence == ThreadEvidenceMergedPullRequest)
}

// A bounded worker group. An unsuccessful check stops only that repository's sequence (ThreadFinishStep.lane).
func (self *threadDecision) finishRepositories(ctx context.Context, host *threadWorkHost) error {
	plan := self.preview.Plan
	groups := map[string][]ThreadFinishStep{}
	for _, step := range plan.Items {
		groups[step.lane()] = append(groups[step.lane()], step)
		if self.work.standing[step.Thread] {
			if covered, err := host.policy.standing(ctx, step); err != nil || !covered {
				return ErrThreadReviewChanged
			}
		}
	}
	kept := &ThreadFinishPlan{Always: plan.Always}
	for _, step := range plan.Items {
		if !self.work.held[step.Thread] {
			kept.Items = append(kept.Items, step)
		}
	}
	if len(kept.Items) != 0 {
		if err := host.policy.remember(ctx, kept); err != nil {
			return err
		}
	}
	slots := make(chan struct{}, max(1, self.store.Settings().FinishParallel))
	failures := make(chan error, len(groups))
	var wg sync.WaitGroup
	for _, steps := range groups {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			lane := &threadFinishLane{}
			// a look at the repository files its other work anew, so it waits until this repository's steps have run
			defer lane.settle(ctx)
			for _, step := range steps {
				if err := self.finishOne(ctx, host, step, lane); err != nil {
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

// What the row of a Finish that left its work open says: why, where checks failed, by how many did.
const (
	threadFinishStopped = "Finish stopped. Review this work again."
	threadTestsFail     = "tests fail: "
)

// Whether the thread's next step says why a Finish left it open.
func (self *Thread) finishStopped() bool {
	return self.Kind == ThreadKindWork && self.State == ThreadStateOpen &&
		(self.Next == threadFinishStopped || strings.HasPrefix(self.Next, threadTestsFail))
}

// An incomplete check or any failed case keeps the thread counted.
func threadFinishChecks(ctx context.Context, runner ThreadFinishRunner, step ThreadFinishStep) error {
	failed, err := runner.Check(ctx, step)
	if err != nil {
		return err
	}
	if failed != 0 {
		return fmt.Errorf("%s%d", threadTestsFail, failed)
	}
	return nil
}

// A runner whose merge the next step of the same repository can build on (QD-2162).
type threadFinishFollower interface {
	linkableThreadFinish(ThreadFinishStep, ThreadFinishStep) bool
	checkedThreadFinish(context.Context, ThreadFinishStep, EvsGitOid) (Id, error)
}

// An authenticated session consumes the exact reviewed run only inside the
// claimed local worker. Release it on cancellation, refusal or completion.
type threadSessionExecution interface {
	threadFinishFollower
	claimThreadFinish(context.Context, ThreadFinishStep, bool, func(context.Context) error, *threadFinishPredecessor) (context.Context, func(), error)
}

// A runner that merges in this device's own memory, whichever enclave holds the work. follow makes the merge before it the
// base of its next Prepare.
type threadFinishMerger interface {
	threadFinishFollower
	follow(prior *threadFinishPredecessor)
}

// The branch is reachable from target already, the default branch's commit, so there is nothing left of it to merge.
type threadFinishHeldError struct {
	target EvsGitOid
}

// The refusal alone; target is for the caller, who holds it against the merge before.
// See the type.
func (self *threadFinishHeldError) Error() string {
	return "branch already reachable"
}

// ErrThreadReviewChanged.
func (self *threadFinishHeldError) Unwrap() error {
	return ErrThreadReviewChanged
}

// One repository's steps, in order: the verified merge the next one may build on, and what is told of each merge after
// the last step.
type threadFinishLane struct {
	prior   *threadFinishPredecessor
	settles []func(context.Context)
}

// Tells of each merge, in the order they were made. The lane's steps have run, to the last or to the one that failed.
func (self *threadFinishLane) settle(ctx context.Context) {
	for _, settle := range self.settles {
		settle(ctx)
	}
}

// Local to this exact approved worker. A receipt is produced only after the
// verified write, signed closure and a second successful check.
type threadFinishPredecessor struct {
	step        ThreadFinishStep
	version     *ThreadVersion
	commit      EvsGitOid
	publication Id
	// what an enclave holds is untrusted before and after its merge; a session's work never is
	flagged bool
}

// Accept the exact signed closure, never a reconstructed summary or a later
// replacement, even if it happens to describe the same commit.
func (self *threadFinishPredecessor) current(versions map[Id]*ThreadVersion) bool {
	previous := self.version
	actual := versions[previous.Thread.Id]
	return actual != nil && !actual.Forked && !actual.Pending && actual.Flagged == previous.Flagged && (!actual.Flagged || self.flagged) &&
		actual.EntryId == previous.EntryId && actual.WriterSidecarId == previous.WriterSidecarId &&
		actual.Thread != nil && actual.Thread.State == ThreadStateFinished && actual.Thread.Close != nil &&
		actual.Thread.Close.Evidence == ThreadEvidenceReachable && actual.Thread.Close.By == ThreadCloserPerson &&
		actual.Thread.Close.Text == "Merged "+self.commit.String()
}

// Claim the reviewed revision before starting. Failures leave it visible. A pending pull waits without aging.
func (self *threadDecision) finishOne(ctx context.Context, host *threadWorkHost, step ThreadFinishStep, lane *threadFinishLane) error {
	var prior *threadFinishPredecessor
	if step.After != "" {
		prior = lane.prior
		if prior == nil || !self.work.batch || !step.follows(prior.step) || prior.publication == (Id{}) ||
			self.work.standing[step.Thread] || self.work.standing[prior.step.Thread] {
			return ErrThreadReviewChanged
		}
		if _, ok := self.work.runners[step.Thread].(threadFinishFollower); !ok {
			return ErrThreadReviewChanged
		}
	}
	lane.prior = nil
	v := self.work.versions[step.Thread]
	runner := self.work.runners[step.Thread]
	if v == nil || runner == nil {
		return ErrThreadInvalid
	}
	_, attached := runner.(threadSessionExecution)
	if self.work.standing[step.Thread] {
		if covered, err := host.policy.standing(ctx, step); err != nil || !covered {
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
			t.Next = threadFinishStopped
			if strings.HasPrefix(cause.Error(), threadTestsFail) {
				t.Next = threadTextCut(cause.Error(), self.store.Settings().NextMaxCharCount)
			}
			return nil
		})
		return errors.Join(cause, err)
	}
	// every device reads the claim before the work's first effect
	if _, err := self.store.land(ctx, claimed.Thread.Id, claimed.EntryId); err != nil {
		return fail(err)
	}
	// The command hook must also recheck the exact claimed row before each effect.
	currentClaim := func(ctx context.Context) error {
		if self.work.standing[step.Thread] {
			if covered, err := host.policy.standing(ctx, step); err != nil || !covered {
				return ErrThreadReviewChanged
			}
		}
		versions, syncErr, err := self.store.newest(ctx)
		if err != nil || syncErr != nil {
			return errors.Join(err, syncErr)
		}
		if prior != nil && !prior.current(versions) {
			return ErrThreadReviewChanged
		}
		if prior != nil && attached && (threadHolder(prior.version) != threadHolder(v) || prior.version.WriterSidecarId != v.WriterSidecarId || v.WriterSidecarId != claimed.WriterSidecarId || v.Flagged) {
			return ErrThreadReviewChanged
		}
		current := versions[v.Thread.Id]
		if current == nil || current.Forked || current.Pending || current.Flagged != v.Flagged || current.EntryId != claimed.EntryId || current.Thread.State != ThreadStateFinishing {
			return ErrThreadReviewChanged
		}
		return ctx.Err()
	}
	if session, ok := runner.(threadSessionExecution); ok {
		ordinary := !self.work.batch && !self.work.standing[step.Thread]
		if prior != nil {
			if err := currentClaim(ctx); err != nil {
				return fail(err)
			}
		}
		active, release, err := session.claimThreadFinish(ctx, step, ordinary, currentClaim, prior)
		if err != nil {
			return fail(err)
		}
		defer release()
		ctx = active
	}
	if merger, ok := runner.(threadFinishMerger); ok && prior != nil {
		merger.follow(prior)
	}
	if err := threadFinishPrepare(ctx, runner, step); err != nil {
		var held *threadFinishHeldError
		if prior == nil || !errors.As(err, &held) || held.target != prior.commit {
			return fail(err)
		}
		// the approved merge before it took this branch along
		if err := currentClaim(ctx); err != nil {
			return fail(err)
		}
		finished, err := local.mark(ctx, ThreadStateFinished, ThreadEvidenceReachable, "Merged "+prior.commit.String())
		if err != nil {
			return err
		}
		lane.prior, err = self.finishedBy(ctx, step, finished, prior.commit, prior.publication)
		return err
	}
	if err := threadFinishChecks(ctx, runner, step); err != nil {
		return fail(err)
	}
	if err := currentClaim(ctx); err != nil {
		return fail(err)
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
	commit := *evidence.Commit
	finished, err := local.mark(ctx, ThreadStateFinished, proof, "Merged "+commit.String())
	if err != nil {
		return err
	}
	if settler, ok := runner.(threadFinishSettler); ok {
		lane.settles = append(lane.settles, func(ctx context.Context) {
			if landed, err := self.store.land(ctx, finished.Thread.Id, finished.EntryId); err == nil {
				settler.settle(ctx, landed)
			}
		})
	}
	if err := threadFinishChecks(ctx, runner, step); err != nil {
		return err
	}
	followed := attached || slices.ContainsFunc(self.preview.Plan.Items, func(next ThreadFinishStep) bool { return next.After == step.Thread })
	if follower, ok := runner.(threadFinishFollower); ok && followed && self.work.batch && !self.work.standing[step.Thread] && step.Practice == ThreadFinishMerge {
		publication, err := follower.checkedThreadFinish(ctx, step, commit)
		if err != nil {
			return err
		}
		if publication == (Id{}) || finished == nil || finished.Thread == nil {
			return ErrThreadReviewChanged
		}
		lane.prior, err = self.finishedBy(ctx, step, finished, commit, publication)
		if err != nil {
			return err
		}
	}
	return nil
}

// The local append is always pending. Trust only the exact signed
// revision read back from the vault after the successful recheck.
func (self *threadDecision) finishedBy(ctx context.Context, step ThreadFinishStep, finished *ThreadVersion, commit EvsGitOid, publication Id) (*threadFinishPredecessor, error) {
	verified := &threadFinishPredecessor{step: step, version: finished, commit: commit, publication: publication, flagged: self.work.held[step.Thread]}
	landed, err := self.store.land(ctx, finished.Thread.Id, finished.EntryId)
	if err != nil {
		return nil, err
	}
	if !verified.current(map[Id]*ThreadVersion{landed.Thread.Id: landed}) {
		return nil, ErrThreadReviewChanged
	}
	verified.version = landed
	return verified, nil
}

var errThreadWaitingReview = errors.New("waiting for pull request review")
