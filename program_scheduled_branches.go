//go:build !ios_extension && !sidecar_http

// A scheduled agent can name a branch in conversation. Only observed commit and push results
// from its Git tool can file an eligible branch for a later run (§36.16, QD-2072).
package sidecar

import (
	"context"
	"slices"
	"strings"
	"sync"
)

// A local result never crosses the model, agent tool, approval sheet or scheduling request.
type programBranchObservation struct {
	name       string
	repository string
	commits    []EvsGitOid
	tip        *EvsGitOid
	uncertain  bool
}

// One execution on one runner. The claim and installation remain private scheduler facts.
type programScheduledThreads struct {
	stateLock sync.Mutex
	grants    []ProgramStandingFinish
	branches  map[[2]string]*programBranchObservation
	attempted bool
}

// The successful local commit or push supplies its own repository and branch. A command line,
// a response body, a prior session and a child lacking this exact root are insufficient.
func (self *HarnessRun) noteProgramGit(repository *GitRepository, commit *GitCommitResult, push *GitPushResult) {
	if self == nil || self.schedule == nil || !self.scheduleRestricted || self.schedule.root != self.Id() ||
		!self.schedule.activeScheduledCall(self) || repository == nil || (commit == nil) == (push == nil) {
		return
	}
	remote := repository.Remote()
	branch := ""
	if commit != nil {
		branch = commit.Branch
	} else {
		branch = push.Branch
	}
	if _, err := ParseGitRemoteUrl(remote); err != nil || !threadFinishRef(branch) {
		return
	}
	self.schedule.threads.observe(remote, branch, commit, push, self.Tainted())
}

// Every carried commit must be this run's. A pre-existing branch, partial push, explicit
// remapping, changed tip or subsequent unpushed change needs independent personal review.
func (self *programScheduledThreads) observe(remote, branch string, commit *GitCommitResult, push *GitPushResult, tainted bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.branches == nil {
		self.branches = map[[2]string]*programBranchObservation{}
	}
	key := [2]string{remote, branch}
	observed := self.branches[key]
	if observed == nil {
		observed = &programBranchObservation{name: branch, repository: remote}
		self.branches[key] = observed
	}
	if tainted {
		observed.uncertain = true
	}
	if commit != nil {
		if commit.Oid == (EvsGitOid{}) || commit.Branch != branch || observed.tip != nil {
			observed.uncertain = true
		}
		observed.commits = append(observed.commits, commit.Oid)
		return
	}
	if push == nil || push.UpToDate || push.OldTip != nil || !push.Created || push.Branch != branch || push.RemoteBranch != branch ||
		push.NewTip == nil || push.PushId == (Id{}) || push.Version != 1 || push.RefetchErr != nil || observed.tip != nil ||
		len(observed.commits) == 0 || !slices.Equal(push.Commits, observed.commits) || *push.NewTip != observed.commits[len(observed.commits)-1] {
		observed.uncertain = true
		return
	}
	tip := *push.NewTip
	observed.tip = &tip
}

// Detach under the mutex before a signed write. A failure never turns missing evidence into
// a positive check. A stopped run cannot satisfy the scheduler's completed-run history check.
func (self *programScheduledThreads) take() []*programBranchObservation {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	rows := make([]*programBranchObservation, 0, len(self.branches))
	for _, row := range self.branches {
		rows = append(rows, row)
	}
	self.branches = nil
	return rows
}

// Whether this run files its own branches when it ends: the active root of a schedule, in a session it still holds.
func (self *harnessAgent) filesProgramBranches(ctx context.Context) bool {
	if self.run == nil || self.run.schedule == nil || self.harness.threads == nil {
		return false
	}
	origin := self.run.schedule
	return origin.root == self.run.Id() && self.run.scheduleRestricted && origin.activeScheduledCall(self.run) && self.sessionHeld(ctx)
}

// A scan's findings without the branches the run files itself, each still at the tip it pushed. One piece of work is
// one thread, and the copy of the repository the scan read goes with the run's workspace, so nothing could close a
// thread on it.
func (self *programScheduledThreads) others(findings []*Thread) []*Thread {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(findings), func(finding *Thread) bool {
		if finding.What != ThreadWhatUnmerged || finding.Where.Oid == nil {
			return false
		}
		for _, row := range self.branches {
			if row.name == finding.Where.Branch && row.tip != nil && *row.tip == *finding.Where.Oid {
				return true
			}
		}
		return false
	})
}

// What the person is to do with a branch the run left. Commits on another branch than the one the approval names in
// their repository are said to be there, since the program's own branch lacks them.
func (self *programScheduledThreads) next(row *programBranchObservation, verified bool, maxCharCount int) string {
	named := []string{}
	for _, grant := range self.grants {
		if grant.Repository != row.repository {
			continue
		}
		if grant.Branch == row.name {
			named = nil
			break
		}
		named = append(named, grant.Branch)
	}
	switch {
	case 0 < len(named):
		return threadTextCut("Check this branch. The run's commits are on it, not on "+strings.Join(named, " or ")+".", maxCharCount)
	case !verified:
		return "Check this branch. The run's commits could not all be verified there."
	}
	return "Review the program's branch"
}

// The signed record identifies the owner’s earlier run. Neither the title nor the program
// label below participates in the later authorization check.
func (self *harnessAgent) fileProgramBranches(ctx context.Context) {
	if !self.filesProgramBranches(ctx) {
		return
	}
	origin := self.run.schedule
	store := self.harness.threads.store
	source := harnessThreadSourceOf(self.run.Id(), self.id, self)
	for _, row := range origin.threads.take() {
		if len(row.commits) == 0 {
			continue
		}
		verified := !row.uncertain && row.tip != nil && !self.run.Tainted()
		label := "Program " + origin.program.String() + " · " + row.name
		thread := &Thread{Kind: ThreadKindWork, What: ThreadWhatChildBranch, Source: source,
			Title: threadTextCut(label, store.Settings().TitleMaxCharCount), Found: true, Unverified: !verified,
			Where: ThreadWhere{Repository: row.repository, Branch: row.name, Count: uint32(len(row.commits))},
			State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson, Next: origin.threads.next(row, verified, store.Settings().NextMaxCharCount)}
		if verified {
			thread.Where.Oid = row.tip
		}
		if !self.sessionHeld(ctx) {
			return
		}
		if _, err := store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved}); err != nil {
			self.harness.log.Warningf("[harness]the program branch could not be filed: %v", err)
		}
	}
}
