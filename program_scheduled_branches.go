//go:build !ios_extension && !sidecar_http

// A scheduled agent can name a branch in conversation. Only observed commit and push results
// from its Git tool can file an eligible branch for a later run (§36.16, QD-2072).
package sidecar

import (
	"context"
	"slices"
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

// The signed record identifies the owner’s earlier run. Neither the title nor the program
// label below participates in the later authorization check.
func (self *harnessAgent) fileProgramBranches(ctx context.Context) {
	if self.run == nil || self.run.schedule == nil || self.harness.threads == nil {
		return
	}
	origin := self.run.schedule
	if origin.root != self.run.Id() || !self.run.scheduleRestricted || !origin.activeScheduledCall(self.run) || !self.sessionHeld(ctx) {
		return
	}
	store := self.harness.threads.store
	source := harnessThreadSourceOf(self.run.Id(), self.id, self)
	for _, row := range origin.threads.take() {
		if len(row.commits) == 0 {
			continue
		}
		label := "Program " + origin.program.String() + " · " + row.name
		thread := &Thread{Kind: ThreadKindWork, What: ThreadWhatChildBranch, Source: source,
			Title: threadTextCut(label, store.Settings().TitleMaxCharCount), Found: true,
			Where: ThreadWhere{Repository: row.repository, Branch: row.name, Count: uint32(len(row.commits))},
			State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson, Next: "Review the program's branch"}
		if row.uncertain || row.tip == nil || self.run.Tainted() {
			thread.Unverified = true
			thread.Next = "Check this branch. The run's commits could not all be verified there."
		} else {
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
