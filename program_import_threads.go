//go:build !ios_extension && !sidecar_http && !js

// What an import leaves for its person to finish or drop (§36.16, §43.16; IMP-9, IMP-14). An import never merges, so
// each branch its runs push to the person's store is open work from that push on, and the pull request the person
// opened from it is the same work, one thread for both. The threads are the person's own records, so a lapsed request,
// an update and a removal leave them as they stand.
package sidecar

import (
	"context"
	"strings"
)

// The person's threads, as the owner's Harness keeps them.
func (self *programImportOwner) importThreads() (HarnessThreads, error) {
	harness, err := self.member.Harness()
	if err != nil {
		return nil, err
	}
	if harness.threads == nil {
		return nil, ErrThreadVaultUnavailable
	}
	return harness.threads.store, nil
}

// One branch of the import's, as its git pipe verified it. Only names and commit ids go into the thread: what the
// import wrote about its change stays in the proposal its person reviews.
func importBranchThread(ref *ProgramImportReference, run ProgramImportExecution, branch *programImportBranch, tip EvsGitOid, settings *ThreadSettings) *Thread {
	runId, agentId := run.RunId, run.AgentId
	return &Thread{
		Kind: ThreadKindWork, What: ThreadWhatChildBranch,
		Source: ThreadSource{Kind: ThreadSourceRun, RunId: &runId, AgentId: &agentId, Harness: ref.Fields.Harness, Model: ref.Fields.Model},
		Title:  threadTextCut("Import "+ref.Name+" · "+branch.Branch, settings.TitleMaxCharCount),
		Next:   "Review the import's branch",
		Where:  ThreadWhere{Repository: "ur://" + branch.Repository, Branch: branch.Branch, Oid: &tip, Count: uint32(len(branch.Commits))},
		State:  ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson, Found: true,
	}
}

// Files a branch, or brings the thread it already has to its new tip, the thread of its open pull request included.
func fileImportBranch(ctx context.Context, store HarnessThreads, thread *Thread) (*ThreadVersion, error) {
	// a vault out of reach now still answers what this device holds, beside its error
	versions, err := store.List(ctx)
	if versions == nil && err != nil {
		return nil, err
	}
	for _, version := range versions {
		held := version.Thread
		if held.What != ThreadWhatPullRequest || !held.State.Counted() || held.Where.Repository != thread.Where.Repository || held.Where.Branch != thread.Where.Branch {
			continue
		}
		return store.Change(ctx, held.Id, RecordSourceObserved, func(held *Thread) error {
			tip := *thread.Where.Oid
			held.Where.Oid, held.Where.Count = &tip, thread.Where.Count
			return nil
		})
	}
	filing, err := store.File(ctx, &ThreadFileArgs{Thread: thread, Source: RecordSourceObserved})
	if err != nil {
		return nil, err
	}
	return filing.Version, nil
}

// Turns a branch's thread into the one of the pull request its person just opened from it. Its host closes it, or the
// person does.
func fileImportPull(ctx context.Context, store HarnessThreads, thread *Thread, pull string) error {
	opened := func(held *Thread) error {
		held.What, held.Where.PullRequest = ThreadWhatPullRequest, pull
		held.Next = "Finish or close the draft pull request"
		return nil
	}
	version, err := fileImportBranch(ctx, store, thread)
	if err != nil || version.Thread.What == ThreadWhatPullRequest {
		return err
	}
	if version.Thread.State.Counted() {
		_, err = store.Change(ctx, version.Thread.Id, RecordSourceObserved, opened)
		return err
	}
	// a branch the person had dropped, and now opened a pull request from
	again := thread.Clone()
	opened(again)
	_, err = store.File(ctx, &ThreadFileArgs{Thread: again, Source: RecordSourceObserved})
	return err
}

// Files what a run just pushed. The branch stands in the person's store whatever comes of this, so a vault that takes
// no thread now is said in the log and the push is not failed for it.
func (self *programImportRuntime) fileBranch(ctx context.Context, run ProgramImportExecution, branch *programImportBranch, tip EvsGitOid) {
	store, err := self.owner.importThreads()
	if err == nil {
		_, err = fileImportBranch(ctx, store, importBranchThread(self.ref, run, branch, tip, store.Settings()))
	}
	if err != nil {
		self.owner.member.log.Warningf("[programs]an import's branch could not be filed: %v", err)
	}
}

// Files the pull request a delivery opened, read back from its host.
func (self *programImportDraft) filePull(ctx context.Context) {
	err := func() error {
		view, err := self.Read(ctx, self.review.proposal.clone())
		if err != nil {
			return err
		}
		tip, err := evsGitOidDecodeHex([]byte(self.review.proposal.NewHead))
		if err != nil {
			return err
		}
		store, err := self.runtime.owner.importThreads()
		if err != nil {
			return err
		}
		proposal := self.review.proposal
		branch := &programImportBranch{Repository: self.store, Branch: proposal.Branch, Commits: make([]EvsGitOid, len(proposal.Commits))}
		return fileImportPull(ctx, store, importBranchThread(self.runtime.ref, self.execution, branch, tip, store.Settings()), "#"+strings.TrimPrefix(strings.TrimSpace(view.OpenPull), "#"))
	}()
	if err != nil {
		self.runtime.owner.member.log.Warningf("[programs]an import's pull request could not be filed: %v", err)
	}
}
