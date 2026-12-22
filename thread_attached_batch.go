//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// QD-2162. A verified merge can supply just the next update in one
// personal plan. Every outward action still needs the live hook.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Compare the live observations captured in this inspection. A second
// writer with the same displayed labels has no matching observer receipt.
func (self *threadAttachedRunner) linkableThreadFinish(first, next ThreadFinishStep) bool {
	left, err := threadReviewParseId(first.Run)
	if err != nil {
		return false
	}
	right, err := threadReviewParseId(next.Run)
	if err != nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	a, b := self.receipts[left], self.receipts[right]
	return a != nil && b != nil && !a.begun && !b.begun && a.sameSite(b) &&
		a.site.Heads.Target == b.site.Heads.Target && !a.site.Binding.Fresh &&
		a.proof.Target.Device == b.proof.Target.Device &&
		threadReviewId(a.proof.Target.Thread) == first.Thread && threadReviewId(b.proof.Target.Thread) == next.Thread &&
		threadReviewId(a.proof.Target.Version) == first.Version && threadReviewId(b.proof.Target.Version) == next.Version
}

// A detached comparison copy for the read-only verifier. Never change the
// approved original base, canonical bytes or command vector.
func (self *threadAttachedTask) effectiveStep() ThreadFinishStep {
	step := copyThreadAttachedStep(self.step)
	step.Base = self.before.Target.Commit.String()
	return step
}

// Ask the trusted local connection independently of the tool's report.
func (self *threadAttachedRunner) heads(ctx context.Context, task *threadAttachedTask) (threadAttachedHeads, error) {
	if err := task.host.current(ctx); err != nil {
		return threadAttachedHeads{}, err
	}
	proof := task.receipt.proof
	next, err := self.observe(ctx, proof.Target, proof.Source)
	if err != nil || !task.receipt.matches(next) {
		return threadAttachedHeads{}, ErrThreadReviewChanged
	}
	return next.site.Heads, nil
}

// Reverting to an earlier commit still changes the authenticated revision.
func (self *threadAttachedRunner) requireHeads(ctx context.Context, task *threadAttachedTask, want threadAttachedHeads) error {
	observed, err := self.heads(ctx, task)
	if err != nil || observed != want {
		return ErrThreadReviewChanged
	}
	return nil
}

// Exactly one ref may move, only once and only to the checked local commit.
func (self *threadAttachedTask) confirmed(now threadAttachedHeads, head EvsGitOid) bool {
	old := self.before
	if head == (EvsGitOid{}) {
		return false
	}
	if self.step.Practice == ThreadFinishPull {
		return now.Target == old.Target && now.Branch.Commit == head && now.Branch.Revision != old.Branch.Revision
	}
	return now.Branch == old.Branch && now.Target.Commit == head && now.Target.Revision != old.Target.Revision
}

// Return a post-check receipt only while this exact session and checked
// merge are current. The worker drops this evidence after the next step.
func (self *threadAttachedRunner) checkedThreadFinish(ctx context.Context, step ThreadFinishStep, commit EvsGitOid) (Id, error) {
	task, err := self.task(ctx, step)
	if err != nil || !task.checked || !task.published || commit != task.pushed.Target.Commit ||
		self.requireHeads(ctx, task, task.pushed) != nil {
		return Id{}, ErrThreadReviewChanged
	}
	actual, err := self.mergeEvidence(ctx, task)
	if err != nil || actual != commit {
		return Id{}, ErrThreadReviewChanged
	}
	return task.pushed.Target.Revision, nil
}

// Rebuild the reviewed tree in memory. A changed index or changed content
// at the same path requires fresh review. A conflict is resolved separately
// under the original session's ordinary prompts.
func (self *threadAttachedRunner) reviewedTree(ctx context.Context, task *threadAttachedTask) (EvsGitOid, error) {
	none := EvsGitOid{}
	step := task.effectiveStep()
	source, err := openThreadGitFileSystem(step.Repository, self.settings.Scan)
	if err != nil {
		return none, err
	}
	defer source.Close()
	repo := newThreadMergeRepository(source, self.settings.ArchiveByteCount)
	tip, err := repo.refs.Read(GitBranchPrefix + step.Branch)
	if err != nil || tip == nil || tip.String() != step.Tip {
		return none, ErrThreadReviewChanged
	}
	branch := *tip
	if len(step.Commit) != 0 {
		snapshot := &threadDropSnapshot{Refs: map[string]EvsGitOid{}, Metadata: map[string][]byte{}}
		if err := snapshot.captureTree(ctx, repo, source, self.settings, task.version.Thread); err != nil {
			return none, err
		}
		raw, err := json.Marshal([]any{snapshot.Refs, snapshot.Inventory})
		if err != nil {
			return none, err
		}
		hash := sha256.Sum256(raw)
		if hex.EncodeToString(hash[:]) != step.Content {
			return none, ErrThreadReviewChanged
		}
		branch = snapshot.Refs["refs/archive/working"]
	}
	update, conflict, tree, err := threadMergeResult(ctx, repo, branch, task.before.Target.Commit)
	if err != nil || update != step.Update || conflict != step.Conflict || conflict && len(step.Commit) != 0 {
		return none, ErrThreadReviewChanged
	}
	return tree, nil
}

// Pin a manually resolved conflict to the verified resolution before the
// independent outcome check. No generated resolution inherits a grant.
func (self *threadAttachedRunner) resolution(ctx context.Context, task *threadAttachedTask) (EvsGitOid, error) {
	none := EvsGitOid{}
	step := task.effectiveStep()
	source, err := openThreadGitFileSystem(step.Repository, self.settings.Scan)
	if err != nil {
		return none, err
	}
	defer source.Close()
	repo := newThreadMergeRepository(source, self.settings.ArchiveByteCount)
	oid, err := repo.refs.Read(GitBranchPrefix + step.Branch)
	if err != nil || oid == nil {
		return none, ErrThreadReviewChanged
	}
	node, err := repo.objects.ReadCommit(ctx, *oid)
	if err != nil || len(node.ParentOids) != 2 || node.ParentOids[0].String() != step.Tip ||
		node.ParentOids[1] != task.before.Target.Commit || self.adapter.confirmResolution(ctx, task.receipt.proof, step, *oid, node.TreeOid) != nil {
		return none, ErrThreadReviewChanged
	}
	return node.TreeOid, nil
}

// The adapter holds the same checkout lock through the literal operation.
// Re-read both refs under that lock at the hook and compare the commit and
// the actual tree again before the push.
func (self *threadAttachedRunner) commandHead(ctx context.Context, task *threadAttachedTask, argv []string, push EvsGitOid) error {
	if argv[1] == "push" {
		head, err := self.mergeEvidence(ctx, task)
		if err != nil || push != head {
			return ErrThreadReviewChanged
		}
		return nil
	}
	step := task.effectiveStep()
	source, err := openThreadGitFileSystem(step.Repository, self.settings.Scan)
	if err != nil {
		return err
	}
	defer source.Close()
	repo := newThreadMergeRepository(source, self.settings.ArchiveByteCount)
	base, err := repo.refs.Read(GitBranchPrefix + step.Target)
	if err != nil || base == nil || *base != task.before.Target.Commit {
		return ErrThreadReviewChanged
	}
	tip, err := repo.refs.Read(GitBranchPrefix + step.Branch)
	if err != nil || tip == nil {
		return ErrThreadReviewChanged
	}
	head, err := repo.refs.Head()
	if err != nil || head == nil || head.Oid != nil {
		return ErrThreadReviewChanged
	}
	update := argv[1] == "merge" && len(argv) == 4
	expected := step.Branch
	if argv[1] == "merge" && !update {
		expected = step.Target
	}
	if head.Symbolic != GitBranchPrefix+expected {
		return ErrThreadReviewChanged
	}
	if update {
		if !step.Update || tip.String() != step.Tip || step.After != "" && argv[3] != GitBranchPrefix+step.Target {
			return ErrThreadReviewChanged
		}
		return nil
	}
	if argv[1] == "add" || argv[1] == "commit" {
		t := task.version.Thread.Clone()
		t.Where.Oid = tip
		t.Where.Fingerprint = nil
		tree := &threadDropSnapshot{Refs: map[string]EvsGitOid{}, Metadata: map[string][]byte{}}
		if err := tree.captureTree(ctx, repo, source, self.settings, t); err != nil {
			return err
		}
		for _, snapshot := range []string{"working", "staged"} {
			if snapshot == "staged" && argv[1] == "add" {
				continue
			}
			node, err := repo.objects.ReadCommit(ctx, tree.Refs["refs/archive/"+snapshot])
			if err != nil || node.TreeOid != task.reviewed {
				return ErrThreadReviewChanged
			}
		}
		return nil
	}
	commit, err := repo.objects.ReadCommit(ctx, *tip)
	if err != nil || commit.TreeOid != task.reviewed {
		return ErrThreadReviewChanged
	}
	return nil
}
