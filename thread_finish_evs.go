//go:build !ios_extension && !sidecar_http

// A local Harness Finish for a run's preserved EVS branch. Fetch only the signed source and
// reviewed target, compute and verify the merge in bounded memory, then publish by the EVS Git
// writer. Neither an arbitrary agent command nor a host checkout can select these refs.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The live access check must return this member's current verified EVS client and committer.
type threadMemberAccess func(ctx context.Context, v *ThreadVersion) (*GitEvsArgs, Id, error)

// One fresh runner per approved item. An inspection carries no persistent state or write access.
type threadMemberFinish struct {
	program *programBranchProof
	// the branch is one an enclave's container holds (thread_finish_container.go)
	container *threadContainerBranch
	access    threadMemberAccess
	settings  *ThreadSettings
	version   *ThreadVersion
	prepared  *threadMemberMerge
	checked   bool
	// the merge this one builds on, in a Finish all (follow), and the target as this one's own merge left it
	prior     *threadFinishPredecessor
	published *EvsGitReplayState
}

// The two ref histories and the exact checked tree. Nothing here is shared between repositories.
type threadMemberMerge struct {
	scheduledCheck func(*EvsVerifiedStatement, *protocol.EvsSealedMetadata) error
	git            *GitRepository
	vault          *EvsRepo
	branch         *EvsGitReplayState
	target         *EvsGitReplayState
	overlay        *protocol.EvsOverlay
	tree           EvsGitOid
	updated        bool
	conflict       bool
	client         Id
	// takes pushes no reader trusts, whose mark the merge then carries on
	untrusted bool
}

// Replay one exact named ref to its current authenticated head. A stopped or deleted tip cannot
// serve as a commit claim. Ask the same provenance gate as Git.Fetch before exposing each push.
func (self *threadMemberMerge) replay(ctx context.Context, args *GitEvsArgs, name string) (*EvsGitReplayState, *protocol.EvsOverlay, error) {
	return self.replayRef(ctx, args, name, false, nil)
}

// A Drop also needs authenticated evidence of a deletion and its exact predecessor.
func (self *threadMemberMerge) replayRef(ctx context.Context, args *GitEvsArgs, name string, allowDeleted bool, visit func(*EvsVerifiedStatement) error) (*EvsGitReplayState, *protocol.EvsOverlay, error) {
	repo := self.vault
	id, err := repo.RefIdOf(ctx, []byte(name))
	if err != nil {
		return nil, nil, err
	}
	gate := newGitFetchGate(args, repo.repoId)
	reader := newEvsGitReplayerWith(repo, self.git.objects, &evsGitReplayOptions{
		provenance: func(ctx context.Context, ref Id, statement *EvsVerifiedStatement, metadata *protocol.EvsSealedMetadata) error {
			if err := gate.see(ctx, ref, statement.Statement, metadata); err != nil {
				return err
			}
			if self.scheduledCheck != nil && ref == id {
				if err := self.scheduledCheck(statement, metadata); err != nil {
					return err
				}
			}
			if visit != nil && ref == id {
				return visit(statement)
			}
			return nil
		},
	})
	defer reader.release()
	reader.reading(args.Evs.pins.beginRead(repo.repoId, id))
	head, err := repo.pinnedHead(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if head.Version == 0 || head.Gap || protocol.EvsRefMode(head.Head.GetRefMode()) != protocol.EvsRefMode_EVS_REF_GIT {
		return nil, nil, ErrEvsGitRef
	}
	ref := reader.ref(head)
	if err := reader.replay(ctx, ref, head.Version); err != nil {
		return nil, nil, err
	}
	if err := reader.finish(ctx, ref); err != nil {
		return nil, nil, err
	}
	if err := reader.finishSources(ctx); err != nil {
		return nil, nil, err
	}
	if len(ref.name) == 0 {
		ref.name, err = repo.prefixRefName(ctx, id)
		if err != nil {
			return nil, nil, err
		}
	}
	held := ref.kept()
	if gate.tainted && !self.untrusted || held.StoppedAt != 0 || !allowDeleted && held.Tip == nil || held.Passed != head.Version || held.Chain != head.Chain ||
		held.RefId != id || !bytes.Equal(held.Name, []byte(name)) {
		return nil, nil, fmt.Errorf("%w: incomplete replay (untrusted %t, stopped %t, tip %t, version %t, chain %t, id %t, name %t)", ErrThreadReviewChanged, gate.tainted, held.StoppedAt != 0, held.Tip != nil, held.Passed == head.Version, held.Chain == head.Chain, held.RefId == id, bytes.Equal(held.Name, []byte(name)))
	}
	return held, head.Head.GetBase(), nil
}

// The branch is reconstructible from the run id. Never accept a model-supplied workspace or branch.
func (self *threadMemberFinish) read(ctx context.Context, v *ThreadVersion) (*threadMemberMerge, error) {
	if v == nil || v.Thread == nil {
		return nil, ErrThreadInvalid
	}
	if self.container != nil {
		return self.container.read(ctx, v, self.settings)
	}
	t := v.Thread
	if self.program != nil {
		if !self.program.observed() || self.program.version.EntryId != v.EntryId || self.program.version.Thread.Id != t.Id ||
			self.program.current(ctx) != nil {
			return nil, ErrProgramScheduleRefused
		}
	} else if !t.Found || v.Flagged || v.Forked || t.Source.Kind != ThreadSourceRun || t.What != ThreadWhatWorkspace || t.Source.RunId == nil ||
		t.Source.AgentId == nil || t.Where.Oid == nil || t.Where.Branch != "ur/"+threadReviewId(*t.Source.RunId)+"/open" {
		return nil, ErrThreadReviewChanged
	}
	url, err := ParseGitRemoteUrl(t.Where.Repository)
	if err != nil {
		return nil, err
	}
	args, client, err := self.access(ctx, v)
	if err != nil {
		return nil, err
	}
	if args == nil || args.Evs == nil || client == (Id{}) {
		return nil, ErrGitNotConnected
	}
	snapshot := &threadMemberMerge{git: newThreadMergeRepository(nil, self.settings.ArchiveByteCount), vault: args.Evs.Repo(url.RepoId), client: client}
	verifiedSource := false
	if self.program != nil {
		snapshot.scheduledCheck = func(statement *EvsVerifiedStatement, meta *protocol.EvsSealedMetadata) error {
			if err := self.program.checkPush(statement, meta); err != nil {
				return err
			}
			verifiedSource = true
			return nil
		}
	}
	snapshot.branch, _, err = snapshot.replay(ctx, args, t.Where.Branch)
	snapshot.scheduledCheck = nil
	if self.program != nil && !verifiedSource {
		return nil, ErrThreadReviewChanged
	}
	if err != nil {
		return nil, err
	}
	if *snapshot.branch.Tip != *t.Where.Oid {
		return nil, fmt.Errorf("wrong saved tip: %w", ErrThreadReviewChanged)
	}
	snapshot.target, snapshot.overlay, err = snapshot.replay(ctx, args, string(EvsMainRefName))
	if err != nil {
		return nil, err
	}
	merged, err := newGitMergeGraph(snapshot.git.objects).reaches(ctx, *snapshot.target.Tip, *snapshot.branch.Tip)
	if err != nil {
		return nil, errors.Join(err, ErrThreadReviewChanged)
	}
	if merged {
		return nil, &threadFinishHeldError{target: *snapshot.target.Tip}
	}
	snapshot.updated, snapshot.conflict, snapshot.tree, err = threadMergeResult(ctx, snapshot.git, *snapshot.branch.Tip, *snapshot.target.Tip)
	if err != nil {
		return nil, err
	}
	return snapshot, nil
}

// Reconstruct the actual step from verified facts, including the target and the saved tip. The
// original run is the stable identity of the saved work. No attached session takes this permission.
func (self *threadMemberFinish) Inspect(ctx context.Context, v *ThreadVersion, practice string) (*ThreadFinishStep, error) {
	snap, err := self.read(ctx, v)
	if err != nil {
		return nil, err
	}
	if practice == "" {
		practice, err = threadMergePractice(ctx, snap.git, *snap.target.Tip, nil, false, self.settings.Scan.PatchCommitCount)
		if err != nil {
			return nil, err
		}
	}
	if practice == ThreadFinishPull {
		if self.container != nil {
			return nil, errThreadContainerPull
		}
		return nil, ErrThreadNeedsOwner
	}
	self.version = v
	t := v.Thread
	step := &ThreadFinishStep{Thread: threadReviewId(t.Id), Version: threadReviewId(v.EntryId), Repository: t.Where.Repository,
		Branch: t.Where.Branch, Tip: snap.branch.Tip.String(), Target: string(snap.target.Name), Base: snap.target.Tip.String(),
		Remote: "origin", Destination: t.Where.Repository, Practice: practice, Update: snap.updated, Conflict: snap.conflict,
		Run: threadReviewId(*t.Source.RunId), Where: "Harness on this device", Checks: []string{"Verify both signed tips and parse each changed file supported by the local Harness"}}
	if self.container != nil {
		self.container.describe(step)
	}
	return step, nil
}

// A conflict is left to the person. The local profile has no shell, and will never invoke a
// repository-provided test command or an external credential helper.
func (self *threadMemberFinish) Prepare(ctx context.Context, s ThreadFinishStep, permit *ThreadFinishPermit) error {
	if permit != nil || self.version == nil || s.Practice != ThreadFinishMerge {
		return ErrThreadReviewChanged
	}
	snap, err := self.read(ctx, self.version)
	if err != nil {
		return err
	}
	if !self.basedOn(s, snap.target) || s.Tip != snap.branch.Tip.String() || s.Target != string(snap.target.Name) ||
		s.Branch != string(snap.branch.Name) || s.Repository != self.version.Thread.Where.Repository || s.Destination != self.destination(s) ||
		s.Update != snap.updated || s.Conflict || snap.conflict {
		return ErrThreadReviewChanged
	}
	if self.container != nil && (s.Content != "" || len(self.container.commit) != 0) &&
		(s.Content != self.container.inventory || !slices.Equal(s.Commit, self.container.commit)) {
		return ErrThreadReviewChanged
	}
	self.checked = false
	self.prepared = snap
	return nil
}

// Whether target stands where s was reviewed to merge: at the reviewed commit, or for a linked step at the merge of the
// step before it, on the ref that merge was published to (QD-2162).
func (self *threadMemberFinish) basedOn(s ThreadFinishStep, target *EvsGitReplayState) bool {
	if s.After == "" || self.prior == nil {
		return s.After == "" && self.prior == nil && s.Base == target.Tip.String()
	}
	return s.After == self.prior.step.Thread && s.Base == self.prior.step.Base && target.RefId == self.prior.publication && *target.Tip == self.prior.commit
}

// See threadFinishMerger.
func (self *threadMemberFinish) follow(prior *threadFinishPredecessor) {
	self.prior = prior
}

// A scheduled program's own Finish is one step under its standing approval, and never one of a person's batch. See
// threadFinishFollower.
func (self *threadMemberFinish) linkableThreadFinish(first, next ThreadFinishStep) bool {
	return self.program == nil && self.version != nil && threadReviewId(self.version.Thread.Id) == next.Thread && first.Session == "" && next.Session == ""
}

// The ref the merge at commit was published to, while it still stands there as this device left it.
func (self *threadMemberFinish) checkedThreadFinish(ctx context.Context, step ThreadFinishStep, commit EvsGitOid) (Id, error) {
	if self.published == nil || self.prepared == nil || self.version == nil || threadReviewId(self.version.Thread.Id) != step.Thread || *self.published.Tip != commit {
		return Id{}, ErrThreadReviewChanged
	}
	head, err := self.prepared.vault.readHeadAlone(ctx, self.published.RefId, true)
	if err != nil {
		return Id{}, err
	}
	if head.Version != self.published.Passed || head.Chain != self.published.Chain || head.Gap {
		return Id{}, ErrThreadReviewChanged
	}
	return self.published.RefId, nil
}

// Where s is published: the repository itself, or the origin a container's repository names.
func (self *threadMemberFinish) destination(s ThreadFinishStep) string {
	if self.container != nil {
		return self.container.remote
	}
	return s.Repository
}

// Independently check the exact merged tree. Skip deleted files and unchanged input. A blob of an
// unexpected kind or an unrecognized symlink is not a successful check.
func (self *threadMemberFinish) Check(ctx context.Context, step ThreadFinishStep) (int, error) {
	self.checked = false
	snap := self.prepared
	if snap == nil || snap.tree == (EvsGitOid{}) {
		return 0, ErrThreadReviewChanged
	}
	head, err := snap.git.objects.ReadCommit(ctx, *snap.target.Tip)
	if err != nil {
		return 0, err
	}
	prior, err := snap.git.diffTreeSides(ctx, &head.TreeOid)
	if err != nil {
		return 0, err
	}
	current, err := snap.git.diffTreeSides(ctx, &snap.tree)
	if err != nil {
		return 0, err
	}
	failed := 0
	for _, name := range slices.Sorted(maps.Keys(current)) {
		file := current[name]
		if old := prior[name]; old != nil && old.oid == file.oid && old.mode == file.mode {
			continue
		}
		if file.mode != EvsGitModeFile && file.mode != EvsGitModeExecutable {
			return 0, ErrThreadNeedsOwner
		}
		kind, data, err := snap.git.objects.ReadGitObject(ctx, file.oid)
		if err != nil || kind != evsGitBlobKind {
			return 0, errors.Join(err, ErrThreadReviewChanged)
		}
		if _, err := harnessParseFile(name, data); err != nil {
			failed++
		}
	}
	self.checked = failed == 0
	return failed, nil
}

// Recheck both heads and the active member before signing. The publish attempt must still be a
// compare-and-swap of this reviewed target. Never rebase a changed destination inside the effect.
func (self *threadMemberFinish) current(ctx context.Context) error {
	if self.program != nil {
		if err := self.program.current(ctx); err != nil {
			return err
		}
	}
	snap := self.prepared
	args, client, err := self.access(ctx, self.version)
	if err != nil {
		return err
	}
	if client != snap.client || args == nil || args.Evs != snap.vault.client {
		return ErrSidecarApprovalAuthority
	}
	for _, ref := range []*EvsGitReplayState{snap.branch, snap.target} {
		if self.container != nil && ref.Passed == 0 {
			// the container's branch, not pushed yet
			continue
		}
		head, err := snap.vault.readHeadAlone(ctx, ref.RefId, true)
		if err != nil {
			return err
		}
		if head.Version != ref.Passed || head.Chain != ref.Chain || head.Gap {
			return ErrThreadReviewChanged
		}
	}
	return nil
}

// Submit exactly the checked tree as a non-fast-forward merge and verify it with the receiving reader.
func (self *threadMemberFinish) Publish(ctx context.Context, s ThreadFinishStep, permit *ThreadFinishPermit) (*ThreadFinishEvidence, error) {
	snap := self.prepared
	if !self.checked || snap == nil || permit != nil || !self.basedOn(s, snap.target) || s.Tip != snap.branch.Tip.String() {
		return nil, ErrThreadReviewChanged
	}
	self.checked = false
	if err := self.current(ctx); err != nil {
		return nil, err
	}
	if self.container != nil {
		if err := self.container.publish(ctx, self.version, snap); err != nil {
			return nil, err
		}
	}
	source := newGitPushSource(snap.git.objects)
	states := map[Id]*EvsGitReplayState{snap.branch.RefId: snap.branch, snap.target.RefId: snap.target}
	state, err := newGitReplaySourceState(ctx, source, states)
	if err != nil {
		return nil, err
	}
	committer := &GitCommitter{ClientId: snap.client, Name: "Harness"}
	tip := *snap.branch.Tip
	if snap.updated {
		tip, err = snap.git.writeMergeCommit(snap.tree, []EvsGitOid{tip, *snap.target.Tip}, "Update "+s.Branch, committer)
		if err != nil {
			return nil, err
		}
	}
	merged, err := snap.git.writeMergeCommit(snap.tree, []EvsGitOid{*snap.target.Tip, tip}, "Finish "+s.Branch, committer)
	if err != nil {
		return nil, err
	}
	update := &EvsGitPublishArgs{Repo: snap.vault, Source: source, State: state, Base: snap.overlay, RefName: snap.target.Name, RunTainted: snap.untrusted,
		BaseVersion: snap.target.Passed, BaseChain: snap.target.Chain, Old: snap.target.Tip, New: &merged,
		OnAttempt: func(attempt *EvsGitPublishAttempt) error {
			if attempt == nil || attempt.BaseVersion != snap.target.Passed || attempt.BaseChain != snap.target.Chain ||
				!gitOidEqual(attempt.Old, snap.target.Tip) || !gitOidEqual(attempt.New, &merged) {
				return ErrThreadReviewChanged
			}
			return self.current(ctx)
		}}
	if self.program != nil {
		agent := self.program.running.AgentId()
		update.AgentId = &agent
		if err := self.program.current(ctx); err != nil {
			return nil, err
		}
	}
	pushed, err := EvsGitPublish(ctx, update)
	if err != nil {
		return nil, err
	}
	args, _, err := self.access(ctx, self.version)
	if err != nil {
		return nil, err
	}
	after, _, err := snap.replay(ctx, args, string(snap.target.Name))
	if err != nil || pushed == nil || after.Passed != pushed.Version || *after.Tip != merged {
		return nil, errors.Join(err, ErrThreadReviewChanged)
	}
	self.published = after
	return &ThreadFinishEvidence{Merged: true, Commit: &merged}, nil
}

// See threadFinishSettler.
func (self *threadMemberFinish) settle(ctx context.Context, version *ThreadVersion) {
	if self.container != nil {
		self.container.settle(ctx, version, self.settings)
	}
}
