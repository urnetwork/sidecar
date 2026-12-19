//go:build !ios_extension && !sidecar_http

// A preserved Harness workspace lives only on the signed run branch in EVS. Its deletion and recovery
// use the same replay, publication and inventory checks as a Finish and a holder-local Drop.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Re-resolve the current member device and the live writer on every attempt.
type threadDropMemberAccess func(context.Context, *Thread) (*GitEvsArgs, Id, error)

// The current holder must have produced the record, and still be able to open the same workspace.
func (self *harnessThreads) dropMemberAccess(ctx context.Context, t *Thread) (*GitEvsArgs, Id, error) {
	host, ok := self.store.(*harnessSidecarThreads)
	if !ok {
		return nil, Id{}, ErrThreadVaultUnavailable
	}
	store, err := host.opened()
	if err != nil {
		return nil, Id{}, err
	}
	versions, syncErr, err := store.newest(ctx)
	if err != nil || syncErr != nil {
		return nil, Id{}, errors.Join(err, syncErr)
	}
	v := versions[t.Id]
	place, _, err := host.archivePlace()
	if err != nil || v == nil || v.WriterSidecarId != place.Holder || !v.Thread.Found || v.Thread.Source.RunId == nil ||
		t.Source.RunId == nil || *v.Thread.Source.RunId != *t.Source.RunId || v.Thread.Where.Repository != t.Where.Repository ||
		v.Thread.Where.Branch != t.Where.Branch || !gitOidEqual(v.Thread.Where.Oid, t.Where.Oid) {
		return nil, Id{}, ErrThreadReviewChanged
	}
	args, id, err := self.memberAccess(ctx, v)
	if err != nil {
		return nil, Id{}, err
	}
	url, err := ParseGitRemoteUrl(t.Where.Repository)
	if err != nil {
		return nil, Id{}, err
	}
	// The saved branch is a shared ref. EVS requires an administrator for its deletion.
	if err := harnessDesignAllow(self.harness.network, self.harness.clock.Now(), harnessDesignRepoAccess(url.RepoId, protocol.AclAction_ACL_ACTION_ADMIN)); err != nil {
		return nil, Id{}, ErrSidecarApprovalAuthority
	}
	return args, id, nil
}

// The user's branch must be the one preserved by this exact run. A deleted branch must have moved just
// once since the reviewed version, with the same immediate predecessor, writer and tip.
func (self *threadDropLocal) memberBranch(ctx context.Context, t *Thread, deleted *threadDropSnapshot) (*threadMemberMerge, *GitEvsArgs, error) {
	if self.member == nil || t == nil || !t.Found || t.What != ThreadWhatWorkspace || t.Where.Oid == nil || t.Where.Worktree != "" ||
		t.Source.Kind != ThreadSourceRun || t.Source.RunId == nil || t.Source.AgentId == nil ||
		t.Where.Branch != "ur/"+threadReviewId(*t.Source.RunId)+"/open" {
		return nil, nil, ErrThreadReviewChanged
	}
	args, client, err := self.member(ctx, t)
	if err != nil {
		return nil, nil, err
	}
	if args == nil || args.Evs == nil || client == (Id{}) {
		return nil, nil, ErrThreadVaultUnavailable
	}
	url, err := ParseGitRemoteUrl(t.Where.Repository)
	if err != nil {
		return nil, nil, err
	}
	snap := &threadMemberMerge{git: newThreadMergeRepository(nil, self.settings.ArchiveByteCount), vault: args.Evs.Repo(url.RepoId), client: client}
	var ownerVersion uint64
	predecessor := false
	snap.branch, snap.overlay, err = snap.replayRef(ctx, args, t.Where.Branch, deleted != nil, func(statement *EvsVerifiedStatement) error {
		if bytes.Equal(statement.Statement.Push.GetClientId(), client.Bytes()) {
			ownerVersion = max(ownerVersion, statement.Version)
		}
		if deleted != nil && statement.Version == deleted.BranchVersion && statement.Chain == deleted.BranchChain {
			predecessor = true
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	b := snap.branch
	if b.Passed == 0 || b.Passed != ownerVersion {
		return nil, nil, ErrThreadReviewChanged
	}
	if deleted == nil {
		if !b.Exists || !gitOidEqual(b.Tip, t.Where.Oid) {
			return nil, nil, ErrThreadReviewChanged
		}
	} else if b.Exists || b.Tip != nil || !predecessor || b.Passed != deleted.BranchVersion+1 ||
		!gitOidEqual(b.LastTip, t.Where.Oid) || deleted.Refs["refs/archive/branch"] != *t.Where.Oid {
		return nil, nil, ErrThreadReviewChanged
	}
	return snap, args, nil
}

// Only verified reachable commits of other current refs can exclude a commit from the loss preview.
func (self *threadDropLocal) inspectMember(ctx context.Context, t *Thread) (*threadDropSnapshot, error) {
	snap, args, err := self.memberBranch(ctx, t, nil)
	if err != nil {
		return nil, err
	}
	refs, err := snap.vault.ListRefs(ctx, nil)
	if err != nil {
		return nil, err
	}
	var others []EvsGitOid
	for _, head := range refs.Refs {
		id, err := IdFromBytes(head.GetRefId())
		if err != nil {
			return nil, err
		}
		if id == snap.branch.RefId || protocol.EvsRefMode(head.GetRefMode()) != protocol.EvsRefMode_EVS_REF_GIT {
			continue
		}
		name, err := snap.vault.prefixRefName(ctx, id)
		if err != nil {
			return nil, err
		}
		ref, _, err := snap.replayRef(ctx, args, string(name), true, nil)
		if err != nil {
			return nil, err
		}
		if ref.RefId != id {
			return nil, ErrThreadReviewChanged
		}
		if ref.Tip == nil || strings.HasPrefix(string(name), evsGitTagRefPrefix) {
			continue
		}
		others = append(others, *ref.Tip)
	}
	scan := &threadScan{ctx: ctx, settings: self.settings, scan: self.settings.Scan, objects: snap.git.objects,
		commits: map[EvsGitOid]*threadCommit{}, patchIds: map[EvsGitOid][]byte{}}
	tip := *snap.branch.Tip
	unique, _, err := scan.revList([]EvsGitOid{tip}, others)
	if err != nil {
		return nil, err
	}
	out := &threadDropSnapshot{What: t.What, BranchVersion: snap.branch.Passed, BranchChain: snap.branch.Chain,
		Loss: ThreadDropPreview{Repository: t.Where.Repository, Branch: t.Where.Branch, Tip: tip.String()},
		Refs: map[string]EvsGitOid{"refs/archive/branch": tip}, Objects: map[string]threadDropObject{}}
	for _, oid := range unique {
		out.Loss.Commits = append(out.Loss.Commits, oid.String())
	}
	return out, out.collect(ctx, snap.git, self.settings.ArchiveByteCount)
}

// A deletion that was superseded, even by another deletion of the same tip, is no longer ours to undo.
func (self *threadDropLocal) memberReady(ctx context.Context, t *Thread, s *threadDropSnapshot) error {
	_, _, err := self.memberBranch(ctx, t, s)
	return err
}

// Compare-and-swap one run branch. Rebuild from the sealed object closure before restoring and independently
// replay the accepted version before the caller changes the thread's state.
func (self *threadDropLocal) publishMember(ctx context.Context, t *Thread, s *threadDropSnapshot, restore bool) error {
	var deleted *threadDropSnapshot
	if restore {
		deleted = s
	} else {
		fresh, err := self.inspectMember(ctx, t)
		if err != nil {
			return err
		}
		now, err := json.Marshal(fresh)
		if err != nil {
			return err
		}
		reviewed, err := json.Marshal(s)
		if err != nil || !bytes.Equal(now, reviewed) {
			return ErrThreadReviewChanged
		}
	}
	snap, args, err := self.memberBranch(ctx, t, deleted)
	if err != nil {
		return err
	}
	b := snap.branch
	var next *EvsGitOid
	if restore {
		if err := s.walkObjects(func(oid EvsGitOid) (threadDropObject, error) {
			item := s.Objects[oid.String()]
			stored, err := snap.git.objects.WriteGitObject(item.Kind, item.Data)
			if err != nil || stored != oid {
				return item, errors.Join(err, ErrThreadReviewChanged)
			}
			return item, nil
		}); err != nil {
			return err
		}
		next = t.Where.Oid
	} else if b.Passed != s.BranchVersion || b.Chain != s.BranchChain {
		return ErrThreadReviewChanged
	}
	source := newGitPushSource(snap.git.objects)
	states := map[Id]*EvsGitReplayState{b.RefId: b}
	if snap.overlay != nil {
		base, err := IdFromBytes(snap.overlay.GetRefId())
		if err != nil || base == b.RefId {
			return ErrThreadReviewChanged
		}
		name, err := snap.vault.prefixRefName(ctx, base)
		if err != nil {
			return err
		}
		ref, _, err := snap.replayRef(ctx, args, string(name), true, nil)
		if err != nil {
			return err
		}
		if ref.RefId != base || ref.Passed < snap.overlay.GetVersion() {
			return ErrThreadReviewChanged
		}
		states[base] = ref
	}
	state, err := newGitReplaySourceState(ctx, source, states)
	if err != nil {
		return err
	}
	pushed, err := EvsGitPublish(ctx, &EvsGitPublishArgs{Repo: snap.vault, Source: source, State: state, Base: snap.overlay, RefName: b.Name,
		BaseVersion: b.Passed, BaseChain: b.Chain, Old: b.Tip, New: next, Deleted: restore, LastTip: b.LastTip,
		OnAttempt: func(a *EvsGitPublishAttempt) error {
			if a == nil || a.BaseVersion != b.Passed || a.BaseChain != b.Chain || !gitOidEqual(a.Old, b.Tip) || !gitOidEqual(a.New, next) {
				return ErrThreadReviewChanged
			}
			live, id, err := self.member(ctx, t)
			if err != nil {
				return err
			}
			if live == nil || live.Evs != args.Evs || id != snap.client {
				return ErrSidecarApprovalAuthority
			}
			return nil
		}})
	if err != nil {
		return err
	}
	if restore {
		deleted = nil
	} else {
		deleted = s
	}
	after, _, err := self.memberBranch(ctx, t, deleted)
	if err != nil {
		return err
	}
	if pushed == nil || pushed.Version != b.Passed+1 || after.branch.Passed != pushed.Version {
		return ErrThreadReviewChanged
	}
	return nil
}
