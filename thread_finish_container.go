//go:build !ios_extension && !sidecar_http

// Finish of a branch an enclave holds (DESIGN-COMPUTE §36.12's work). The person's device merges it as it merges a run's
// preserved branch (thread_finish_evs.go): in its own memory, checked, under the one approval, published with its own
// client. The enclave gives the branch, commits what the person saw uncommitted on it, and pushes that branch alone,
// under its own client as owner decision 81 has every commit. It never moves the branch the work is merged into.
//
//	where     the origin the container's own config names, which its agents can write. So it is taken only where it is a
//	          repository in EVS that both this device and that enclave may read and write now
//	untrusted the branch comes from a container an agent shares, so the merge is published as tainted as the branch is,
//	          and no standing approval covers it
//	refused   work on the default branch itself, a detached head, a stash and a linked worktree's changes, which the
//	          bundled Git commits in no container, and an origin outside EVS, whose host has no credential here

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

var (
	// The container's repository has no origin in EVS that both ends may write.
	errThreadContainerRemote = errors.New("this branch's origin is no repository in EVS that this device and the enclave can both write")
	// The work is on no branch a merge can take, in a container or in a folder of a device.
	errThreadContainerBranch = errors.New("this work isn't on a branch of its own yet")
	// EVS holds repositories, and no pull requests.
	errThreadContainerPull = errors.New("a repository in EVS takes no pull request")
)

// Resolves the origin a container names, for work holder holds: the live client of this member's device.
type threadContainerAccess func(ctx context.Context, holder Id, address string) (*GitEvsArgs, Id, error)

// One branch of a container, as a Finish reads and publishes it.
type threadContainerBranch struct {
	files  *threadContainerFiles
	access threadContainerAccess
	// What the last read found: the origin, and the digest and paths of what is uncommitted, with its tree.
	remote    string
	inventory string
	commit    []string
	working   EvsGitOid
}

// A runner for one approved item.
func newThreadContainerFinish(files *threadContainerFiles, settings *ThreadSettings, access threadContainerAccess) *threadMemberFinish {
	container := &threadContainerBranch{files: files, access: access}
	return &threadMemberFinish{settings: settings, container: container, access: func(ctx context.Context, v *ThreadVersion) (*GitEvsArgs, Id, error) {
		return access(ctx, threadHolder(v), container.remote)
	}}
}

// Reads the branch from its container and the default branch from EVS, and merges the two in memory.
func (self *threadContainerBranch) read(ctx context.Context, v *ThreadVersion, settings *ThreadSettings) (*threadMemberMerge, error) {
	t := v.Thread
	uncommitted := t.What == ThreadWhatUncommitted
	switch t.What {
	case ThreadWhatUnmerged, ThreadWhatUnpushed, ThreadWhatChildBranch, ThreadWhatUncommitted:
	default:
		return nil, errThreadContainerBranch
	}
	if t.Source.RunId == nil {
		return nil, ErrThreadNoSession
	}
	if t.Where.Branch == "" || t.Where.Branch == string(EvsMainRefName) || t.Where.Oid == nil || uncommitted && t.Where.Worktree != t.Where.Repository {
		return nil, errThreadContainerBranch
	}
	worked, err := self.files.work(ctx, threadContainerRead, t, nil)
	if err != nil {
		return nil, err
	}
	snapshot, err := self.files.snapshot(worked, t)
	if err != nil {
		return nil, err
	}
	address, err := ParseGitRemoteUrl(worked.Remote)
	if err != nil {
		return nil, errThreadContainerRemote
	}
	args, client, err := self.access(ctx, threadHolder(v), worked.Remote)
	if err != nil || args == nil || args.Evs == nil || client == (Id{}) {
		return nil, errThreadContainerRemote
	}
	merge := &threadMemberMerge{git: newThreadMergeRepository(nil, settings.ArchiveByteCount), vault: args.Evs.Repo(address.RepoId), client: client, untrusted: true}
	merge.target, merge.overlay, err = merge.replay(ctx, args, string(EvsMainRefName))
	if err != nil {
		return nil, err
	}
	for name, object := range snapshot.Objects {
		if oid, err := merge.git.objects.WriteGitObject(object.Kind, object.Data); err != nil || oid.String() != name {
			return nil, errors.Join(err, ErrThreadReviewChanged)
		}
	}
	// the branch as the container has it: its ref in EVS is read once the enclave pushed it
	tip := *t.Where.Oid
	merge.branch = &EvsGitReplayState{Name: []byte(t.Where.Branch), Tip: &tip}
	self.remote, self.inventory, self.commit, self.working = worked.Remote, threadContainerDigest(worked.Snapshot), nil, EvsGitOid{}
	inspected := tip
	if uncommitted {
		var archived bool
		if inspected, archived = snapshot.Refs["refs/archive/working"]; !archived {
			return nil, errThreadContainerAnswer
		}
		commit, err := merge.git.objects.ReadCommit(ctx, inspected)
		if err != nil || !slices.Equal(commit.ParentOids, []EvsGitOid{tip}) {
			return nil, errors.Join(err, errThreadContainerAnswer)
		}
		self.working = commit.TreeOid
		for _, file := range snapshot.Loss.Files {
			if file.State != threadDropIgnoredState {
				self.commit = append(self.commit, file.Name)
			}
		}
		if len(self.commit) == 0 {
			return nil, ErrThreadReviewChanged
		}
	}
	merged, err := newGitMergeGraph(merge.git.objects).reaches(ctx, *merge.target.Tip, inspected)
	if err != nil {
		return nil, errors.Join(err, ErrThreadReviewChanged)
	}
	if merged {
		return nil, &threadFinishHeldError{target: *merge.target.Tip}
	}
	merge.updated, merge.conflict, merge.tree, err = threadMergeResult(ctx, merge.git, inspected, *merge.target.Tip)
	return merge, err
}

// What the sheet says of the step beside what every Finish does.
func (self *threadContainerBranch) describe(step *ThreadFinishStep) {
	step.Destination = self.remote
	step.Where = "the agents' container of " + strings.TrimSpace(HarnessSanitizeLine(self.files.name))
	step.Checks = []string{"Hold both tips to their commit ids and parse each changed file supported by the local Harness. No test is run",
		"Take the merge only from the branch that enclave pushes under its own grants, where it is exactly this one"}
	if len(self.commit) != 0 {
		step.Commit, step.Content = slices.Clone(self.commit), self.inventory
	}
}

// Has the enclave commit what the person saw and push the branch, and reads the branch back from EVS. It must be
// exactly what was approved: the tip, or one commit of the approved tree on it.
func (self *threadContainerBranch) publish(ctx context.Context, v *ThreadVersion, merge *threadMemberMerge) error {
	t := v.Thread
	if len(self.commit) != 0 {
		if _, err := self.files.work(ctx, threadContainerCommit, t, func(work *threadContainerWork) { work.Inventory = self.inventory }); err != nil {
			return err
		}
	}
	if _, err := self.files.work(ctx, threadContainerPush, t, nil); err != nil {
		return err
	}
	args, client, err := self.access(ctx, threadHolder(v), self.remote)
	if err != nil {
		return err
	}
	if client != merge.client || args == nil || args.Evs != merge.vault.client {
		return ErrSidecarApprovalAuthority
	}
	branch, _, err := merge.replay(ctx, args, t.Where.Branch)
	if err != nil {
		return err
	}
	if len(self.commit) == 0 {
		if *branch.Tip != *t.Where.Oid {
			return ErrThreadReviewChanged
		}
	} else {
		commit, err := merge.git.objects.ReadCommit(ctx, *branch.Tip)
		if err != nil || commit.TreeOid != self.working || !slices.Equal(commit.ParentOids, []EvsGitOid{*t.Where.Oid}) {
			return errors.Join(err, ErrThreadReviewChanged)
		}
	}
	merge.branch = branch
	return nil
}

// Lets the container see the merge and has the enclave look at the repository again, so the threads of other work the
// merge holds, or of a branch the commit moved, are as they stand now and not as the last run left them. An enclave whose
// agents may not read the merge keeps its refs, and the thread's own close stands (ThreadStore.File). Either may fail: the
// merge is published, and the enclave's next end check looks too.
func (self *threadContainerBranch) settle(ctx context.Context, v *ThreadVersion, settings *ThreadSettings) {
	ctx, cancel := context.WithTimeout(ctx, settings.ContainerSettleTimeout)
	defer cancel()
	if _, err := self.files.work(ctx, threadContainerFetch, v.Thread, nil); err == nil {
		self.files.look(ctx, v.Thread)
	}
}

// What a sheet says of work on no branch a merge can take: what to do first, and in which enclave or folder.
func threadNeedsBranch(where string) string {
	return fmt.Sprintf("Commit this on a branch of its own in %s, then finish that branch", where)
}

// Why a Finish of this container's work can't start now, in the person's words; "" where err is another's to say.
func (self *threadContainerFiles) finishBlocked(err error) string {
	name := strings.TrimSpace(HarnessSanitizeLine(self.name))
	switch {
	case self.gone:
		return self.unreachable("finish")
	case errors.Is(err, errThreadContainerUnreachable):
		return self.unreachable("finish")
	case errors.Is(err, errThreadContainerBranch):
		return threadNeedsBranch(name)
	case errors.Is(err, errThreadContainerPull):
		return fmt.Sprintf("A repository in EVS takes no pull request. Merge this into %s instead", EvsMainRefName)
	case errors.Is(err, errThreadContainerRemote):
		return fmt.Sprintf("Only a branch whose origin is in EVS can be finished from here. Finish this one in %s", name)
	}
	return ""
}
