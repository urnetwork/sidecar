//go:build linux && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && sidecar_e2e && sidecar_pending && sidecar_localstack && sidecar_testhooks

// A recorded harness session that takes a Finish run, for the case that finishes a person's work in one. No release has
// an adapter that carries a Finish into a live session, and none is made here: the test plays the session, and all that
// stands before it is the product's own, the preview, the approval, the reservation of the session, the permit its hook
// asks on every command, and the reading back of what a merge or a push left.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
)

// What the session's checkout and its host are now.
type RecordedFinishSite struct {
	// The branch work merges into, the remote it is pushed to and that remote's repository, with no credential.
	Target      string
	Remote      string
	Destination string
	// The commits the host has the two branches at, in hex; empty for a branch it has not.
	TargetTip string
	BranchTip string
	// Whether the person's connection can open a pull request there, and the heads of those the host merged.
	CanOpenPull bool
	MergedPulls []string
	// What the run checks its work with.
	Checks []string
}

// One run as the session was given it.
type RecordedFinishRun struct {
	Id      Id
	Session string
	Step    ThreadFinishStep
}

// The session as the test plays it.
type RecordedFinishSession interface {
	// Reads the checkout and its host for a branch, and changes neither.
	Inspect(ctx context.Context, repository string, branch string) (*RecordedFinishSite, error)
	// The run reaches the session, which goes to the run's branch.
	Start(ctx context.Context, run *RecordedFinishRun) error
	// Runs one of the run's commands. The session asks its person first unless its hook allowed it.
	Command(ctx context.Context, run *RecordedFinishRun, argv []string, allowed bool) error
	// Whether the person accepted that commit as the resolution of the run's conflict.
	Resolution(ctx context.Context, run *RecordedFinishRun, commit string) error
	// Runs the checks and answers how many fail.
	Check(ctx context.Context, run *RecordedFinishRun) (int, error)
	// Opens the pull request of the pushed branch, and names it "acme/api#12".
	OpenPull(ctx context.Context, run *RecordedFinishRun) (string, error)
	// The run is over.
	Stop(run *RecordedFinishRun)
}

// Hands every Finish of harness's to the recorded session, in the sessions host opened.
func InstallRecordedFinishForTest(harness *Harness, host *AttachedHarnessHost, session RecordedFinishSession) error {
	if harness == nil || harness.threads == nil || host == nil || session == nil {
		return errAttachedSession
	}
	work := &harness.threads.work
	if work.runner != nil || work.drops == nil {
		return errors.New("the harness already finishes work, or keeps no threads")
	}
	adapter := &recordedFinishAdapter{threads: harness.threads, session: session, revision: NewId(), heads: map[string]threadAttachedHead{}}
	runner, err := newThreadAttachedRunner(host, adapter, harness.threads.store.Settings())
	if err != nil {
		return err
	}
	work.runner = runner
	return nil
}

// The adapter between the product's runner and the recording. Safe for concurrent use by several repositories.
type recordedFinishAdapter struct {
	threads *harnessThreads
	session RecordedFinishSession
	// of the login, the binary and the checkouts, which a recording never changes
	revision Id

	stateLock sync.Mutex
	// each branch at its destination as last seen, by the two
	heads map[string]threadAttachedHead
}

var _ threadAttachedAdapter = (*recordedFinishAdapter)(nil)

// The run as the session is given it, with its own copy of the step.
func (self *recordedFinishAdapter) run(proof attachedFinishProof, step ThreadFinishStep) *RecordedFinishRun {
	return &RecordedFinishRun{Id: proof.Run, Session: proof.Session, Step: copyThreadAttachedStep(step)}
}

// The commit in hex, zero for none.
func recordedFinishCommit(text string) (EvsGitOid, error) {
	if text == "" {
		return EvsGitOid{}, nil
	}
	return evsGitOidDecodeHex([]byte(text))
}

// A branch at its destination, under a new revision each time it is seen elsewhere.
func (self *recordedFinishAdapter) head(destination string, branch string, tip string) (threadAttachedHead, error) {
	commit, err := recordedFinishCommit(tip)
	if err != nil {
		return threadAttachedHead{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	name := destination + " " + branch
	head, seen := self.heads[name]
	if !seen || head.Commit != commit {
		head = threadAttachedHead{Commit: commit, Revision: NewId()}
		self.heads[name] = head
	}
	return head, nil
}

// What the test says of the thread's branch and its host, in the session the thread is bound to. ErrThreadNoSession for a
// fresh one, which a recording never opens.
func (self *recordedFinishAdapter) inspectSite(ctx context.Context, target attachedFinishTarget, binding attachedFinishBinding) (*threadAttachedSite, error) {
	if binding.Fresh {
		// a recording opens no second session beside a busy one
		return nil, ErrThreadNoSession
	}
	store, err := self.threads.work.drops.store()
	if err != nil {
		return nil, err
	}
	version, err := store.Get(ctx, target.Thread)
	if err != nil {
		return nil, err
	}
	branch := version.Thread.Where.Branch
	found, err := self.session.Inspect(ctx, target.Repository, branch)
	if err != nil {
		return nil, err
	}
	site := &threadAttachedSite{Binding: binding, Session: binding.Session, Process: binding.Process, Revision: self.revision,
		Where:  attachedDisplayName(binding.Harness) + " on " + self.threads.work.drops.deviceName(binding.Device),
		Branch: found.Target, Remote: found.Remote, Destination: found.Destination, CanOpenPull: found.CanOpenPull, Checks: slices.Clone(found.Checks)}
	if site.Heads.Target, err = self.head(found.Destination, found.Target, found.TargetTip); err != nil {
		return nil, err
	}
	if site.Heads.Branch, err = self.head(found.Destination, branch, found.BranchTip); err != nil {
		return nil, err
	}
	for _, text := range found.MergedPulls {
		tip, err := recordedFinishCommit(text)
		if err != nil {
			return nil, err
		}
		site.Pulls = append(site.Pulls, ThreadPullRequest{Tip: tip, Merged: true})
	}
	return site, nil
}

// Gives the run to the session.
func (self *recordedFinishAdapter) start(ctx context.Context, proof attachedFinishProof, _ threadAttachedSite, step ThreadFinishStep) error {
	return self.session.Start(ctx, self.run(proof, step))
}

// Asks authorize for the command first, as the session's hook does, and gives the session the command with the answer.
func (self *recordedFinishAdapter) command(ctx context.Context, proof attachedFinishProof, step ThreadFinishStep, command threadAttachedCommand,
	authorize func(ProcessIdentity, Id, string, string, []string) (bool, error)) error {
	allowed, err := authorize(proof.Source.Process, proof.Run, proof.Session, proof.Directory, command.Args)
	if err != nil {
		return err
	}
	return self.session.Command(ctx, self.run(proof, step), slices.Clone(command.Args), allowed)
}

// Asks whether the person accepted commit as the resolution of the run's conflict.
func (self *recordedFinishAdapter) confirmResolution(ctx context.Context, proof attachedFinishProof, step ThreadFinishStep, commit EvsGitOid, _ EvsGitOid) error {
	return self.session.Resolution(ctx, self.run(proof, step), commit.String())
}

// Has the session run the checks, and answers how many fail.
func (self *recordedFinishAdapter) checks(ctx context.Context, proof attachedFinishProof, step ThreadFinishStep) (int, error) {
	return self.session.Check(ctx, self.run(proof, step))
}

// What the host then has, never the session's own word for it.
func (self *recordedFinishAdapter) publish(ctx context.Context, proof attachedFinishProof, step ThreadFinishStep) (*ThreadFinishEvidence, error) {
	run := self.run(proof, step)
	if step.Practice == ThreadFinishPull {
		pull, err := self.session.OpenPull(ctx, run)
		if err != nil {
			return nil, err
		}
		return &ThreadFinishEvidence{PullRequest: pull}, nil
	}
	found, err := self.session.Inspect(ctx, step.Repository, step.Branch)
	if err != nil {
		return nil, err
	}
	commit, err := recordedFinishCommit(found.TargetTip)
	if err != nil {
		return nil, err
	}
	return &ThreadFinishEvidence{Commit: &commit, Merged: true}, nil
}

// Tells the session that the run is over.
func (self *recordedFinishAdapter) stop(proof attachedFinishProof) {
	self.session.Stop(&RecordedFinishRun{Id: proof.Run, Session: proof.Session})
}
