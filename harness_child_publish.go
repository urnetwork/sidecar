//go:build !ios_extension && !sidecar_http && !js

// The local checkout is a child's work. Save and return it in the child's
// run, with the native git tool's profile, grant and provenance checks.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
)

// The remote-tracking ref is written only after the push has committed.
func (self *harnessAgent) trackPublishedBranch(branch harnessChildBranch) error {
	root, err := self.workspace.root.OpenRoot(gitOsName(branch.directory))
	if err != nil {
		return err
	}
	defer root.Close()
	refs := newGitRefs(&gitOsFileSystem{root: root}, DefaultGitSettings())
	tip, err := refs.Read(GitRemotePrefix + branch.name)
	if err != nil {
		return err
	}
	if tip == nil || self.parent == nil {
		return ErrGitBranchMissing
	}
	parent := self.parent
	parent.stateLock.Lock()
	defer parent.stateLock.Unlock()
	if parent.mergedTips[branch] == tip.String() {
		// a turn that changed nothing pushes the tip its parent has merged
		return nil
	}
	if parent.childTips == nil {
		parent.childTips = map[harnessChildBranch]string{}
	}
	parent.childTips[branch] = tip.String()
	return nil
}

// Resolve the original checkout under the held workspace root. The
// outcome job must never create a missing directory or open the live index.
func (self *harnessAgent) openChildMergeSource(dir string) (GitFileSystem, func() error, error) {
	root, err := self.workspace.root.OpenRoot(gitOsName(dir))
	if err != nil {
		return nil, nil, err
	}
	return &gitOsFileSystem{root: root}, root.Close, nil
}

// An unfinished job can still own the worktree. Its completion also
// delivers a new turn, which will try publication again.
func (self *harnessAgent) publishBranches(ctx context.Context) []harnessChildReport {
	self.jobs.stateLock.Lock()
	pending := self.jobs.active != 0 || len(self.jobs.queued) != 0
	self.jobs.stateLock.Unlock()
	reports := make([]harnessChildReport, 0, len(self.branches))
	for _, branch := range self.branches {
		report := harnessChildReport{Directory: branch.directory, Branch: branch.name, Status: "working"}
		if !pending {
			report.Status = self.publishBranch(ctx, branch)
		}
		reports = append(reports, report)
	}
	return reports
}

// The git that saves this child's branch: the one it declares, or in a weak harness, which starts without git and
// leaves it to be loaded (§42.7), the registry's. A child whose tools leave git out has none in either.
func (self *harnessAgent) branchGitTool() *harnessOwnTool {
	self.stateLock.Lock()
	tool, spec, ok := self.toolSet.tool(HarnessToolGit)
	self.stateLock.Unlock()
	if !ok && self.weakHarness() && (len(self.spec.Tools) == 0 || slices.Contains(self.spec.Tools, HarnessToolGit)) {
		tool, spec, ok = self.harness.tools.Tool(HarnessToolGit, self.profile)
	}
	native, builtin := tool.(*GitTool)
	if !ok || !builtin || native.harness != self.harness || !spec.BuiltIn || !slices.Contains(spec.Profiles, self.profile) {
		return nil
	}
	return &harnessOwnTool{tool: tool, spec: spec}
}

// Save unsaved files on the assigned branch only. Neither a different
// checkout nor a different remote can redirect the automatic push.
func (self *harnessAgent) publishBranch(ctx context.Context, branch harnessChildBranch) string {
	git := self.branchGitTool()
	if git == nil {
		return "git unavailable"
	}
	// a branch of an outside repository goes back to the parent here, never to the host by itself
	outside := gitHostRemote(branch.remote)
	ctx = context.WithValue(ctx, harnessOwnToolKey{}, git)
	ctx = context.WithValue(ctx, harnessBranchRemote{}, branch.remote)
	status := self.branchGit(ctx, branch, "status", "-s")
	if status == nil || status.Status == nil || status.Status.Branch != branch.name {
		return "branch unavailable"
	}
	if len(status.Status.Files) != 0 || len(status.Status.Untracked) != 0 {
		if self.branchGit(ctx, branch, "add", "-A") == nil || self.branchGit(ctx, branch, "commit", "-m", "Save child run "+self.run.Id().String()) == nil {
			return "commit failed"
		}
	}
	if outside {
		if err := self.returnBranch(ctx, branch); err != nil {
			return "return failed"
		}
		return "returned"
	}
	if self.branchGit(ctx, branch, "push", "-u", "origin", branch.name) == nil {
		return "push failed"
	}
	if err := self.trackPublishedBranch(branch); err != nil {
		return "push unverified"
	}
	return "pushed"
}

// Run one command synchronously. Publication reports no success until
// the native tool has returned its own successful exit status.
func (self *harnessAgent) branchGit(ctx context.Context, branch harnessChildBranch, argv ...string) *GitToolDetails {
	args, err := json.Marshal(map[string][]string{"args": append([]string{"-C", branch.directory}, argv...)})
	if err != nil || ctx.Err() != nil {
		return nil
	}
	call := &HarnessPiToolCall{Id: NewId().String(), Name: HarnessToolGit, Arguments: args}
	result := self.invokeCall(ctx, self.run, call, args, nil)
	details := &GitToolDetails{}
	if result.isError || json.Unmarshal(result.details, details) != nil || details.Command != argv[0] || details.ExitCode != 0 {
		return nil
	}
	return details
}
