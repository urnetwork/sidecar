//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Outside git hosts for the agents of an enclave's container (DESIGN-THIRD-PASS.md entry 6, §57; owner decision 1593):
// the daemon opens them (git_host_cloud.go), and the container gets a transfer's result in its worktree. Who acts:
//
//	Harness    an agent of this enclave's own Harness, by its git tool, as on a device
//	connected  a connected harness's session, by `ur git` in the container's shell. The daemon finds its run by the
//	           calling process (enclave_container_socket.go), and what the run asks for is bound to it. The command
//	           doesn't wait for the person: it says that it waits, and the same command goes on from their answer
//	nobody     any other process there: no run, no outside host

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The run of a connected harness, by a command in its container's shell. See gitHostAgentRun.
type gitContainerRun struct {
	sidecar *Sidecar
	runId   Id
}

var _ gitHostAgentRun = (*gitContainerRun)(nil)

// Always: the container taints each run that reaches the daemon.
func (self *gitContainerRun) Tainted() bool {
	return true
}

// A connected harness's session is no schedule's.
func (self *gitContainerRun) Scheduled() bool {
	return false
}

// Whether the run has opened the repository, or the person said yes to it for the run.
func (self *gitContainerRun) GitHostOpened(name string) (bool, error) {
	runs, err := self.sidecar.Runs()
	if err != nil {
		return false, err
	}
	repositories, _, err := runs.GitHosts(self.runId)
	if err != nil {
		return false, err
	}
	for _, repository := range repositories {
		if repository.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// Taints the run and notes the repository as opened, both durable before this returns.
func (self *gitContainerRun) OpenGitHost(ctx context.Context, name string) error {
	if err := self.Taint(ctx, RunTaintUntrustedData); err != nil {
		return err
	}
	runs, err := self.sidecar.Runs()
	if err != nil {
		return err
	}
	return runs.OpenGitHost(ctx, self.runId, name)
}

// Taints the run, durable before this returns.
func (self *gitContainerRun) Taint(ctx context.Context, reason RunTaintReason) error {
	runs, err := self.sidecar.Runs()
	if err != nil {
		return err
	}
	return runs.Taint(ctx, self.runId, reason)
}

// See gitHostAgentRun.
func (self *gitContainerRun) gitHostsRead() ([]string, error) {
	runs, err := self.sidecar.Runs()
	if err != nil {
		return nil, err
	}
	_, opened, err := runs.GitHosts(self.runId)
	return opened, err
}

// See gitHostAgentRun.
func (self *gitContainerRun) allowGitHost(ctx context.Context, name string) error {
	runs, err := self.sidecar.Runs()
	if err != nil {
		return err
	}
	return runs.StartGitHosts(ctx, self.runId, &RunGitHostStart{Chosen: []string{name}})
}

// Presents an action to the gate for the run, once: see the file header's connected row.
func (self *gitContainerRun) Authorize(ctx context.Context, request *HarnessAuthorizeRequest) (*SidecarOutcome, error) {
	if request == nil || request.Action == nil || request.Action.Action == nil || request.Effect == nil || SidecarActionKind(request.Action.Action.GetKind()) != request.Kind {
		return nil, ErrSidecarActionInvalid
	}
	runId := self.runId
	action, err := NewSidecarAction(request.Action, request.PolicyRisk, request.AgentAskedRisk, &runId, nil)
	if err != nil {
		return nil, err
	}
	action.Detail, action.Uses, action.Template, action.Summary, action.Effect = request.Detail, request.Uses, request.Template, request.Summary, request.Effect
	err = self.sidecar.Authorize(ctx, action, nil)
	pending := (*ApprovalPendingError)(nil)
	if errors.As(err, &pending) {
		return nil, fmt.Errorf("git: this waits for the person's yes on one of their devices. Run the same command again once they answered: %w", err)
	}
	return action.Outcome, err
}

// What one command in the container reaches outside hosts by, nil where nobody's run stands behind it.
func (self *gitContainerTool) hostCall(ctx context.Context, call *HarnessCall, hosts gitHostSource, files GitFileSystem, dir string) *gitHostCall {
	pipe, ok := files.(*gitPipeFS)
	if hosts == nil || !ok {
		return nil
	}
	var run gitHostAgentRun
	switch {
	case call != nil && call.Run() != nil:
		run = call.Run()
	case call == nil && self.shell != nil:
		run = self.shell
	default:
		return nil
	}
	// what a child's run publishes by itself goes to its parent's remote alone, never to an outside host
	_, publishes := ctx.Value(harnessBranchRemote{}).(string)
	return &gitHostCall{
		gitHostAgentRun: run, source: hosts, directory: dir, away: publishes,
		placeOf: func(address *GitHostAddress) gitStorePlace { return pipe.hostStorePlaceOf(address.Name()) },
		mark:    func() error { return gitMarkUntrusted(files) },
	}
}
