//go:build !ios_extension && !sidecar_http

// A Harness run's outside git repositories (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): the run as gitHostOpen asks it,
// over its file (record_run_git_host.go). Nothing here is reached from a tool's arguments: the person's choice comes
// with the agent's start alone, and a repository is noted as opened by gitHostOpen alone, once the host has proved who
// it is.

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// A run whose store keeps no outside repositories: every one is refused.
var ErrHarnessGitHostRun = errors.New("harness: this run can't use outside git hosts")

// A run store that keeps outside repositories: Sidecar.Runs, or a test's.
type harnessGitHostRuns interface {
	StartGitHosts(ctx context.Context, runId Id, start *RunGitHostStart) error
	OpenGitHost(ctx context.Context, runId Id, name string) error
	GitHosts(runId Id) (repositories []RunGitHostRepository, opened []string, err error)
}

var (
	_ harnessGitHostRuns = (*RunStore)(nil)
	_ harnessGitHostRuns = (*harnessSidecarRuns)(nil)
	_ gitHostRun         = (*HarnessRun)(nil)
)

// StartGitHosts, on the network's store.
func (self *harnessSidecarRuns) StartGitHosts(ctx context.Context, runId Id, start *RunGitHostStart) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.StartGitHosts(ctx, runId, start)
}

// OpenGitHost, on the network's store.
func (self *harnessSidecarRuns) OpenGitHost(ctx context.Context, runId Id, name string) error {
	runs, err := self.store()
	if err != nil {
		return err
	}
	return runs.OpenGitHost(ctx, runId, name)
}

// GitHosts, on the network's store.
func (self *harnessSidecarRuns) GitHosts(runId Id) ([]RunGitHostRepository, []string, error) {
	runs, err := self.store()
	if err != nil {
		return nil, nil, err
	}
	return runs.GitHosts(runId)
}

// Whether the person's choice in a spec names repositories, each in its one form.
func harnessGitHostsHold(spec *HarnessAgentSpec) bool {
	settings := DefaultGitHostSettings()
	return len(spec.GitHostRepositories) <= settings.RepositoryCount && !slices.ContainsFunc(spec.GitHostRepositories, func(name string) bool {
		return !gitHostNameHolds(name, settings)
	})
}

// What an agent's run starts with: the person's choice, the repositories of the run it continues, and its parent's. A
// scheduled program's are those of the approval it runs under, whatever its spec says.
func (self *harnessAgentStart) gitHosts(spec *HarnessAgentSpec, scheduled *programScheduledRun) *RunGitHostStart {
	start := &RunGitHostStart{Chosen: spec.GitHostRepositories}
	if scheduled != nil {
		start.Chosen = scheduled.gitRepositories
	}
	if self.continuation != nil {
		start.FromRunId = self.continuation.ParentRunId
	}
	if self.parent != nil {
		start.ParentRunId = self.parent.run.Id()
	}
	if len(start.Chosen) == 0 && start.FromRunId == (Id{}) && start.ParentRunId == (Id{}) {
		return nil
	}
	return start
}

// Writes what the run starts with into its file. A store that keeps none has none to give either.
func (self *HarnessRun) startGitHosts(ctx context.Context, start *RunGitHostStart) error {
	runs, ok := self.runs.(harnessGitHostRuns)
	if !ok {
		return nil
	}
	return runs.StartGitHosts(ctx, self.runId, start)
}

// Gives the run a repository the person said yes to.
func (self *HarnessRun) allowGitHost(ctx context.Context, name string) error {
	if _, ok := self.runs.(harnessGitHostRuns); !ok {
		return ErrHarnessGitHostRun
	}
	return self.startGitHosts(ctx, &RunGitHostStart{Chosen: []string{name}})
}

// Whether the run is a scheduled program's, a child of one, or one of those opened again.
func (self *HarnessRun) Scheduled() bool {
	return self.scheduleRestricted
}

// Whether the run has opened the repository called name, or the person chose it for the run.
func (self *HarnessRun) GitHostOpened(name string) (bool, error) {
	runs, ok := self.runs.(harnessGitHostRuns)
	if !ok {
		return false, ErrHarnessGitHostRun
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

// The outside repositories the run's session has opened, for a push's card.
func (self *HarnessRun) gitHostsRead() ([]string, error) {
	runs, ok := self.runs.(harnessGitHostRuns)
	if !ok {
		return nil, ErrHarnessGitHostRun
	}
	_, opened, err := runs.GitHosts(self.runId)
	return opened, err
}

// Taints the run and notes the repository as opened, both durable before this returns: what the host sends may be
// anyone's words.
func (self *HarnessRun) OpenGitHost(ctx context.Context, name string) error {
	runs, ok := self.runs.(harnessGitHostRuns)
	if !ok {
		return ErrHarnessGitHostRun
	}
	if err := self.Taint(ctx, RunTaintUntrustedData); err != nil {
		return err
	}
	return runs.OpenGitHost(ctx, self.runId, name)
}
