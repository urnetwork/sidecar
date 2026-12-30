// The outside git repositories of a run (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner decision 1146), in its file
// beside its taint: those the person chose for it where they started it, and those it opened. A tainted run opens these
// and no other without the person's word, so an agent that something it read turned against its person can't open
// another of their repositories.
//
//	chosen    the person's own choice where a session is started or a program is scheduled. What a prompt, a tool or
//	          an agent's file says is never one
//	opened    noted, fsynced, before the first byte of the repository is read
//	shared    a child starts with its parent's and a continued run with the one before it. What a child opens is noted
//	          in every run above it too, since what the child read comes back to them: a push names all that its
//	          session has read
//	skills    a run that goes on with an earlier one goes by its choice of the skill library and of
//	          the report of missing commands too (skill_library.go, missing_commands.go)
//	unread    a file that doesn't read holds no repository, and the caller refuses

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// More runs above one another than any session has, as files that name each other would make.
var errRunSessionDepth = errors.New("the runs above this one don't end")

// One outside git repository of a run.
type RunGitHostRepository struct {
	// Its host and path, as GitHostAddress.Name answers them.
	Name string `json:"name"`
	// Whether the run, or one below it, has opened it; false for one that is only chosen.
	Opened bool `json:"opened,omitempty"`
}

// What a run starts with.
type RunGitHostStart struct {
	// The person's choice.
	Chosen []string
	// The run whose repositories it takes over, zero for none.
	FromRunId Id
	// The run that launched it, zero for none.
	ParentRunId Id
}

// Puts a repository among repositories, or notes it as opened there.
func runGitHostAdd(repositories []RunGitHostRepository, name string, opened bool) []RunGitHostRepository {
	at := slices.IndexFunc(repositories, func(held RunGitHostRepository) bool { return held.Name == name })
	if at < 0 {
		return append(repositories, RunGitHostRepository{Name: name, Opened: opened})
	}
	repositories[at].Opened = repositories[at].Opened || opened
	return repositories
}

// Writes what a run starts with, or is given by the person later, into its file: it takes nothing away.
func (self *RunStore) StartGitHosts(ctx context.Context, runId Id, start *RunGitHostStart) error {
	held := []RunGitHostRepository{}
	above := []Id{}
	var library, report *bool
	for _, name := range start.Chosen {
		held = runGitHostAdd(held, name, false)
	}
	for _, id := range []Id{start.FromRunId, start.ParentRunId} {
		if id == (Id{}) {
			continue
		}
		run, err := self.Get(id)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return err
		}
		for _, repository := range run.GitHostRepositories {
			held = runGitHostAdd(held, repository.Name, repository.Opened)
		}
		if id == start.FromRunId {
			library, report = run.SkillLibrary, run.ReportMissingCommands
		}
		if id == start.ParentRunId {
			above = append(append(above, id), run.GitHostRunIds...)
		}
	}
	if len(held) == 0 && len(above) == 0 && library == nil && report == nil {
		return nil
	}
	return self.update(ctx, runId, func(run *RunFile) {
		for _, repository := range held {
			run.GitHostRepositories = runGitHostAdd(run.GitHostRepositories, repository.Name, repository.Opened)
		}
		if 0 < len(above) {
			run.GitHostRunIds = above
		}
		if library != nil && run.SkillLibrary == nil {
			run.SkillLibrary = library
		}
		if report != nil && run.ReportMissingCommands == nil {
			run.ReportMissingCommands = report
		}
	})
}

// The run at the top of those that launched one, itself for one that the person started: whose choices a session goes by.
func (self *RunStore) TopRun(runId Id) (*RunFile, error) {
	run, err := self.Get(runId)
	if err != nil || len(run.GitHostRunIds) == 0 {
		return run, err
	}
	top, err := self.Get(run.GitHostRunIds[len(run.GitHostRunIds)-1])
	if errors.Is(err, ErrSidecarStoreAbsent) {
		// long over
		return run, nil
	}
	return top, err
}

// How many runs above one another a session is followed through, far more than agents nest.
const runSessionMaxDepth = 64

// The session a run is of, by the run at its top, which every run below it answers too: those that launched it, and for a
// connected harness's subagent the session that asked for it. A run with none above it is its own. One whose asker's file
// this store doesn't hold is too, so nothing that holds for a session reaches it from there.
func (self *RunStore) Session(runId Id) (Id, error) {
	run, err := self.Get(runId)
	if err != nil {
		return Id{}, err
	}
	for range runSessionMaxDepth {
		launched := 0 < len(run.GitHostRunIds)
		above := run.RunId
		if launched {
			above = run.GitHostRunIds[len(run.GitHostRunIds)-1]
		} else if run.Asker != nil && run.Asker.RunId != nil {
			above = *run.Asker.RunId
		}
		if above == run.RunId {
			return run.RunId, nil
		}
		next, err := self.Get(above)
		switch {
		case errors.Is(err, ErrSidecarStoreAbsent) && launched:
			// the run at the top is long over: its id still names the session
			return above, nil
		case errors.Is(err, ErrSidecarStoreAbsent):
			return run.RunId, nil
		case err != nil:
			return Id{}, err
		}
		run = next
	}
	return Id{}, errRunSessionDepth
}

// Notes that a run opens the repository called name, in its file and in those of the runs above it, durable when this
// returns.
func (self *RunStore) OpenGitHost(ctx context.Context, runId Id, name string) error {
	run, err := self.Get(runId)
	if err != nil {
		return err
	}
	for _, id := range append([]Id{runId}, run.GitHostRunIds...) {
		held, err := self.Get(id)
		if id != runId && errors.Is(err, ErrSidecarStoreAbsent) {
			// a run above it that is long over
			continue
		}
		if err != nil {
			return err
		}
		if slices.Contains(held.GitHostRepositories, RunGitHostRepository{Name: name, Opened: true}) {
			continue
		}
		if err := self.update(ctx, id, func(run *RunFile) {
			run.GitHostRepositories = runGitHostAdd(run.GitHostRepositories, name, true)
		}); err != nil {
			return err
		}
	}
	return nil
}

// The outside repositories of a run, and those its session has opened: the run at its top knows every one.
func (self *RunStore) GitHosts(runId Id) (repositories []RunGitHostRepository, opened []string, err error) {
	run, err := self.Get(runId)
	if err != nil {
		return nil, nil, err
	}
	session := slices.Clone(run.GitHostRepositories)
	if 0 < len(run.GitHostRunIds) {
		top, err := self.Get(run.GitHostRunIds[len(run.GitHostRunIds)-1])
		if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return nil, nil, err
		}
		if err == nil {
			session = append(session, top.GitHostRepositories...)
		}
	}
	for _, repository := range session {
		if repository.Opened && !slices.Contains(opened, repository.Name) {
			opened = append(opened, repository.Name)
		}
	}
	return run.GitHostRepositories, opened, nil
}
