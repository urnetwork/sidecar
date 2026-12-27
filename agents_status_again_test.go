//go:build !ios_extension && !sidecar_http

package sidecar

// An agent's status written again where evs refused it or another write came first.

import (
	"context"
	"errors"
	"testing"
	"time"
)

// An agents repo whose next writes evs refuses.
type testAgentStatusRefusingRepo struct {
	AgentsRepoAccess
	refusals *int
	err      error
}

// Refuses as many writes as are left to refuse.
func (self *testAgentStatusRefusingRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if 0 < *self.refusals {
		*self.refusals--
		return nil, self.err
	}
	return self.AgentsRepoAccess.WritePaths(ctx, args)
}

// Refuses the laptop's next writes with err.
func refuseTestAgentStatusWrites(env *testAgentStatusEnv, count int, err error) {
	repo := env.laptop.args.Repo
	env.laptop.args.Repo = func(repoId Id) AgentsRepoAccess {
		return &testAgentStatusRefusingRepo{AgentsRepoAccess: repo(repoId), refusals: &count, err: err}
	}
}

// Writes the one job due now and records its outcome.
func writeTestAgentStatusJob(t *testing.T, env *testAgentStatusEnv, writer *AgentStatusWriter) error {
	t.Helper()
	job := takeTestAgentStatusPublication(t, env, writer)
	err := writer.write(job)
	writer.settle(job, err)
	return err
}

// An agent that waits says so once. The status stands on the phone though evs refused its first writes.
func TestAgentStatusRefusedIsWrittenAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	env, writer := newTestAgentStatusPublication(t, ctx)
	refused, interval := errors.New("fixture: evs refused the push"), env.world.settings.StatusMinInterval
	refuseTestAgentStatusWrites(env, 2, refused)
	writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("waits for a place")})
	for range 2 {
		if err := writeTestAgentStatusJob(t, env, writer); !errors.Is(err, refused) {
			t.Fatalf("the refused write answered %v", err)
		}
		env.world.timers.Advance(interval - time.Nanosecond)
		if jobs, _ := writer.takeDue(env.world.now()); len(jobs) != 0 {
			t.Fatal("a refused status was written again within its interval")
		}
		env.world.timers.Advance(time.Nanosecond)
	}
	if err := writeTestAgentStatusJob(t, env, writer); err != nil {
		t.Fatal(err)
	}
	readTestAgentStatusPublication(t, ctx, env, "waits for a place", 1)

	// a newer note replaces the refused one
	refuseTestAgentStatusWrites(env, 1, refused)
	env.world.timers.Advance(interval)
	writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("refused")})
	job := takeTestAgentStatusPublication(t, env, writer)
	err := writer.write(job)
	writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("newer")})
	writer.settle(job, err)
	env.world.timers.Advance(interval)
	if err := writeTestAgentStatusJob(t, env, writer); err != nil {
		t.Fatal(err)
	}
	readTestAgentStatusPublication(t, ctx, env, "newer", 2)
}

// A status evs never takes is given up once it would read offline.
func TestAgentStatusRefusedEndsOffline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	env, writer := newTestAgentStatusPublication(t, ctx)
	settings := env.world.settings
	refuseTestAgentStatusWrites(env, 1000, errors.New("fixture: evs refused the push"))
	writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("waits for a place")})
	tries := 0
	for range settings.OfflineAfter/settings.StatusMinInterval + 2 {
		jobs, _ := writer.takeDue(env.world.now())
		for _, job := range jobs {
			tries++
			writer.settle(job, writer.write(job))
		}
		env.world.timers.Advance(settings.StatusMinInterval)
	}
	if want := int(settings.OfflineAfter/settings.StatusMinInterval) + 1; tries != want {
		t.Fatalf("a refused status was tried %d times, want %d", tries, want)
	}
}

// A lost race is written again only by the Harness, which measures the run's state for each write.
func TestAgentStatusLostRaceIsWrittenAgainOnlyMeasured(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	env, writer := newTestAgentStatusPublication(t, ctx)
	for _, measured := range []bool{false, true} {
		note := &AgentStatusNote{Name: "fix", Status: env.working("waits for a place")}
		if measured {
			note.work = &agentStatusWork{agentId: NewId()}
		}
		writer.Note(note)
		writer.settle(takeTestAgentStatusPublication(t, env, writer), ErrEvsVersionlessConflict)
		env.world.timers.Advance(env.world.settings.StatusMinInterval)
		if jobs, _ := writer.takeDue(env.world.now()); (len(jobs) == 1) != measured {
			t.Fatalf("a lost race left %d writes, measured %t", len(jobs), measured)
		}
	}
}
