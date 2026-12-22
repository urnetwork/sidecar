//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
)

// The tokens agent's context takes by the Harness's own estimate, which its compaction and clearing go by, so a case
// can lead a run up to either.
func HarnessContextTokensForTest(agent HarnessAgent) (int64, error) {
	running, ok := agent.(*harnessAgent)
	if !ok {
		return 0, errors.New("the agent is not a Harness's own")
	}
	return running.contextTokens(), nil
}

// Waits until the summary agent asked for beside its turns is ready to install, and answers false where it asked for
// none. A turn installs a summary only once it is ready, so a case waits here to have it at the turn it means. Call it
// between prompts: only the turn's goroutine changes the summary the agent holds.
func HarnessAwaitSummaryForTest(ctx context.Context, agent HarnessAgent) (bool, error) {
	running, ok := agent.(*harnessAgent)
	if !ok {
		return false, errors.New("the agent is not a Harness's own")
	}
	if err := running.WaitForIdle(ctx); err != nil {
		return false, err
	}
	if running.ahead == nil {
		return false, nil
	}
	select {
	case <-running.ahead.done:
		return true, running.ahead.err
	case <-ctx.Done():
		return true, ctx.Err()
	}
}

// The tokens a clearing of agent's older results would free now, whether or not that is enough for one.
func HarnessClearableTokensForTest(agent HarnessAgent) (int64, error) {
	running, ok := agent.(*harnessAgent)
	if !ok {
		return 0, errors.New("the agent is not a Harness's own")
	}
	saved, _ := running.planOlderResults(0)
	return saved, nil
}
