package main

// ur harness --run-budget (the root's harness_run_budget.go): the flag reaches the daemon's harness.agent as the new
// agent's run budget, and the view opens as it does without it. Synthetic values only.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The run budget the person names goes to harness.agent unchanged, beside the agent's name and model.
func TestUrHarnessRunBudgetReachesTheDaemon(t *testing.T) {
	fake := newTestUrHarnessDaemon()
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	cli.stdout = newSyncBuffer()
	cli.stdin = strings.NewReader("")
	fake.queue(0, true)
	if code := cli.main(context.Background(), []string{"ur", "harness", "--agent=capped", "--model=engy-glm-5.2-high",
		"--run-budget=0.05", "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	agents := fake.callsOf(sidecar.HarnessDaemonMethodAgent)
	if len(agents) != 1 {
		t.Fatalf("harness.agent calls %+v", agents)
	}
	params := &sidecar.HarnessAgentParams{}
	if err := json.Unmarshal(agents[0].params, params); err != nil {
		t.Fatal(err)
	}
	if params.Name != "capped" || params.Model != "engy-glm-5.2-high" || params.RunBudgetUsd != "0.05" {
		t.Fatalf("harness.agent params %+v", params)
	}
}
