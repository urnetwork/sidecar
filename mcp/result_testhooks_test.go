//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package mcp

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An untrusted read is covered by the time its taint counts it, so an action decided beside the read never finds its
// run a read short, which would end the run's automatic approvals.
func TestUntrustedReadCoveredAsItTaints(t *testing.T) {
	env := newTestToolEnv(t)
	inputs, err := sidecar.NewSafetyInputs(&sidecar.SafetyInputsArgs{
		Runs: func() (*sidecar.RunStore, error) { return env.network.runs, nil },
		Scoring: func(ctx context.Context) (*sidecar.SafetyScoring, error) {
			return nil, sidecar.ErrSafetyUnavailable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	env.daemon.hostNetwork(env.networkId, &testSafetyToolNetwork{fakeMcpToolNetwork: env.tools, inputs: inputs})
	var tainted *sidecar.SafetyRunInputs
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name, key string) {
		if name == "record.taint.after" && key == env.runId.String() {
			tainted = inputs.RunInputs(env.runId)
		}
	}})
	defer sidecar.SetTestHooks(nil)
	testEnvelopeOf(t, env.callTool(env.conn("2025-06-18"), "2025-06-18", "test_untrusted", map[string]any{"text": "outside words"}))
	if tainted == nil || len(tainted.Unknown) != 0 {
		t.Fatalf("a decision beside the read finds %+v", tainted)
	}
}
