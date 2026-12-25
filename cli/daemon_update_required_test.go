package cli

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
)

type testUrUpdateTarget struct {
	testUrDaemonTarget
	networks []urNetworkStatus
}

func (self *testUrUpdateTarget) networkStatuses() []urNetworkStatus { return self.networks }

func (self *testUrUpdateTarget) localListeners() []sidecar.DaemonLocalListenerStatus { return nil }

// status says which network needs a newer version, and that one does. Where none does, it says nothing of it.
func TestDaemonStatusSaysWhichNetworkNeedsANewerVersion(t *testing.T) {
	for _, held := range []bool{true, false} {
		target := &testUrUpdateTarget{networks: []urNetworkStatus{
			{NetworkId: sidecar.Id{0x10}}, {NetworkId: sidecar.Id{0x11}, UpdateRequired: held},
		}}
		cli, _, _ := newTestUrCli(startTestControlDaemon(t, target, nil).socketPath)
		raw := json.RawMessage{}
		if err := cli.callDaemon(context.Background(), urMethodStatus, &urStatusParams{}, false, &raw); err != nil {
			t.Fatal(err)
		}
		type said struct {
			UpdateRequired *bool `json:"update_required"`
		}
		status := struct {
			said
			Networks []said `json:"networks"`
		}{}
		if err := json.Unmarshal(raw, &status); err != nil || len(status.Networks) != 2 {
			t.Fatalf("status: %s, %v", raw, err)
		}
		says := func(said said) bool { return said.UpdateRequired != nil && *said.UpdateRequired }
		if says(status.said) != held || says(status.Networks[1]) != held || status.Networks[0].UpdateRequired != nil {
			t.Errorf("held %t: %s", held, raw)
		}
		if !held && status.UpdateRequired != nil {
			t.Errorf("status names an update nobody needs: %s", raw)
		}
	}
}
