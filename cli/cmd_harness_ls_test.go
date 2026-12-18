package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Only the synthetic control endpoint supplies list data in these tests.
type testUrHarnessListTarget struct {
	testUrDaemonTarget
	requests chan urHarnessListRequest
}

// Include untrusted display text and one local agent without opening a link.
func (self *testUrHarnessListTarget) harnessList(ctx context.Context, call *sidecar.DaemonCall, request *urHarnessListRequest) (*sidecar.RemoteHarnessList, error) {
	select {
	case self.requests <- *request:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &sidecar.RemoteHarnessList{Harnesses: []*sidecar.RemoteHarnessListEntry{{
		RemoteHarnessView: sidecar.RemoteHarnessView{Id: "enclave:studio", Name: "studio", Kind: "enclave", State: "running", Reach: "allowed"},
		Agents:            []sidecar.HarnessManageAgent{{Name: "work\x1b[2J", Model: "fixture/model"}},
		Live:              request.Live,
	}}}, nil
}

// Verify option forwarding through the local daemon. Terminal display
// escapes a control byte while a JSON caller can recover its exact value.
func TestUrHarnessListCurrentAndLive(t *testing.T) {
	target := &testUrHarnessListTarget{requests: make(chan urHarnessListRequest, 2)}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "harness", "ls"}); code != urExitOk {
		t.Fatal(code, stderr.String())
	}
	if request := <-target.requests; request != (urHarnessListRequest{}) || strings.Contains(stdout.String(), "\x1b") || !strings.Contains(stdout.String(), "fixture/model") || !strings.Contains(stdout.String(), "local view") {
		t.Fatal(request, stdout.String())
	}
	cli, stdout, stderr = newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "harness", "ls", "--network=team", "--enclave=studio", "--live", "--json"}); code != urExitOk {
		t.Fatal(code, stderr.String())
	}
	if request := <-target.requests; request != (urHarnessListRequest{Network: "team", Enclave: "studio", Live: true}) {
		t.Fatal(request)
	}
	var result sidecar.RemoteHarnessList
	if json.Unmarshal(stdout.Bytes(), &result) != nil || len(result.Harnesses) != 1 || !result.Harnesses[0].Live || len(result.Harnesses[0].Agents) != 1 || result.Harnesses[0].Agents[0].Name != "work\x1b[2J" {
		t.Fatal(stdout.String())
	}
}

// The hook interface cannot request the person's metadata.
func TestUrHarnessListRefusesHook(t *testing.T) {
	target := &testUrHarnessListTarget{requests: make(chan urHarnessListRequest, 1)}
	method := urHarnessListMethods(target)[0]
	call := &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook}, Params: json.RawMessage(`{"live":true}`)}
	if _, err := method.Handler(t.Context(), call); !errors.Is(err, sidecar.ErrRemoteHarnessUnavailable) || len(target.requests) != 0 {
		t.Fatal(err)
	}
}
