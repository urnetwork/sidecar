//go:build ((linux && !android) || (darwin && !ios)) && !sidecar_http && !sdk_mobile_bind && !ios_extension

// The guard over real processes and a real socket, with the programs of daemon_peer_process_test.go.

package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// An agent's program that ended after it connected gets no gateway token: one that is no harness process's handle would
// be checked against none of the marks of the agent's runs. The binder answers as mcp's does for it, with no process.
func TestDaemonCallerThatEndedGetsNoGatewayToken(t *testing.T) {
	gateway := newTestGatewayWorld(t, false)
	gateway.make(&GatewayGrantsParams{Harness: "claude"})
	binder := &testGatewayBinder{}
	gateway.server.SetRunBinder(binder)
	own, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	network := testNetworkId
	sidecar := &Sidecar{settings: DefaultSidecarSettings(), networkId: &network}
	sidecar.instance, _, _ = newTestRunStoreOn(t, NewSidecarMemoryBackend())
	world := &testDaemonPeerWorld{started: startTestDaemon(t, nil)}
	if err := world.started.daemon.AddSidecar(network, sidecar); err != nil {
		t.Fatal(err)
	}
	for _, method := range gateway.server.DaemonMethods() {
		if method.Name != DaemonMethodGatewayToken {
			continue
		}
		mint := method.Handler
		method.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
			call.Params = json.RawMessage(`{"harness":"claude"}`)
			return mint(ctx, call)
		}
		if err := world.started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	answer := func(step string) *daemonRpcResponse {
		return world.answerAfter(t, func(gate *os.File, result *os.File) *exec.Cmd {
			return daemonPeerProgram(step, world.started.socketPath, DaemonMethodGatewayToken, gate, result)
		})
	}
	for _, step := range []string{daemonPeerStepConnect, daemonPeerStepConnectOnly} {
		if token := answer(step); token.Error == nil || !strings.Contains(token.Error.Message, ErrGatewayTokenNotOwn.Error()) {
			t.Errorf("%s, a caller that ended was given a token: %+v", step, token.Error)
		}
	}
	// a program that still runs: the person's gets its token, and the agent's its own run's
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	running := func(name string, bound bool) {
		t.Helper()
		reply := &GatewayTokenReply{}
		if err := client.Call(t.Context(), DaemonMethodGatewayToken, nil, true, reply); err != nil || reply.Token == "" || reply.Bound != bound {
			t.Errorf("%s token: bound %t, %v", name, reply.Bound, err)
		}
	}
	running("the person's", false)
	runs, err := sidecar.Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(t.Context(), &RunFile{RunId: NewId(), Harness: "claude", ProcessId: own.Identity.Pid, ProcessStartMillis: own.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	binder.process = &GatewayHarnessProcess{Process: own, Known: true}
	running("an agent's own", true)
}
