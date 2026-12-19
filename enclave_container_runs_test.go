//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Synthetic local senders exercise the boundary of a sponsored enclave.
package sidecar

import (
	"slices"
	"testing"
)

// The daemon taints the current run before a task-bearing call reaches
// MCP, including when the harness has started another run on the socket.
func TestContainerSocketHarnessRunIsTainted(t *testing.T) {
	test := newEnclaveSocketTest(t, nil, nil)
	session, refusal := test.open(enclaveSocketTestPeer(enclaveSocketTestRelay), map[string]any{"mode": DaemonModeMcp})
	if refusal != "" {
		t.Fatal(refusal)
	}
	for i, name := range []string{"harness_run", "harness_run_steer"} {
		run := test.host.openRun(t)
		session.send(i+1, "tools/call", enclaveSocketTestTool(name, nil))
		if _, code := session.answer(); code != 0 {
			t.Fatal(name, code)
		}
		calls := test.host.took()
		if len(calls) != i+1 || calls[i].tool != name || calls[i].runId == nil || *calls[i].runId != run || !calls[i].tainted ||
			!test.runs.TaintRecorded(run) || !slices.Contains(test.runs.TaintReasons(run), RunTaintEnclaveContainer) {
			t.Fatal(name, "attached call escaped the current container run")
		}
	}
}

// The container has no person's control path. Neither a model command
// nor a relayed CLI process can acquire a run or answer a prompt through it.
func TestUrRunRefusedInContainer(t *testing.T) {
	test := newEnclaveSocketTest(t, nil, nil)
	session, refusal := test.open(enclaveSocketTestPeer(enclaveSocketTestRelay), map[string]any{"mode": DaemonModeControl})
	if refusal != "" {
		t.Fatal(refusal)
	}
	methods := DaemonRunsMethods(nil)
	if len(methods) != 6 {
		t.Fatal("missing attached controls")
	}
	for i, method := range methods {
		session.send(i+1, method.Name, map[string]any{})
		if _, code := session.answer(); code != daemonRpcMethodNotFound {
			t.Fatal(method.Name, code)
		}
	}
	if len(test.host.dispatched) != 0 {
		t.Fatal("container command reached a control handler")
	}
}
