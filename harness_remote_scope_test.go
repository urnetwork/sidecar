//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

// Omission is distinct from an explicit request to use this host's controls.
func TestHarnessRemoteLaunchScope(t *testing.T) {
	for _, where := range []string{"device:host", "enclave:agents"} {
		start := `{"name":"reader","where":"` + where + `"`
		if !harnessRemoteLaunchArgs([]byte(start + `,"deadline":"2030-07-02T12:00:00Z","answer_schema":{}}`)) {
			t.Fatal("ordinary wire choices denied")
		}
		for _, field := range []string{`"paths":[]`, `"paths":null`, `"Paths":["a"]`, `"workspace":""`,
			`"WORKSPACE":"shared"`, `"intent":{}`, `"intent":null`, `"hedge":""`, `"hedge":"auto"`, `"Hedge":null`} {
			data := []byte(start + "," + field + "}")
			if harnessRemoteLaunchArgs(data) {
				t.Fatalf("accepted %s at %s", field, where)
			}
			// No transport or agent is installed. Refusal must precede either lookup.
			if got, err := harnessAgentLaunchCall(t.Context(), nil, nil, nil, data); got != nil || !errors.Is(err, errHarnessAgentArguments) {
				t.Fatalf("launch %s at %s: %v %v", field, where, got, err)
			}
		}
	}
}

// Direct launches must not drop local controls or resume a schedule without its claim.
func TestHarnessRemoteChildScope(t *testing.T) {
	h := &Harness{}
	id := NewId()
	parent := &harnessAgent{id: id, statusCardId: NewId(), harness: h, run: &HarnessRun{agentId: id}, spec: &HarnessAgentSpec{}}
	for _, spec := range []HarnessLaunchSpec{{Intent: []byte("{}")}, {Paths: []string{}}, {Workspace: "branch"}, {Hedge: "auto"}, {attemptDir: "x"}, {attemptTest: "x"}} {
		if offer, err := h.childOffer(t.Context(), parent, &spec); offer != nil || err != ErrHarnessRpcRefused {
			t.Fatal("local controls admitted", offer, err)
		}
	}
	parent.run.scheduleRestricted = true
	if offer, err := h.childOffer(t.Context(), parent, &HarnessLaunchSpec{}); offer != nil || err != ErrHarnessRpcRefused {
		t.Fatal("restored schedule admitted", offer, err)
	}
}

// Removing a created file is not an operation offered by a measured container.
func TestHarnessContainerKeepsVerifiedSlicesSeparate(t *testing.T) {
	workspace := &harnessWorkspace{pathLocks: map[string]*sync.Mutex{}}
	workspace.names.enclave = true
	a := &harnessAgent{workspace: workspace}
	if err := a.keepLater(map[string][]byte{"a.txt": []byte("one")}); err == nil || !strings.Contains(err.Error(), "cannot undo") {
		t.Fatal("missing refusal", err)
	}
}
