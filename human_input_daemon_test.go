//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Caller checks precede access to any network store.
package sidecar

import (
	"context"
	"testing"
)

// Even a confirmed control call cannot manage secrets from a harness.
func TestHumanInputSecretsRejectHarnessAncestor(t *testing.T) {
	var checks int
	methods := HumanSecretsDaemonMethods(func(context.Context, *DaemonCall) bool {
		checks++
		return true
	})
	if len(methods) != 4 {
		t.Fatal("the set of management calls changed")
	}
	for _, method := range methods {
		call := &DaemonCall{Sidecar: &Sidecar{}, Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 1}, Confirmed: true}
		if result, err := method.Handler(t.Context(), call); result != nil || err != ErrHarnessPersonOnly {
			t.Fatalf("%s passed a harness caller", method.Name)
		}
	}
	if checks != len(methods) {
		t.Fatal("a management call skipped the ancestry check")
	}
}

// A handler or notification must never return a nested saved value,
// a dialog answer or the run's unsealed private fields.
func TestHumanInputPrivateReplies(t *testing.T) {
	for _, private := range []any{
		HumanSecretAddParams{Value: []byte("synthetic input")},
		&HumanInputAnswer{Values: [][]byte{[]byte("synthetic reply")}},
		&humanValues{byField: map[HumanInputField][]byte{}},
	} {
		if err := checkDaemonReply(map[string]any{"nested": []any{private}}); err == nil {
			t.Errorf("reply walk accepted %T", private)
		}
	}
	if err := checkDaemonReply(&HumanSecret{Name: "fixture"}); err != nil {
		t.Errorf("metadata refused: %v", err)
	}
}
