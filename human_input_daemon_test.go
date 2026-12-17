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
