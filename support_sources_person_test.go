//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The person's switches for automatic reports (support_sources_person.go).

import (
	"errors"
	"testing"
)

// A person who turns their agents off before this device has verified a state of its network hears that it did not take:
// their vault, where every device of theirs reads the switch, cannot be written yet, and nothing changed here either.
func TestSupportPersonSwitchIsRefusedBeforeAVerifiedState(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	client, err := sidecar.Support()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetPersonKey(&SupportPersonKey{Agents: false, AgentLogs: false}); !errors.Is(err, ErrHarnessConfigUnavailable) {
		t.Fatalf("turning agents off with no vault to write: %v", err)
	}
	if state, err := client.loadState(); err != nil || !state.PersonKey.Agents || !state.PersonKey.AgentLogs {
		t.Fatalf("a change that did not take left %+v, %v", state, err)
	}
}
