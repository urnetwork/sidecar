//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// The agents of a test's container that was never measured.

import (
	"errors"
	"testing"
)

// DUE-27, IREV-1 and PAR-5. A test's own container has no enclave to be taken
// over, so its agents start without the companion to their claim. The same
// container is refused where nothing says it is a test's, as a release's is.
func TestSessionEnclaveRunNeedsMeasuredBoot(t *testing.T) {
	for _, test := range []struct {
		hooked bool
		want   error
	}{{hooked: true, want: nil}, {hooked: false, want: ErrSessionClaimUnavailable}} {
		settings := DefaultHarnessSettings()
		if err := settings.SetContainerForTest(newTestHarnessBashContainer()); err != nil {
			t.Fatal(err)
		}
		if !test.hooked {
			settings.unmeasuredContainer = false
		}
		harness := &Harness{settings: settings, container: settings.container}
		lease := &harnessSessionLease{}
		agent := &harnessAgent{harness: harness, run: &HarnessRun{harness: harness}, profile: harness.profile(), lease: lease}
		if err := agent.bindEnclaveRun(t.Context()); !errors.Is(err, test.want) {
			t.Errorf("hooked %v bound with %v, want %v", test.hooked, err, test.want)
		}
		if lease.enclaveVersion != 0 {
			t.Errorf("hooked %v left a companion to its claim", test.hooked)
		}
	}
	if DefaultHarnessSettings().unmeasuredContainer {
		t.Error("a release's settings waive the companion")
	}
}
