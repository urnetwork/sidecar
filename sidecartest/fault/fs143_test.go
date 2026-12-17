//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-143 on T2 (fs143.go): TestFs143 is the convention's test, the case under every rule §22.8 gives it; the other runs
// the fixed schedule once, on a fresh Net.

package fault

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

// One fixed run of builder on a Net of its own.
func fsCloudRun(t *testing.T, name string, builder Builder) {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	if result := Run(t.Context(), builder(net), net); result.Err != nil {
		t.Fatalf("%s: %s", name, result)
	}
}

// The wizard killed at each step, the cloud's answers lost, an invite lapsed and replaced, and a cancel, under FI-35.
func TestFs143(t *testing.T) {
	RunRow(t, "FS-143", "", nil)
}

func TestFs143WizardKilledAnswersLostAndInviteLapsed(t *testing.T) {
	fsCloudRun(t, "FS-143", Fs143Wizard)
}
