//go:build sidecar_testhooks && !sidecar_http && !ios_extension

// FS-146 on T2 (fs146.go): TestFs146 is the convention's test, the case under every rule §22.8 gives it; the others
// run one twin fixed, on a fresh Net.

package fault

import (
	"testing"
)

// The Community twin: a narrowing waits for the app's next run while api removes a revoked device's client at once,
// beside the Pro twin, whose narrowing ends the flow with the app stopped and which refuses a role's page.
func TestFs146(t *testing.T) {
	RunRow(t, "FS-146", "", nil)
}

func TestFs146CommunityNarrowsAtTheNextRun(t *testing.T) {
	fsForwardingRun(t, "FS-146's Community twin", Fs146Community)
}

func TestFs146ProTwinNarrowsWithTheAppStopped(t *testing.T) {
	fsForwardingRun(t, "FS-146's Pro twin", Twin(Fs146Pro, Fs146Community))
}
