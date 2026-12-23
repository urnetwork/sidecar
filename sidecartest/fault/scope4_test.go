//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package fault

import (
	"testing"
)

// The person's own cloud is held to the policy and its evidence and never to a freshness ticket, with her daemon
// restarted before each checkpoint and without (INTEGRATION.md SCOPE-4).
func TestScope4OwnCloudNeedsPolicyNotTicket(t *testing.T) {
	for _, restartAt := range []int{-1, 0, 1, 2} {
		fsCloudRun(t, "SCOPE-4", func(net *Net) *Schedule { return Scope4OwnCloudPolicy(net, restartAt) })
	}
}

// Each of the person's own enclaves restarts as its next incarnation under the policy, with her daemon restarted in the
// middle of one of the restarts and without (INTEGRATION.md SCOPE-4).
func TestScope4OwnCloudRestartIsTheNextIncarnation(t *testing.T) {
	for _, dropAt := range []int{-1, 0, 1, 2} {
		fsCloudRun(t, "SCOPE-4", func(net *Net) *Schedule { return Scope4OwnCloudRestart(net, dropAt) })
	}
}
