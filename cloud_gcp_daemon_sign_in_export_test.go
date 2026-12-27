//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

import (
	"context"
	"testing"
)

// The bridge cloud_gcp_daemon_sign_in_test.go reaches a real daemon through: the GCP adapter's first-path world hosted on
// a daemon's own socket, its cloud methods asking the daemon who the caller is.
func (self *CloudGcpDaemonWorldForTest) Daemon(t *testing.T, underHarness func() bool) *ConnectDaemonForTest {
	t.Helper()
	return startTestConnectDaemon(t, self.world.sidecar, DaemonCloudMethods(&DaemonCloudBackends{
		Wizard:       func(*Sidecar) (*CloudWizard, error) { return self.world.wizard, nil },
		UnderHarness: func(context.Context, *DaemonCall) bool { return underHarness() },
	}))
}

// The member the world's device belongs to.
func (self *CloudGcpDaemonWorldForTest) MemberId() Id {
	return self.world.memberId
}

// How many sign-ins the device holds, the wizard's and its adapter's: each has a port or a token.
func (self *CloudGcpDaemonWorldForTest) OpenSignIns() (wizard int, adapter int) {
	self.world.wizard.stateLock.Lock()
	wizard = len(self.world.wizard.signIns)
	self.world.wizard.stateLock.Unlock()
	gcp := self.world.wizard.args.Adapters[CloudGcp].(*CloudGcpAdapter)
	gcp.stateLock.Lock()
	defer gcp.stateLock.Unlock()
	return wizard, len(gcp.openSignIns)
}
