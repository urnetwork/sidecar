//go:build !ios_extension && !sidecar_http

// Sign-ins and ends of a test's device, over fixture clients alone.
package sidecar

import (
	"context"
	"time"
)

// Use the current acknowledgment in the test world's personal scope.
func (self *ConnectDisclosuresForTest) RequireConnect(ctx context.Context, planId string, locale string) error {
	return self.Require(ctx, PlanDisclosureId(planId), locale)
}

// Connect a fixture to the device's actual approval, plan and connection lifecycle checks.
func (self *PlanDeviceForTest) TestSignin(settings *PlanSettings, clock Clock, enclave bool) (*PlanSignin, *PlanEnd) {
	device := self.Device
	self.Plans.enclave = func() bool { return enclave }
	lifecycle := device.Lifecycle()
	signin, err := newPlanSignin(&planSigninArgs{
		Store: self.Plans, Settings: settings, Http: self.Renewal.http, Clock: clock,
		ApprovalCapable: device.Connector.approvalCapable,
		Disclosures:     func() (PlanConnectDisclosure, error) { return device.world.disclosures, nil },
	})
	if err != nil {
		device.world.t.Fatal(err)
	}
	end, err := newPlanEnd(&planEndArgs{Store: self.Plans, Signin: signin, ApprovalCapable: device.Connector.approvalCapable, Http: self.Renewal.http, Clock: clock})
	if err != nil {
		device.world.t.Fatal(err)
	}
	lifecycle.lifecycle.leave.plans = func() (*PlanEnd, error) { return end, nil }
	return signin, end
}

// Whether the device's network takes the versionless files a login is kept in.
func (self *ConnectDeviceForTest) AdmitVersionlessForTest(admitted bool) {
	self.repos.versionless = admitted
}

// What the device's wait for that answer gives.
func (self *ConnectDeviceForTest) AwaitVersionlessForTest(await func(ctx context.Context, timeout time.Duration) (bool, error)) {
	self.repos.awaitVersionless = await
}

// Runs then once this device's next Leave has held the person's logins against what it showed them, before it ends them.
func (self *PlanDeviceForTest) AfterLeaveCheckForTest(then func()) {
	lifecycle := self.Device.Lifecycle().lifecycle
	plans, askCount := lifecycle.leave.plans, 0
	lifecycle.leave.plans = func() (*PlanEnd, error) {
		if askCount += 1; askCount == 2 {
			then()
		}
		return plans()
	}
}
