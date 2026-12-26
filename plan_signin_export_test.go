//go:build !ios_extension && !sidecar_http

// Keep fixture clients and the only opt-in to sign-in in the test binary.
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
		Notes:           func() (SidecarStore, error) { return device.Notes, nil },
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

// Another device of the person's is making a repo of theirs: this device's first count reads of it find its key still on
// its way, and the store's waits for it run on clock. Answers how many reads it has had.
func (self *PlanDeviceForTest) HalfMadeRepoForTest(count int, clock Clock) (reads func() int) {
	made, readCount := self.Device.world.world.newRepo(self.Device.world.Member), 0
	self.Plans.connections.clock = clock
	self.Device.repos.failReads(func(repoId Id) error {
		if repoId != made {
			return nil
		}
		if readCount += 1; readCount <= count {
			return ErrGkmKeyMissing
		}
		return nil
	})
	return func() int { return readCount }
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
