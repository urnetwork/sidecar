//go:build !ios_extension && !sidecar_http

// The bridge the plan renewal tests of package sidecar_test reach a person's devices through (PLAN-M12-04): they need
// computetest's fake plan issuers, and computetest imports this package, so they cannot be this package's own tests.
// A plan device is a connect world's device (oauth_flow_export_test.go: the seal's world, its watch, its notes that
// outlive a Restart) with its plan store over the plans line the test gives, and its renewal leaving by the client the
// test gives.

package sidecar

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// A plans line a test may change. Safe for concurrent use.
type PlanDefinitionsForTest struct {
	stateLock   sync.Mutex
	definitions *PlanDefinitions
}

// The plans line at version.
func NewPlanDefinitionsForTest(line []byte, version uint64) (*PlanDefinitionsForTest, error) {
	source := &PlanDefinitionsForTest{}
	if err := source.Set(line, version); err != nil {
		return nil, err
	}
	return source, nil
}

// Replaces the line, as a newer policy does.
func (self *PlanDefinitionsForTest) Set(line []byte, version uint64) error {
	definitions, err := ParsePlanDefinitions(line, version, nil)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.definitions = definitions
	return nil
}

// See PlanDefinitionSource.
func (self *PlanDefinitionsForTest) PlanDefinitions() (*PlanDefinitions, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.definitions, nil
}

// One device's plans: its store, and its renewal over the device's notes and the world's watch.
type PlanDeviceForTest struct {
	Device  *ConnectDeviceForTest
	Plans   *PlanStore
	Renewal *PlanRenewer
	client  func() (*http.Client, error)
}

// The plans of the device over definitions, its renewals leaving by the client client gives.
func (self *ConnectDeviceForTest) PlanDevice(definitions PlanDefinitionSource, client func() (*http.Client, error)) *PlanDeviceForTest {
	plans, err := newPlanStore(&planStoreArgs{Connections: self.Store, Definitions: definitions})
	if err != nil {
		self.world.t.Fatal(err)
	}
	device := &PlanDeviceForTest{Device: self, Plans: plans, client: client}
	device.Restart()
	return device
}

// A process's restart: a new renewal over the same store and notes, holding nothing in memory.
func (self *PlanDeviceForTest) Restart() {
	renewal, err := newPlanRenewer(&planRenewerArgs{
		Store: self.Plans,
		Notes: func() (SidecarStore, error) { return self.Device.Notes, nil },
		Watch: self.Device.world.watch,
		Http: func(ctx context.Context, planId string, egress ModelEgress) (*http.Client, error) {
			return self.client()
		},
		Clock: self.Device.world.world.clock,
	})
	if err != nil {
		self.Device.world.t.Fatal(err)
	}
	self.Renewal = renewal
}

// A sign-in again of repoId's login, as PLAN-M12-05's connecting again writes it: the next generation of both tokens,
// any attempt ended, the login active. For the late-answer test, before the sign-in lands.
func (self *PlanDeviceForTest) SignInAgainForTest(ctx context.Context, repoId Id, refreshToken []byte, accessToken []byte, expiresMs int64) error {
	me, _, err := self.Plans.member(true)
	if err != nil {
		return err
	}
	store := self.Plans.connections
	_, _, err = store.change(ctx, repoId, me, func(entry *ConnectionEntry, connection *Connection) (*Connection, error) {
		token := connection.Tokens[0]
		if err := token.RefreshToken.Seal(ctx, store.sealer, repoId, refreshToken); err != nil {
			return nil, err
		}
		if err := connection.Plan.AccessToken.Seal(ctx, store.sealer, repoId, accessToken); err != nil {
			return nil, err
		}
		token.Generation += 1
		token.IssuedMs = store.clock.Now().UnixMilli()
		connection.Plan.AccessGeneration, connection.Plan.AccessExpiresMs = token.Generation, expiresMs
		connection.Refresh = nil
		connection.State, connection.Reason = ConnectionStateActive, ""
		return connection, nil
	})
	return err
}

// How many watches of repoId's writes stand: a device's renewal waiting on another's attempt holds one.
func (self *ConnectWorldForTest) WatchCount(repoId Id) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.watchers[repoId])
}

// A steady selection on this device, installed before it asks for a token.
func (self *PlanDeviceForTest) SetModelChoiceForTest(choice ModelEgress) {
	self.Renewal.choice = func(context.Context, string) (ModelEgress, error) { return choice, nil }
}

// Has the device's plan leave as the person chose, from a page or from a native device, with dialer as its last hop. The
// device keeps its login and its renewal.
func (self *PlanDeviceForTest) LeaveForTest(choice ModelEgress, page bool, dialer ServiceEgressDialer) {
	self.SetModelChoiceForTest(choice)
	self.Renewal.page = func() bool { return page }
	egress := &ModelEgressDialer{settings: DefaultPlanSettings(), clock: self.Device.world.world.clock,
		route: func(context.Context, *modelEgressRequest) (ServiceEgressDialer, string, error) {
			return dialer, "", nil
		}}
	self.Renewal.http = func(ctx context.Context, planId string, choice ModelEgress) (*http.Client, error) {
		return newModelPlanClient(ctx, self.Plans, egress, planId, choice, page)
	}
}

// The client a call that leaves by egress takes.
func (self *PlanDeviceForTest) ClientForTest(ctx context.Context, planId string, egress ModelEgress) (*http.Client, error) {
	return self.Renewal.http(ctx, planId, egress)
}

// How many waits the world's clock was given.
func (self *ConnectWorldForTest) WaitCount() int {
	count, _ := self.world.clock.waitCount.Get()
	return count
}

// Whether a wait set after the clock's first count is due within timeout, and a channel that closes at the next one set.
func (self *ConnectWorldForTest) WaitDue(count int, timeout time.Duration) (bool, <-chan struct{}) {
	return self.world.clock.waitDue(count, self.world.clock.Now().Add(timeout))
}
