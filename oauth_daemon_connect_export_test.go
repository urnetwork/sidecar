//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

package sidecar

import (
	"testing"
)

// The bridge oauth_daemon_connect_test.go reaches a real daemon through: a device of the connect tests' world hosted as a
// daemon's one network, its connection methods served on the daemon's own socket (DESIGN-COMPUTE §25.5's Desktops). They
// need computetest's fake issuer, which imports this package.
type ConnectDaemonForTest struct {
	t       *testing.T
	started *testDaemon
}

// The device behind a daemon that serves DaemonConnectionMethods, as `ur daemon` does under its guard.
func (self *ConnectDeviceForTest) Daemon(t *testing.T) *ConnectDaemonForTest {
	t.Helper()
	core := withTestRuns(t, testComputeSidecar(), NewId())
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectComponentName, func(*Sidecar) (*connectComponent, error) {
			return &connectComponent{connector: self.Connector, client: self.Client, authorizer: &connectAuthorizerHolder{}}, nil
		}, nil),
		newSidecarComputeRegistration(connectionLifecycleComponentName, func(*Sidecar) (*connectionLifecycle, error) {
			return self.Lifecycle().lifecycle, nil
		}, nil),
	}))
	return startTestConnectDaemon(t, core, DaemonConnectionMethods())
}

// The device behind a daemon that serves DaemonPlanMethods, its plans' sign-ins and ends being end's (TestSignin). Its
// person has a models key that names no exit: a sign-in reads there how it leaves (DESIGN-COMPUTE §30.8).
func (self *PlanDeviceForTest) Daemon(t *testing.T, end *PlanEnd) *ConnectDaemonForTest {
	t.Helper()
	core := withTestRuns(t, testComputeSidecar(), NewId())
	// the person's Models, where they choose how a plan's calls leave
	config := newTestMemberConfigWorld(t)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(planComponentName, func(*Sidecar) (*sidecarPlans, error) {
			return &sidecarPlans{store: self.Plans, end: end}, nil
		}, nil),
		newSidecarComputeRegistration(sidecarModelsComponentName, func(*Sidecar) (*sidecarModels, error) {
			return &sidecarModels{sidecar: core, settings: config.settings, infer: config.infer, store: config.store}, nil
		}, nil),
	}))
	return startTestConnectDaemon(t, core, DaemonPlanMethods())
}

func startTestConnectDaemon(t *testing.T, core *Sidecar, methods []*DaemonMethod) *ConnectDaemonForTest {
	t.Helper()
	started := startTestDaemon(t, nil)
	for _, method := range methods {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if err := started.daemon.AddSidecar(NewId(), core); err != nil {
		t.Fatal(err)
	}
	return &ConnectDaemonForTest{t: t, started: started}
}

// A session of its own on the daemon's socket, in mode, acting as agent unless it is empty.
func (self *ConnectDaemonForTest) Dial(mode string, agent string) *DaemonClient {
	self.t.Helper()
	client, err := DialDaemon(self.t.Context(), self.started.socketPath, &DaemonHello{Mode: mode, Version: testDaemonVersion, Agent: agent})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(func() { client.Close() })
	return client
}

// The member's repos that stand, each with whether its connection.json does: one without is half a save.
func (self *ConnectWorldForTest) Repos() map[Id]bool {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	repos := map[Id]bool{}
	for repoId, repo := range self.world.repos {
		if !repo.deleted {
			repos[repoId] = repo.files[connectionFileName] != nil
		}
	}
	return repos
}
