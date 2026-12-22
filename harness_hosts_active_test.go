//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Check the polling scope on the exact admitted link and run.
package sidecar

import (
	"context"
	"testing"
)

// Each attachment gets an initial report. Only this run's pending or
// active work on that host justifies another measurement.
func TestHarnessHostsPollAttachedWork(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	local, remote := testHarnessHostSample(world.clock, Id{1}), testHarnessHostSample(world.clock, Id{2})
	h := testHarnessHostPool(t, world.clock, &local)
	world.harness.hosts = h.hosts
	reporter := harnessHostReporter{agent: agent, pool: h.hosts}
	source := HarnessHostSource{
		SidecarId: remote.SidecarId,
		Allowed:   func(ctx context.Context) bool { return ctx.Err() == nil },
		Sample:    func(context.Context) (*HarnessHostSample, error) { return &remote, nil },
	}
	detach, err := h.hosts.attach(source)
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	peer := h.hosts.sourceSnapshot()[remote.SidecarId]
	if !reporter.needsHost(peer) || reporter.needsHost(peer) {
		t.Fatal("expected one admission sample")
	}
	if _, err := h.hosts.refresh(t.Context(), peer, false); err != nil {
		t.Fatal(err)
	}
	work := testHarnessHostWork(remote.SidecarId, "read")
	work.on.RunId = agent.run.Id()
	work.on.AgentId = agent.id
	other := work
	other.on.RunId = NewId()
	elsewhere := testHarnessHostWork(local.SidecarId, "read")
	elsewhere.on = work.on
	setQueue := func(items ...*harnessHostRequest) {
		h.hosts.stateLock.Lock()
		h.hosts.queue = items
		h.hosts.stateLock.Unlock()
	}
	setQueue(&harnessHostRequest{work: other}, &harnessHostRequest{work: elsewhere})
	if reporter.needsHost(peer) {
		t.Fatal("polled for a different host or run")
	}
	setQueue(&harnessHostRequest{work: work})
	if !reporter.needsHost(peer) {
		t.Fatal("lost the waiting run")
	}
	setQueue()
	lease, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	if !reporter.needsHost(peer) {
		lease.close()
		t.Fatal("lost the active lease")
	}
	lease.close()
	if reporter.needsHost(peer) {
		t.Fatal("polling continued after release")
	}
	detach()
	end, err := h.hosts.attach(source)
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	next := h.hosts.sourceSnapshot()[remote.SidecarId]
	if reporter.needsHost(peer) || !reporter.needsHost(next) || reporter.needsHost(next) {
		t.Fatal("attachment admission crossed a reconnect")
	}
}

// DUE-17. A child the agent launched on another host by name holds no lease
// there. The run reads that host for as long as the child runs, and a person's
// own session with the host stays the one that work is placed over.
func TestHarnessHostsReportRemoteChild(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	local, remote := testHarnessHostSample(world.clock, Id{1}), testHarnessHostSample(world.clock, Id{2})
	pool := testHarnessHostPool(t, world.clock, &local).hosts
	world.harness.hosts = pool
	reporter := harnessHostReporter{agent: agent, pool: pool}
	session := HarnessHostSource{
		SidecarId: remote.SidecarId,
		Allowed:   func(ctx context.Context) bool { return ctx.Err() == nil },
		Sample:    func(context.Context) (*HarnessHostSample, error) { return &remote, nil },
	}
	child := session
	child.run = agent.run.Id()
	attach := func(source HarnessHostSource) func() {
		t.Helper()
		detach, err := pool.attach(source)
		if err != nil {
			t.Fatal(err)
		}
		return detach
	}
	active := func() HarnessHostSource { return pool.sourceSnapshot()[remote.SidecarId] }
	reads := func() bool { return reporter.needsHost(active()) && reporter.needsHost(active()) }

	endChild := attach(child)
	if !reads() || active().run != child.run {
		t.Fatal("the run does not read the host its child works on")
	}
	endSession := attach(session)
	if !reads() || active().run != (Id{}) {
		t.Fatal("the person's newer session is not the host's active link")
	}
	endChild()
	if reads() {
		t.Fatal("the host is read after its child ended")
	}
	endChild = attach(child)
	if !reads() || active().run != (Id{}) {
		t.Fatal("a child's link took the place of the person's session")
	}
	endSession()
	if !reads() || active().run != child.run {
		t.Fatal("the child's link did not take over from the closed session")
	}
	other := child
	other.run = NewId()
	endChild()
	defer attach(other)()
	if reads() {
		t.Fatal("another run's child has this run read the host")
	}
	if active().launch != nil {
		t.Fatal("a child's link offers its host for other work")
	}
}

// D-DUE-15. A host the plan's steps may go to is read all through the run,
// with or without work there, so that each fit counts its cores.
func TestHarnessHostsPollPlannedHost(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	local, remote := testHarnessHostSample(world.clock, Id{1}), testHarnessHostSample(world.clock, Id{2})
	pool := testHarnessHostPool(t, world.clock, &local).hosts
	world.harness.hosts = pool
	reporter := harnessHostReporter{agent: value.(*harnessAgent), pool: pool}
	detach, err := pool.attach(HarnessHostSource{
		SidecarId: remote.SidecarId,
		Allowed:   func(ctx context.Context) bool { return ctx.Err() == nil },
		Sample:    func(context.Context) (*HarnessHostSample, error) { return &remote, nil },
		launch: func(context.Context, *harnessAgent, *HarnessLaunchSpec) (harnessPlacedChild, error) {
			return nil, ErrHarnessRpcRefused
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := pool.sourceSnapshot()[remote.SidecarId]
	for range 3 {
		if !reporter.needsHost(peer) {
			t.Fatal("a host the plan may use went unread")
		}
	}
	detach()
	if reporter.needsHost(peer) {
		t.Fatal("a closed session's host is still read")
	}
}
