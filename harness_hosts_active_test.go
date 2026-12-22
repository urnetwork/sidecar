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
