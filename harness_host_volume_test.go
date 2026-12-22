//go:build !ios_extension && !sidecar_http && !js

// Observe the native workspace path under a clock with deterministic
// read and write durations, without assuming a host transfer speed.
package sidecar

import (
	"testing"
	"time"
)

// Time advances once per observation. Only the native workspace uses it.
type testHarnessVolumeClock struct {
	Clock
	now time.Time
}

// A single measured operation takes one second.
func (self *testHarnessVolumeClock) Now() time.Time {
	self.now = self.now.Add(time.Second)
	return self.now
}

// A failed over-limit read adds no bytes. A fresh directory cannot
// inherit the old directory's measurement.
func TestHarnessHostsVolumeThroughput(t *testing.T) {
	parent := t.TempDir()
	clock := &testHarnessVolumeClock{Clock: newHarnessTestClock()}
	rate := &harnessVolumeRate{}
	args := &harnessWorkspaceArgs{Parent: parent, CapByteCount: 100,
		volume: harnessVolumeObserver{rate: rate, parent: parent, clock: clock}}
	workspace, err := newHarnessWorkspace(args)
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Remove()
	if _, err := workspace.WriteFile("one", []byte("123456")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := workspace.ReadFile("one", 2); err == nil {
		t.Fatal("oversized read succeeded")
	}
	if _, _, err := workspace.ReadFile("one", 6); err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.WriteFile("two", []byte("123")); err != nil {
		t.Fatal(err)
	}
	if got := rate.sample(parent); got != 5 || rate.sample(parent) != got {
		t.Fatalf("15 bytes took three seconds, got %d bytes/s", got)
	}
	if got := rate.sample("another"); got != 0 {
		t.Fatalf("another volume inherited %d bytes/s", got)
	}
	rate.observe("another", 9, time.Second)
	if rate.sample("another") != 9 || rate.sample(parent) != 0 {
		t.Fatal("new workspace used the old volume rate")
	}
}

// Before a rate is known the first copy measures the volume alone.
// Once a copy finishes, only its occupied space stays reserved.
func TestHarnessHostsCopyBandwidth(t *testing.T) {
	clock := newHarnessTestClock()
	id := Id{1}
	sample := testHarnessHostSample(clock, id)
	h := testHarnessHostPool(t, clock, &sample)
	pool := h.hosts
	pool.settings.SampleInterval = 5 * time.Second
	if err := pool.measure(id, "workspace copy", 1<<20, .1, false); err != nil {
		t.Fatal(err)
	}
	work := testHarnessHostWork(id, "workspace copy")
	work.writer, work.bytes = true, 300
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	host := pool.hosts[id]
	target := work.targets[0]
	v := &host.sample.Volumes[0]
	held := &harnessHostLease{volume: v.Name, memory: 1 << 20, request: &harnessHostRequest{work: work}}
	host.active[held] = true
	for _, capacity := range []int64{0, 100} {
		v.BytesPerSecond = capacity
		fit := pool.fitWithLock(host, work, target, clock.Now())
		if fit.resource != "storage" || fit.impossible {
			t.Fatalf("two copies with %d bytes/s: %+v", capacity, fit)
		}
	}
	v.BytesPerSecond = 120
	if fit := pool.fitWithLock(host, work, target, clock.Now()); fit.resource != "" {
		t.Fatalf("exactly enough bandwidth: %s", fit.resource)
	}
	held.retained, held.copiedAt = true, clock.Now()
	v.BytesPerSecond = 20
	if fit := pool.fitWithLock(host, work, target, clock.Now()); fit.resource != "" {
		t.Fatalf("a completed copy kept its bandwidth: %s", fit.resource)
	}
	v.Free = v.Total - harnessHostRoom(v.Total, v.Total, pool.settings.StorageMargin) + work.bytes
	if fit := pool.fitWithLock(host, work, target, clock.Now()); fit.resource != "storage" {
		t.Fatal("the space reservation disappeared with the bandwidth")
	}
	delete(host.active, held)
	if fit := pool.fitWithLock(host, work, target, clock.Now()); fit.resource != "" {
		t.Fatalf("the released space stayed reserved: %s", fit.resource)
	}
}
