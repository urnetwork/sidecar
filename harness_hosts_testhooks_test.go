//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The scripted machine reaches the same scheduler a real one does.
package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A machine whose reading and memory warning the test sets.
type testHarnessHostMeter struct {
	load   float64
	err    error
	notify func()
	ended  int
}

// Fill in the scripted counters only.
func (self *testHarnessHostMeter) Measure(ctx context.Context, sample *HarnessHostSample) error {
	if self.err != nil {
		return self.err
	}
	sample.Model, sample.Physical, sample.Logical, sample.Load = "Synthetic CPU", 4, 8, self.load
	sample.Total, sample.Available, sample.Thermal = 1000, 900, "nominal"
	sample.Volumes = []HarnessHostVolume{{Name: "workspace", Total: 1000, Free: 900, BytesPerSecond: 77}}
	return nil
}

// Keep the scheduler's callback for the test to call.
func (self *testHarnessHostMeter) WatchPressure(notify func()) func() {
	self.notify = notify
	return func() { self.ended++ }
}

// DUE-17 and DUE-18. An enrolled device's own Harness samples the scripted
// machine on the scripted clock, names the device itself, takes its memory
// warning at once and loses the host when the machine stops answering.
func TestHarnessHostsScriptedMachine(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	meter := &testHarnessHostMeter{load: .8}
	clock := newHarnessTestClock()
	settings.Harness = DefaultHarnessSettings()
	settings.Harness.SetHostMeterForTest(meter)
	settings.Harness.SetClockForTest(clock)
	if err := settings.Harness.SetContainerForTest(newTestHarnessBashContainer()); err != nil {
		t.Fatal(err)
	}
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
	harness, err := running.Harness()
	if err != nil {
		t.Fatal(err)
	}
	pool := harness.hostPool()
	if pool == nil || pool != harness.hostPool() {
		t.Fatal("an enrolled device's Harness has no lasting scheduler")
	}
	if harness.profile() != HarnessProfileEnclave {
		t.Fatalf("the container was not wired, profile %s", harness.profile())
	}
	sample, err := pool.localSample(t.Context())
	if err != nil || sample.SidecarId != running.Identity().SidecarId || !sample.At.Equal(clock.Now()) || sample.Load != .8 ||
		sample.Logical != 8 || sample.Volumes[0].BytesPerSecond != 77 || sample.Pressure {
		t.Fatalf("sample %+v, %v", sample, err)
	}
	stop := pool.watchPressure()
	meter.notify()
	pool.stateLock.Lock()
	pressure := pool.hosts[sample.SidecarId].sample.Pressure
	pool.stateLock.Unlock()
	stop()
	if !pressure || meter.ended != 1 {
		t.Fatalf("pressure %t, watch ended %d times", pressure, meter.ended)
	}
	meter.err = errors.New("asleep")
	if sample, err := pool.localSample(t.Context()); err == nil {
		t.Fatalf("a silent machine still answered %+v", sample)
	}
}
