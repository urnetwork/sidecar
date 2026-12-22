//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// A phone's host for an end-to-end test, which runs the phone's Sidecar on the
// machine of the test. Only a phone's build says that its engine takes one call
// at a time. The queue, the ranks and the measured peaks are the product's.
package sidecar

import (
	"context"
	"testing"
)

// Makes harness's own host a phone's, read from meter, before any agent
// starts. SetHostMeterForTest gives a desktop its meter.
func UseHarnessPhoneHostForTest(t testing.TB, harness *Harness, meter HarnessHostMeterForTest) {
	t.Helper()
	if !testing.Testing() {
		panic("UseHarnessPhoneHostForTest runs only in a test binary")
	}
	held := harness.hostPool()
	if held == nil || len(harness.Agents()) != 0 {
		t.Fatal("make a phone of an enrolled device before its first agent")
	}
	source, ok := held.sources[held.owner]
	if !ok || !source.Local {
		t.Fatal("the device has no host of its own")
	}
	source.Phone = true
	source.openPressure = func(notify func()) *harnessPressureWatch {
		return newHarnessPressureWatch(func() {}, func() {}, meter.WatchPressure(notify))
	}
	source.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sample := &HarnessHostSample{SidecarId: source.SidecarId, At: harness.clock.Now(), Foreground: harness.inForeground()}
		return sample, meter.Measure(ctx, sample)
	}
	pool, err := NewHarnessHostPool(harness.settings.Hosts, harness.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	pool.owner, pool.network = held.owner, held.network
	harness.hostsLock.Lock()
	defer harness.hostsLock.Unlock()
	harness.hosts = pool
}
