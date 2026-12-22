//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// A stand-in for the capacity a device reads from its operating system, so an
// end-to-end test of admission decides by the case's own numbers rather than
// by how busy the machine running it is. Everything past the reading, the
// queue, the ranks, the measured peaks and the speed protection, is the
// product's.
package sidecar

import (
	"context"
	"testing"
)

// Replaces the device's own reading before any agent starts. The identity, the
// signed status write and the access check stay the native source's. phone makes
// it a phone's host, whose engine takes one call at a time.
func UseHarnessHostSampleForTest(t testing.TB, harness *Harness, phone bool, read func(sample *HarnessHostSample)) {
	t.Helper()
	if !testing.Testing() {
		panic("UseHarnessHostSampleForTest runs only in a test binary")
	}
	if harness.hosts == nil || len(harness.Agents()) != 0 {
		t.Fatal("replace the host's reading on an enrolled device before its first agent")
	}
	for id, source := range harness.hosts.sources {
		if !source.Local {
			continue
		}
		source.Phone, source.openPressure = phone, nil
		source.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			sample := &HarnessHostSample{SidecarId: id, At: harness.clock.Now(), Foreground: harness.inForeground(), Thermal: "nominal", Battery: 1}
			read(sample)
			return sample, nil
		}
		pool, err := NewHarnessHostPool(harness.settings.Hosts, harness.clock, source)
		if err != nil {
			t.Fatal(err)
		}
		harness.hosts = pool
		return
	}
	t.Fatal("the device has no host of its own")
}
