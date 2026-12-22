//go:build linux && !android && !sidecar_http && !ios_extension

// Test limits without opening a host cgroup or starting a process.
package sidecar

import "testing"

// Never widen a delegated limit or rely on a missing controller.
func TestHarnessHostsEngineHigh(t *testing.T) {
	for _, input := range []struct {
		controllers, limit string
		want               int64
	}{
		{controllers: "cpu memory", limit: "max", want: 900},
		{controllers: "memory cpu", limit: "500", want: 450},
		{controllers: "memory cpu", limit: "1200", want: 900},
		{controllers: "memory", limit: "500"},
		{controllers: "cpu", limit: "500"},
		{controllers: "cpu memory", limit: "-1"},
	} {
		if got := harnessEngineHigh(input.controllers, input.limit, 1000, .10); got != input.want {
			t.Fatalf("%s, %s: got %d want %d", input.controllers, input.limit, got, input.want)
		}
	}
}
