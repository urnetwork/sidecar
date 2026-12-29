//go:build !android && !sidecar_http && !ios_extension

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

// DUE-22. The engine's group goes beside the daemon's subgroup, in the unit
// delegated to it, and never beneath the root of the machine.
func TestHarnessHostsEngineParent(t *testing.T) {
	for line, want := range map[string]string{
		"0::/user.slice/user@501.service/app.slice/ur@work.service/daemon": "user.slice/user@501.service/app.slice/ur@work.service",
		"0::/daemon":          "",
		"0::/":                "",
		"0::/../other/daemon": "",
		"0::/a/../b/daemon":   "",
		"0:://a/daemon":       "",
		"1:cpu:/a/daemon":     "",
		"":                    "",
	} {
		if got := harnessEngineParent(line); got != want {
			t.Fatalf("%q: got %q, want %q", line, got, want)
		}
	}
}

// DUE-22. The daemon's own unit is known by its subgroup, since a person's service manager leaves no mark on it. No other
// group of the person's is taken for one.
func TestHarnessHostsEngineUnit(t *testing.T) {
	for line, want := range map[string]bool{
		"0::/user.slice/user@501.service/app.slice/ur@work.service/daemon": true,
		"0::/user.slice/user@501.service/app.slice/run-1.scope/daemon":     true,
		"0::/user.slice/user@501.service/app.slice/ur@work.service":        false,
		"0::/user.slice/user@501.service/app.slice/ur@work.service/other":  false,
		"0::/user.slice/user@501.service/app.slice/daemon":                 false,
		"0::/daemon": false,
		"":           false,
	} {
		if got := harnessEngineUnit(line); got != want {
			t.Errorf("%q: got %t, want %t", line, got, want)
		}
	}
}
