//go:build !ios_extension && !sidecar_http

// Use the scheduler and manual clock with synthetic host inputs.
package sidecar

import (
	"context"
	"testing"
	"time"
)

// DUE-21. Only the actual authorized build can generate cache hints.
// A syntax-only check, mention in another tool or arbitrary command cannot.
func TestHarnessHostsPrefetchCommand(t *testing.T) {
	for _, command := range []string{"go build ./...", "go test -count=1", " go build"} {
		if !harnessGoBuild([]string{harnessBashShellPath, harnessBashShellFlag, command}) {
			t.Fatal(command)
		}
	}
	for _, argv := range [][]string{
		nil,
		{harnessBashShellPath, "-n", harnessBashShellFlag, "go test"},
		{harnessBashShellPath, harnessBashShellFlag, "echo go build"},
		{harnessBashShellPath, harnessBashShellFlag, "go clean -cache"},
		{harnessBashShellPath, harnessBashShellFlag, "go testdata"},
		{"go", "build", "go test"},
	} {
		if harnessGoBuild(argv) {
			t.Fatal(argv)
		}
	}
}

// DUE-21. A helper with a bounded demand can borrow spare capacity
// alongside a measured command. It neither waits nor displaces work.
func TestHarnessHostsPrefetchAdmission(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	if err := h.hosts.measure(sample.SidecarId, "bash", 1<<20, .1, false); err != nil {
		t.Fatal(err)
	}
	work := testHarnessHostWork(sample.SidecarId, "bash")
	work.threads = 1
	work.shell = true
	build, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer build.close()
	help := testHarnessHostWork(sample.SidecarId, "build cache")
	help.rank, help.restartable, help.threads = harnessHostHelp, true, 1
	help.readAhead = h.hosts.settings.PrefetchBytes
	lease, err := h.reserveHost(t.Context(), help)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	if lease.memory < help.readAhead || lease.cpu < 1 {
		t.Fatal("missing read-ahead reservation")
	}
	if other, err := h.reserveHost(t.Context(), help); other != nil || err == nil {
		t.Fatal("two simultaneous cache helpers")
	}
	h.hosts.pressure(sample.SidecarId, true)
	if lease.ctx.Err() == nil || build.ctx.Err() != nil {
		t.Fatal("memory pressure did not release only the helper")
	}
	lease.close()
	if other, err := h.reserveHost(t.Context(), help); other != nil || err == nil {
		t.Fatal("cache advice admitted during memory pressure")
	}
}

// The owner can halt speculation before the next page is requested.
func TestHarnessHostsPrefetchDeadline(t *testing.T) {
	clock := newHarnessTestClock()
	agent := &harnessAgent{harness: &Harness{clock: clock, settings: DefaultHarnessSettings()}}
	if !agent.canPrefetch(t.Context()) {
		t.Fatal("undated build refused")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if agent.canPrefetch(ctx) {
		t.Fatal("canceled build")
	}
	now := clock.Now()
	agent.deadline.current = HarnessDeadline{Requested: now.Add(-time.Hour), Due: now.Add(time.Minute), FinalizeAt: now, WrapAt: now.Add(time.Second)}
	if agent.canPrefetch(t.Context()) {
		t.Fatal("finalization may not start cache warming")
	}
}
