//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"
)

// DUE-21. Helping work takes only room that is free as it asks. It waits for none and stops no other work, and it
// gives its own room back as soon as first-pass work needs it.
func TestHarnessHostHelpTakesOnlyIdleRoom(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	sample.Physical, sample.Logical = 1, 1
	harness := testHarnessHostPool(t, clock, &sample)
	help := testHarnessHostWork(sample.SidecarId, "bash go test")
	help.rank, help.threads, help.restartable, help.optional = harnessHostHelp, 1, true, true
	first, err := harness.reserveHost(t.Context(), help)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close()
	if second, err := harness.reserveHost(t.Context(), help); err == nil {
		second.close()
		t.Fatal("helping work found room on a full host")
	}
	if len(harness.hosts.queue) != 0 || first.interrupted() {
		t.Fatalf("helping work left %d requests waiting, and stopped the first %t", len(harness.hosts.queue), first.interrupted())
	}

	pass := testHarnessHostWork(sample.SidecarId, "bash go build")
	pass.threads = 1
	admitted := make(chan *harnessHostLease, 1)
	go func() {
		lease, err := harness.reserveHost(t.Context(), pass)
		if err != nil {
			t.Error(err)
		}
		admitted <- lease
	}()
	select {
	case <-first.ctx.Done():
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if !first.interrupted() {
		t.Fatal("the first pass did not take its room back")
	}
	first.close()
	lease := <-admitted
	defer lease.close()
	if lease == nil || lease.request.work.rank != harnessHostFirst {
		t.Fatalf("the first pass got %+v", lease)
	}
}
