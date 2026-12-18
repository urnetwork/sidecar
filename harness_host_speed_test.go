//go:build !ios_extension && !sidecar_http

// Model calls share a scripted engine. The admission tests advance
// virtual time explicitly, independently of processor speed and load.
package sidecar

import (
	"testing"
	"time"
)

// A quick sibling cannot mask an already slow first pass on the same
// host. A companion can start as soon as only the quick sibling remains.
func TestHarnessHostsSeparateFirstPassLatency(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	sample.FirstToken, sample.SoloFirstToken = time.Second, time.Second
	h := testHarnessHostPool(t, clock, &sample)
	work := testHarnessHostWork(sample.SidecarId, "model")
	work.model, work.localEngine = true, true
	if err := h.hosts.measure(sample.SidecarId, work.kind, 1<<20, .1, false); err != nil {
		t.Fatal(err)
	}
	slow, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.close()
	slow.startObservation()
	clock.Advance(time.Second)
	fast, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	defer fast.close()
	fast.startObservation()
	clock.Advance(time.Second)
	slow.firstToken(clock.Now())
	fast.firstToken(clock.Now())
	work.rank = harnessHostLater
	if fit := h.hosts.fitWithLock(fast.host, work, work.targets[0], clock.Now()); fit.resource != "first pass model speed" {
		t.Fatal(fit)
	}
	slow.close()
	if fit := h.hosts.fitWithLock(fast.host, work, work.targets[0], clock.Now()); fit.resource != "" {
		t.Fatal(fit)
	}
}

// A synthetic engine emits eleven tokens per call. With another request,
// the same ten intervals take twice as long after a normal first token.
// Even a companion that finished early counts against the measurement.
func TestHarnessHostsPerCallOutputSpeed(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	work := testHarnessHostWork(sample.SidecarId, "model")
	work.model, work.localEngine = true, true
	if err := h.hosts.measure(sample.SidecarId, work.kind, 1<<20, .1, false); err != nil {
		t.Fatal(err)
	}
	tail := work
	tail.rank = harnessHostLater
	cycle := func(companion bool, interval time.Duration, expectReady bool) {
		t.Helper()
		engine, err := h.reserveHost(t.Context(), work)
		if err != nil {
			t.Fatal(err)
		}
		defer engine.close()
		engine.startObservation()
		clock.Advance(time.Second)
		engine.firstToken(clock.Now())
		fit := h.hosts.fitWithLock(engine.host, tail, tail.targets[0], clock.Now())
		if (fit.resource == "") != expectReady {
			t.Fatalf("companion ready %v, resource %q", expectReady, fit.resource)
		}
		if companion {
			other, err := h.reserveHost(t.Context(), tail)
			if err != nil {
				t.Fatal(err)
			}
			clock.Advance(interval / 2)
			other.close()
			clock.Advance(interval / 2)
		} else {
			clock.Advance(interval)
		}
		engine.generated(&InferUsage{OutputTokens: 11}, clock.Now())
	}
	cycle(false, time.Second, true)
	cycle(true, 2*time.Second, true)
	cycle(false, time.Second, false)
	cycle(false, time.Second, true)
}

// The turn releases its engine before running tools and also defers the
// release for all early returns. The finalizer cannot record the same
// inference twice or apply it to a replacement source with the same id.
func TestHarnessHostsCompleteOnceOnOriginalAttachment(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	work := testHarnessHostWork(sample.SidecarId, "model")
	lease, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	lease.startObservation()
	lease.peak = 1 << 20
	lease.completed(false)
	lease.completed(false)
	history := lease.host.history[work.kind]
	if history == nil || len(history.windows) != 1 || history.windows[0].count != 1 {
		t.Fatal("expected one model measurement")
	}
	other, err := h.reserveHost(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}
	other.startObservation()
	other.peak = 1 << 20
	replacement := &harnessHost{source: other.host.source, history: map[string]*harnessHostHistory{}}
	h.hosts.hosts[sample.SidecarId] = replacement
	other.completed(false)
	if len(replacement.history) != 0 {
		t.Fatal("old measurement applied to a new attachment")
	}
}
