//go:build !ios_extension && !sidecar_http

// Synthetic links exercise active replacement, cancellation and rechecks.
package sidecar

import (
	"context"
	"testing"
	"time"
)

// Two authorized attachments to one signer have independent lifetimes.
// A late response from the older link cannot displace the newer sample.
func TestHarnessHostsAttachmentOwnership(t *testing.T) {
	clock := newHarnessTestClock()
	local := testHarnessHostSample(clock, Id{1})
	peer := testHarnessHostSample(clock, Id{2})
	h := testHarnessHostPool(t, clock, &local)
	pool := h.hosts
	ctx := t.Context()
	allowed := true
	source := HarnessHostSource{SidecarId: peer.SidecarId, Sample: func(context.Context) (*HarnessHostSample, error) { return &peer, nil },
		Allowed: func(context.Context) bool { return allowed }}
	older, err := pool.attach(source)
	if err != nil {
		t.Fatal(err)
	}
	defer older()
	first := pool.sourceSnapshot()[peer.SidecarId]
	if _, err := pool.refresh(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	lease, err := h.reserveHost(ctx, testHarnessHostWork(peer.SidecarId, "read"))
	if err != nil {
		t.Fatal(err)
	}
	defer lease.close()
	newer, err := pool.attach(source)
	if err != nil {
		t.Fatal(err)
	}
	defer newer()
	if lease.ctx.Err() == nil || lease.interrupted() {
		t.Fatal("previous source retained a lease or offered to repeat the work")
	}
	second := pool.sourceSnapshot()[peer.SidecarId]
	if _, err := pool.refresh(ctx, second, false); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.refresh(ctx, first, false); err == nil {
		t.Fatal("late previous source installed a measurement")
	}
	if !pool.hosts[peer.SidecarId].reachable {
		t.Fatal("stale response took newer host offline")
	}
	older()
	if !second.Allowed(ctx) {
		t.Fatal("old close removed the current source")
	}
	allowed = false
	if _, err := pool.refresh(ctx, second, false); err == nil || pool.hosts[peer.SidecarId].reachable {
		t.Fatal("revoked grant survived")
	}
	newer()
	if _, ok := pool.sourceSnapshot()[peer.SidecarId]; ok {
		t.Fatal("closed session remained")
	}
	source.SidecarId = local.SidecarId
	if _, err := pool.attach(source); err == nil {
		t.Fatal("peer replaced a fixed host")
	}
	source.SidecarId = peer.SidecarId
	source.Save = func(context.Context, HarnessHostSample) error { return nil }
	if _, err := pool.attach(source); err == nil {
		t.Fatal("peer obtained a local vault writer")
	}
}

// A remote peer cannot keep a run alive past the sample window. Even a
// responder that returns data after cancellation cannot install it.
func TestHarnessHostsAttachmentDeadline(t *testing.T) {
	clock := newHarnessTestClock()
	local := testHarnessHostSample(clock, Id{1})
	peer := testHarnessHostSample(clock, Id{2})
	pool := testHarnessHostPool(t, clock, &local).hosts
	source := HarnessHostSource{SidecarId: peer.SidecarId, Allowed: func(context.Context) bool { return true },
		Sample: func(ctx context.Context) (*HarnessHostSample, error) {
			clock.Advance(pool.settings.SampleInterval)
			<-ctx.Done()
			return &peer, nil
		}}
	closeLink, err := pool.attach(source)
	if err != nil {
		t.Fatal(err)
	}
	defer closeLink()
	if _, err := pool.refresh(t.Context(), pool.sourceSnapshot()[peer.SidecarId], false); err == nil || pool.hosts[peer.SidecarId].reachable {
		t.Fatal("answer after timeout reached scheduler")
	}
}

// DUE-17. Two devices' clocks are never one. A host measures while the scheduler waits for it, so a host whose clock is
// ahead or behind takes work like any other, and its room still grows old by the scheduler's clock.
func TestHarnessHostsAttachmentClockApart(t *testing.T) {
	for _, apart := range []time.Duration{time.Second, 10 * time.Minute, -time.Second, -10 * time.Minute} {
		clock := newHarnessTestClock()
		local, peer := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2})
		h := testHarnessHostPool(t, clock, &local)
		pool := h.hosts
		var measured time.Time
		detach, err := pool.attach(HarnessHostSource{SidecarId: peer.SidecarId, Allowed: func(context.Context) bool { return true },
			Sample: func(context.Context) (*HarnessHostSample, error) {
				clock.Advance(time.Second)
				answer := peer.clone()
				measured = clock.Now()
				answer.At = measured.Add(apart)
				clock.Advance(time.Second)
				return &answer, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		sample, err := pool.refresh(t.Context(), pool.sourceSnapshot()[peer.SidecarId], false)
		if err != nil {
			t.Fatalf("a host whose clock is %s from this one was not read: %v", apart, err)
		}
		if off := sample.At.Sub(measured).Abs(); time.Second < off {
			t.Fatalf("a host whose clock is %s from this one is dated %s from its measurement", apart, off)
		}
		lease, err := h.reserveHost(t.Context(), testHarnessHostWork(peer.SidecarId, "read"))
		if err != nil {
			t.Fatalf("no work went to a host whose clock is %s from this one: %v", apart, err)
		}
		lease.close()
		clock.Advance(pool.settings.MaximumAge + time.Second)
		if stale, reachable := pool.stale(pool.sourceSnapshot()[peer.SidecarId]); !stale || !reachable {
			t.Fatalf("a host whose clock is %s from this one, not heard since: stale %t, reachable %t", apart, stale, reachable)
		}
		detach()
	}
}
