//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A provider counter counts only shared heads whose first token has been
// emitted. Setup, accounting and attestation events cannot unlock followers.
func TestInferCacheFanout(t *testing.T) {
	for _, test := range []struct {
		name      string
		tokens    int
		minTokens int64
		p95       time.Duration
		timeout   time.Duration
		wait      bool
	}{
		{name: "shared", tokens: 60000, wait: true},
		{name: "short", tokens: 2000},
		{name: "provider minimum", tokens: 6000, minTokens: 8000},
		{name: "catalog p95", tokens: 60000, p95: 3 * time.Second, timeout: 3 * time.Second, wait: true},
		{name: "upper bound", tokens: 60000, p95: time.Minute, timeout: 30 * time.Second, wait: true},
	} {
		t.Log(test.name)
		func() {
			clock := newHarnessTestClock()
			settings := DefaultInferSettings()
			router := &inferRouter{settings: settings, fanout: newInferCacheFanout(settings.CacheFanout, clock), background: newInferBackground(settings, clock)}
			var attempts, misses, hits, committed atomic.Int32
			var warm atomic.Bool
			run := NewId()
			opened := make(chan struct{}, 3)
			issue := make(chan struct{})
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			provider := func(ctx context.Context, call *InferCall, emit InferEmit) error {
				attempts.Add(1)
				if warm.Load() {
					hits.Add(1)
				} else {
					misses.Add(1)
				}
				emit(&InferEvent{Kind: InferEventStart})
				opened <- struct{}{}
				select {
				case <-issue:
				case <-ctx.Done():
					return ctx.Err()
				}
				warm.Store(true)
				emit(&InferEvent{Kind: InferEventText, Text: "answer"})
				return nil
			}
			finished := make(chan error, 3)
			launch := func(input string) {
				call := testInferCacheFanoutCall(run, test.tokens, input)
				call.Entry.Remote.Cache.MinPrefixTokens = test.minTokens
				call.Request.cacheFirstTokenP95 = test.p95
				call.recheckRemoteAdmission = &inferRemoteAdmission{check: func(ctx context.Context) *InferError { committed.Add(1); return nil }}
				go func() {
					stream, err := router.dispatch(ctx, call, provider, false)
					if err == nil {
						for event := range stream {
							if event.Kind == InferEventError {
								err = event.Error
							}
						}
					}
					finished <- err
				}()
			}
			launch("A")
			select {
			case <-opened:
			case <-ctx.Done():
				t.Fatal("provider failed to open")
			}
			launch("B")
			launch("C")
			if test.wait {
				if err := clock.AwaitTimers(ctx, 2); err != nil {
					t.Fatal(err)
				}
				if attempts.Load() != 1 || committed.Load() != 1 {
					t.Fatal("followers went out before a token")
				}
				if test.timeout > 0 {
					clock.Advance(test.timeout - time.Nanosecond)
					if attempts.Load() != 1 {
						t.Fatal("timeout too early")
					}
					clock.Advance(time.Nanosecond)
				}
			}
			if !test.wait || test.timeout > 0 {
				select {
				case <-opened:
				case <-ctx.Done():
					t.Fatal("provider failed to open")
				}
				select {
				case <-opened:
				case <-ctx.Done():
					t.Fatal("provider failed to open")
				}
			}
			close(issue)
			for range 3 {
				if err := <-finished; err != nil {
					t.Fatal(err)
				}
			}
			want := int32(0)
			if test.wait && test.timeout == 0 {
				want = 2
			}
			if hits.Load() != want || misses.Load() != 3-want || committed.Load() != 3 || clock.TimerCount() != 0 {
				t.Fatalf("hits %d misses %d admissions %d timers %d", hits.Load(), misses.Load(), committed.Load(), clock.TimerCount())
			}
		}()
	}
}

// Construct calls with a common system message and distinct user input.
func testInferCacheFanoutCall(run Id, tokens int, input string) *InferCall {
	message := func(role InferRole, text string) *InferMessage {
		return &InferMessage{Role: role, Parts: []*InferPart{{Kind: InferPartText, Text: text}}}
	}
	return &InferCall{Name: "test-example-high", Entry: &InferCatalogEntry{Kind: InferCatalogKindTee, Remote: &InferRemoteModel{ProviderModelId: "pin", Cache: &InferRemoteCache{Mode: InferCacheModeAutomatic}}}, Request: &InferRequest{affinity: &InferAffinity{RunId: run}, Messages: []*InferMessage{message(InferRoleSystem, strings.Repeat("head", tokens)), message(InferRoleUser, input)}}}
}

// Cancellation affects only its own waiter. A different run, provider
// pin, or changed fixed text never uses another head's wait.
func TestInferCacheFanoutIsolation(t *testing.T) {
	clock := newHarnessTestClock()
	table := newInferCacheFanout(nil, clock)
	run := NewId()
	one := testInferCacheFanoutCall(run, 60000, "first")
	release, err := table.enter(t.Context(), one, 0)
	if err != nil || release == nil {
		t.Fatal("missing leader")
	}
	defer release()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if next, err := table.enter(ctx, one, 0); err != context.Canceled || next != nil {
		t.Fatal("cancelled wait did not end")
	}
	changed := testInferCacheFanoutCall(run, 60000, "first")
	changed.Entry.Remote.ProviderModelId = "other"
	for _, call := range []*InferCall{testInferCacheFanoutCall(NewId(), 60000, "first"), testInferCacheFanoutCall(run, 60001, "first"), changed} {
		end, err := table.enter(t.Context(), call, 0)
		if err != nil || end == nil {
			t.Fatal("separate prefix did not open")
		}
		end()
	}
	if len(table.active) != 1 {
		t.Fatal("wrong head released")
	}
	release()
	if len(table.active) != 0 {
		t.Fatal("completed head retained")
	}
}

// The Harness observes a single follower's deadline. A hedge never
// waits on its own first call, nor does it release that head for others.
func TestInferCacheFanoutWait(t *testing.T) {
	clock := newHarnessTestClock()
	table := newInferCacheFanout(nil, clock)
	run := NewId()
	one := testInferCacheFanoutCall(run, 60000, "first")
	first := clock.Now()
	leader, err := table.enter(t.Context(), one, 7*time.Second)
	if err != nil || leader == nil {
		t.Fatal("leader", err)
	}
	defer leader()
	follower := testInferCacheFanoutCall(run, 60000, "next")
	waits := 0
	follower.Request.cacheWait = func(ctx context.Context, deadline time.Time, done <-chan struct{}, release func()) error {
		waits++
		if !deadline.Equal(first.Add(7 * time.Second)) {
			t.Fatalf("leader deadline %v", deadline)
		}
		select {
		case <-done:
			t.Fatal("released before the wait")
		default:
		}
		release()
		select {
		case <-done:
		default:
			t.Fatal("deadline did not release the followers")
		}
		return nil
	}
	for _, hedge := range []bool{true, false} {
		follower.Request.cacheBypassFanout = hedge
		if end, err := table.enter(t.Context(), follower, 4*time.Second); err != nil || end != nil {
			t.Fatalf("another leader on the same prefix %v %v", hedge, err)
		}
		if hedge && (waits != 0 || len(table.active) != 1) {
			t.Fatal("hedge interfered with warmup")
		}
	}
	if waits != 1 || len(table.active) != 0 {
		t.Fatal("did not record a single follower")
	}
}

// A summary's fork repeats its agent's call and one message more. It goes after the call's first token or end, whichever
// of the two reached the router first, and the call never waits on it.
func TestInferCacheFork(t *testing.T) {
	for _, test := range []struct {
		name       string
		headTokens int
		bodyTokens int
		minTokens  int64
		wait       bool
		fails      bool
		timeout    time.Duration
	}{
		{name: "a short head and a long body", headTokens: 1000, bodyTokens: 9000, wait: true},
		{name: "a head another call would lead", headTokens: 60000, wait: true},
		{name: "a short call", headTokens: 1000, bodyTokens: 1000},
		{name: "a call under the provider's minimum", headTokens: 1000, bodyTokens: 9000, minTokens: 16000},
		{name: "a call that ends without a token", headTokens: 1000, bodyTokens: 9000, wait: true, fails: true},
		{name: "a call slow to its first token", headTokens: 1000, bodyTokens: 9000, wait: true, timeout: 30 * time.Second},
	} {
		t.Log(test.name)
		func() {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			clock := newHarnessTestClock()
			settings := DefaultInferSettings()
			router := &inferRouter{settings: settings, fanout: newInferCacheFanout(settings.CacheFanout, clock), background: newInferBackground(settings, clock)}
			run, lead := NewId(), newInferCacheLead()
			opened, issue := make(chan bool, 2), make(chan struct{})
			provider := func(ctx context.Context, call *InferCall, emit InferEmit) error {
				fork := call.Request.cacheFollows != nil
				emit(&InferEvent{Kind: InferEventStart})
				opened <- fork
				if !fork {
					select {
					case <-issue:
					case <-ctx.Done():
						return ctx.Err()
					}
					if test.fails {
						return newInferError(InferErrorEngineFailed, "no answer")
					}
				}
				emit(&InferEvent{Kind: InferEventText, Text: "answer"})
				return nil
			}
			dispatch := func(fork bool) <-chan error {
				call := testInferCacheFanoutCall(run, test.headTokens, strings.Repeat("body", test.bodyTokens))
				call.Entry.Remote.Cache.MinPrefixTokens = test.minTokens
				call.recheckRemoteAdmission = &inferRemoteAdmission{check: func(ctx context.Context) *InferError { return nil }}
				if fork {
					call.Request.cacheFollows = lead
					call.Request.Messages = append(call.Request.Messages, &InferMessage{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "Summarize."}}})
				} else {
					call.Request.cacheLead = lead
				}
				finished := make(chan error, 1)
				go func() {
					stream, err := router.dispatch(ctx, call, provider, false)
					if err == nil {
						for event := range stream {
							if event.Kind == InferEventError {
								err = event.Error
							}
						}
					}
					finished <- err
				}()
				return finished
			}
			await := func(fork bool) {
				t.Helper()
				select {
				case got := <-opened:
					if got != fork {
						t.Fatalf("the fork went out %t, want %t", got, fork)
					}
				case <-ctx.Done():
					t.Fatal("no call went out")
				}
			}
			forked := dispatch(true)
			if test.wait {
				if err := clock.AwaitTimers(ctx, 1); err != nil {
					t.Fatal(err)
				}
			} else {
				await(true)
			}
			own := dispatch(false)
			await(false)
			if 0 < test.timeout {
				clock.Advance(test.timeout - time.Nanosecond)
				if len(opened) != 0 || clock.TimerCount() != 1 {
					t.Fatal("the fork went out before its deadline")
				}
				clock.Advance(time.Nanosecond)
				await(true)
			}
			if len(opened) != 0 {
				t.Fatal("the fork went out before the call's first token")
			}
			close(issue)
			if test.wait && test.timeout == 0 {
				await(true)
			}
			if err := <-own; (err != nil) != test.fails {
				t.Fatal(err)
			}
			if err := <-forked; err != nil {
				t.Fatal(err)
			}
			if clock.TimerCount() != 0 || len(router.fanout.active) != 0 {
				t.Fatalf("%d timers and %d heads are left", clock.TimerCount(), len(router.fanout.active))
			}
		}()
	}
}
