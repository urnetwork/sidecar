//go:build !ios_extension && !sidecar_http

package sidecar_test

// The direct path's routing key (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-8): on infer_direct_test.go's world, a
// model whose catalog names prompt_cache_key is sent the run's key, derived from the salt the call carries; any other
// model none.

import (
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A run's calls, a recorded salt line heading their system text, are sent the one key that line derives, the same
// for each of the run's calls and for its children, who carry the root's line; another run's calls another key; and a
// model whose catalog lists no key, or none in a word this build knows, is sent none.
func TestDirectSendsTheRunsRoutingKeyWhereTheModelTakesOne(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn(), testDirectTurn(), testDirectTurn(), testDirectTurn(), testDirectTurn(), testDirectTurn())
	rootLine, err := sidecar.NewInferCacheSalt(nil)
	if err != nil {
		t.Fatal(err)
	}
	otherLine, err := sidecar.NewInferCacheSalt(nil)
	if err != nil {
		t.Fatal(err)
	}
	child := sidecar.NewId()
	other := sidecar.NewId()
	takesKey := &sidecar.InferRemoteCache{Mode: sidecar.InferCacheModeAutomatic, RoutingKey: sidecar.InferCacheRoutingKeyPromptCacheKey}
	calls := []struct {
		runId sidecar.Id
		line  string
		cache *sidecar.InferRemoteCache
	}{
		{runId: world.runId, line: rootLine, cache: takesKey},
		{runId: world.runId, line: rootLine, cache: takesKey},
		{runId: child, line: rootLine, cache: takesKey},
		{runId: other, line: otherLine, cache: takesKey},
		{runId: world.runId, line: rootLine, cache: &sidecar.InferRemoteCache{RoutingKey: sidecar.InferCacheRoutingKey("x_session_affinity")}},
	}
	for _, each := range calls {
		call := world.call("hello")
		runId := each.runId
		call.Request.RunId = &runId
		call.Request.Messages[0].Parts[0].Text = each.line + "\nYou help."
		call.Entry.Remote.Cache = each.cache
		if _, err := world.infer(call); err != nil {
			t.Fatal(err)
		}
		// a nonce is the broker's clock in nanoseconds, which the fake clock holds still: move it
		world.clock.Advance(time.Millisecond)
	}
	args, _ := world.half.built()
	if len(args) != len(calls) {
		t.Fatalf("%d requests built", len(args))
	}
	rootKey, err := sidecar.InferCacheSaltRoutingKey(rootLine)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := sidecar.InferCacheSaltRoutingKey(otherLine)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{rootKey, rootKey, rootKey, otherKey, ""} {
		if args[i].CacheRoutingKey != want {
			t.Errorf("call %d was sent the key %q, not %q", i, args[i].CacheRoutingKey, want)
		}
	}
	if strings.Contains(rootKey, strings.Trim(rootLine, "[ur:]")) {
		t.Error("the key carries the salt")
	}

	// a model whose catalog lists no cache at all
	world.clock.Advance(time.Millisecond)
	plain := world.call("hello")
	if _, err := world.infer(plain); err != nil {
		t.Fatal(err)
	}
	if args, _ := world.half.built(); args[len(args)-1].CacheRoutingKey != "" {
		t.Errorf("a model the catalog lists no cache for was sent %q", args[len(args)-1].CacheRoutingKey)
	}
}
