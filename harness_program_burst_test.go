//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"testing"
	"time"
)

// No new policy may be published until all readers can interpret its
// signed cap. A synthetic upgraded reader exercises the new wire format.
func TestInferCachePolicy(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	changes.Cache = &ComputePolicyCache{BurstSeconds: 1800, Priors: []ComputePolicyCachePrior{{TaskType: "chat", Observations: 5, LongUses: 8, WaitReturns: 4}}}
	args := &ComputePolicyBuildArgs{Changes: changes}
	if _, err := builder.Build(args); err == nil {
		t.Fatal("published before reader gate")
	}
	builder.settings.CacheSignable = true
	build, err := builder.Build(args)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.policy, ComputePolicyNamespace, build.Document)
	policy, err := keys.verifier(false).Verify(build.Document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	if got := policy.cachePrior(testAttestNow, "chat", false); got.uses != 8 || got.observations != 5 {
		t.Fatal("lost long prior")
	}
	if got := policy.cachePrior(testAttestNow, "chat", true); got.uses != 4 || got.observations != 5 {
		t.Fatal("lost wait prior")
	}
	if got := policy.cachePrior(policy.NotAfter(), "chat", true); got.observations != 0 {
		t.Fatal("expired prior counted")
	}
	builder.settings.CacheSignable = false
	if _, err := builder.CheckSignable(build.Document); err == nil {
		t.Fatal("accepted external policy before reader gate")
	}
	for _, cache := range []string{
		`{"burst_seconds":1801}`,
		`{"priors":[{"task_type":"chat","observations":0}]}`,
		`{"priors":[{"task_type":"chat","observations":2,"wait_returns":3}]}`,
		`{"priors":[{"task_type":"unknown","observations":4}]}`,
		`{"priors":[{"task_type":"chat","observations":4},{"task_type":"chat","observations":1}]}`,
	} {
		testAttestWantFormatRefusal(t, "cache", testAttestPolicyEdit(t, `"version": 3,`, `"version": 3, "cache":`+cache+`,`))
	}
}

// Distinct run ids and charges, with a shared salt and placement only
// for the same signed version, measured interval and unexpired window.
func TestInferCacheProgramBurst(t *testing.T) {
	for _, kind := range []InferCatalogKind{InferCatalogKindDirect, InferCatalogKindTee} {
		table := &harnessCacheBursts{}
		clock := newHarnessTestClock()
		now := clock.Now()
		program, version, root := NewId(), NewId(), NewId()
		policy := &ComputePolicy{NotAfterMs: now.Add(time.Hour).UnixMilli()}
		entry := &InferCatalogEntry{Provider: "ptest", Model: "example", Kind: kind, Remote: &InferRemoteModel{ProviderModelId: "pin", InputNanoUsdPerMillion: 100, Cache: &InferRemoteCache{Lifetimes: []*InferRemoteCacheLifetime{{Seconds: 300}}}}, policyModel: &inferCatalogPolicyModel{policy: policy, provider: "ptest", model: "example", providerModelId: "pin", kind: kind}}
		resolution := &InferCatalogResolution{Entry: entry, Name: "ptest-example-high"}
		if table.begin(now, program, version, root, resolution) != nil {
			t.Fatal("missing signed cap linked runs")
		}
		policy.Cache = &ComputePolicyCache{BurstSeconds: 1800}
		first := table.begin(now, program, version, root, resolution)
		if first == nil || first.root != root || first.salt != "" {
			t.Fatal("did not start fresh")
		}
		first.salt = "[ur:" + strings.Repeat("a", 64) + "]"
		call := &InferCall{Name: resolution.Name, Entry: entry, Policy: policy}
		first.used(call, now, &InferUsage{InputTokens: 60000}, 3)
		if kind == InferCatalogKindTee && table.begin(now.Add(time.Second), program, version, NewId(), resolution).root == root {
			t.Fatal("used unmeasured TEE window")
		}
		first.used(call, now.Add(4*time.Minute), &InferUsage{InputTokens: 60000, CachedTokens: 59000}, 3)
		next := table.begin(now.Add(6*time.Minute), program, version, NewId(), resolution)
		if next.root != root || next.salt != first.salt {
			t.Fatal("burst lost its root or salt")
		}
		if table.begin(now.Add(6*time.Minute), program, NewId(), NewId(), resolution).root == root {
			t.Fatal("manifest reused its predecessor")
		}
		if table.begin(now.Add(10*time.Minute), program, version, NewId(), resolution).root == root {
			t.Fatal("window never ended")
		}
		first.used(call, now.Add(29*time.Minute), &InferUsage{InputTokens: 60000, CachedTokens: 59000}, 3)
		if table.begin(now.Add(30*time.Minute), program, version, NewId(), resolution).root == root {
			t.Fatal("burst passed its signed cap")
		}
	}
}

// The journaled template is a stable user instruction. A variable input
// changes no preceding byte and never takes system authority.
func TestInferCacheProgramHead(t *testing.T) {
	table := newInferCacheFanout(nil, newHarnessTestClock())
	call := testInferCacheFanoutCall(NewId(), 5000, "template")
	request := call.Request
	request.cacheProgramId = NewId()
	request.Messages[1].cacheOpening = true
	request.Messages = append(request.Messages, testCacheFormText(InferRoleUser, "Monday"))
	key, ok := table.head(call, 4096)
	if !ok {
		t.Fatal("missing shared head")
	}
	request.Messages[2].Parts[0].Text = "Tuesday"
	if next, ok := table.head(call, 4096); !ok || next != key {
		t.Fatal("variable input entered the head")
	}
	request.Messages[1].Parts[0].Text = "changed template"
	if next, _ := table.head(call, 4096); next == key {
		t.Fatal("template did not change the head")
	}
	for _, api := range []InferApiForm{InferApiMessages, InferApiResponses} {
		args := testCacheFormArgs(request)
		form := &InferCacheForm{Api: api, Settings: DefaultInferCacheFormSettings()}
		body := testCacheFormBody(t, form, args)
		if !strings.Contains(body, "changed template") || !strings.Contains(body, "Tuesday") || strings.Index(body, "changed template") > strings.Index(body, "Tuesday") {
			t.Fatal("unstable ordering")
		}
	}
}
