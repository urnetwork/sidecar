//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"
)

// The pipeline signs the cap and its priors, and refuses them while the
// switch that keeps them from older releases is off.
func TestInferCachePolicy(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	changes.Cache = &ComputePolicyCache{BurstSeconds: 1800, Priors: []ComputePolicyCachePrior{{TaskType: "chat", Observations: 5, LongUses: 8, WaitReturns: 4}}}
	args := &ComputePolicyBuildArgs{Changes: changes}
	builder.settings.CacheSignable = false
	if _, err := builder.Build(args); err == nil {
		t.Fatal("published before reader gate")
	}
	builder.settings.CacheSignable = true
	build, err := builder.Build(args)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.release, ComputePolicyNamespace, build.Document)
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
