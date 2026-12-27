//go:build !ios_extension && !sidecar_http && !js

// The synthetic policy signer is available on the native test targets.
// Exercise both the publication gate and the signed seller fields there.
package sidecar

import "testing"

// The pipeline signs a seller's fields, and refuses them while the switch
// that keeps them from older releases is off.
func TestTeePlacementSellerPolicy(t *testing.T) {
	builder, keys, _ := newTestAttestBuilder(t, false, testAttestNow)
	changes := testAttestFirstChanges()
	provider := changes.Providers[0]
	provider.Holder = inferTeeAnonymous
	provider.PriceList = &ComputePolicyTeeEndpoint{Host: "prices.example.org", Path: "/models"}
	score := int32(88)
	provider.Models[0].Weights = "q4-fp8"
	provider.Models[0].BenchTasks = "tasks-1"
	provider.Models[0].BenchScore = &score
	args := &ComputePolicyBuildArgs{Changes: changes}
	builder.settings.SellerPolicySignable = false
	if _, err := builder.Build(args); err == nil {
		t.Fatal("published before reader gate")
	}
	builder.settings.SellerPolicySignable = true
	build, err := builder.Build(args)
	if err != nil {
		t.Fatal(err)
	}
	signature := testAttestSign(t, keys.release, ComputePolicyNamespace, build.Document)
	policy, err := keys.verifier(false).Verify(build.Document, signature, testAttestNow)
	if err != nil {
		t.Fatal(err)
	}
	got := policy.Provider(provider.Id)
	if got.PriceList == nil || got.PriceList.Host != provider.PriceList.Host || got.Models[0].BenchScore == nil || *got.Models[0].BenchScore != 88 {
		t.Fatal("signed fields lost")
	}
	builder.settings.SellerPolicySignable = false
	if _, err := builder.CheckSignable(build.Document); err == nil {
		t.Fatal("accepted external policy before reader gate")
	}
	builder.settings.SellerPolicySignable = true
	score = 101
	if _, err := builder.Build(args); err == nil {
		t.Fatal("unbounded score")
	}
	score = 88
	provider.PriceKey = "bad-key"
	if _, err := builder.Build(args); err == nil {
		t.Fatal("ambiguous price source")
	}
}
