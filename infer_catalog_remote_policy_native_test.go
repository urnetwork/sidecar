//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A cached broker answer is joined to each new verified policy. Profile expiry, profile revocation and model withdrawal
// each remove the TEE row while the broker version and the direct row remain available.
func TestRemoteCatalogRechecksTEEOnRetainedAnswer(t *testing.T) {
	world := newTestAttestGateWorld(t, false)
	active, err := world.gate.PolicyCurrent()
	if err != nil {
		t.Fatal(err)
	}
	const providerId = "teetest"
	const modelName = "test-model-27b"
	tee := testInferCatalogAnswerModel(providerId, modelName, protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "AP")
	direct := testInferCatalogAnswerModel("directtest", "test-model-35b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none")
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{tee, direct}}
	fetcher := &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}
	catalog, err := newInferRemoteCatalog(&inferRemoteCatalogArgs{
		Ctx:       t.Context(),
		Fetcher:   fetcher,
		Policy:    world.gate.PolicyCurrent,
		PolicyNow: world.gate.Now,
		Clock:     world.clock,
		Settings:  DefaultInferSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(wantTee bool) {
		t.Helper()
		entries, err := catalog.Entries(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		entry := testInferJoinedEntry(entries, providerId, modelName)
		if (entry != nil) != wantTee {
			t.Errorf("TEE visibility was %t, want %t", entry != nil, wantTee)
		}
		if entry := testInferJoinedEntry(entries, direct.Provider, direct.Model); entry == nil || entry.Unavailable != "" {
			t.Errorf("the direct row changed: %+v", entry)
		}
	}
	check(true)
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: world.clock})
	offer := func(changes *ComputePolicyChangeSet) {
		t.Helper()
		built, err := builder.Build(&ComputePolicyBuildArgs{Previous: active, Changes: changes})
		if err != nil {
			t.Fatal(err)
		}
		signature := testAttestSignAt(t, world.keys.release, ComputePolicyNamespace, built.Document, world.clock.Now())
		active, err = world.policyStore.Offer(built.Document, signature)
		if err != nil {
			t.Fatal(err)
		}
	}
	profile := *active.Provider(providerId).Profiles[0]
	originalExpiry := profile.ExpiresMs
	profile.ExpiresMs = world.clock.Now().Add(time.Millisecond).UnixMilli()
	offer(&ComputePolicyChangeSet{Profiles: []*ComputePolicyProfileChange{{Provider: providerId, Profile: &profile}}})
	check(true)
	world.clock.Set(time.UnixMilli(profile.ExpiresMs))
	if _, err := world.gate.PolicyCurrent(); err != nil {
		t.Fatalf("policy expired along with the profile: %v", err)
	}
	check(false)
	profile.ExpiresMs = originalExpiry
	offer(&ComputePolicyChangeSet{Profiles: []*ComputePolicyProfileChange{{Provider: providerId, Profile: &profile}}})
	check(true)
	revoked := &ComputePolicyRevoked{Profiles: []string{profile.Id}}
	offer(&ComputePolicyChangeSet{Revoke: revoked})
	check(false)
	offer(&ComputePolicyChangeSet{Remove: &ComputePolicyRemovals{Revoked: revoked}})
	check(true)

	// The policy requires limited-use names to reference models it still lists.
	directLine := active.Direct
	directLine.LimitedUse = slices.DeleteFunc(slices.Clone(directLine.LimitedUse), func(name string) bool {
		return name == providerId+"-"+modelName
	})
	if len(directLine.LimitedUse)+1 != len(active.Direct.LimitedUse) {
		t.Fatal("the fixture must name the TEE model exactly once in limited_use")
	}
	offer(&ComputePolicyChangeSet{
		Direct: &directLine,
		Remove: &ComputePolicyRemovals{Models: []*ComputePolicyModelRef{{Provider: providerId, Model: modelName}}},
	})
	check(false)
	version, err := catalog.Version(t.Context())
	if err != nil || version != 1 {
		t.Errorf("the cached broker version changed: %d, %v", version, err)
	}
	fetcher.stateLock.Lock()
	defer fetcher.stateLock.Unlock()
	if fetcher.fetches != 1 {
		t.Errorf("policy changes caused %d broker fetches, want 1", fetcher.fetches)
	}
}
