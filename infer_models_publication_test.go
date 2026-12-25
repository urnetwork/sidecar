//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// An unavailable TEE row can supply the reason shown when every remote model is refused.
type testInferModelsPublicationChecker struct {
	testInferPassChecker
	teeReason    string
	refuseDirect bool
}

// Keeps the independent Direct reason even when the aggregate came from a TEE row.
func (self *testInferModelsPublicationChecker) limit(ctx context.Context, catalog *InferCatalog) *InferCatalog {
	return catalog.Refuse(func(entry *InferCatalogEntry) string {
		switch {
		case entry.Kind == InferCatalogKindTee:
			return self.teeReason
		case entry.Kind == InferCatalogKindDirect && self.refuseDirect:
			return "this device does not offer the Direct fixture"
		}
		return ""
	}, self.teeReason)
}

// Fires once at the final gate's clock read, after the store's first state observation. The first read is the
// disclosure projection's PolicyCurrent. Nested reads inside change go straight to the fixture clock.
type testInferModelsPublicationClock struct {
	Clock
	reads  int
	change func()
}

// Observes a policy change or time advance at the final read.
func (self *testInferModelsPublicationClock) Now() time.Time {
	self.reads++
	if self.reads == 2 && self.change != nil {
		change := self.change
		self.change = nil
		change()
	}
	return self.Clock.Now()
}

// A Sidecar whose real router projects one retained, signed TEE row and one Direct row alongside its local catalog.
type testInferModelsPublicationFixture struct {
	core          *Sidecar
	tee           *InferCatalogEntry
	baseline      *InferModelsListing
	teeReason     string
	teeDisclosure string
}

// Assembles the normal API with fixed broker entries, the real signed policy gate, and no network path.
func newTestInferModelsPublicationFixture(t *testing.T, world *testAttestGateWorld, refuseDirect bool) *testInferModelsPublicationFixture {
	t.Helper()
	policy, err := world.gate.PolicyCurrent()
	if err != nil {
		t.Fatal(err)
	}
	teeModel := testInferCatalogAnswerModel("teetest", "test-model-27b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "AP")
	directModel := testInferCatalogAnswerModel("directtest", "test-model-35b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none")
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{teeModel, directModel}}
	parsed, skipped, err := InferCatalogAnswerEntries(answer, DefaultInferSettings())
	if err != nil || len(skipped) != 0 || len(parsed) != 2 {
		t.Fatalf("fixture catalog did not parse: %d entries, %d skipped, %v", len(parsed), len(skipped), err)
	}
	tee := inferJoinCatalogEntry(parsed[0], policy, world.clock.Now())
	direct := inferJoinCatalogEntry(parsed[1], policy, world.clock.Now())
	if tee == nil || direct == nil || tee.Kind != InferCatalogKindTee || direct.Kind != InferCatalogKindDirect {
		t.Fatal("fixture does not contain both signed selections")
	}
	reason := "the temporary listing has no route for " + tee.Name(tee.DefaultEffort)
	router := newTestInferRouterWorld(t, func(router *testInferRouterWorld) {
		router.remote = []*InferCatalogEntry{tee, direct}
		router.checker = &testInferModelsPublicationChecker{teeReason: reason, refuseDirect: refuseDirect}
	})
	core := &Sidecar{log: NewNoopLogger(), settings: testDefaultSettings()}
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: world.policyStore, gate: world.gate}, nil
		}, nil),
		newSidecarComputeRegistration(computeInferComponentName, func(*Sidecar) (*sidecarInfer, error) {
			return &sidecarInfer{router: router.router}, nil
		}, nil),
	}))
	t.Cleanup(core.closeComputeComponents)
	baseline, err := core.InferModels(t.Context(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(baseline.Entries, func(entry *InferModelsEntry) bool {
		return entry.Kind == InferCatalogKindTee
	})
	if index < 0 || baseline.Recommended == "" {
		t.Fatal("the current signed TEE row and local recommendation were not listed")
	}
	shown := baseline.Entries[index]
	disclosure := inferDisclosureLine(policy, tee.DisclosureId())
	if !shown.Signed || shown.Label != ComputeLabelAp || !shown.Remote.ServingCodeUnmeasured ||
		shown.Remote.ProviderModelId != tee.Remote.ProviderModelId || !slices.Equal(shown.Remote.Profiles, tee.Remote.Profiles) ||
		shown.DisclosureLine == "" || shown.DisclosureLine != disclosure || shown.Unavailable != reason {
		t.Fatal("the current TEE row did not preserve the signed selection and its ordinary refusal")
	}
	if refuseDirect && baseline.RemoteUnavailable != reason {
		t.Fatal("the fixture did not carry the TEE reason into the aggregate")
	}
	return &testInferModelsPublicationFixture{
		core: core, tee: tee, baseline: baseline, teeReason: reason, teeDisclosure: disclosure,
	}
}

// Lists through the normal Sidecar entry while a deterministic change occurs inside the last clock read.
func (self *testInferModelsPublicationFixture) listAfterChange(t *testing.T, world *testAttestGateWorld, change func()) *InferModelsListing {
	t.Helper()
	clock := &testInferModelsPublicationClock{Clock: world.clock, change: change}
	original := world.policyStore.clock
	world.policyStore.clock = clock
	defer func() { world.policyStore.clock = original }()
	listing, err := self.core.InferModels(t.Context(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if clock.change != nil {
		t.Fatal("the final policy read did not reach the clock")
	}
	return listing
}

// Checks the returned payload for the hidden identity and compares every unrelated entry to the current control.
func (self *testInferModelsPublicationFixture) wantHidden(t *testing.T, listing *InferModelsListing, reason string) {
	t.Helper()
	data, err := json.Marshal(listing)
	if err != nil {
		t.Fatal(err)
	}
	tee := self.tee
	stale := []string{
		tee.Provider, tee.Model, tee.Alias(), tee.Remote.ProviderModelId, tee.DisclosureId(),
		self.teeReason, self.teeDisclosure, `"serving_code_unmeasured":true`, `"kind":"tee"`,
	}
	stale = append(stale, tee.Remote.Profiles...)
	for _, word := range stale {
		if word != "" && strings.Contains(string(data), word) {
			t.Error("the withheld TEE row left a field in the returned listing")
		}
	}
	otherEntries := slices.DeleteFunc(slices.Clone(self.baseline.Entries), func(entry *InferModelsEntry) bool {
		return entry.Kind == InferCatalogKindTee
	})
	if !reflect.DeepEqual(listing.Entries, otherEntries) || listing.Recommended != self.baseline.Recommended ||
		listing.LocalUnavailable != self.baseline.LocalUnavailable {
		t.Error("the TEE publication change altered a Direct or local entry")
	}
	if listing.RemoteUnavailable != reason {
		t.Errorf("the final aggregate reason was %q, want %q", listing.RemoteUnavailable, reason)
	}
}

// Offers the next verified fixture policy through the real persistent policy store.
func testInferModelsOfferPolicy(t *testing.T, world *testAttestGateWorld, changes *ComputePolicyChangeSet) *ComputePolicy {
	t.Helper()
	previous, err := world.gate.PolicyCurrent()
	if err != nil {
		t.Fatal(err)
	}
	builder := NewComputePolicyBuilder(&ComputePolicyBuilderArgs{Clock: world.clock})
	built, err := builder.Build(&ComputePolicyBuildArgs{Previous: previous, Changes: changes})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := world.policyStore.Offer(built.Document, testAttestSignAt(t, world.keys.release, world.verifier.Namespace(), built.Document, world.clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// A profile withdrawal signed during the final read removes its whole row and the stale aggregate reason.
func TestInferModelsOmitsTEEAfterSignedWithdrawal(t *testing.T) {
	world := newTestAttestGateWorld(t, false)
	fixture := newTestInferModelsPublicationFixture(t, world, true)
	profile := fixture.tee.Remote.Profiles[0]
	listing := fixture.listAfterChange(t, world, func() {
		policy := testInferModelsOfferPolicy(t, world, &ComputePolicyChangeSet{
			Revoke: &ComputePolicyRevoked{Profiles: []string{profile}},
		})
		if !policy.ProfileRevoked(profile) {
			t.Fatal("the newly signed policy did not withdraw the fixture profile")
		}
	})
	fixture.wantHidden(t, listing, "no remote model is currently available")
}

// A retained selection cannot use a replacement policy generation even when that policy covers the same model.
func TestInferModelsOmitsTEEFromEarlierPublicationGeneration(t *testing.T) {
	world := newTestAttestGateWorld(t, false)
	fixture := newTestInferModelsPublicationFixture(t, world, false)
	document, signature := world.policy(t, 4)
	listing := fixture.listAfterChange(t, world, func() {
		policy, err := world.policyStore.Offer(document, signature)
		if err != nil {
			t.Fatal(err)
		}
		tee := fixture.tee
		if policy.Provider(tee.Provider).ProviderModelId(tee.Model) != tee.Remote.ProviderModelId {
			t.Fatal("the replacement policy should keep the same model pin")
		}
	})
	fixture.wantHidden(t, listing, "")
}

// A newly verified ticket can hold the old selection while its signed document is still current on its own.
func TestInferModelsOmitsTEEOnPublicationHold(t *testing.T) {
	world := newTestAttestGateWorld(t, false)
	fixture := newTestInferModelsPublicationFixture(t, world, false)
	old := world.policyStore.Newest()
	ticket := world.batch(t, world.clock.Now(), old.Version+1, true)[0]
	listing := fixture.listAfterChange(t, world, func() { world.keep(t, ticket) })
	if held, err := world.gate.PolicyCurrent(); err != nil || held != old {
		t.Fatal("the fixture needs the old document to remain current while the ticket holds it")
	}
	fixture.wantHidden(t, listing, "")
}

// The last read independently observes expiry of the signed policy or its only listed profile.
func TestInferModelsOmitsTEEAtPublicationExpiry(t *testing.T) {
	for _, profileOnly := range []bool{false, true} {
		world := newTestAttestGateWorld(t, false)
		policy := world.policyStore.Newest()
		expires := policy.NotAfter()
		if profileOnly {
			profile := *policy.Provider("teetest").Profiles[0]
			expires = world.clock.Now().Add(time.Second)
			profile.ExpiresMs = expires.UnixMilli()
			testInferModelsOfferPolicy(t, world, &ComputePolicyChangeSet{
				Profiles: []*ComputePolicyProfileChange{{Provider: "teetest", Profile: &profile}},
			})
		}
		fixture := newTestInferModelsPublicationFixture(t, world, false)
		listing := fixture.listAfterChange(t, world, func() { world.clock.Set(expires) })
		_, err := world.gate.PolicyCurrent()
		if (err == nil) != profileOnly {
			t.Fatalf("the signed policy's currentness after profile-only expiry %t was %v", profileOnly, err)
		}
		fixture.wantHidden(t, listing, "")
	}
}

// The last read drops an expired profile from the payload while an independently current one still supports the row.
func TestInferModelsKeepsCurrentTEEProfileAtPublication(t *testing.T) {
	world := newTestAttestGateWorld(t, false)
	provider := world.policyStore.Newest().Provider("teetest")
	short := *provider.Profiles[0]
	short.Id += "-short"
	expires := world.clock.Now().Add(time.Second)
	short.ExpiresMs = expires.UnixMilli()
	testInferModelsOfferPolicy(t, world, &ComputePolicyChangeSet{
		Profiles: []*ComputePolicyProfileChange{{Provider: provider.Id, Profile: &short}},
	})
	fixture := newTestInferModelsPublicationFixture(t, world, false)
	if !slices.Contains(fixture.tee.Remote.Profiles, short.Id) {
		t.Fatal("the fixture did not join its short-lived profile")
	}
	listing := fixture.listAfterChange(t, world, func() { world.clock.Set(expires) })
	index := slices.IndexFunc(listing.Entries, func(entry *InferModelsEntry) bool {
		return entry.Kind == InferCatalogKindTee
	})
	if index < 0 || !listing.Entries[index].Signed ||
		!slices.Equal(listing.Entries[index].Remote.Profiles, []string{provider.Profiles[0].Id}) {
		t.Fatal("the row did not retain exactly the current signed profile")
	}
}

// Losing the installed attestation component during the last read prevents publication of its retained TEE selection.
func TestInferModelsOmitsTEEAfterPublicationGateCloses(t *testing.T) {
	world := newTestAttestGateWorld(t, false)
	fixture := newTestInferModelsPublicationFixture(t, world, false)
	listing := fixture.listAfterChange(t, world, fixture.core.closeComputeComponents)
	fixture.wantHidden(t, listing, "")
}
