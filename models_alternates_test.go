//go:build !ios_extension && !sidecar_http

// Reject malformed or ambiguous grants and round-trip the confirmed provider order.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

const testAlternatePrimary = "engy-glm-5.2-high"
const testAlternateOther = "saygm-glm-5.2-high"

// Reject malformed or ambiguous grants and round-trip the confirmed provider order.
func TestModelsKeyAlternates(t *testing.T) {
	parse := func(raw string) (*HarnessModelsKey, error) {
		key, _, err := ParseHarnessModelsKey(json.RawMessage(raw), true, DefaultModelsKeySettings(), DefaultInferSettings())
		return key, err
	}
	key, err := parse(`{"alternates":{"engy-glm-5.2-high":["saygm-glm-5.2-high","third-glm-5.2-high"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	clone := key.Clone()
	clone.Alternates[testAlternatePrimary][0] = "other-glm-5.2-high"
	if key.Alternates[testAlternatePrimary][0] != testAlternateOther {
		t.Fatal("clone shared a provider list")
	}
	round, err := parse(string(harnessModelsKeyJson(key)))
	if err != nil || !slices.Equal(round.Alternates[testAlternatePrimary], key.Alternates[testAlternatePrimary]) {
		t.Fatalf("round trip %#v, %v", round, err)
	}
	remove := &InferModelsChange{Alternates: map[string][]string{testAlternatePrimary: {}}}
	if remove.Empty() || remove.Apply(round) != nil {
		t.Fatal("empty list did not clear the selection")
	}
	edits := harnessModelsKeyEdits(key, round)
	if len(edits) != 1 || !slices.Equal(edits[0].Path, []string{"models", "alternates"}) || edits[0].Value != nil {
		t.Fatalf("wrong edits %#v", edits)
	}
	for _, invalid := range []string{
		`null`, `{"engy-glm-5.2-high":null}`, `{"engy-glm-5.2-high":[]}`,
		`{"engy-glm-5.2":["saygm-glm-5.2-high"]}`,
		`{"engy-glm-5.2-high":["saygm-glm-5.2"]}`,
		`{"engy-glm-5.2-high":["engy-glm-5.2-high"]}`,
		`{"engy-glm-5.2-high":["saygm-glm-5.2-off"]}`,
		`{"engy-glm-5.2-high":["saygm-glm-5.3-high"]}`,
		`{"engy-glm-5.2-high":["local-glm-5.2-high"]}`,
		`{"local-glm-5.2-high":["engy-glm-5.2-high"]}`,
		`{"engy-glm-5.2-high":["saygm-glm-5.2-high","saygm-glm-5.2-high"]}`,
		`{"engy-glm-5.2-high":["saygm-glm-5.2-high"],"engy-glm-5.2-high":["third-glm-5.2-high"]}`,
	} {
		if _, err := parse(`{"alternates":` + invalid + `}`); !errors.Is(err, ErrModelsKeyInvalid) {
			t.Errorf("accepted %s: %v", invalid, err)
		}
	}
}

// Extend one fake policy and catalog with a second provider of the same model.
func newTestAlternateWorld(t *testing.T) *testInferCheckWorld {
	t.Helper()
	world := newTestInferCheckWorld(t, nil)
	policy := world.policy.policy
	policy.Direct.Providers = append(policy.Direct.Providers, &ComputePolicyDirect{
		Slug: "saygm", Models: []*ComputePolicyDirectModel{{Model: "glm-5.2", ProviderModelId: "glm-5.2"}},
	})
	policy.Disclosures = append(policy.Disclosures, &ComputePolicyDisclosure{Id: "inference:saygm", Version: 1})
	catalog := world.router.remoteCatalog.(*testInferRemoteCatalog)
	catalog.entries = append(catalog.entries, testInferRemoteEntry("saygm", "glm-5.2", ComputeLabelNone, InferEffortOff, InferEffortHigh),
		testInferRemoteEntry("chutes", "glm-5.2", ComputeLabelAp, InferEffortHigh))
	world.acks.acknowledge("inference:engy", 2)
	return world
}

// Check the floor, allow list, provider list and disclosure before saving.
func TestModelsKeyAlternatesRequireAccess(t *testing.T) {
	ctx := context.Background()
	world := newTestAlternateWorld(t)
	checker := world.router.checker.(*inferSourceChecker)
	catalog := world.router.brokerCatalog(ctx)
	if _, err := inferAlternateCall(catalog, testAlternatePrimary, "chutes-glm-5.2-high"); err == nil {
		t.Error("accepted different label")
	}
	change := &InferModelsChange{Alternates: map[string][]string{testAlternatePrimary: {testAlternateOther}}}
	_, err := checker.alternateChange(ctx, catalog, change)
	testInferErrorOf(t, err, InferErrorDisclosureRequired)
	if 0 < len(world.asker.asked()) {
		t.Fatal("naming an alternate prompted for disclosure")
	}
	world.acks.acknowledge("inference:saygm", 1)
	apply := func() error {
		save, err := checker.alternateChange(ctx, catalog, change)
		if err != nil {
			return err
		}
		return save(&HarnessModelsKey{})
	}
	if err := apply(); err != nil {
		t.Fatal(err)
	}
	world.block.network.Providers = []string{"engy"}
	testInferErrorOf(t, apply(), InferErrorModelRefused)
	world.block.network.Providers = []string{"engy", "saygm"}
	world.block.network.Floor = ComputeLabelAp
	testInferErrorOf(t, apply(), InferErrorModelRefused)
	world.block.network.Floor = ComputeLabelNone
	change.Allow = &[]string{"engy-*"}
	testInferErrorOf(t, apply(), InferErrorModelRefused)
	if world.dispatched() != 0 {
		t.Fatal("naming an alternate dispatched inference")
	}
}

// Recheck authorization when sending through a named alternate.
func TestInferAlternateDispatch(t *testing.T) {
	ctx := context.Background()
	world := newTestAlternateWorld(t)
	primary, err := world.router.brokerCatalog(ctx).Resolve(testAlternatePrimary, "")
	if err != nil {
		t.Fatal(err)
	}
	world.acks.acknowledge("inference:saygm", 1)
	key := world.key.read.Key
	key.Alternates = map[string][]string{testAlternatePrimary: {testAlternateOther}}
	for _, reason := range []string{"provider_stopped", "provider_paused", "allow", "floor", "policy", "disclosure"} {
		eligible := inferCanFailOver(&InferError{Code: InferErrorModelRefused, Reason: reason})
		if eligible != (reason == "provider_stopped" || reason == "provider_paused") {
			t.Errorf("eligibility of %s", reason)
		}
	}
	if !inferCanFailOver(&InferError{Code: InferErrorCapacity}) || inferCanFailOver(&InferError{Code: InferErrorDisclosureRequired}) {
		t.Fatal("wrong failover class")
	}
	next := func() *InferCatalogResolution {
		return world.router.nextAlternate(ctx, primary, nil)
	}
	if route := next(); route == nil || route.Name != testAlternateOther {
		t.Fatalf("alternate %#v", route)
	}
	if world.router.nextAlternate(ctx, primary, []string{testAlternateOther}) != nil {
		t.Fatal("retried an exhausted provider")
	}
	request := testInferRequest(testAlternatePrimary, "")
	hash, err := SessionRequestSha256Of(request)
	if err != nil {
		t.Fatal(err)
	}
	request.alternate = &inferAlternate{name: testAlternateOther}
	key.Alternates = nil
	if next() != nil {
		t.Fatal("kept a withdrawn selection")
	}
	testInferErrorOf(t, world.router.Check(ctx, request), InferErrorModelRefused)
	key.Alternates = map[string][]string{testAlternatePrimary: {testAlternateOther}}
	world.block.network.Providers = []string{"engy"}
	if next() != nil {
		t.Fatal("picked an unlisted provider")
	}
	testInferErrorOf(t, world.router.Check(ctx, request), InferErrorModelRefused)
	world.block.network.Providers = []string{"engy", "saygm"}
	world.block.network.Floor = ComputeLabelAp
	if next() != nil {
		t.Fatal("picked a provider below the floor")
	}
	testInferErrorOf(t, world.router.Check(ctx, request), InferErrorModelRefused)
	world.block.network.Floor = ComputeLabelNone
	// An alternate that would leave by another way is refused. In a page device is auto, which is the alternate's way too.
	for choice, stands := range map[ModelEgress]bool{"exit:studio": false, ModelEgressDevice: modelEgressInPage} {
		key.Egress = map[string]ModelEgress{"engy": choice}
		if route := next(); (route != nil) != stands {
			t.Fatalf("the primary leaving by %s, the alternate stands %t, want %t", choice, route != nil, stands)
		}
	}
	key.Egress = nil
	var observed inferDispatchedCall
	events, err := world.router.inferObserved(ctx, request, nil, &observed)
	if err != nil {
		t.Fatal(err)
	}
	testInferDrain(t, events)
	if !observed.requestHashed || observed.requestSha256 != hash || observed.name != testAlternateOther || world.dispatched() != 1 {
		t.Fatalf("dispatch %#v", observed)
	}
	if call := world.direct.called()[0]; call.Request.Model != testAlternatePrimary || call.Entry.Provider != "saygm" {
		t.Fatal("rendered model or answering provider changed")
	}
}
