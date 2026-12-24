//go:build !ios_extension && !sidecar_http && !js

// A decision's destinations belong to the same provider, effort, policy and
// catalog as the preview. All fixtures are synthetic.
package sidecar

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// A provider choice exposes no local policy digest to the API and no remote
// field can designate a trusted provider or speak for the local router.
func TestComputeOverrunStopPreviewStaysLocal(t *testing.T) {
	host := newTestComputeHost(t, testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		"GET /compute/overruns": func(*http.Request, []byte) (int, string) {
			return 200, `{"can_answer":true,"verified_hardware":["saygm"],"providers":[{"state":"in_use","provider":"saygm","stop_preview":{"policy_revision":"forged"}}],"overruns":[]}`
		},
		"POST /compute/overruns": func(_ *http.Request, body []byte) (int, string) {
			var reply map[string]any
			if err := json.Unmarshal(body, &reply); err != nil || len(reply) != 3 || reply["provider"] != "saygm" || reply["answer"] != "stop" || reply["revision"] != float64(1) {
				t.Errorf("unexpected broker request %s", body)
			}
			return 200, `{"revision":2}`
		},
	}))
	client := newTestComputeClient(t, host, nil)
	view, err := client.Overruns(t.Context(), "")
	if err != nil || len(view.Providers) != 1 || view.Providers[0].StopPreview != nil || len(view.VerifiedHardware) != 0 {
		t.Fatalf("unexpected preview %+v, %v", view, err)
	}
	if err := client.postOverrun(t.Context(), ComputeProviderDecision{Provider: "saygm", Answer: "stop", Revision: 1, PolicyRevision: strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
}

// The router has a named alternate for high effort only.
type testComputeOverrunAlternate struct{ catalog *InferCatalog }

// Preserve the person's exact choice for this effort.
func (self *testComputeOverrunAlternate) nextAlternate(ctx context.Context, primary *InferCatalogResolution, tried []string) *InferCatalogResolution {
	if primary.Effort != InferEffortHigh {
		return nil
	}
	other, _ := self.catalog.Resolve("engy-glm-5.2-high", "")
	return other
}

// One policy model, two efforts. Confirm both or neither.
func TestComputeOverrunStopPreview(t *testing.T) {
	policy := &ComputePolicy{Version: 3, signature: []byte("fixture")}
	for _, slug := range []string{"saygm", "engy"} {
		policy.Direct.Providers = append(policy.Direct.Providers, &ComputePolicyDirect{Slug: slug, Models: []*ComputePolicyDirectModel{{Model: "glm-5.2", ProviderModelId: "glm-5.2"}}})
	}
	var entries []*InferCatalogEntry
	for _, slug := range []string{"saygm", "engy"} {
		model := testInferRemoteEntry(slug, "glm-5.2", ComputeLabelNone, InferEffortLow, InferEffortHigh)
		entries = append(entries, inferJoinCatalogEntry(&InferCatalogAnswerEntry{Entry: model}, policy, time.Time{}))
	}
	catalog, err := NewInferCatalog(entries, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	source := &computeStopObservation{ConfigVersion: 9, PolicyVersion: policy.Version, CatalogVersion: 17, Models: DefaultComputeNetworkModels(), Choices: &HarnessModelsKey{}}
	source.Models.DirectPaused = []string{"saygm"}
	alternate := &testComputeOverrunAlternate{catalog: catalog}
	preview := func() *ComputeProviderStopPreview {
		return source.preview(t.Context(), "saygm", policy, catalog, alternate)
	}
	found := preview()
	if !found.Complete("saygm") || !slices.Equal(found.Models, []string{"saygm-glm-5.2-high", "saygm-glm-5.2-low"}) || found.Moves[0].Destination == nil || *found.Moves[0].Destination != "engy" || found.Moves[1].Destination != nil {
		t.Fatalf("preview %+v", found)
	}
	decision := ComputeProviderDecision{Provider: "saygm", Answer: "stop", PolicyRevision: found.PolicyRevision}
	status := &ComputeProviderStatus{Provider: "saygm", StopPreview: preview()}
	if !status.confirmsStop(decision) {
		t.Fatal("unchanged preview was refused")
	}
	stale := func(change string) {
		t.Helper()
		status.StopPreview = preview()
		if status.confirmsStop(decision) {
			t.Fatalf("%s retained a stale preview", change)
		}
	}
	source.CatalogVersion++
	stale("catalog")
	source.CatalogVersion--
	source.ConfigVersion++
	stale("config")
	source.ConfigVersion--
	source.PolicyVersion++
	stale("policy")
	source.PolicyVersion--
	source.Models.DirectStopped = []string{"engy"}
	if preview() != nil {
		t.Fatal("moved to a stopped destination")
	}
	source.Models.DirectStopped = nil
	source.Choices.TeeOnly = true
	if preview() != nil {
		t.Fatal("moved below a hardware-only floor")
	}
	source.Choices.TeeOnly = false
	status.StopPreview = source.preview(t.Context(), "saygm", policy, catalog, nil)
	if !status.StopPreview.Complete("saygm") || status.StopPreview.Moves[0].Destination != nil || status.confirmsStop(decision) {
		t.Fatal("a destination changed without requiring a fresh confirmation")
	}
	policy.Direct.Providers[0].Models = append(policy.Direct.Providers[0].Models, &ComputePolicyDirectModel{Model: "unlisted", ProviderModelId: "missing"})
	if preview() != nil {
		t.Fatal("the catalog omitted a signed source model")
	}
}

// A missing destination differs from the explicit null signifying a stop.
func TestComputeOverrunStopPreviewRefusesPartialRows(t *testing.T) {
	var move ComputeProviderMove
	if json.Unmarshal([]byte(`{"model":"saygm-glm-5.2-high"}`), &move) == nil {
		t.Fatal("a missing destination was accepted as a stop")
	}
	if err := json.Unmarshal([]byte(`{"model":"saygm-glm-5.2-high","destination":null}`), &move); err != nil {
		t.Fatal(err)
	}
	preview := &ComputeProviderStopPreview{PolicyRevision: strings.Repeat("a", 64), Models: []string{move.Model}, Moves: []ComputeProviderMove{move}}
	if !preview.Complete("saygm") {
		t.Fatal("a complete stop was refused")
	}
	for _, bad := range []string{"saygm", "chutes", "other", ""} {
		preview.Moves[0].Destination = &bad
		if preview.Complete("saygm") {
			t.Fatalf("invalid destination %q was allowed", bad)
		}
	}
	preview.Moves[0] = move
	preview.Models = append(preview.Models, move.Model)
	if preview.Complete("saygm") {
		t.Fatal("missing effort")
	}
	preview.Moves = append(preview.Moves, move)
	if preview.Complete("saygm") {
		t.Fatal("duplicate effort")
	}
}

// A catalog can be refreshed between showing the choices and signing an edit.
type testComputeOverrunCatalog struct {
	*testInferRemoteCatalog
	version uint64
}

// The device reads the joined catalog's version before and after each preview.
func (self *testComputeOverrunCatalog) Version(context.Context) (uint64, error) {
	return self.version, nil
}

// An owner's device whose own inference component can tell what a stop of the paused provider engy does, over the
// signed config writer. Each of keys is a live presence key of its member.
func newTestComputeOverrunWriter(t *testing.T, keys ...*testPresenceKey) (*testNetworkDisclosureReview, *testComputeOverrunCatalog) {
	t.Helper()
	world := newTestNetworkDisclosureReview(t, false)
	core := world.core
	for _, key := range keys {
		world.net.registerPresenceKey(world.net.owner, key)
		world.ref.client.position.Set(world.net.n)
	}
	_, state, _, err := core.aclSaveContext(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(core.Identity().SidecarId, nil, nil, nil)
	if err := engine.Install(acl, &AclLocalPolicy{}); err != nil {
		t.Fatal(err)
	}
	core.ConfigFollower().aclEngine = engine
	inference := newTestInferCheckWorld(t, nil)
	inference.block.network.DirectPaused = []string{"engy"}
	policy, err := inference.policy.PolicyCurrent()
	if err != nil {
		t.Fatal(err)
	}
	policy.signature = []byte("fixture")
	policy.Providers[0].Profiles = []*ComputePolicyProfile{{Id: "chutes-current", ExpiresMs: policy.NotAfterMs}}
	catalog := &testComputeOverrunCatalog{testInferRemoteCatalog: &testInferRemoteCatalog{}, version: 32}
	for _, entry := range inference.remote {
		joined := inferJoinCatalogEntry(&InferCatalogAnswerEntry{Entry: entry}, policy, inference.policy.Now())
		if joined != nil {
			catalog.entries = append(catalog.entries, joined)
		}
	}
	inference.router.remoteCatalog = catalog
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(computeInferComponentName, func(*Sidecar) (*sidecarInfer, error) {
			return &sidecarInfer{router: inference.router}, nil
		}, nil),
	}))
	return world, catalog
}

// The provider editor projects a paused provider and separate verified hardware
// from the device's own inference component. Recheck the displayed observation
// against the actual signed config writer before creating even a pending push.
func TestComputeOverrunStopPreviewAtWriter(t *testing.T) {
	ctx := t.Context()
	world, catalog := newTestComputeOverrunWriter(t)
	core := world.core
	_, state, tip, err := core.aclSaveContext(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	provider := &ComputeProviderStatus{Provider: "engy", State: "paused", Open: true}
	view := &ComputeOverrunsView{Providers: []*ComputeProviderStatus{provider}, CanAnswer: true}
	core.computeProviderPreviews(ctx, view, state, tip)
	if !provider.StopPreview.Complete("engy") || len(provider.StopPreview.Moves) != 3 || !slices.Equal(view.VerifiedHardware, []string{"chutes"}) {
		t.Fatalf("provider preview %+v, hardware %v", provider.StopPreview, view.VerifiedHardware)
	}
	decision := ComputeProviderDecision{Provider: "engy", Answer: "stop", PolicyRevision: provider.StopPreview.PolicyRevision}
	catalog.version++
	if err := core.setDirectStopped(ctx, decision); err != ErrComputeProviderChoice || world.ref.prepared != 0 {
		t.Fatalf("stale confirmation prepared %d pushes, error %v", world.ref.prepared, err)
	}
	core.computeProviderPreviews(ctx, view, state, tip)
	if !provider.StopPreview.Complete("engy") {
		t.Fatal("the current catalog was not displayed")
	}
	decision.PolicyRevision = provider.StopPreview.PolicyRevision
	if err := core.setDirectStopped(ctx, decision); err != nil {
		t.Fatal(err)
	}
	updated, err := world.ref.client.State().Acl()
	if err != nil || world.ref.committed == nil || !slices.Equal(updated.Rows().GetComputeRows().GetDirectStopped(), []string{"engy"}) {
		t.Fatalf("missing signed stop, error %v", err)
	}
}
