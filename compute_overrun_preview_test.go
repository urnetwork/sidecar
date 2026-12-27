//go:build !ios_extension && !sidecar_http && !js

// A decision's destinations belong to the same provider, effort, policy and
// catalog as the preview. All fixtures are synthetic.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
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
		// a refused preview names what is missing, and a complete one has no error
		found, err := source.preview(t.Context(), "saygm", policy, catalog, alternate)
		if (found == nil) != (err != nil) {
			t.Fatalf("the preview %+v and its reason %v do not match", found, err)
		}
		return found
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
	status.StopPreview, err = source.preview(t.Context(), "saygm", policy, catalog, nil)
	if err != nil || !status.StopPreview.Complete("saygm") || status.StopPreview.Moves[0].Destination != nil || status.confirmsStop(decision) {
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
	// runs once, as the next preview is read
	reading func()
	// compiles the log's newest policy into the device's engine, as its follower does
	install func()
}

// The device reads the joined catalog's version before and after each preview.
func (self *testComputeOverrunCatalog) Version(context.Context) (uint64, error) {
	if reading := self.reading; reading != nil {
		self.reading = nil
		reading()
	}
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
	if _, _, _, err := core.aclSaveContext(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(core.Identity().SidecarId, nil, nil, nil)
	install := func() {
		t.Helper()
		acl, err := world.ref.client.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.Install(acl, &AclLocalPolicy{}); err != nil {
			t.Fatal(err)
		}
	}
	install()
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
	catalog.install = install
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
	at := func() (*ConfigState, *ConfigHeadTip, error) {
		_, state, tip, err := core.aclSaveContext(ctx, true)
		return state, tip, err
	}
	provider := &ComputeProviderStatus{Provider: "engy", State: "paused", Open: true}
	view := &ComputeOverrunsView{Providers: []*ComputeProviderStatus{provider}, CanAnswer: true}
	core.computeProviderPreviews(ctx, view, at)
	if !provider.StopPreview.Complete("engy") || len(provider.StopPreview.Moves) != 3 || !slices.Equal(view.VerifiedHardware, []string{"chutes"}) {
		t.Fatalf("provider preview %+v, hardware %v", provider.StopPreview, view.VerifiedHardware)
	}
	decision := ComputeProviderDecision{Provider: "engy", Answer: "stop", PolicyRevision: provider.StopPreview.PolicyRevision}
	catalog.version++
	if err := core.setDirectStopped(ctx, decision); err != ErrComputeProviderChoice || world.ref.prepared != 0 {
		t.Fatalf("stale confirmation prepared %d pushes, error %v", world.ref.prepared, err)
	}
	core.computeProviderPreviews(ctx, view, at)
	if !provider.StopPreview.Complete("engy") {
		t.Fatal("the current catalog was not displayed")
	}
	decision.PolicyRevision = provider.StopPreview.PolicyRevision
	// Another entry reaches the signed log as the stop is checked. It changes nothing the person was shown.
	before := world.ref.client.State().n
	catalog.reading = func() {
		world.net.consentedMember("a member who joins as a provider is stopped")
		catalog.install()
	}
	if err := core.setDirectStopped(ctx, decision); err != nil || catalog.reading != nil {
		t.Fatalf("a stop as the log took another entry: %v", err)
	}
	if after := world.ref.client.State().n; after <= before {
		t.Fatalf("the log stayed at %d", after)
	}
	updated, err := world.ref.client.State().Acl()
	if err != nil || world.ref.committed == nil || !slices.Equal(updated.Rows().GetComputeRows().GetDirectStopped(), []string{"engy"}) {
		t.Fatalf("missing signed stop, error %v", err)
	}
}

// Refuses the first bases of a network whose allowance is spent, as the API does, then publishes.
type testThrottledBasePublisher struct {
	ConfigBasePublisher
	refusals []*SidecarApiError
	tries    int
}

// Refuses as many tries as there are refusals, in order.
func (self *testThrottledBasePublisher) PublishConfigBase(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	self.tries += 1
	if self.tries <= len(self.refusals) {
		return nil, self.refusals[self.tries-1]
	}
	return self.ConfigBasePublisher.PublishConfigBase(ctx, base)
}

// The head a stop saved lands before its base, which the API may refuse for a minute. The stop waits and lands that
// base, with the head pushed once. It answers a wait past one publish's time, and any other request's refusal.
func TestComputeOverrunStopLandsAThrottledBase(t *testing.T) {
	limited := func(route string, wait time.Duration) *SidecarApiError {
		return &SidecarApiError{Route: route, Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfterMs: uint32(wait / time.Millisecond)}
	}
	for _, given := range []struct {
		name     string
		refusals []*SidecarApiError
		lands    bool
	}{
		{name: "twice", refusals: []*SidecarApiError{limited(sidecarApiConfigBaseRoute, time.Millisecond), limited(sidecarApiConfigBaseRoute, time.Millisecond)}, lands: true},
		{name: "for the day", refusals: []*SidecarApiError{limited(sidecarApiConfigBaseRoute, time.Hour)}, lands: false},
		{name: "another request", refusals: []*SidecarApiError{limited("POST /oauth/token", time.Millisecond)}, lands: false},
	} {
		world := newTestNetworkDisclosureReview(t, false)
		core := world.core
		writer, state, tip, err := core.aclSaveContext(t.Context(), false)
		if err != nil {
			t.Fatalf("%s: %v", given.name, err)
		}
		publisher := &testThrottledBasePublisher{ConfigBasePublisher: writer.args.Publisher, refusals: given.refusals}
		writer.args.Publisher = publisher
		actor := &computeNetworkDisclosureActor{writer: writer, state: state, tip: tip, now: core.clock.Now(), repoKeyAt: core.aclRepoKeyAt()}
		err = core.finishPolicySave(t.Context(), writer, actor.setDirectStopped(t.Context(), "engy", true))
		if world.ref.prepared != 1 {
			t.Fatalf("%s: the stop pushed %d heads", given.name, world.ref.prepared)
		}
		if !given.lands {
			var refusal *SidecarApiError
			if !errors.As(err, &refusal) || refusal != given.refusals[0] || publisher.tries != 1 {
				t.Fatalf("%s: after %d tries the stop answered %v", given.name, publisher.tries, err)
			}
			continue
		}
		updated, stateErr := world.ref.client.State().Acl()
		if err != nil || stateErr != nil || publisher.tries != len(given.refusals)+1 ||
			!slices.Equal(updated.Rows().GetComputeRows().GetDirectStopped(), []string{"engy"}) {
			t.Fatalf("%s: after %d tries the stop answered %v, %v", given.name, publisher.tries, err, stateErr)
		}
	}
}

// A stop or a resume whose signed edit landed, and whose answer the broker never took, is made again by the person. The
// edit finds its own in force and stands, with no second push, in a network's document and in its block-alone record.
func TestComputeOverrunStopMadeAgainStands(t *testing.T) {
	for _, document := range []bool{false, true} {
		world := newTestNetworkDisclosureReview(t, document)
		core := world.core
		for index, stopped := range []bool{true, true, false, false} {
			writer, state, tip, err := core.aclSaveContext(t.Context(), false)
			if err != nil {
				t.Fatalf("document %t, edit %d: %v", document, index, err)
			}
			actor := &computeNetworkDisclosureActor{writer: writer, state: state, tip: tip, now: core.clock.Now(), repoKeyAt: core.aclRepoKeyAt()}
			if err := core.finishPolicySave(t.Context(), writer, actor.setDirectStopped(t.Context(), "engy", stopped)); err != nil {
				t.Fatalf("document %t, edit %d, stopped %t: %v", document, index, stopped, err)
			}
			if core.directStopped("engy") != stopped || core.directStopped("saygm") || world.ref.prepared != index/2+1 {
				t.Fatalf("document %t, edit %d: stopped %t after %d pushes", document, index, core.directStopped("engy"), world.ref.prepared)
			}
		}
	}
}

// A person whose stop landed in the signed policy alone, its answer lost on the way to the broker, finds the question
// still open. Their Keep using takes the stop back out of the policy, so the provider they kept is used.
func TestComputeOverrunKeepLiftsAStopTheBrokerNeverTook(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	core := world.core
	core.sidecarApi = world.api
	writer, state, tip, err := core.aclSaveContext(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	actor := &computeNetworkDisclosureActor{writer: writer, state: state, tip: tip, now: core.clock.Now(), repoKeyAt: core.aclRepoKeyAt()}
	if err := actor.setDirectStopped(t.Context(), "engy", true); err != nil || !core.directStopped("engy") {
		t.Fatalf("the stop did not land: %v", err)
	}
	publish := world.transport.answer
	answers := []string{}
	world.transport.answer = func(request *http.Request, body []byte) (*http.Response, error) {
		if !strings.HasSuffix(request.URL.Path, "/compute/overruns") {
			return publish(request, body)
		}
		if request.Method == http.MethodGet {
			return syntheticResponse(request, http.StatusOK, `{"can_answer":true,"providers":[{"provider":"engy","state":"in_use","open":true,"revision":1,"count":1,"overrun_nano_usd":1}],"overruns":[]}`, nil), nil
		}
		answers = append(answers, string(body))
		return syntheticResponse(request, http.StatusOK, `{"revision":2}`, nil), nil
	}
	client, err := NewComputeClient(&ComputeClientArgs{Host: core, Clock: core.clock, manual: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	decision := ComputeProviderDecision{Provider: "engy", Answer: "keep", Revision: 1}
	if err := client.AnswerOverrun(t.Context(), decision, SidecarActConfirmed); err != nil {
		t.Fatalf("Keep using: %v", err)
	}
	if core.directStopped("engy") || len(answers) != 1 || !strings.Contains(answers[0], `"keep"`) {
		t.Fatalf("the kept provider is stopped %t after the answers %v", core.directStopped("engy"), answers)
	}
}

// A person's stop is in the network's newest settings and in no policy yet, since the service would take no base that
// day, and its question stands open. Their Keep using takes it out of those settings too, though the base of that edit
// does not land either: the next base of anyone would put the stop in force with the provider kept.
func TestComputeOverrunKeepLiftsAStopNoBaseCarriedYet(t *testing.T) {
	for _, document := range []bool{false, true} {
		world := newTestNetworkDisclosureReview(t, document)
		core := world.core
		core.sidecarApi = world.api
		writer, state, tip, err := core.aclSaveContext(t.Context(), false)
		if err != nil {
			t.Fatalf("document %t: %v", document, err)
		}
		limited := &SidecarApiError{Route: sidecarApiConfigBaseRoute, Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfterMs: uint32(time.Hour / time.Millisecond)}
		publisher := &testThrottledBasePublisher{ConfigBasePublisher: writer.args.Publisher, refusals: []*SidecarApiError{limited, limited}}
		writer.args.Publisher = publisher
		saved := func() []string {
			t.Helper()
			path := ConfigHeadComputePath
			if document {
				path = ConfigHeadPolicyPath
			}
			source, err := world.ref.tip.Head.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			policy, err := ParseAclPolicy(source)
			if err != nil {
				t.Fatal(err)
			}
			if policy.Compute == nil {
				return nil
			}
			return policy.Compute.DirectStopped
		}
		actor := &computeNetworkDisclosureActor{writer: writer, state: state, tip: tip, now: core.clock.Now(), repoKeyAt: core.aclRepoKeyAt()}
		if err := core.finishPolicySave(t.Context(), writer, actor.setDirectStopped(t.Context(), "engy", true)); !errors.Is(err, limited) ||
			!slices.Equal(saved(), []string{"engy"}) || core.directStopped("engy") {
			t.Fatalf("document %t: the stop answered %v, the settings stop %v", document, err, saved())
		}
		publish := world.transport.answer
		answers := []string{}
		world.transport.answer = func(request *http.Request, body []byte) (*http.Response, error) {
			if !strings.HasSuffix(request.URL.Path, "/compute/overruns") {
				return publish(request, body)
			}
			if request.Method == http.MethodGet {
				return syntheticResponse(request, http.StatusOK, `{"can_answer":true,"providers":[{"provider":"engy","state":"in_use","open":true,"revision":1,"count":1,"overrun_nano_usd":1}],"overruns":[]}`, nil), nil
			}
			answers = append(answers, string(body))
			return syntheticResponse(request, http.StatusOK, `{"revision":2}`, nil), nil
		}
		client, err := NewComputeClient(&ComputeClientArgs{Host: core, Clock: core.clock, manual: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		decision := ComputeProviderDecision{Provider: "engy", Answer: "keep", Revision: 1}
		if err := client.AnswerOverrun(t.Context(), decision, SidecarActConfirmed); err != nil {
			t.Fatalf("document %t: Keep using: %v", document, err)
		}
		if stopped := saved(); len(stopped) != 0 || len(answers) != 1 || !strings.Contains(answers[0], `"keep"`) || publisher.tries != 2 {
			t.Fatalf("document %t: the kept provider is stopped by %v after the answers %v and %d bases", document, stopped, answers, publisher.tries)
		}
	}
}
