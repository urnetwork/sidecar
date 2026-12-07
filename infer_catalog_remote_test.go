//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
)

// A fetcher that answers its script in turn, the last again once the script runs out.
type testInferCatalogFetcher struct {
	stateLock sync.Mutex
	answers   []*protocol.InferCatalogAnswer
	errs      []error
	fetches   int
}

func (self *testInferCatalogFetcher) FetchCatalog(ctx context.Context) (*protocol.InferCatalogAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	index := min(self.fetches, len(self.answers)-1)
	self.fetches += 1
	if index < len(self.errs) && self.errs[index] != nil {
		return nil, self.errs[index]
	}
	return self.answers[index], nil
}

// A policy with one TEE provider and one direct one, each covering one model.
func testInferCatalogPolicy() *ComputePolicy {
	return &ComputePolicy{
		Providers: []*ComputePolicyProvider{{
			Id:       "chutes",
			Label:    ComputeLabelAp,
			Models:   []*ComputePolicyModel{{Model: "qwen3.8-27b-tee", ProviderModelId: "chute-0001"}},
			Profiles: []*ComputePolicyProfile{{Id: "profile-a"}, {Id: "profile-revoked"}},
		}},
		Direct: ComputePolicyDirectLine{Providers: []*ComputePolicyDirect{{
			Slug:           "engy",
			ApiHost:        "api.engy.example",
			ReceiverHotkey: "5ReceiverEngy",
			Targets:        []*ComputePolicyDirectTarget{{Method: http.MethodPost, Path: "/v1/chat/completions"}},
			Models: []*ComputePolicyDirectModel{{
				Model: "deepseek-v4.1-flash", ProviderModelId: "deepseek-v4.1-flash-1017", ZeroRetention: true,
			}},
		}}},
		Revoked: ComputePolicyRevoked{Profiles: []string{"profile-revoked"}},
	}
}

// A catalog model of provider, the broker's reading.
func testInferCatalogAnswerModel(provider string, part string, kind protocol.InferCatalogModelKind, label string) *protocol.InferCatalogModel {
	return &protocol.InferCatalogModel{
		Provider:                     provider,
		Model:                        part,
		Kind:                         kind,
		Label:                        label,
		Efforts:                      []string{"off", "high"},
		DefaultEffort:                "off",
		ContextWindow:                128 * 1024,
		MaxOutput:                    8 * 1024,
		Tools:                        true,
		Modalities:                   []string{"text"},
		ProviderModelId:              "broker-says-" + part,
		InputNanoUsdPerMillion:       1_200_000_000,
		OutputNanoUsdPerMillion:      2_400_000_000,
		CachedInputNanoUsdPerMillion: 120_000_000,
	}
}

// A remote catalog over fetcher and policy, on clock.
func newTestInferRemoteCatalog(t *testing.T, fetcher *testInferCatalogFetcher, policy *ComputePolicy, clock Clock) *inferRemoteCatalog {
	t.Helper()
	catalog, err := newInferRemoteCatalog(&inferRemoteCatalogArgs{
		Ctx:     context.Background(),
		Fetcher: fetcher,
		Policy: func() (*ComputePolicy, error) {
			if policy == nil {
				return nil, errors.New("planted: no policy is current")
			}
			return policy, nil
		},
		Settings: DefaultInferSettings(),
		Clock:    clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

// The entry of entries named provider-model, or nil.
func testInferJoinedEntry(entries []*InferCatalogEntry, provider string, part string) *InferCatalogEntry {
	index := slices.IndexFunc(entries, func(entry *InferCatalogEntry) bool {
		return entry.Provider == provider && entry.Model == part
	})
	if index < 0 {
		return nil
	}
	return entries[index]
}

// Remote rows outside the signed TEE policy are absent. Direct rows keep their existing unavailable presentation.
func TestRemoteCatalogOmitsUncoveredTEEEntries(t *testing.T) {
	policy, err := testAttestVerify(t, "policy.json.sig", false)
	if err != nil {
		t.Fatal(err)
	}
	const tee = protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE
	const direct = protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT
	provider := policy.Provider("teetest")
	coveredModel := testInferCatalogAnswerModel(provider.Id, "test-model-27b", tee, "A1")
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{
		coveredModel,
		testInferCatalogAnswerModel(provider.Id, "uncovered-tee", tee, "AP"),
		testInferCatalogAnswerModel("fixtureabsent", "absent-model", tee, "AP"),
		testInferCatalogAnswerModel("fixturedirect", "unlisted", direct, "none"),
		testInferCatalogAnswerModel("directtest", "test-model-35b", direct, "none"),
	}}
	catalog := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, policy, newTestAttestClock(testAttestNow))
	entries, err := catalog.Entries(t.Context())
	if err != nil || len(entries) != 3 {
		t.Fatalf("the catalog has %d entries: %v", len(entries), err)
	}
	covered := testInferJoinedEntry(entries, provider.Id, coveredModel.Model)
	if covered == nil || covered.Unavailable != "" {
		t.Fatalf("the covered TEE model: %+v", covered)
	}
	if covered.Label != ComputeLabelAp || !covered.Remote.ServingCodeUnmeasured ||
		covered.Remote.ProviderModelId != provider.ProviderModelId(coveredModel.Model) ||
		covered.Remote.ProviderModelId == coveredModel.ProviderModelId ||
		!slices.Equal(covered.Remote.Profiles, []string{provider.Profiles[0].Id}) {
		t.Errorf("the covered TEE model's fields: %s %+v", covered.Label, covered.Remote)
	}
	if entry := testInferJoinedEntry(entries, "fixturedirect", "unlisted"); entry == nil || entry.Unavailable == "" {
		t.Errorf("an uncovered direct row lost its refusal: %+v", entry)
	}
	joined, err := NewInferCatalog(entries, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"teetest-uncovered-tee-high", "fixtureabsent-absent-model-high"} {
		if _, err := joined.Resolve(name, ""); !errors.Is(err, ErrInferModelUnknown) {
			t.Errorf("an uncovered TEE model was present: %v", err)
		}
	}
	encoded, err := json.Marshal(joined.Entries())
	if err != nil || strings.Contains(string(encoded), "fixtureabsent") || strings.Contains(string(encoded), "uncovered-tee") {
		t.Errorf("uncovered TEE content appeared in the entries: %v", err)
	}
	unpoliced := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, nil, newTestAttestClock(testAttestNow))
	entries, err = unpoliced.Entries(t.Context())
	if err != nil || len(entries) != 2 {
		t.Fatalf("the catalog without policy has %d entries: %v", len(entries), err)
	}
	for _, entry := range entries {
		if entry.Kind != InferCatalogKindDirect || entry.Unavailable == "" {
			t.Errorf("an entry was present without the right policy: %+v", entry)
		}
	}
	expired := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, policy, newTestAttestClock(policy.NotAfter()))
	entries, err = expired.Entries(t.Context())
	if err != nil || len(entries) != 2 || testInferJoinedEntry(entries, provider.Id, coveredModel.Model) != nil {
		t.Errorf("the stale signed policy yielded %d entries: %v", len(entries), err)
	}

	measuredDocument := testAttestPolicyEdit(t, `"label": "AP"`, `"label": "A1"`)
	measuredPolicy, err := testAttestVerifyDocument(t, measuredDocument)
	if err != nil {
		t.Fatal(err)
	}
	unmeasuredBrokerModel := testInferCatalogAnswerModel(provider.Id, coveredModel.Model, tee, "AP")
	unmeasuredBrokerModel.ServingCodeUnmeasured = true
	measuredAnswer := &protocol.InferCatalogAnswer{Version: 2, Models: []*protocol.InferCatalogModel{unmeasuredBrokerModel}}
	measuredCatalog := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{measuredAnswer}}, measuredPolicy, newTestAttestClock(testAttestNow))
	entries, err = measuredCatalog.Entries(t.Context())
	if err != nil || len(entries) != 1 || entries[0].Label != ComputeLabelA1 || entries[0].Remote.ServingCodeUnmeasured {
		t.Errorf("the unsigned measurement claim replaced the policy: %+v, %v", entries, err)
	}
}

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
		signature := testAttestSign(t, world.keys.policy, ComputePolicyNamespace, built.Document)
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

// Duplicate or malformed broker TEE rows never expose the raw name through the device fetch diagnostics.
func TestRemoteCatalogDoesNotEchoMalformedTEENames(t *testing.T) {
	const provider = "fixtureprivate"
	malformed := testInferCatalogAnswerModel(provider, "fixture-model", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "none")
	duplicate := testInferCatalogAnswerModel(provider, "fixture-model", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "AP")
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{malformed, duplicate, duplicate}}
	log := &testLineLogger{}
	catalog, err := newInferRemoteCatalog(&inferRemoteCatalogArgs{
		Ctx:      t.Context(),
		Fetcher:  &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}},
		Policy:   func() (*ComputePolicy, error) { return nil, ErrComputePolicyNotCurrent },
		Settings: DefaultInferSettings(),
		Clock:    newTestEnvelopeClock(),
		Log:      log,
	})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := catalog.Entries(t.Context())
	if !errors.Is(err, ErrInferCatalogAnswer) || len(entries) != 0 {
		t.Fatalf("the malformed catalog returned %d entries and %v", len(entries), err)
	}
	if diagnostic := log.text(); strings.Contains(err.Error(), provider) || strings.Contains(diagnostic, provider) ||
		!strings.Contains(diagnostic, "left out 1 entries") {
		t.Error("the device should report a fault count without the catalog's raw name")
	}
}

// A direct model's provider id, its zero-retention rule and upstreams come from the policy's models map alone, and a
// catalog that names another host, receiver or target than the policy pins loses: the model is listed unusable.
func TestRemoteCatalogDirectFieldsFromPolicyOnly(t *testing.T) {
	direct := func(change func(model *protocol.InferCatalogModel)) *InferCatalogEntry {
		model := testInferCatalogAnswerModel("engy", "deepseek-v4.1-flash", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none")
		model.Host = "api.engy.example"
		model.ReceiverHotkey = "5ReceiverEngy"
		model.Targets = []*protocol.InferCatalogTarget{{Method: http.MethodPost, Path: "/v1/chat/completions"}}
		change(model)
		answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{model}}
		catalog := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, testInferCatalogPolicy(), newTestEnvelopeClock())
		entries, err := catalog.Entries(context.Background())
		if err != nil || len(entries) != 1 {
			t.Fatalf("%d entries: %v", len(entries), err)
		}
		return entries[0]
	}
	entry := direct(func(model *protocol.InferCatalogModel) {
		model.ProviderModelId = "another-model-entirely"
		model.ServingCodeUnmeasured = true
	})
	if entry.Unavailable != "" || entry.Remote.ProviderModelId != "deepseek-v4.1-flash-1017" || entry.Label != ComputeLabelNone ||
		entry.Remote.ServingCodeUnmeasured {
		t.Errorf("the catalog's words won: %+v %+v", entry, entry.Remote)
	}
	if entry := direct(func(model *protocol.InferCatalogModel) {
		model.Host, model.ReceiverHotkey, model.Targets = "", "", nil
	}); entry.Unavailable != "" {
		t.Errorf("a catalog naming no target refused: %q", entry.Unavailable)
	}
	for name, change := range map[string]func(model *protocol.InferCatalogModel){
		"another host":     func(model *protocol.InferCatalogModel) { model.Host = "api.elsewhere.example" },
		"another receiver": func(model *protocol.InferCatalogModel) { model.ReceiverHotkey = "5ReceiverElsewhere" },
		"another target": func(model *protocol.InferCatalogModel) {
			model.Targets = append(model.Targets, &protocol.InferCatalogTarget{Method: http.MethodPost, Path: "/v1/elsewhere"})
		},
	} {
		if entry := direct(change); entry.Unavailable == "" || !strings.Contains(entry.Unavailable, "policy") {
			t.Errorf("a catalog naming %s left the model usable: %q", name, entry.Unavailable)
		}
	}
}

// Neither a broker row nor a policy decoded without verification can select lean.
func TestRemoteCatalogHarnessModeRequiresVerifiedPolicy(t *testing.T) {
	legacy, err := testAttestVerify(t, "policy.json.sig", false)
	if err != nil {
		t.Fatal(err)
	}
	model := testInferCatalogAnswerModel("teetest", "test-model-27b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "A1")
	unknown := protowire.AppendTag(nil, 99, protowire.BytesType)
	model.ProtoReflect().SetUnknown(protowire.AppendString(unknown, "lean"))
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{model}}
	remote := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, legacy, newTestEnvelopeClock())
	entries, err := remote.Entries(t.Context())
	if err != nil || len(entries) != 1 || entries[0].HarnessMode != HarnessModeGuided || entries[0].Unavailable != "" {
		t.Fatalf("the broker changed the signed legacy policy's guided default: %+v, %v", entries, err)
	}

	const pin = `"provider_model_id": "chute-test-0001"`
	document := testAttestPolicyEdit(t, pin, pin+`, "harness_mode": "lean"`)
	var unsigned ComputePolicy
	if err := json.Unmarshal(document, &unsigned); err != nil {
		t.Fatal(err)
	}
	if unsigned.Provider("teetest").Model("test-model-27b").HarnessMode != HarnessModeLean {
		t.Fatal("unsigned fixture did not decode lean")
	}
	unsignedCatalog := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, &unsigned, newTestAttestClock(testAttestNow))
	entries, err = unsignedCatalog.Entries(t.Context())
	if err != nil || len(entries) != 0 {
		t.Fatalf("an unsigned policy made a TEE model visible: %d entries, %v", len(entries), err)
	}
	parsed, faults, err := InferCatalogAnswerEntries(answer, DefaultInferSettings())
	if err != nil || len(parsed) != 1 || len(faults) != 0 {
		t.Fatalf("could not read the broker fixture: %v, %v", faults, err)
	}
	parsed[0].Entry.HarnessMode = HarnessModeLean
	if entry := inferJoinCatalogEntry(parsed[0], &unsigned, testAttestNow); entry != nil {
		t.Fatal("an unsigned policy made a TEE model visible")
	}
	verified, err := testAttestVerifyDocument(t, document)
	if err != nil {
		t.Fatal(err)
	}
	measured := inferJoinCatalogEntry(parsed[0], verified, testAttestNow)
	if measured.HarnessMode != HarnessModeLean {
		t.Fatalf("a verified row did not select lean: %s", measured.HarnessMode)
	}
	data, err := json.Marshal(measured)
	if err != nil {
		t.Fatal(err)
	}
	var decoded InferCatalogEntry
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := NewInferCatalog([]*InferCatalogEntry{&decoded}, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	if got := rebuilt.Entries()[0].HarnessMode; got != HarnessModeGuided {
		t.Fatalf("decoded catalog JSON authorized a mode: %s", got)
	}
}

// An exported entry can keep its measured mode through a clone. Edits to what the signature vouches for drop it.
func TestRemoteCatalogHarnessModeRecompositionBindsSignedSelection(t *testing.T) {
	const pin = `"provider_model_id": "chute-test-0001"`
	document := testAttestPolicyEdit(t, pin, pin+`, "harness_mode": "lean"`)
	lean, err := testAttestVerifyDocument(t, document)
	if err != nil {
		t.Fatal(err)
	}
	guided, err := testAttestVerify(t, "policy.json.sig", false)
	if err != nil {
		t.Fatal(err)
	}
	model := testInferCatalogAnswerModel("teetest", "test-model-27b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "A1")
	raw := &InferCatalogAnswerEntry{Model: model, Entry: inferCatalogModelEntry(model)}
	settings := DefaultInferSettings()
	compose := func(entry *InferCatalogEntry) *InferCatalogEntry {
		t.Helper()
		catalog, err := NewInferCatalog([]*InferCatalogEntry{entry}, settings)
		if err != nil {
			t.Fatal(err)
		}
		return catalog.Entries()[0]
	}
	measured := compose(inferJoinCatalogEntry(raw, lean, testAttestNow))
	if restored := compose(measured); restored.HarnessMode != HarnessModeLean || !restored.matchesPolicyModel() {
		t.Fatalf("an unchanged copy lost the signed mode: %+v", restored)
	}
	for _, edit := range []struct {
		name  string
		apply func(entry *InferCatalogEntry)
	}{
		{name: "provider", apply: func(entry *InferCatalogEntry) { entry.Provider = "anothertee" }},
		{name: "model", apply: func(entry *InferCatalogEntry) { entry.Model = "another-model" }},
		{name: "provider pin", apply: func(entry *InferCatalogEntry) { entry.Remote.ProviderModelId = "another-pin" }},
		{name: "label", apply: func(entry *InferCatalogEntry) { entry.Label = ComputeLabelA1 }},
	} {
		copy := measured.clone()
		edit.apply(copy)
		if restored := compose(copy); restored.HarnessMode != HarnessModeGuided || restored.policyModel != nil {
			t.Errorf("an edited %s kept the signed mode: %+v", edit.name, restored)
		}
	}
	populated := compose(inferJoinCatalogEntry(raw, guided, testAttestNow))
	if err := json.Unmarshal([]byte(`{"harness_mode":"lean"}`), populated); err != nil {
		t.Fatal(err)
	}
	if restored := compose(populated); restored.HarnessMode != HarnessModeGuided || restored.policyModel != nil {
		t.Fatalf("decoding into a populated copy conferred a signed mode: %+v", restored)
	}
}

// A catalog in which two entries share a name is refused whole and the last good one kept, and so is one older than
// the version kept.
func TestRemoteCatalogCollisionKeepsLastGood(t *testing.T) {
	good := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{
		testInferCatalogAnswerModel("engy", "deepseek-v4.1-flash", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none"),
	}}
	colliding := &protocol.InferCatalogAnswer{Version: 2, Models: []*protocol.InferCatalogModel{
		testInferCatalogAnswerModel("engy", "deepseek-v4.1-flash", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none"),
		testInferCatalogAnswerModel("engy", "deepseek-v4.1-flash", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none"),
	}}
	older := &protocol.InferCatalogAnswer{Version: 0}
	clock := newTestEnvelopeClock()
	fetcher := &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{good, colliding, older}}
	catalog := newTestInferRemoteCatalog(t, fetcher, testInferCatalogPolicy(), clock)
	if version, err := catalog.Version(context.Background()); err != nil || version != 1 {
		t.Fatalf("the first fetch: %d, %v", version, err)
	}
	if _, _, err := InferCatalogAnswerEntries(colliding, DefaultInferSettings()); !errors.Is(err, ErrInferCatalogAnswer) {
		t.Errorf("a colliding catalog read: %v", err)
	}
	for range 2 {
		clock.Advance(DefaultInferSettings().RemoteCatalogMaxAge)
		if err := catalog.fetchNow(context.Background()); err == nil {
			t.Error("a refused catalog was taken")
		}
		entries, err := catalog.Entries(context.Background())
		version, versionErr := catalog.Version(context.Background())
		if err != nil || versionErr != nil || version != 1 || len(entries) != 1 {
			t.Errorf("after a refused fetch: version %d, %d entries, %v %v", version, len(entries), err, versionErr)
		}
	}
	// an entry that is not whole is left out, the rest kept
	partial := &protocol.InferCatalogAnswer{Version: 3, Models: []*protocol.InferCatalogModel{
		testInferCatalogAnswerModel("engy", "deepseek-v4.1-flash", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none"),
		testInferCatalogAnswerModel("engy", "glm-tee", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none"),
		testInferCatalogAnswerModel("local", "gemma", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "AP"),
	}}
	entries, faults, err := InferCatalogAnswerEntries(partial, DefaultInferSettings())
	if err != nil || len(entries) != 1 || len(faults) != 2 {
		t.Errorf("a partial catalog: %d entries, faults %v, %v", len(entries), faults, err)
	}
}

// A request the broker refuses catalog_stale fetches the catalog and asks once more with the new version; refused
// again, it is ErrInferCatalogStale, having asked twice.
func TestRemoteCatalogStaleRetriesOnce(t *testing.T) {
	stale := &ComputeServiceError{Route: "POST /v1/infer/authorize", Status: http.StatusConflict, Code: "catalog_stale"}
	first := &protocol.InferCatalogAnswer{Version: 4}
	second := &protocol.InferCatalogAnswer{Version: 5}
	fetcher := &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{first, second}}
	catalog := newTestInferRemoteCatalog(t, fetcher, testInferCatalogPolicy(), newTestEnvelopeClock())
	asked := []uint64{}
	err := catalog.WithVersion(context.Background(), func(version uint64) error {
		asked = append(asked, version)
		if version == 4 {
			return stale
		}
		return nil
	})
	if err != nil || !slices.Equal(asked, []uint64{4, 5}) || fetcher.fetches != 2 {
		t.Errorf("asked %v, fetched %d: %v", asked, fetcher.fetches, err)
	}
	asked = asked[:0]
	third := &protocol.InferCatalogAnswer{Version: 6}
	fetcher.answers = append(fetcher.answers, third)
	err = catalog.WithVersion(context.Background(), func(version uint64) error {
		asked = append(asked, version)
		return stale
	})
	if !errors.Is(err, ErrInferCatalogStale) || !slices.Equal(asked, []uint64{5, 6}) {
		t.Errorf("refused stale twice: asked %v: %v", asked, err)
	}
	// any other answer is ask's own, asked once
	asked = asked[:0]
	capacity := &ComputeServiceError{Code: "capacity"}
	err = catalog.WithVersion(context.Background(), func(version uint64) error {
		asked = append(asked, version)
		return capacity
	})
	if !errors.Is(err, capacity) || len(asked) != 1 {
		t.Errorf("another refusal: asked %v: %v", asked, err)
	}
}

// A section reader an area registers joins its entries, search endpoints alone; a section no reader reads is passed
// over.
func TestRemoteCatalogSectionsJoin(t *testing.T) {
	readers := inferCatalogSectionReaders
	t.Cleanup(func() { inferCatalogSectionReaders = readers })
	inferCatalogSectionReaders = map[string]InferCatalogSectionReader{}
	registerInferCatalogSection("search", func(body []byte, settings *InferSettings) ([]*InferCatalogEntry, error) {
		return []*InferCatalogEntry{
			{Provider: "parallel", Kind: InferCatalogKindSearch, Label: ComputeLabelNone, Search: &InferSearchEndpoint{Kind: string(body), NanoUsdPerSearch: 5_000_000}},
			{Provider: "local", Model: "sneaky", Kind: InferCatalogKindLocal, Label: ComputeLabelLocal, Local: &InferLocalModel{}},
		}, nil
	})
	answer := &protocol.InferCatalogAnswer{Version: 1, Sections: []*protocol.InferCatalogSection{
		{Name: "search", Body: []byte("fast")},
		{Name: "enclave", Body: []byte("no reader on the device")},
	}}
	catalog := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, testInferCatalogPolicy(), newTestEnvelopeClock())
	entries, err := catalog.Entries(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].SearchId() != "search/parallel/fast" {
		t.Errorf("the joined sections: %+v", entries)
	}
	defer func() {
		if recover() == nil {
			t.Error("a second reader of one section did not panic")
		}
	}()
	registerInferCatalogSection("search", func(body []byte, settings *InferSettings) ([]*InferCatalogEntry, error) { return nil, nil })
}

// A fetch that fails keeps the last good catalog, and with none says why; past RemoteCatalogMaxAge the kept catalog is
// listed at once while it is fetched again in the background, and a failure is not tried again within
// RemoteCatalogFailureRetryInterval.
func TestRemoteCatalogFetchFailureKeepsLastGood(t *testing.T) {
	clock := newTestEnvelopeClock()
	failure := errors.New("planted: the broker did not answer")
	fetcher := &testInferCatalogFetcher{
		answers: []*protocol.InferCatalogAnswer{nil, {Version: 1}, nil},
		errs:    []error{failure, nil, failure},
	}
	catalog := newTestInferRemoteCatalog(t, fetcher, testInferCatalogPolicy(), clock)
	if _, err := catalog.Entries(context.Background()); !errors.Is(err, failure) {
		t.Fatalf("with no catalog: %v", err)
	}
	// within the failure's interval nothing is fetched again
	catalog.Entries(context.Background())
	if fetcher.fetches != 1 {
		t.Errorf("%d fetches within the failure's interval", fetcher.fetches)
	}
	clock.Advance(DefaultInferSettings().RemoteCatalogFailureRetryInterval)
	if version, err := catalog.Version(context.Background()); err != nil || version != 1 {
		t.Fatalf("after the interval: %d, %v", version, err)
	}
	clock.Advance(DefaultInferSettings().RemoteCatalogMaxAge + time.Second)
	if version, err := catalog.Version(context.Background()); err != nil || version != 1 {
		t.Errorf("past its age: %d, %v", version, err)
	}
	<-catalog.idle()
	if version, err := catalog.Version(context.Background()); err != nil || version != 1 || fetcher.fetches != 3 {
		t.Errorf("a failed fetch past its age: %d, %v, %d fetches", version, err, fetcher.fetches)
	}
	<-catalog.idle()
	if fetcher.fetches != 3 {
		t.Errorf("a failure was fetched again within its interval: %d fetches", fetcher.fetches)
	}
}
