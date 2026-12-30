//go:build !ios_extension && !sidecar_http && !js

// The device's model list over the broker's TEE rows and the signed policy (TEE-LAUNCH-M12B's catalog track), through
// models.list, the daemon method `ur models` calls: only the TEE rows the current signed policy pins are listed, each
// at the signed label with AP's serving-code limit; a broker's label claim, a provider no policy pins and a name outside
// §6.3's slugs are refused; a TEE provider joins by a signed policy and a catalog alone, with no change to the device,
// and leaves once a signed policy withdraws it.

package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The joining provider's synthetic model and pin.
const (
	testInferModelsTeeJoinModel = "synthetic-model-14b"
	testInferModelsTeeJoinPin   = "synthetic-chute-0002"
	testInferModelsTeeJoinLine  = "The signed fixture's synthetic Chutes summary."
)

// The vector policy at version, with Chutes' signed line where chutes is set: a copy of the fixture's TEE provider under
// Chutes' slug, pinning one synthetic model on one card of a machine of eight with the driver that Chutes' machines have,
// with its own profile and disclosure.
func testInferModelsTeePolicyDocument(t *testing.T, version int, chutes bool) []byte {
	t.Helper()
	versioned := testAttestPolicyVersion(t, version)
	if !chutes {
		return versioned
	}
	document := map[string]json.RawMessage{}
	if err := json.Unmarshal(versioned, &document); err != nil {
		t.Fatal(err)
	}
	var providers []map[string]any
	if err := json.Unmarshal(document["providers"], &providers); err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(providers, func(provider map[string]any) bool { return provider["id"] == "teetest" })
	if index < 0 {
		t.Fatal("the vector policy has no synthetic TEE provider")
	}
	encoded, err := json.Marshal(providers[index])
	if err != nil {
		t.Fatal(err)
	}
	joining := map[string]any{}
	if err := json.Unmarshal(encoded, &joining); err != nil {
		t.Fatal(err)
	}
	joining["id"] = "chutes"
	joining["models"] = []map[string]any{{"model": testInferModelsTeeJoinModel, "provider_model_id": testInferModelsTeeJoinPin, "gpu_count": 1}}
	profiles, ok := joining["profiles"].([]any)
	if !ok || len(profiles) != 1 {
		t.Fatal("the synthetic TEE provider has no single profile")
	}
	profile := profiles[0].(map[string]any)
	profile["id"], profile["gpu_topology"], profile["gpu_driver_min"] = "chutes-2026.12.1", attestGpuTopologyMpt, "595.91.07"
	profile["gpu_vbios_releases"] = []map[string]string{{"version": "97.00.88.00.0f", "release": "1.2.1"}}
	providers = append(providers, joining)
	if document["providers"], err = json.Marshal(providers); err != nil {
		t.Fatal(err)
	}
	var disclosures []json.RawMessage
	if err := json.Unmarshal(document["disclosures"], &disclosures); err != nil {
		t.Fatal(err)
	}
	disclosure, err := json.Marshal(&ComputePolicyDisclosure{
		Id:      "inference:chutes",
		Version: 1,
		SinceMs: testAttestNow.UnixMilli(),
		Locales: []*ComputePolicyDisclosureText{{Locale: "en", Summary: testInferModelsTeeJoinLine, Exposed: []string{}, Private: []string{}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if document["disclosures"], err = json.Marshal(append(disclosures, disclosure)); err != nil {
		t.Fatal(err)
	}
	if encoded, err = json.Marshal(document); err != nil {
		t.Fatal(err)
	}
	return encoded
}

// The listing's TEE rows, by provider.
func testInferModelsTeeRows(listing *InferModelsListing) map[string]*InferModelsEntry {
	rows := map[string]*InferModelsEntry{}
	for _, entry := range listing.Entries {
		if entry.Kind == InferCatalogKindTee {
			rows[entry.Provider] = entry
		}
	}
	return rows
}

func TestInferModelsTeeRowsFollowTheSignedPolicyAndCatalog(t *testing.T) {
	world := newTestAttestGateWorld(t, false)
	offer := func(version int, chutes bool) *ComputePolicy {
		t.Helper()
		document := testInferModelsTeePolicyDocument(t, version, chutes)
		policy, err := world.policyStore.Offer(document, testAttestSign(t, world.keys.release, world.verifier.Namespace(), document))
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	offer(4, false)
	const tee = protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE
	const direct = protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT
	// a broker answer before Chutes joins: the pinned row claiming a label the policy does not sign, beside rows no
	// policy pins, which a broker must not list and the device refuses whatever it lists
	mislabeled := testInferCatalogAnswerModel("teetest", "test-model-27b", tee, "A1")
	before := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{
		mislabeled,
		testInferCatalogAnswerModel("chutes", testInferModelsTeeJoinModel, tee, "AP"),
		testInferCatalogAnswerModel("unpinned", "test-model-9b", tee, "AP"),
		testInferCatalogAnswerModel("codename-x", "test-model-9b", tee, "AP"),
		testInferCatalogAnswerModel("directtest", "test-model-35b", direct, "none"),
	}}
	signedRow := testInferCatalogAnswerModel("teetest", "test-model-27b", tee, "AP")
	signedRow.ServingCodeUnmeasured = true
	joined := testInferCatalogAnswerModel("chutes", testInferModelsTeeJoinModel, tee, "AP")
	joined.ServingCodeUnmeasured = true
	after := &protocol.InferCatalogAnswer{Version: 2, Models: []*protocol.InferCatalogModel{
		signedRow,
		joined,
		testInferCatalogAnswerModel("directtest", "test-model-35b", direct, "none"),
	}}
	fetcher := &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{before, after}}
	remote := newTestInferRemoteCatalog(t, fetcher, nil, world.clock)
	remote.policy = world.gate.PolicyCurrent
	remote.fetchOnce(t.Context())
	routerWorld := newTestInferRouterWorld(t, nil)
	routerWorld.router.remoteCatalog = remote
	core := &Sidecar{log: NewNoopLogger(), settings: testDefaultSettings()}
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: world.policyStore, gate: world.gate}, nil
		}, nil),
		newSidecarComputeRegistration(computeInferComponentName, func(*Sidecar) (*sidecarInfer, error) {
			return &sidecarInfer{router: routerWorld.router}, nil
		}, nil),
	}))
	t.Cleanup(core.closeComputeComponents)
	methods := DaemonInferMethods(nil)
	index := slices.IndexFunc(methods, func(method *DaemonMethod) bool { return method.Name == DaemonMethodModelsList })
	if index < 0 {
		t.Fatal("models.list is not registered")
	}
	// models.list's reply, which must be the listing the Sidecar's own call gives
	list := func(step string) (*InferModelsListing, string) {
		t.Helper()
		listing, err := core.InferModels(t.Context(), nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		local, err := json.Marshal(listing)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := methods[index].Handler(t.Context(), &DaemonCall{Sidecar: core, Params: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatalf("%s: models.list: %v", step, err)
		}
		daemon, err := json.Marshal(reply)
		if err != nil || string(daemon) != string(local) {
			t.Fatalf("%s: models.list answered %s, the Sidecar %s: %v", step, daemon, local, err)
		}
		return listing, string(local)
	}
	checkPinned := func(step string, row *InferModelsEntry, pin string) {
		t.Helper()
		if row == nil || !row.Signed || row.Label != ComputeLabelAp || row.Unavailable != "" || row.Remote == nil ||
			!row.Remote.ServingCodeUnmeasured || row.Remote.ProviderModelId != pin || len(row.Remote.Profiles) != 1 {
			t.Fatalf("%s: a pinned row was not listed as the policy signs it: %+v", step, row)
		}
	}

	listing, encoded := list("before Chutes joins")
	rows := testInferModelsTeeRows(listing)
	if len(rows) != 1 {
		t.Fatalf("before Chutes joins: %d TEE rows listed, want the pinned one", len(rows))
	}
	checkPinned("before Chutes joins", rows["teetest"], "chute-test-0001")
	for _, refused := range []string{testInferModelsTeeJoinModel, "unpinned", "codename", mislabeled.GetProviderModelId()} {
		if strings.Contains(encoded, refused) {
			t.Errorf("before Chutes joins: the listing carries %q", refused)
		}
	}
	if !slices.ContainsFunc(listing.Entries, func(entry *InferModelsEntry) bool {
		return entry.Kind == InferCatalogKindDirect && entry.Provider == "directtest"
	}) {
		t.Fatal("before Chutes joins: the direct control is missing")
	}

	// The signed policy update and the broker's next catalog are all that change: the same device lists Chutes.
	offer(5, true)
	remote.fetchOnce(t.Context())
	listing, _ = list("after the signed update")
	rows = testInferModelsTeeRows(listing)
	checkPinned("after the signed update", rows["teetest"], "chute-test-0001")
	checkPinned("after the signed update", rows["chutes"], testInferModelsTeeJoinPin)
	if rows["chutes"].DisclosureLine != testInferModelsTeeJoinLine || listing.RemoteUnavailable != "" {
		t.Fatalf("after the signed update: Chutes' row lacks its signed disclosure line: %+v", rows["chutes"])
	}

	// A signed policy without Chutes' line withdraws its row from the next listing, while the kept catalog still
	// lists it.
	offer(6, false)
	listing, encoded = list("after the withdrawal")
	rows = testInferModelsTeeRows(listing)
	if rows["chutes"] != nil || strings.Contains(encoded, testInferModelsTeeJoinModel) {
		t.Fatal("after the withdrawal: Chutes' row was still listed")
	}
	checkPinned("after the withdrawal", rows["teetest"], "chute-test-0001")
	fetcher.stateLock.Lock()
	fetches := fetcher.fetches
	fetcher.stateLock.Unlock()
	if fetches != 2 {
		t.Fatalf("the device fetched the catalog %d times, want the two the test asked for", fetches)
	}
}
