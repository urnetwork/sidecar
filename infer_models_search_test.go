//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The search section of the app and daemon model catalog (AN-15, T4), from the broker's protobuf section and verified
// policy on the catalog's Sidecar.

package sidecar

import (
	"bytes"
	"encoding/json"
	"maps"
	"math"
	"reflect"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The signed policy vector with the desired raw search line and provider disclosures.
func testInferModelsSearchPolicyDocument(t *testing.T, version int, line []byte, summaries map[string]string) []byte {
	t.Helper()
	document := map[string]json.RawMessage{}
	if err := json.Unmarshal(testAttestPolicyVersion(t, version), &document); err != nil {
		t.Fatal(err)
	}
	if len(line) == 0 {
		delete(document, "search")
	} else {
		document["search"] = line
	}
	var disclosures []json.RawMessage
	if err := json.Unmarshal(document["disclosures"], &disclosures); err != nil {
		t.Fatal(err)
	}
	for _, id := range slices.Sorted(maps.Keys(summaries)) {
		encoded, err := json.Marshal(&ComputePolicyDisclosure{
			Id:      id,
			Version: 1,
			SinceMs: testAttestNow.UnixMilli(),
			Locales: []*ComputePolicyDisclosureText{{Locale: "en", Summary: summaries[id], Exposed: []string{}, Private: []string{}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		disclosures = append(disclosures, encoded)
	}
	encoded, err := json.Marshal(disclosures)
	if err != nil {
		t.Fatal(err)
	}
	document["disclosures"] = encoded
	encoded, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// The local app's catalog and the daemon handler show the same search rows, in the same wire form, while the policy
// gate and the catalog hold their inputs. Both keep their model JSON and use the device's search settings.
func TestInferModelsSearchCatalogAndDaemon(t *testing.T) {
	const parallelDisclosure = "The signed fixture's exact Parallel summary."
	const sampleDisclosure = "The signed fixture's exact Sample summary."
	summaries := map[string]string{"search:parallel": parallelDisclosure, "search:sample": sampleDisclosure}
	line, err := WebSearchPolicyLineJson(testWebSearchLine(t))
	if err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(&protocol.WebSearchCatalogSection{Entries: []*protocol.WebSearchCatalogEntry{
		{Engine: WebSearchEngineParallel, Mode: WebSearchModeFast, NanoUsdPerSearch: 12_000_000},
		{Engine: "sample", Mode: "fast", NanoUsdPerSearch: math.MaxInt64},
		{Engine: "withoutdisclosure", Mode: "fast", NanoUsdPerSearch: 12_000_000},
		{Engine: WebSearchEngineParallel, Mode: WebSearchModeAdvanced},
		{Engine: WebSearchEngineParallel, Mode: "invalid mode", NanoUsdPerSearch: 12_000_000},
	}})
	if err != nil {
		t.Fatal(err)
	}
	attest := newTestAttestGateWorld(t, false)
	install := func(version int, searchLine []byte) *ComputePolicy {
		t.Helper()
		document := testInferModelsSearchPolicyDocument(t, version, searchLine, summaries)
		policy, err := attest.policyStore.Offer(document, testAttestSign(t, attest.keys.release, attest.verifier.Namespace(), document))
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	install(4, nil)
	router := newTestInferRouterWorld(t, nil).router
	answer := &protocol.InferCatalogAnswer{Version: 1, Sections: []*protocol.InferCatalogSection{{Name: webSearchCatalogSection, Body: body}}}
	remote := newTestInferRemoteCatalog(t, &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}}, nil, newTestEnvelopeClock())
	remote.policy = attest.gate.PolicyCurrent
	remote.fetchOnce(t.Context())
	router.remoteCatalog = remote
	settings := testDefaultSettings()
	core := &Sidecar{settings: settings}
	core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: computeInferComponentName}, component: &sidecarInfer{router: router}},
		{registration: &sidecarComputeRegistration{name: computeAttestComponentName}, component: &ComputeAttest{gate: attest.gate}},
	}})
	methods := DaemonInferMethods(nil)
	index := slices.IndexFunc(methods, func(method *DaemonMethod) bool { return method.Name == DaemonMethodModelsList })
	if index == -1 || !methods[index].Network || methods[index].Confirm {
		t.Fatal("models.list is not registered as a read on the selected Sidecar")
	}
	read := func() map[string]json.RawMessage {
		t.Helper()
		listing, err := core.InferModels(t.Context(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		local, err := json.Marshal(listing)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := methods[index].Handler(t.Context(), &DaemonCall{Sidecar: core, Params: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		remote, err := json.Marshal(reply)
		if err != nil || !bytes.Equal(local, remote) {
			t.Fatalf("daemon models.list = %s, %v; local catalog = %s", remote, err, local)
		}
		var wire map[string]json.RawMessage
		if err := json.Unmarshal(local, &wire); err != nil {
			t.Fatal(err)
		}
		return wire
	}
	before := read()
	if before["search"] != nil || len(before["entries"]) == 0 || string(before["entries"]) == "[]" {
		t.Fatalf("catalog without a search line: %v", before)
	}
	policy := install(5, line)
	wire := read()
	want := `[{"name":"search/parallel/fast","provider":"parallel","label":"none","tier":"not_private","usd_per_search":0.012,"disclosure":"` + parallelDisclosure + `"},` +
		`{"name":"search/sample/fast","provider":"sample","label":"none","tier":"not_private","usd_per_search":9223372036.854775807,"disclosure":"` + sampleDisclosure + `"}]`
	if string(wire["search"]) != want {
		t.Errorf("search rows %s, want %s", wire["search"], want)
	}
	delete(wire, "search")
	if !reflect.DeepEqual(wire, before) {
		t.Errorf("catalog's model view changed: %v, want %v", wire, before)
	}
	filtered, err := core.InferModels(t.Context(), &InferModelsFilter{Local: true}, nil)
	if err != nil || len(filtered.Search) != 0 {
		t.Fatalf("local-only listing: %+v, %v", filtered, err)
	}
	savedSearchSettings := settings.WebSearch
	settings.WebSearch = DefaultWebSearchSettings()
	settings.WebSearch.PolicyLineMaxByteCount = len(line) - 1
	if wire := read(); wire["search"] != nil {
		t.Errorf("search rows with a line outside the Sidecar's settings: %s", wire["search"])
	}
	settings.WebSearch = savedSearchSettings
	attest.clock.Set(policy.NotAfter())
	if wire := read(); wire["search"] != nil {
		t.Errorf("search rows with an expired policy: %s", wire["search"])
	}
}

// Each independently missing input omits the section, including a signed line SRCH cannot read.
func TestInferModelsSearchOmitsIncompleteInputs(t *testing.T) {
	settings := DefaultInferSettings()
	withSearch, err := NewInferCatalog([]*InferCatalogEntry{{
		Provider: WebSearchEngineParallel,
		Kind:     InferCatalogKindSearch,
		Label:    ComputeLabelNone,
		Search:   &InferSearchEndpoint{Kind: WebSearchModeFast, NanoUsdPerSearch: 12_000_000},
	}}, settings)
	if err != nil {
		t.Fatal(err)
	}
	withoutSearch, err := NewInferCatalog(nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	line, err := WebSearchPolicyLineJson(testWebSearchLine(t))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(raw []byte, summaries map[string]string) *ComputePolicy {
		t.Helper()
		policy, err := testAttestVerifyDocument(t, testInferModelsSearchPolicyDocument(t, 3, raw, summaries))
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	matching := map[string]string{"search:parallel": "A signed summary for this search provider."}
	good := verify(line, matching)
	unsigned := *good
	unsigned.signature = nil
	unavailable := withSearch.Refuse(func(*InferCatalogEntry) string { return "the endpoint is unavailable" }, "")
	for _, test := range []struct {
		name    string
		catalog *InferCatalog
		policy  *ComputePolicy
	}{
		{name: "no current policy", catalog: withSearch},
		{name: "unsigned policy", catalog: withSearch, policy: &unsigned},
		{name: "malformed search line", catalog: withSearch, policy: verify([]byte(`{}`), matching)},
		{name: "other provider's disclosure", catalog: withSearch, policy: verify(line, map[string]string{"search:sample": "Another provider."})},
		{name: "no catalog entry", catalog: withoutSearch, policy: good},
		{name: "unavailable endpoint", catalog: unavailable, policy: good},
	} {
		listing := InferModelsListingOf(test.catalog, nil, test.policy, nil)
		wire, err := json.Marshal(listing)
		if err != nil || string(wire) != `{"entries":[]}` {
			t.Errorf("%s: catalog %s, %v", test.name, wire, err)
		}
	}
}
