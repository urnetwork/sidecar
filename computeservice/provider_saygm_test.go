package computeservice_test

// SayGM's server half (PROV-M12-03; DESIGN-COMPUTE §4.4, §4.6, §4.7's G-PROV-saygm, §6.3, Q-PROV-7 to Q-PROV-10): its
// catalog keeps only the models the policy lists and routes, each none at its list price; its targets carry the pinned
// upstreams alone; its settlement refuses, so the registry never builds it; its balance is read under K_P's signature
// from computetest's SayGM-like fake, with SayGM's model list from testdata. No test reaches SayGM's live gateway.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A world of the SayGM-like fake whose policy lists, by SayGM's ids: glm-5.2-tee, glm-5.3-flash-tee and kimi-k3,
// each routed; gpt-oss-20b, routed but with no list price; glm-5.3, which pins no upstream; and qwen3.8-27b, which
// SayGM does not list. Frontier models and kimi-k3-tee it lists not at all.
func newTestSaygmWorld(t *testing.T) *testDirectWorld {
	t.Helper()
	world := newTestDirectWorld(t, computetest.FakeInferenceProviderSaygm, []*computetest.FakeInferenceModel{
		{ModelId: "glm-5.2-tee", CanonicalModel: "glm-5.2", ContextWindow: 202752, MaxOutput: 131072,
			InputMicroUsdPerMillion: 1_600_000, OutputMicroUsdPerMillion: 5_000_000, Upstreams: []string{"chutes"}},
	})
	world.models = testDirectFixture(t, "saygm/models.json")
	direct := world.direct()
	direct.Models = []*sidecar.ComputePolicyDirectModel{
		{Model: "glm-5.2", ProviderModelId: "glm-5.2-tee", Upstreams: []string{"chutes"}},
		{Model: "glm-5.3-flash", ProviderModelId: "glm-5.3-flash-tee", Upstreams: []string{"kubetee"}},
		{Model: "kimi-k3", ProviderModelId: "kimi-k3", Upstreams: []string{"moonshot"}},
		{Model: "gpt-oss-20b", ProviderModelId: "gpt-oss-20b", Upstreams: []string{"deepinfra"}},
		{Model: "glm-5.3", ProviderModelId: "glm-5.3"},
		{Model: "qwen3.8-27b", ProviderModelId: "qwen3.8-27b", Upstreams: []string{"chutes"}},
	}
	return world
}

// SayGM's adapter over world, built as the registry would not: whether or not its calls can settle.
func newTestSaygmProvider(t *testing.T, world *testDirectWorld) computeservice.ComputeProvider {
	t.Helper()
	provider, err := computeservice.NewSaygmProviderForTest(world.args(), computeservice.DefaultComputeSaygmSettings())
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

// The catalog keeps only the models the policy lists and routes, in SayGM's order: no frontier model, no model the
// policy does not list, none without a pinned upstream, none whose price SayGM bounds by no list price. Each is labeled
// none, priced at its list price at $1 a gamma, its price marked as varying by request, its efforts the levels it
// declares or off alone.
func TestSaygmCatalogKeepsOnlyPolicyModels(t *testing.T) {
	world := newTestSaygmWorld(t)
	catalog, err := newTestSaygmProvider(t, world).Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Provider != computeservice.ComputeProviderIdSaygm || catalog.GammaNanoUsd != 1_000_000_000 {
		t.Fatalf("catalog %+v", catalog)
	}
	ids := []string{}
	for _, model := range catalog.Models {
		ids = append(ids, model.ModelId)
		if model.Label != sidecar.ComputeLabelNone || !model.PriceVaries {
			t.Errorf("%s: label %s, varies %t", model.ModelId, model.Label, model.PriceVaries)
		}
	}
	if !slices.Equal(ids, []string{"kimi-k3", "glm-5.2-tee", "glm-5.3-flash-tee"}) {
		t.Fatalf("models %v", ids)
	}
	cases := []struct {
		input, output, cached int64
		efforts               []sidecar.InferEffort
		structured            bool
	}{
		// kimi-k3's list price, its cache unpriced and so billed as input
		{input: 2_400_000_000, output: 12_000_000_000, cached: 2_400_000_000, efforts: []sidecar.InferEffort{sidecar.InferEffortOff}},
		{input: 1_600_000_000, output: 5_000_000_000, cached: 1_600_000_000, efforts: []sidecar.InferEffort{sidecar.InferEffortOff}, structured: true},
		{input: 200_000_000, output: 700_000_000, cached: 200_000_000,
			efforts: []sidecar.InferEffort{sidecar.InferEffortLow, sidecar.InferEffortHigh, sidecar.InferEffortMax}},
	}
	for i, c := range cases {
		model := catalog.Models[i]
		if model.InputNanoGammaPerMillion != c.input || model.OutputNanoGammaPerMillion != c.output || model.CachedInputNanoGammaPerMillion != c.cached ||
			!slices.Equal(model.Efforts, c.efforts) || model.StructuredOutput != c.structured {
			t.Errorf("%s: %+v", model.ModelId, model)
		}
	}
	if err := computeservice.CheckComputeProviderCatalogForTest(computeservice.ComputeProviderIdSaygm, catalog, computeservice.DefaultComputeProviderSettings()); err != nil {
		t.Errorf("the hourly read refuses the catalog: %v", err)
	}
	// with no SayGM entry in the policy, no host is reached at all
	world.policy = &sidecar.ComputePolicy{Version: 2}
	if catalog, err := newTestSaygmProvider(t, world).Catalog(context.Background()); err == nil || catalog != nil {
		t.Errorf("no entry: %+v", catalog)
	}
}

// Every SayGM model is labeled none, a -tee one included, so the catalog's normalization drops its mark from the name
// (Q-PROV-8): glm-5.2-tee is named saygm-glm-5.2.
func TestSaygmTeeMarkDroppedFromName(t *testing.T) {
	catalog, err := newTestSaygmProvider(t, newTestSaygmWorld(t)).Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ids := []*sidecar.InferProviderModel{}
	for _, model := range catalog.Models {
		ids = append(ids, &sidecar.InferProviderModel{Id: model.ModelId, Label: model.Label})
	}
	normalized, err := sidecar.InferNormalizeModelId("saygm", ids, sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	parts := []string{}
	for _, result := range normalized {
		if result.Refused != "" || result.Collides || result.Label != sidecar.ComputeLabelNone || strings.Contains(result.Model, "tee") {
			t.Errorf("%s: %+v", result.Id, result)
		}
		parts = append(parts, result.Model)
	}
	if !slices.Equal(parts, []string{"kimi-k3", "glm-5.2", "glm-5.3-flash"}) {
		t.Errorf("parts %v", parts)
	}
}

// The target is the policy's alone, its upstreams the pinned ones; a model the policy pins no upstream for, one it
// requires zero retention of, and one it does not list are each refused.
func TestSaygmDirectTargetUpstreamsFromThePolicy(t *testing.T) {
	world := newTestSaygmWorld(t)
	provider := newTestSaygmProvider(t, world)
	target, err := provider.DirectTarget("glm-5.2")
	if err != nil {
		t.Fatal(err)
	}
	if target.ProviderModelId != "glm-5.2-tee" || !slices.Equal(target.Upstreams, []string{"chutes"}) || target.Host != world.provider.Host() ||
		target.ReceiverHotkey != world.provider.ReceiverHotkey() || target.Netuid != 28 || target.ZeroRetention ||
		target.Method != sidecar.InferProviderChatCompletionsMethod || target.Path != sidecar.InferProviderChatCompletionsPath {
		t.Errorf("target %+v", target)
	}
	world.direct().Models[2].ZeroRetention = true
	for _, model := range []string{"glm-5.3", "kimi-k3", "claude-sonnet-5-5"} {
		if target, err := provider.DirectTarget(model); err == nil || target != nil {
			t.Errorf("%s: %+v", model, target)
		}
	}
}

// Both settlement methods refuse, not offered, whatever they are given; so the registered constructor refuses, and a
// registry enabling SayGM with its row gated serves it for neither new work nor work under way.
func TestSaygmSettlementRefusedWithoutReceiptOrListing(t *testing.T) {
	ctx := context.Background()
	world := newTestSaygmWorld(t)
	provider := newTestSaygmProvider(t, world)
	if usage, err := provider.DirectUsage(ctx, []byte("1795000000000000000"), make([]byte, 32)); usage != nil ||
		!errors.Is(err, computeservice.ErrComputeSaygmUnsettled) || !errors.Is(err, computeservice.ErrComputeNotOffered) {
		t.Errorf("DirectUsage: %+v, %v", usage, err)
	}
	if usage, err := provider.VerifyReceipt([]byte("a.00"), make([]byte, 32)); usage != nil || !errors.Is(err, computeservice.ErrComputeSaygmUnsettled) {
		t.Errorf("VerifyReceipt: %+v, %v", usage, err)
	}
	construct := computeservice.ComputeProviderConstructorForTest(computeservice.ComputeProviderIdSaygm)
	if construct == nil {
		t.Fatal("no SayGM adapter is registered")
	}
	if adapter, err := construct(world.args()); adapter != nil || !errors.Is(err, computeservice.ErrComputeSaygmUnsettled) {
		t.Errorf("the registered constructor built %v, %v", adapter, err)
	}
	settings := computeservice.DefaultComputeProviderSettings()
	settings.Environment = "main"
	settings.ProviderEnvironments = map[computeservice.ComputeProviderId][]string{computeservice.ComputeProviderIdSaygm: {"main"}}
	registry, err := computeservice.NewComputeProviderRegistryWithStatusesForTest(&computeservice.ComputeProviderRegistryArgs{Settings: settings},
		map[computeservice.ComputeProviderId]computeservice.ComputeProviderStatus{computeservice.ComputeProviderIdSaygm: computeservice.ComputeProviderStatusGated})
	if err != nil {
		t.Fatal(err)
	}
	if adapter, err := registry.Enabled(ctx, computeservice.ComputeProviderIdSaygm); adapter != nil || !errors.Is(err, computeservice.ErrComputeProviderDisabled) {
		t.Errorf("Enabled: %v, %v", adapter, err)
	}
	if adapter, err := registry.Reachable(ctx, computeservice.ComputeProviderIdSaygm); adapter != nil || !errors.Is(err, computeservice.ErrComputeProviderDisabled) {
		t.Errorf("Reachable: %v, %v", adapter, err)
	}
	if enabled, err := registry.EnabledProviders(ctx); err != nil || 0 < len(enabled) {
		t.Errorf("EnabledProviders: %v, %v", enabled, err)
	}
}

// Balance reads SayGM's balance for K_P under K_P's own signature, in nano-USD; no signer, or a K_P that is not the
// hotkey the payment names, reads nothing. Payment is the deployment's setup for SayGM.
func TestSaygmBalanceRead(t *testing.T) {
	world := newTestSaygmWorld(t)
	world.provider.SetBalance(world.sender.Hotkey(), 5_000_000)
	provider := newTestSaygmProvider(t, world)
	balance, err := provider.Balance(context.Background())
	if err != nil || balance != 5_000_000_000 {
		t.Fatalf("balance %d, %v", balance, err)
	}
	signed := world.hotkeys.signed()
	if len(signed) != 1 || !strings.Contains(string(signed[0]), "\nGET\n/balance?hotkey="+world.sender.Hotkey()+"\n") {
		t.Errorf("signed %q", signed)
	}
	payment := provider.Payment()
	if payment.Method != computeservice.ComputeProviderPaymentGamma || payment.Netuid != 28 || payment.ApiKeyHotkey != world.sender.Hotkey() {
		t.Errorf("payment %+v", payment)
	}
	world.settings.Payments[computeservice.ComputeProviderIdSaygm].ApiKeyHotkey = "5AnotherHotkey"
	if balance, err := newTestSaygmProvider(t, world).Balance(context.Background()); err == nil || balance != 0 {
		t.Errorf("another named hotkey: %d", balance)
	}
	args := world.args()
	args.HotkeySigner = nil
	unsigned, err := computeservice.NewSaygmProviderForTest(args, computeservice.DefaultComputeSaygmSettings())
	if err != nil {
		t.Fatal(err)
	}
	if balance, err := unsigned.Balance(context.Background()); err == nil || balance != 0 {
		t.Errorf("no signer: %d", balance)
	}
}

// An explicitly reported zero is a reading. A missing amount leaves the account unreadable.
func TestSaygmBalanceAmount(t *testing.T) {
	testDirectBalanceAnswers(t, computeservice.ComputeProviderIdSaygm, 28, "/balance", true,
		func(args *computeservice.ComputeProviderArgs) (computeservice.ComputeProvider, error) {
			return computeservice.NewSaygmProviderForTest(args, computeservice.DefaultComputeSaygmSettings())
		})
}
