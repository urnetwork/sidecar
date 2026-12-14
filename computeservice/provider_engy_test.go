package computeservice_test

// engy's server half (PROV-M12-02; DESIGN-COMPUTE §4.4, §4.6, §4.7's G-PROV-engy, §6.6): on computetest's engy-like
// fake provider, which verifies btauth/1 for real, keeps each call, signs receipts and answers usage lookups in N2's
// three states, with engy's model list from testdata. No test reaches engy's live service.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The fake's engy models: glm-5.2, whose workers keep no data, and qwen3.6-35b-a3b, which has no zero-retention
// workers. Prices are the fake's micro-USD per million tokens.
func testEngyModels() []*computetest.FakeInferenceModel {
	return []*computetest.FakeInferenceModel{
		{ModelId: "glm-5.2", ContextWindow: 262144, MaxOutput: 131072, InputMicroUsdPerMillion: 680_000,
			OutputMicroUsdPerMillion: 1_500_000, CachedInputMicroUsdPerMillion: 180_000, ZeroRetention: true},
		{ModelId: "qwen3.6-35b-a3b", ContextWindow: 208192, MaxOutput: 32768, InputMicroUsdPerMillion: 45_000,
			OutputMicroUsdPerMillion: 300_000, CachedInputMicroUsdPerMillion: 15_000},
	}
}

// engy's adapter over world, with the defaults.
func newTestEngyProvider(t *testing.T, world *testDirectWorld) computeservice.ComputeProvider {
	t.Helper()
	provider, err := computeservice.NewEngyProviderForTest(world.args(), computeservice.DefaultComputeEngySettings())
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

// The catalog is engy's model list: each token-priced model labeled none, its dollars in engy's gamma at $1.05 a gamma
// rounded up, its listed efforts or all seven where it lists none, its window and output, and the video model left
// out; the result passes the hourly read's check.
func TestEngyCatalogFromTheModelList(t *testing.T) {
	world := newTestDirectWorld(t, computetest.FakeInferenceProviderEngy, testEngyModels())
	world.models = testDirectFixture(t, "engy/models.json")
	provider := newTestEngyProvider(t, world)
	catalog, err := provider.Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Provider != computeservice.ComputeProviderIdEngy || catalog.GammaNanoUsd != 1_050_000_000 || len(catalog.Shapes) != 0 {
		t.Fatalf("catalog %+v", catalog)
	}
	ids := []string{}
	for _, model := range catalog.Models {
		ids = append(ids, model.ModelId)
		if model.Label != sidecar.ComputeLabelNone || model.PriceVaries || model.CapacityKnown {
			t.Errorf("%s: label %s, varies %t, capacity known %t", model.ModelId, model.Label, model.PriceVaries, model.CapacityKnown)
		}
	}
	wantIds := []string{"deepseek-v4.1-flash", "deepseek-v4.1-flash-1017", "deepseek-v4-flash-0731", "glm-5.2", "glm-5.3",
		"glm-5.3-flash", "kimi-k3", "kimi-k3.1-pro", "qwen3.6-35b-a3b", "qwen3.8-27b"}
	if !slices.Equal(ids, wantIds) {
		t.Fatalf("models %v", ids)
	}
	all := []sidecar.InferEffort{sidecar.InferEffortOff, sidecar.InferEffortMinimal, sidecar.InferEffortLow, sidecar.InferEffortMedium,
		sidecar.InferEffortHigh, sidecar.InferEffortXhigh, sidecar.InferEffortMax}
	cases := []struct {
		id string
		// engy's input price, in nano-USD a million
		listedInput           int64
		input, output, cached int64
		contextWindow         int64
		maxOutput             int64
		efforts               []sidecar.InferEffort
		tools, structured     bool
		modalities            []sidecar.InferModality
		license               string
	}{
		// $0.06, $0.24 and $0.006 a million at $1.05 a gamma, each rounded up to the nano-gamma
		{id: "deepseek-v4.1-flash", listedInput: 60_000_000, input: 57_142_858, output: 228_571_429, cached: 5_714_286, contextWindow: 1048576, maxOutput: 65536,
			efforts: []sidecar.InferEffort{sidecar.InferEffortOff, sidecar.InferEffortLow, sidecar.InferEffortMedium, sidecar.InferEffortHigh, sidecar.InferEffortXhigh, sidecar.InferEffortMax},
			tools:   true, structured: true, modalities: []sidecar.InferModality{sidecar.InferModalityText}},
		// prices as JSON numbers, no efforts listed (all seven), no max output (the window)
		{id: "deepseek-v4-flash-0731", listedInput: 45_000_000, input: 42_857_143, output: 85_714_286, cached: 8_571_429, contextWindow: 1048576, maxOutput: 1048576,
			efforts: all, tools: true, modalities: []sidecar.InferModality{sidecar.InferModalityText}},
		{id: "glm-5.2", listedInput: 680_000_000, input: 647_619_048, output: 1_428_571_429, cached: 171_428_572, contextWindow: 262144, maxOutput: 131072,
			efforts: all, tools: true, structured: true, modalities: []sidecar.InferModality{sidecar.InferModalityText}, license: "MIT"},
		// glm-5.3 cannot turn thinking off, so it lists no none; it takes images
		{id: "glm-5.3", listedInput: 980_000_000, input: 933_333_334, output: 2_933_333_334, cached: 171_428_572, contextWindow: 327680, maxOutput: 131072,
			efforts: []sidecar.InferEffort{sidecar.InferEffortLow, sidecar.InferEffortHigh, sidecar.InferEffortXhigh, sidecar.InferEffortMax},
			tools:   true, modalities: []sidecar.InferModality{sidecar.InferModalityText, sidecar.InferModalityImage}},
	}
	for _, c := range cases {
		index := slices.IndexFunc(catalog.Models, func(model *computeservice.ComputeProviderModel) bool { return model.ModelId == c.id })
		model := catalog.Models[index]
		if model.InputNanoGammaPerMillion != c.input || model.OutputNanoGammaPerMillion != c.output || model.CachedInputNanoGammaPerMillion != c.cached {
			t.Errorf("%s: prices %d, %d, %d", c.id, model.InputNanoGammaPerMillion, model.OutputNanoGammaPerMillion, model.CachedInputNanoGammaPerMillion)
		}
		if model.ContextWindow != c.contextWindow || model.MaxOutput != c.maxOutput || !slices.Equal(model.Efforts, c.efforts) ||
			model.Tools != c.tools || model.StructuredOutput != c.structured || !slices.Equal(model.Modalities, c.modalities) || model.License != c.license {
			t.Errorf("%s: %+v", c.id, model)
		}
		// back in dollars at the read's gamma, the price is engy's own, never smaller, past it by the rounding alone
		back, err := computeservice.ComputeNanoGammaToNanoUsdForTest(model.InputNanoGammaPerMillion, catalog.GammaNanoUsd)
		if err != nil || back < c.listedInput || c.listedInput+2 < back {
			t.Errorf("%s: input back at %d nano-USD, %v", c.id, back, err)
		}
	}
	if err := computeservice.CheckComputeProviderCatalogForTest(computeservice.ComputeProviderIdEngy, catalog, computeservice.DefaultComputeProviderSettings()); err != nil {
		t.Errorf("the hourly read refuses the catalog: %v", err)
	}
}

// A model that does not read refuses the whole read, so no model is ever left out of the worst case; so do no policy,
// a list that is not engy's JSON, and a list past the bound.
func TestEngyCatalogRefusedWhole(t *testing.T) {
	world := newTestDirectWorld(t, computetest.FakeInferenceProviderEngy, testEngyModels())
	good := `{"id": "glm-5.2", "context_length": 262144, "pricing": {"input": "0.68", "output": "1.50"}}`
	cases := map[string]string{
		"an exponent":        `{"data": [` + good + `, {"id": "kimi-k3", "context_length": 1000, "pricing": {"input": "1e-3", "output": "9.75"}}]}`,
		"a negative price":   `{"data": [` + good + `, {"id": "kimi-k3", "context_length": 1000, "pricing": {"input": "-1.95", "output": "9.75"}}]}`,
		"ten places":         `{"data": [` + good + `, {"id": "kimi-k3", "context_length": 1000, "pricing": {"input": "0.0000000001", "output": "9.75"}}]}`,
		"no output price":    `{"data": [` + good + `, {"id": "kimi-k3", "context_length": 1000, "pricing": {"input": "1.95"}}]}`,
		"no window":          `{"data": [` + good + `, {"id": "kimi-k3", "pricing": {"input": "1.95", "output": "9.75"}}]}`,
		"no id":              `{"data": [` + good + `, {"context_length": 1000, "pricing": {"input": "1.95", "output": "9.75"}}]}`,
		"no effort it names": `{"data": [` + good + `, {"id": "kimi-k3", "context_length": 1000, "pricing": {"input": "1.95", "output": "9.75"}, "reasoning_efforts": ["turbo"]}]}`,
		"not json":           `[`,
	}
	for label, list := range cases {
		world.models = []byte(list)
		provider := newTestEngyProvider(t, world)
		if catalog, err := provider.Catalog(context.Background()); err == nil || catalog != nil {
			t.Errorf("%s: %+v", label, catalog)
		}
	}
	world.models = []byte(`{"data": [` + good + `]}`)
	settings := computeservice.DefaultComputeEngySettings()
	settings.Direct.CatalogAnswerMaxByteCount = 16
	provider, err := computeservice.NewEngyProviderForTest(world.args(), settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Catalog(context.Background()); err == nil {
		t.Errorf("a list past the bound was read")
	}
	world.policy = nil
	if _, err := newTestEngyProvider(t, world).Catalog(context.Background()); err == nil {
		t.Errorf("a read with no policy reached a host")
	}
}

// The target is the policy's alone: its host, receiver, netuid, provider id, aliases and zero-retention rule, whatever
// engy's own list says of the model, on the chat route; a model the line lacks, no policy, a policy without the chat
// target and an entry with upstreams are each refused.
func TestEngyDirectTargetComesFromThePolicy(t *testing.T) {
	world := newTestDirectWorld(t, computetest.FakeInferenceProviderEngy, testEngyModels())
	world.models = testDirectFixture(t, "engy/models.json")
	direct := world.direct()
	// the policy names glm-5.2 by engy's vendor-prefixed id and requires zero retention of it; engy's list names it
	// bare and kimi-k3.1-pro besides, which the policy does not list
	direct.Models[0].ProviderModelId = "engy/glm-5.2"
	direct.Models[0].Aliases = []string{"glm-5.2"}
	provider := newTestEngyProvider(t, world)
	catalog, err := provider.Catalog(context.Background())
	if err != nil || !slices.ContainsFunc(catalog.Models, func(model *computeservice.ComputeProviderModel) bool { return model.ModelId == "kimi-k3.1-pro" }) {
		t.Fatalf("catalog %v, %v", catalog, err)
	}
	target, err := provider.DirectTarget("glm-5.2")
	if err != nil {
		t.Fatal(err)
	}
	want := &computeservice.ComputeDirectTarget{
		Provider:        computeservice.ComputeProviderIdEngy,
		Host:            world.provider.Host(),
		Method:          sidecar.InferProviderChatCompletionsMethod,
		Path:            sidecar.InferProviderChatCompletionsPath,
		ReceiverHotkey:  world.provider.ReceiverHotkey(),
		Netuid:          53,
		Model:           "glm-5.2",
		ProviderModelId: "engy/glm-5.2",
		Aliases:         []string{"glm-5.2"},
		ZeroRetention:   true,
	}
	wantJson, _ := json.Marshal(want)
	gotJson, _ := json.Marshal(target)
	if string(wantJson) != string(gotJson) {
		t.Fatalf("target %s, want %s", gotJson, wantJson)
	}
	// the model without zero-retention workers is the policy's to mark, and is sent without the flag
	if target, err := provider.DirectTarget("qwen3.6-35b-a3b"); err != nil || target.ZeroRetention {
		t.Errorf("qwen3.6-35b-a3b: %+v, %v", target, err)
	}
	if target, err := provider.DirectTarget("kimi-k3.1-pro"); err == nil || target != nil {
		t.Errorf("a model the line lacks: %+v", target)
	}
	direct.Models[1].Upstreams = []string{"chutes"}
	if target, err := provider.DirectTarget("qwen3.6-35b-a3b"); err == nil || target != nil {
		t.Errorf("an entry with upstreams: %+v", target)
	}
	direct.Targets = []*sidecar.ComputePolicyDirectTarget{{Method: "POST", Path: "/v1/messages"}}
	if target, err := provider.DirectTarget("glm-5.2"); err == nil || target != nil {
		t.Errorf("a policy without the chat target: %+v", target)
	}
	world.policy = nil
	if target, err := provider.DirectTarget("glm-5.2"); err == nil || target != nil {
		t.Errorf("no policy: %+v", target)
	}
}

// The lookup by nonce, or by body hash, answers exactly N2's three states under K_P's signature: finished with the
// usage and charge engy billed, in progress, and unknown for a request engy refused and for a nonce it never saw; a
// stream engy cut finished at no charge carries no counts; a failing lookup, no signer and a nonce that is no decimal
// time are errors.
func TestEngyUsageLookupThreeStates(t *testing.T) {
	world := newTestDirectWorld(t, computetest.FakeInferenceProviderEngy, testEngyModels())
	provider := newTestEngyProvider(t, world)
	ctx := context.Background()
	usage := &computetest.FakeInferenceUsage{InputTokens: 1200, OutputTokens: 300, CachedInputTokens: 200, ReasoningTokens: 40}
	world.provider.Script(
		&computetest.FakeInferenceTurn{Deltas: []string{"Hel", "lo"}, Usage: usage},
		&computetest.FakeInferenceTurn{Deltas: []string{"Hi"}, Usage: usage, Lookup: computetest.FakeInferenceLookupInProgress},
		&computetest.FakeInferenceTurn{ErrorStatus: 503},
		&computetest.FakeInferenceTurn{Deltas: []string{"a", "b", "c"}, Usage: usage, CutAfterDeltas: 1},
	)
	finishedBody := testDirectBody("glm-5.2", "first", true)
	finishedNonce := world.nextNonce()
	if status, _ := world.call(finishedBody, finishedNonce); status != 200 {
		t.Fatalf("the first call answered %d", status)
	}
	runningNonce := world.nextNonce()
	if status, _ := world.call(testDirectBody("glm-5.2", "second", true), runningNonce); status != 200 {
		t.Fatalf("the second call answered %d", status)
	}
	refusedNonce := world.nextNonce()
	if status, _ := world.call(testDirectBody("glm-5.2", "third", true), refusedNonce); status != 503 {
		t.Fatalf("the third call answered %d", status)
	}
	cutNonce := world.nextNonce()
	world.call(testDirectBody("glm-5.2", "fourth", true), cutNonce)
	calls := world.provider.Calls()
	if len(calls) != 4 || calls[0].ChargeMicro <= 0 || calls[3].State != computetest.FakeInferenceCallCut {
		t.Fatalf("calls %+v", calls)
	}
	world.clock.Advance(1)
	finished, err := provider.DirectUsage(ctx, testDirectNonceText(finishedNonce), nil)
	if err != nil {
		t.Fatal(err)
	}
	charge, err := sidecar.InferEngyNanoGamma(calls[0].ChargeMicro, sidecar.DefaultInferEngySettings())
	if err != nil {
		t.Fatal(err)
	}
	wantFinished := computeservice.ComputeUsage{State: computeservice.ComputeUsageFinished, ModelId: "glm-5.2", InputTokens: 1200,
		OutputTokens: 300, CachedInputTokens: 200, ReasoningTokens: 40, ChargeNanoGamma: charge, ZeroRetention: true, RequestId: calls[0].RequestId}
	if *finished != wantFinished {
		t.Errorf("finished %+v, want %+v", finished, wantFinished)
	}
	// by the body's hash alone, as the broker reads a call it holds no nonce for
	finishedSha256 := sha256.Sum256(finishedBody)
	if byHash, err := provider.DirectUsage(ctx, nil, finishedSha256[:]); err != nil || *byHash != wantFinished {
		t.Errorf("by hash: %+v, %v", byHash, err)
	}
	if running, err := provider.DirectUsage(ctx, testDirectNonceText(runningNonce), nil); err != nil ||
		running.State != computeservice.ComputeUsageInProgress || running.ModelId != "glm-5.2" || running.InputTokens != 0 {
		t.Errorf("in progress: %+v, %v", running, err)
	}
	for label, nonce := range map[string]int64{"refused": refusedNonce, "never seen": world.nextNonce()} {
		if unknown, err := provider.DirectUsage(ctx, testDirectNonceText(nonce), nil); err != nil || unknown.State != computeservice.ComputeUsageUnknown {
			t.Errorf("%s: %+v, %v", label, unknown, err)
		}
	}
	cut, err := provider.DirectUsage(ctx, testDirectNonceText(cutNonce), nil)
	if err != nil || cut.State != computeservice.ComputeUsageFinished || cut.ChargeNanoGamma != 0 || cut.InputTokens != 0 || cut.OutputTokens != 0 {
		t.Errorf("a cut stream: %+v, %v", cut, err)
	}
	// each lookup was signed by K_P over GET, its target and the empty body's hash
	emptySha256 := sha256.Sum256(nil)
	for _, message := range world.hotkeys.signed() {
		lines := strings.Split(string(message), "\n")
		if lines[2] != "GET" || !strings.HasPrefix(lines[3], "/v1/usage?") || lines[4] != hex.EncodeToString(emptySha256[:]) ||
			lines[6] != world.sender.Hotkey() || lines[7] != world.provider.ReceiverHotkey() {
			t.Errorf("a lookup signed as %q", lines)
		}
	}
	world.provider.SetLookupsFailing(true)
	if failing, err := provider.DirectUsage(ctx, testDirectNonceText(finishedNonce), nil); err == nil || failing != nil {
		t.Errorf("a failing lookup: %+v", failing)
	}
	world.provider.SetLookupsFailing(false)
	for label, nonce := range map[string][]byte{"no decimal": []byte("0x10"), "a leading zero": []byte("01"), "zero": []byte("0")} {
		if usage, err := provider.DirectUsage(ctx, nonce, nil); err == nil || usage != nil {
			t.Errorf("%s: %+v", label, usage)
		}
	}
	if usage, err := provider.DirectUsage(ctx, nil, []byte("short")); err == nil || usage != nil {
		t.Errorf("neither a nonce nor a hash: %+v", usage)
	}
	world.hotkeys.refuse = true
	if usage, err := provider.DirectUsage(ctx, testDirectNonceText(finishedNonce), nil); err == nil || usage != nil {
		t.Errorf("a signer that refuses: %+v", usage)
	}
	args := world.args()
	args.HotkeySigner = nil
	unsigned, err := computeservice.NewEngyProviderForTest(args, computeservice.DefaultComputeEngySettings())
	if err != nil {
		t.Fatal(err)
	}
	if usage, err := unsigned.DirectUsage(ctx, testDirectNonceText(finishedNonce), nil); err == nil || usage != nil {
		t.Errorf("no signer: %+v", usage)
	}
}

// The vectors in testdata/infer/engy/receipts.json, made by an encoder apart from the readers.
type testEngyReceiptVectors struct {
	ReceiptKey string `json:"receipt_key"`
	OtherKey   string `json:"other_key"`
	BodySha256 string `json:"body_sha256"`
	Vectors    []struct {
		About   string `json:"about"`
		Receipt string `json:"receipt"`
		Expect  string `json:"expect"`
	} `json:"vectors"`
}

func testEngyReceiptVectorsRead(t *testing.T) *testEngyReceiptVectors {
	t.Helper()
	vectors := &testEngyReceiptVectors{}
	if err := json.Unmarshal(testDirectFixture(t, "engy/receipts.json"), vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

// A receipt verifies only under a key G-PROV-engy recorded, over the body hash the broker kept, on the chat route:
// the usage, charge, served model and served.zdr it vouches for. A bad signature, another body hash, another key,
// another version, another route, no key recorded and a section that is not its form are each refused. A receipt the
// fake signed for a real call verifies the same way.
func TestEngyReceiptVerifies(t *testing.T) {
	world := newTestDirectWorld(t, computetest.FakeInferenceProviderEngy, testEngyModels())
	vectors := testEngyReceiptVectorsRead(t)
	bodySha256, _ := hex.DecodeString(vectors.BodySha256)
	world.credentials = []byte("receipt_keys:\n  - " + vectors.ReceiptKey + "\n")
	provider := newTestEngyProvider(t, world)
	charge, err := sidecar.InferEngyNanoGamma(1235, sidecar.DefaultInferEngySettings())
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors.Vectors {
		usage, err := provider.VerifyReceipt([]byte(vector.Receipt), bodySha256)
		switch vector.Expect {
		case "ok":
			want := computeservice.ComputeUsage{State: computeservice.ComputeUsageFinished, ModelId: "glm-5.2", InputTokens: 1200, OutputTokens: 300,
				CachedInputTokens: 200, ReasoningTokens: 40, ChargeNanoGamma: charge, ZeroRetention: true, RequestId: "req-vector-000001"}
			if err != nil || *usage != want {
				t.Errorf("%s: %+v, %v", vector.About, usage, err)
			}
		case "ok_without_zdr":
			if err != nil || usage.ModelId != "qwen3.6-35b-a3b" || usage.ZeroRetention {
				t.Errorf("%s: %+v, %v", vector.About, usage, err)
			}
		default:
			if err == nil || usage != nil {
				t.Errorf("%s: verified as %+v", vector.About, usage)
			}
		}
	}
	good := vectors.Vectors[0].Receipt
	// a receipt over another body than the one the broker kept
	otherSha256 := sha256.Sum256([]byte("another body"))
	if usage, err := provider.VerifyReceipt([]byte(good), otherSha256[:]); err == nil || usage != nil {
		t.Errorf("another kept hash: %+v", usage)
	}
	// a signature with its last hex digit changed
	flipped := []byte(good)
	if flipped[len(flipped)-1] == '0' {
		flipped[len(flipped)-1] = '1'
	} else {
		flipped[len(flipped)-1] = '0'
	}
	if usage, err := provider.VerifyReceipt(flipped, bodySha256); err == nil || usage != nil {
		t.Errorf("a flipped signature: %+v", usage)
	}
	for label, credentials := range map[string][]byte{
		"no key":         []byte("receipt_keys: []\n"),
		"another key":    []byte("receipt_keys:\n  - " + vectors.OtherKey + "\n"),
		"a short key":    []byte("receipt_keys:\n  - 00ff\n"),
		"not its form":   []byte("receipt_key: " + vectors.ReceiptKey + "\n"),
		"no credentials": nil,
	} {
		world.credentials = credentials
		if usage, err := provider.VerifyReceipt([]byte(good), bodySha256); err == nil || usage != nil {
			t.Errorf("%s: verified as %+v", label, usage)
		}
	}
	world.credentials = []byte("receipt_keys:\n  - " + vectors.OtherKey + "\n  - " + vectors.ReceiptKey + "\n")
	if _, err := provider.VerifyReceipt([]byte(good), bodySha256); err != nil {
		t.Errorf("the second of two recorded keys: %v", err)
	}
	// a receipt the fake signed for a real call, under the fake's own key
	world.credentials = []byte("receipt_keys:\n  - " + hex.EncodeToString(world.provider.ReceiptKey()) + "\n")
	world.provider.Script(&computetest.FakeInferenceTurn{Deltas: []string{"Hel", "lo"}, Usage: &computetest.FakeInferenceUsage{InputTokens: 20, OutputTokens: 2}})
	body := testDirectBody("glm-5.2", "hello", true)
	if status, _ := world.call(body, world.nextNonce()); status != 200 {
		t.Fatalf("the call answered %d", status)
	}
	calls := world.provider.Calls()
	if len(calls) != 1 || len(calls[0].Receipts) != 1 {
		t.Fatalf("calls %+v", calls)
	}
	usage, err := provider.VerifyReceipt([]byte(calls[0].Receipts[0]), calls[0].BodySha256)
	if err != nil || usage.ModelId != "glm-5.2" || usage.InputTokens != 20 || usage.OutputTokens != 2 || !usage.ZeroRetention ||
		usage.RequestId != calls[0].RequestId {
		t.Errorf("the fake's receipt: %+v, %v", usage, err)
	}
}

// Payment is the deployment's setup for engy alone, none where it sets none.
func TestEngyPaymentFromSettings(t *testing.T) {
	world := newTestDirectWorld(t, computetest.FakeInferenceProviderEngy, testEngyModels())
	provider := newTestEngyProvider(t, world)
	want := computeservice.ComputeProviderPayment{Method: computeservice.ComputeProviderPaymentGamma, Netuid: 53,
		ServiceHotkey: world.provider.ReceiverHotkey(), ApiKeyHotkey: world.sender.Hotkey()}
	if payment := provider.Payment(); payment != want {
		t.Errorf("payment %+v, want %+v", payment, want)
	}
	world.settings = computeservice.DefaultComputeProviderSettings()
	if payment := newTestEngyProvider(t, world).Payment(); payment.Method != computeservice.ComputeProviderPaymentNone || payment.ApiKeyHotkey != "" {
		t.Errorf("no setup: %+v", payment)
	}
}

// Balance reads engy's public balance for the API-key hotkey, in nano-USD; no hotkey named reads nothing.
func TestEngyBalanceRead(t *testing.T) {
	world := newTestDirectWorld(t, computetest.FakeInferenceProviderEngy, testEngyModels())
	world.provider.SetBalance(world.sender.Hotkey(), 12_345_678)
	provider := newTestEngyProvider(t, world)
	balance, err := provider.Balance(context.Background())
	if err != nil || balance != 12_345_678_000 {
		t.Errorf("balance %d, %v", balance, err)
	}
	world.settings = computeservice.DefaultComputeProviderSettings()
	if balance, err := newTestEngyProvider(t, world).Balance(context.Background()); err == nil || balance != 0 {
		t.Errorf("no hotkey named: %d", balance)
	}
}

// The adapter registers at init and serves only where a deployment enables it and its row reads gated: the default
// settings enable it nowhere, so engy is out of the catalog until G-PROV-engy passes; enabled and gated, the registry
// serves the real adapter, and its VM calls are not offered.
func TestEngyServesOnlyWhereEnabledAndGated(t *testing.T) {
	ctx := context.Background()
	if computeservice.ComputeProviderConstructorForTest(computeservice.ComputeProviderIdEngy) == nil {
		t.Fatal("no engy adapter is registered")
	}
	statuses := map[computeservice.ComputeProviderId]computeservice.ComputeProviderStatus{computeservice.ComputeProviderIdEngy: computeservice.ComputeProviderStatusGated}
	defaults := computeservice.DefaultComputeProviderSettings()
	defaults.Environment = "main"
	registry, err := computeservice.NewComputeProviderRegistryWithStatusesForTest(&computeservice.ComputeProviderRegistryArgs{Settings: defaults}, statuses)
	if err != nil {
		t.Fatal(err)
	}
	if adapter, err := registry.Enabled(ctx, computeservice.ComputeProviderIdEngy); err == nil || adapter != nil || !errors.Is(err, computeservice.ErrComputeProviderDisabled) {
		t.Errorf("enabled by default: %v, %v", adapter, err)
	}
	enabled := computeservice.DefaultComputeProviderSettings()
	enabled.Environment = "main"
	enabled.ProviderEnvironments = map[computeservice.ComputeProviderId][]string{computeservice.ComputeProviderIdEngy: {"main"}}
	registry, err = computeservice.NewComputeProviderRegistryWithStatusesForTest(&computeservice.ComputeProviderRegistryArgs{Settings: enabled}, statuses)
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := registry.Enabled(ctx, computeservice.ComputeProviderIdEngy)
	if err != nil || adapter.Id() != computeservice.ComputeProviderIdEngy {
		t.Fatalf("enabled and gated: %v, %v", adapter, err)
	}
	if _, err := adapter.CreateVm(ctx, &computeservice.ComputeVmSpec{}); !errors.Is(err, computeservice.ErrComputeNotOffered) {
		t.Errorf("a VM call: %v", err)
	}
	if _, err := adapter.InstanceKeys(ctx, "glm-5.2"); !errors.Is(err, computeservice.ErrComputeNotOffered) {
		t.Errorf("a TEE call: %v", err)
	}
	statuses[computeservice.ComputeProviderIdEngy] = computeservice.ComputeProviderStatusListed
	registry, err = computeservice.NewComputeProviderRegistryWithStatusesForTest(&computeservice.ComputeProviderRegistryArgs{Settings: enabled}, statuses)
	if err != nil {
		t.Fatal(err)
	}
	if adapter, err := registry.Enabled(ctx, computeservice.ComputeProviderIdEngy); err == nil || adapter != nil {
		t.Errorf("enabled and listed: %v", adapter)
	}
}

// Serve each balance answer in memory. A transport with no fallback keeps even a bad route inside the test.
type testBalanceTransport struct {
	body    string
	request *http.Request
}

func (self *testBalanceTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	self.request = request
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(self.body)),
		Request:    request,
	}, nil
}

func testDirectBalanceAnswers(t *testing.T, id computeservice.ComputeProviderId, netuid uint32, path string, signed bool,
	build func(*computeservice.ComputeProviderArgs) (computeservice.ComputeProvider, error)) {
	t.Helper()
	sender := computetest.NewFakeBtauthSigner("prov-m12-02", "balance sender")
	receiver := computetest.NewFakeBtauthSigner("prov-m12-02", "balance receiver")
	direct := &sidecar.ComputePolicyDirect{
		Slug: string(id), ApiHost: "balance.invalid", ReceiverHotkey: receiver.Hotkey(), Netuid: netuid,
	}
	policy := &sidecar.ComputePolicy{Version: 1, Direct: sidecar.ComputePolicyDirectLine{Providers: []*sidecar.ComputePolicyDirect{direct}}}
	settings := computeservice.DefaultComputeProviderSettings()
	settings.Payments = map[computeservice.ComputeProviderId]*computeservice.ComputeProviderPayment{
		id: {Method: computeservice.ComputeProviderPaymentGamma, Netuid: netuid, ServiceHotkey: receiver.Hotkey(), ApiKeyHotkey: sender.Hotkey()},
	}
	for _, c := range []struct {
		name string
		body string
		ok   bool
		want int64
	}{
		{"absent", `{"hotkey":"$account"}`, false, 0},
		{"USD only", `{"hotkey":"$account","balance_usd":"0.000000"}`, false, 0},
		{"null", `{"hotkey":"$account","balance_micro":null}`, false, 0},
		{"string", `{"hotkey":"$account","balance_micro":"0"}`, false, 0},
		{"fraction", `{"hotkey":"$account","balance_micro":0.5}`, false, 0},
		{"truncated", `{"hotkey":"$account","balance_micro":0`, false, 0},
		{"extra value", `{"hotkey":"$account","balance_micro":0} {}`, false, 0},
		{"trailing junk", `{"hotkey":"$account","balance_micro":0} ?`, false, 0},
		{"no account", `{"balance_micro":0}`, false, 0},
		{"another account", `{"hotkey":"other","balance_micro":0}`, false, 0},
		{"zero", `{"hotkey":"$account","balance_micro":0}`, true, 0},
		{"overdraft", `{"hotkey":"$account","balance_micro":-1}`, true, -1000},
		{"both amounts", `{"hotkey":"$account","balance_micro":12,"balance_usd":"0.000012"} `, true, 12000},
		{"minimum", `{"hotkey":"$account","balance_micro":-9223372036854775}`, true, -9223372036854775000},
		{"maximum", `{"hotkey":"$account","balance_micro":9223372036854775}`, true, 9223372036854775000},
		{"underflow", `{"hotkey":"$account","balance_micro":-9223372036854776}`, false, 0},
		{"overflow", `{"hotkey":"$account","balance_micro":9223372036854776}`, false, 0},
		{"outside int64", `{"hotkey":"$account","balance_micro":9223372036854775808}`, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			transport := &testBalanceTransport{body: strings.ReplaceAll(c.body, "$account", sender.Hotkey())}
			args := &computeservice.ComputeProviderArgs{
				Id:           id,
				Settings:     settings,
				Policy:       func() *sidecar.ComputePolicy { return policy },
				HttpClient:   &http.Client{Transport: transport},
				HotkeySigner: &testDirectHotkeys{fake: sender},
				Clock:        sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
			}
			provider, err := build(args)
			if err != nil {
				t.Fatal(err)
			}
			balance, err := provider.Balance(context.Background())
			request := transport.request
			if request == nil || request.Method != http.MethodGet || request.URL.Host != direct.ApiHost ||
				request.URL.RequestURI() != path+"?hotkey="+sender.Hotkey() ||
				(request.Header.Get(computeservice.ComputeBtauthHeaderSignature) != "") != signed {
				t.Fatal("the balance read did not use the expected account, route and signing mode")
			}
			if (err == nil) != c.ok || int64(balance) != c.want {
				t.Errorf("balance %d, error %v, want %d with success %t", balance, err, c.want, c.ok)
			}
		})
	}
}

// An explicitly reported zero is a reading. A missing amount leaves the account unreadable.
func TestEngyBalanceAmount(t *testing.T) {
	testDirectBalanceAnswers(t, computeservice.ComputeProviderIdEngy, 53, "/gamma/balance", false,
		func(args *computeservice.ComputeProviderArgs) (computeservice.ComputeProvider, error) {
			return computeservice.NewEngyProviderForTest(args, computeservice.DefaultComputeEngySettings())
		})
}
