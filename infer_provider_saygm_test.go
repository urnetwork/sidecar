//go:build !ios_extension && !sidecar_http

package sidecar_test

// SayGM's device half (PROV-M12-03; DESIGN-COMPUTE §4.4, §4.7's G-PROV-saygm, §6.6, Q-PROV-8): X-GM-Providers from the
// policy's pinned upstreams alone, its -tee models named by the policy's id while their canonical names carry no mark,
// its effort table, no receipt taken, and its stream read from computetest's SayGM-like fake. No test reaches SayGM's
// live gateway.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The registered SayGM half, as a Sidecar's direct path takes it.
func testSaygmHalf(t *testing.T) sidecar.InferProviderHalf {
	t.Helper()
	half, err := sidecar.InferProviderHalfForTest("saygm", sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	return half
}

// A call to SayGM's model, its canonical part model, as the router hands the direct path one.
func testSaygmHalfCall(model string, effort sidecar.InferEffort) *sidecar.InferCall {
	return &sidecar.InferCall{
		Request: &sidecar.InferRequest{
			Model:    "saygm-" + model + "-" + string(effort),
			Messages: []*sidecar.InferMessage{{Role: sidecar.InferRoleUser, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: "hello"}}}},
		},
		Entry: &sidecar.InferCatalogEntry{
			Provider: "saygm", Model: model, Kind: sidecar.InferCatalogKindDirect, Label: sidecar.ComputeLabelNone,
			Efforts: []sidecar.InferEffort{effort}, DefaultEffort: effort, ContextWindow: 202752, MaxOutput: 131072,
			Remote: &sidecar.InferRemoteModel{ProviderModelId: model},
		},
		Effort: effort,
		Name:   "saygm-" + model + "-" + string(effort),
	}
}

// args for SayGM's model, its id the policy's providerModelId, routed to upstreams.
func testSaygmHalfArgs(model string, providerModelId string, effort sidecar.InferEffort, parameter string, upstreams []string) *sidecar.InferProviderRequestArgs {
	return &sidecar.InferProviderRequestArgs{
		Call:            testSaygmHalfCall(model, effort),
		ProviderModelId: providerModelId,
		EffortParameter: parameter,
		Upstreams:       upstreams,
		CacheSaltLine:   "[ur:00112233445566778899aabbccddeeff]",
		CallerValue:     []byte("0123456789abcdef"),
	}
}

// X-GM-Providers is the policy's pinned upstreams, joined, and nothing else the request carries routes it: the body has
// no provider object; no upstream pinned, a name SayGM does not write, one twice, more than the bound, one past the
// bound, and zero retention asked are each refused.
func TestSaygmUpstreamHeaderOnlyFromPolicy(t *testing.T) {
	half := testSaygmHalf(t)
	request, err := half.BuildRequest(testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", []string{"chutes", "kubetee"}))
	if err != nil {
		t.Fatal(err)
	}
	if request.Header.Get("X-GM-Providers") != "chutes,kubetee" || len(request.Header) != 2 || request.Header.Get("Content-Type") != "application/json" {
		t.Errorf("header %v", request.Header)
	}
	if request.Method != http.MethodPost || request.Path != "/v1/chat/completions" || bytes.Contains(request.Body, []byte(`"provider"`)) {
		t.Errorf("request %s %s %s", request.Method, request.Path, request.Body)
	}
	many := []string{}
	for i := range 17 {
		many = append(many, "u"+strings.Repeat("x", i))
	}
	refusals := map[string]*sidecar.InferProviderRequestArgs{
		"no upstream":       testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", nil),
		"an upper case":     testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", []string{"Chutes"}),
		"two in one":        testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", []string{"chutes,openai"}),
		"a space":           testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", []string{" near"}),
		"one twice":         testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", []string{"chutes", "chutes"}),
		"past the count":    testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", many),
		"past the length":   testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", []string{strings.Repeat("a", 65)}),
		"no provider model": testSaygmHalfArgs("glm-5.2", "", sidecar.InferEffortOff, "", []string{"chutes"}),
	}
	zeroRetention := testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", []string{"chutes"})
	zeroRetention.ZeroRetention = true
	refusals["zero retention"] = zeroRetention
	for label, args := range refusals {
		if request, err := half.BuildRequest(args); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorModelRefused || request != nil {
			t.Errorf("%s: %v, %v", label, request, err)
		}
	}
}

// A -tee model's canonical name carries no mark, since every SayGM model is labeled none, while the body names it by
// the policy's id, mark and all, as SayGM knows it.
func TestSaygmHalfNamesTheTeeModelByThePolicysId(t *testing.T) {
	normalized, err := sidecar.InferNormalizeModelId("saygm", []*sidecar.InferProviderModel{
		{Id: "glm-5.2-tee", Label: sidecar.ComputeLabelNone},
		{Id: "glm-5.3-flash-tee", Label: sidecar.ComputeLabelNone},
	}, sidecar.DefaultInferSettings())
	if err != nil || len(normalized) != 2 || normalized[0].Model != "glm-5.2" || normalized[1].Model != "glm-5.3-flash" {
		t.Fatalf("normalized %+v, %v", normalized, err)
	}
	request, err := testSaygmHalf(t).BuildRequest(testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortHigh, "high", []string{"chutes"}))
	if err != nil {
		t.Fatal(err)
	}
	body := struct {
		Model           string `json:"model"`
		ReasoningEffort string `json:"reasoning_effort"`
		User            string `json:"user"`
	}{}
	if err := json.Unmarshal(request.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body.Model != "glm-5.2-tee" || body.ReasoningEffort != "high" || body.User != hex.EncodeToString([]byte("0123456789abcdef")) {
		t.Errorf("body %s", request.Body)
	}
}

// The table maps §6.3's efforts onto SayGM's words, off as no parameter at all; SayGM signs no receipt, so every one
// is refused; it has no envelope.
func TestSaygmHalfEffortTableAndNoReceipt(t *testing.T) {
	half := testSaygmHalf(t)
	want := map[sidecar.InferEffort]string{
		sidecar.InferEffortOff: "", sidecar.InferEffortMinimal: "minimal", sidecar.InferEffortLow: "low",
		sidecar.InferEffortMedium: "medium", sidecar.InferEffortHigh: "high", sidecar.InferEffortXhigh: "xhigh", sidecar.InferEffortMax: "max",
	}
	efforts := half.Efforts()
	if len(efforts) != len(want) {
		t.Fatalf("efforts %v", efforts)
	}
	for effort, parameter := range want {
		if got, ok := efforts[effort]; !ok || got != parameter {
			t.Errorf("%s: %q", effort, got)
		}
	}
	parameter, err := sidecar.InferProviderEffortForTest(half, testSaygmHalfCall("kimi-k3", sidecar.InferEffortOff))
	if err != nil || parameter != "" {
		t.Fatalf("off: %q, %v", parameter, err)
	}
	request, err := half.BuildRequest(testSaygmHalfArgs("kimi-k3", "kimi-k3", sidecar.InferEffortOff, parameter, []string{"moonshot"}))
	if err != nil || bytes.Contains(request.Body, []byte("reasoning_effort")) {
		t.Errorf("off sent %s, %v", request.Body, err)
	}
	if receipt, err := half.CheckReceipt(&sidecar.InferProviderReceiptArgs{Receipt: []byte("a.00"), BodyHash: make([]byte, 32),
		Model: &sidecar.ComputePolicyDirectModel{Model: "kimi-k3", ProviderModelId: "kimi-k3"}}); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorModelRefused || receipt != nil {
		t.Errorf("a receipt: %v, %v", receipt, err)
	}
	if half.Envelope() != nil {
		t.Error("an envelope")
	}
}

// The half's request, signed as the broker signs it, reaches the SayGM-like fake, and its stream reads into the text
// and the usage the fake reported, with no receipt, at the stream's own end.
func TestSaygmHalfStreamsFromTheFake(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	sender := computetest.NewFakeBtauthSigner("prov-m12-03", "k_p")
	provider, err := computetest.NewFakeInferenceProvider(&computetest.FakeInferenceProviderArgs{
		Kind:  computetest.FakeInferenceProviderSaygm,
		Seed:  "prov-m12-03",
		Clock: clock,
		Models: []*computetest.FakeInferenceModel{{ModelId: "glm-5.2-tee", CanonicalModel: "glm-5.2", ContextWindow: 202752, MaxOutput: 131072,
			InputMicroUsdPerMillion: 1_600_000, OutputMicroUsdPerMillion: 5_000_000, Upstreams: []string{"chutes"}}},
		Senders: []*computetest.FakeBtauthSigner{sender},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	provider.SetBalance(sender.Hotkey(), 1_000_000_000)
	provider.Script(&computetest.FakeInferenceTurn{Deltas: []string{"Hel", "lo"}, Usage: &computetest.FakeInferenceUsage{InputTokens: 20, OutputTokens: 2}})
	half := testSaygmHalf(t)
	built, err := half.BuildRequest(testSaygmHalfArgs("glm-5.2", "glm-5.2-tee", sidecar.InferEffortOff, "", []string{"chutes"}))
	if err != nil {
		t.Fatal(err)
	}
	bodySha256 := sha256.Sum256(built.Body)
	clock.Advance(time.Millisecond)
	header, err := sender.Sign(built.Method, built.Path, bodySha256[:], clock.Now().UnixNano(), provider.ReceiverHotkey())
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(built.Method, provider.Url()+built.Path, bytes.NewReader(built.Body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range built.Header {
		request.Header[name] = values
	}
	for name, values := range header {
		request.Header[name] = values
	}
	response, err := provider.HttpClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	text := ""
	end, err := half.ReadStream(context.Background(), &sidecar.InferProviderAnswer{StatusCode: response.StatusCode, Header: response.Header, Body: response.Body},
		func(event *sidecar.InferEvent) {
			if event.Kind == sidecar.InferEventText {
				text += event.Text
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	if text != "Hello" || !end.Complete || end.Receipt != nil || end.ServedModelId != "glm-5.2-tee" ||
		end.Usage == nil || end.Usage.InputTokens != 20 || end.Usage.OutputTokens != 2 {
		t.Errorf("text %q, end %+v", text, end)
	}
	calls := provider.Calls()
	if len(calls) != 1 || calls[0].DeclaredModel != "glm-5.2-tee" || calls[0].ZeroRetentionAsked || calls[0].User != hex.EncodeToString([]byte("0123456789abcdef")) {
		t.Errorf("calls %+v", calls)
	}
}
