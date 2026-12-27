//go:build !ios_extension && !sidecar_http

package sidecar_test

// engy's device half (PROV-M12-02; DESIGN-COMPUTE §4.4, §6.4, §6.6, Q-PROV-6): its body from the policy's pins alone,
// its effort table, its stream read into events, and its receipt check, on the direct path against computetest's
// engy-like fake provider (infer_direct_test.go's world, with this build's own engy half planted in place of the test
// half) and on engy's receipt vectors in testdata/infer/engy. No test reaches engy's live service.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The registered engy half, as a Sidecar's direct path takes it.
func testEngyHalf(t *testing.T) sidecar.InferProviderHalf {
	t.Helper()
	half, err := sidecar.InferProviderHalfForTest("engy", sidecar.DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	return half
}

// A call to engy's model, as the router hands the direct path one.
func testEngyHalfCall(model string, effort sidecar.InferEffort, efforts []sidecar.InferEffort) *sidecar.InferCall {
	return &sidecar.InferCall{
		Request: &sidecar.InferRequest{
			Model: "engy-" + model + "-" + string(effort),
			Messages: []*sidecar.InferMessage{
				{Role: sidecar.InferRoleSystem, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: "You help."}}},
				{Role: sidecar.InferRoleUser, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: "hello"}}},
			},
			MaxOutput: 1000,
		},
		Entry: &sidecar.InferCatalogEntry{
			Provider: "engy", Model: model, Kind: sidecar.InferCatalogKindDirect, Label: sidecar.ComputeLabelNone,
			Efforts: efforts, DefaultEffort: efforts[0], ContextWindow: 262144, MaxOutput: 131072,
			Remote: &sidecar.InferRemoteModel{ProviderModelId: "a-model-the-unsigned-catalog-names"},
		},
		Effort: effort,
		Name:   "engy-" + model + "-" + string(effort),
	}
}

// What a built body holds, as the half's JSON reads.
type testEngyBody struct {
	Model    string `json:"model"`
	Messages []struct {
		Role    string `json:"role"`
		Content any    `json:"content"`
	} `json:"messages"`
	MaxTokens       int64  `json:"max_tokens"`
	Stream          bool   `json:"stream"`
	User            string `json:"user"`
	ReasoningEffort string `json:"reasoning_effort"`
	StreamOptions   *struct {
		IncludeUsage bool `json:"include_usage"`
	} `json:"stream_options"`
	Provider *struct {
		Zdr bool `json:"zdr"`
	} `json:"provider"`
}

// engy's body names the model by the policy's provider id, never the catalog's; carries provider.zdr on every model the
// policy requires zero retention of, and no provider object on the one without zero-retention workers; puts the caller
// value in user, as hex, new each call; starts the system text with the salt line; holds the declared maximum; and
// refuses an entry the policy gives upstreams.
func TestEngyBodyCarriesZdrAndRandomUser(t *testing.T) {
	half := testEngyHalf(t)
	salt := "[ur:00112233445566778899aabbccddeeff]"
	build := func(model string, zeroRetention bool, caller []byte) (*sidecar.InferProviderRequest, *testEngyBody) {
		t.Helper()
		request, err := half.BuildRequest(&sidecar.InferProviderRequestArgs{
			Call:            testEngyHalfCall(model, sidecar.InferEffortHigh, []sidecar.InferEffort{sidecar.InferEffortOff, sidecar.InferEffortHigh}),
			ProviderModelId: model,
			EffortParameter: "high",
			ZeroRetention:   zeroRetention,
			CacheSaltLine:   salt,
			CallerValue:     caller,
		})
		if err != nil {
			t.Fatal(err)
		}
		body := &testEngyBody{}
		if err := json.Unmarshal(request.Body, body); err != nil {
			t.Fatal(err)
		}
		return request, body
	}
	callerA := []byte("0123456789abcdef")
	callerB := []byte("fedcba9876543210")
	request, zdr := build("glm-5.2", true, callerA)
	if request.Method != http.MethodPost || request.Path != "/v1/chat/completions" || request.Header.Get("Content-Type") != "application/json" {
		t.Errorf("request %s %s %v", request.Method, request.Path, request.Header)
	}
	if zdr.Model != "glm-5.2" || zdr.Provider == nil || !zdr.Provider.Zdr || zdr.User != hex.EncodeToString(callerA) ||
		zdr.ReasoningEffort != "high" || zdr.MaxTokens != 1000 || !zdr.Stream || zdr.StreamOptions == nil || !zdr.StreamOptions.IncludeUsage {
		t.Errorf("body %+v", zdr)
	}
	if len(zdr.Messages) != 2 || zdr.Messages[0].Role != "system" || zdr.Messages[0].Content != salt+"\nYou help." ||
		zdr.Messages[1].Role != "user" || zdr.Messages[1].Content != "hello" {
		t.Errorf("messages %+v", zdr.Messages)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(zdr.User) {
		t.Errorf("user %q", zdr.User)
	}
	_, other := build("glm-5.2", true, callerB)
	if other.User == zdr.User {
		t.Error("two calls carried one user value")
	}
	request, noZdr := build("qwen3.6-35b-a3b", false, callerA)
	if noZdr.Provider != nil || strings.Contains(string(request.Body), `"provider"`) || noZdr.Model != "qwen3.6-35b-a3b" {
		t.Errorf("the model without zero-retention workers was sent %s", request.Body)
	}
	if _, err := half.BuildRequest(&sidecar.InferProviderRequestArgs{
		Call:            testEngyHalfCall("glm-5.2", sidecar.InferEffortHigh, []sidecar.InferEffort{sidecar.InferEffortHigh}),
		ProviderModelId: "glm-5.2",
		Upstreams:       []string{"chutes"},
		CacheSaltLine:   salt,
		CallerValue:     callerA,
	}); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorModelRefused {
		t.Errorf("an entry with upstreams: %v", err)
	}
	for label, args := range map[string]*sidecar.InferProviderRequestArgs{
		"no provider id": {Call: testEngyHalfCall("glm-5.2", sidecar.InferEffortHigh, []sidecar.InferEffort{sidecar.InferEffortHigh}), CacheSaltLine: salt, CallerValue: callerA},
		"no caller":      {Call: testEngyHalfCall("glm-5.2", sidecar.InferEffortHigh, []sidecar.InferEffort{sidecar.InferEffortHigh}), ProviderModelId: "glm-5.2", CacheSaltLine: salt},
		"no salt":        {Call: testEngyHalfCall("glm-5.2", sidecar.InferEffortHigh, []sidecar.InferEffort{sidecar.InferEffortHigh}), ProviderModelId: "glm-5.2", CallerValue: callerA},
		"a salt of two lines": {Call: testEngyHalfCall("glm-5.2", sidecar.InferEffortHigh, []sidecar.InferEffort{sidecar.InferEffortHigh}), ProviderModelId: "glm-5.2",
			CacheSaltLine: salt + "\nmore", CallerValue: callerA},
		"no call": {ProviderModelId: "glm-5.2", CallerValue: callerA},
	} {
		if request, err := half.BuildRequest(args); err == nil || request != nil {
			t.Errorf("%s: %v", label, request)
		}
	}
}

// The table maps each of §6.3's efforts onto engy's level, off as none; the path sends only an effort the entry lists.
func TestEngyEffortTable(t *testing.T) {
	half := testEngyHalf(t)
	want := map[sidecar.InferEffort]string{
		sidecar.InferEffortOff: "none", sidecar.InferEffortMinimal: "minimal", sidecar.InferEffortLow: "low",
		sidecar.InferEffortMedium: "medium", sidecar.InferEffortHigh: "high", sidecar.InferEffortXhigh: "xhigh", sidecar.InferEffortMax: "max",
	}
	efforts := half.Efforts()
	if len(efforts) != len(want) {
		t.Fatalf("efforts %v", efforts)
	}
	for effort, parameter := range want {
		if efforts[effort] != parameter {
			t.Errorf("%s: %q", effort, efforts[effort])
		}
	}
	// a fresh map: a caller's change reaches no other call
	efforts[sidecar.InferEffortOff] = "changed"
	if half.Efforts()[sidecar.InferEffortOff] != "none" {
		t.Error("the table is shared")
	}
	listed := []sidecar.InferEffort{sidecar.InferEffortOff, sidecar.InferEffortXhigh}
	for effort, parameter := range map[sidecar.InferEffort]string{sidecar.InferEffortOff: "none", sidecar.InferEffortXhigh: "xhigh"} {
		if got, err := sidecar.InferProviderEffortForTest(half, testEngyHalfCall("glm-5.2", effort, listed)); err != nil || got != parameter {
			t.Errorf("%s: %q, %v", effort, got, err)
		}
	}
	if _, err := sidecar.InferProviderEffortForTest(half, testEngyHalfCall("glm-5.2", sidecar.InferEffortMax, listed)); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorModelRefused {
		t.Errorf("an effort the entry does not list: %v", err)
	}
}

// The direct path with this build's engy half, on the fake: the body the fake received names the policy's model with
// provider.zdr and a random user, the text arrives, the receipt checks and its usage is the call's, and the settlement
// keeps it; a receipt without served.zdr where the policy requires it is refused, model_refused naming the receipt, and
// reported.
func TestEngyHalfOnTheDirectPath(t *testing.T) {
	world := newTestDirectPathWorld(t, &testDirectPathOptions{policy: func(policy *sidecar.ComputePolicy) {
		policy.Direct.Providers[0].Models[0].ZeroRetention = true
	}})
	sidecar.SetInferDirectPathHalvesForTest(world.path, map[string]sidecar.InferProviderHalfConstructor{
		"engy": sidecar.InferProviderHalfConstructorForTest("engy"),
	})
	world.provider.Script(testDirectTurn())
	events, err := world.infer(world.call("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if testDirectText(events) != "Hello" {
		t.Errorf("text %q", testDirectText(events))
	}
	calls := world.provider.Calls()
	if len(calls) != 1 || calls[0].DeclaredModel != testDirectPathModel || !calls[0].ZeroRetentionAsked ||
		!regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(calls[0].User) || len(calls[0].Receipts) != 1 {
		t.Fatalf("the provider was asked %+v", calls)
	}
	usage := events[len(events)-1]
	if usage.Kind != sidecar.InferEventUsage || usage.Usage.InputTokens != 20 || usage.Usage.OutputTokens != 2 {
		t.Errorf("the last event %+v", usage)
	}
	kept := world.settlement.kept()
	if len(kept) != 1 || string(kept[0].Receipt) != calls[0].Receipts[0] || !kept[0].Complete {
		t.Fatalf("kept %+v", kept)
	}
	if reports := world.reporter.filed(); len(reports) != 0 {
		t.Errorf("reports %+v", reports)
	}
	world.clock.Advance(1)
	broken := testDirectTurn()
	broken.ZeroRetentionBroken = true
	world.provider.Script(broken)
	world.runId = sidecar.NewId()
	_, err = world.infer(world.call("again"))
	var refused *sidecar.InferError
	if !errors.As(err, &refused) || refused.Code != sidecar.InferErrorModelRefused || refused.Reason != sidecar.InferRefusedRuleReceipt {
		t.Fatalf("a receipt without zero retention: %v", err)
	}
	if reports := world.reporter.filed(); len(reports) != 1 || reports[0].ZeroRetentionShown || reports[0].ServedModelId != testDirectPathModel {
		t.Fatalf("reports %+v", reports)
	}
}

// The vectors in testdata/infer/engy/receipts.json, made by an encoder apart from the readers.
type testEngyHalfVectors struct {
	BodySha256 string `json:"body_sha256"`
	Vectors    []struct {
		About   string `json:"about"`
		Receipt string `json:"receipt"`
		Expect  string `json:"expect"`
	} `json:"vectors"`
}

// The device's check holds a receipt to its own body hash, the chat route and status 200, a signature under the key it
// names, and the policy's entry: the model one the map gives it (its provider id or an alias), served.zdr where the map
// requires it, each refusal model_refused. A receipt signed by a key engy's gate never recorded passes here, since the
// device's trust in who signed rests on its TLS session to the pinned host; the broker refuses it (QD-1471).
func TestEngyHalfReceiptChecks(t *testing.T) {
	half := testEngyHalf(t)
	data, err := os.ReadFile(filepath.Join("testdata", "infer", "engy", "receipts.json"))
	if err != nil {
		t.Fatal(err)
	}
	vectors := &testEngyHalfVectors{}
	if err := json.Unmarshal(data, vectors); err != nil {
		t.Fatal(err)
	}
	bodySha256, _ := hex.DecodeString(vectors.BodySha256)
	glm := &sidecar.ComputePolicyDirectModel{Model: "glm-5.2", ProviderModelId: "glm-5.2", ZeroRetention: true}
	qwen := &sidecar.ComputePolicyDirectModel{Model: "qwen3.6-35b-a3b", ProviderModelId: "qwen3.6-35b-a3b"}
	check := func(receipt string, model *sidecar.ComputePolicyDirectModel, hash []byte) (*sidecar.InferProviderReceipt, error) {
		return half.CheckReceipt(&sidecar.InferProviderReceiptArgs{Receipt: []byte(receipt), BodyHash: hash, Model: model})
	}
	refused := func(label string, err error) {
		t.Helper()
		if sidecar.InferErrorCodeOf(err) != sidecar.InferErrorModelRefused {
			t.Errorf("%s: %v", label, err)
		}
	}
	for _, vector := range vectors.Vectors {
		switch vector.Expect {
		case "ok", "other_key":
			receipt, err := check(vector.Receipt, glm, bodySha256)
			if err != nil || receipt.ServedModelId != "glm-5.2" || !receipt.ZeroRetention || receipt.Usage.InputTokens != 1200 ||
				receipt.Usage.CachedTokens != 200 || receipt.Usage.OutputTokens != 300 || receipt.Usage.ReasoningTokens != 40 || receipt.ChargeNanoGamma <= 0 {
				t.Errorf("%s: %+v, %v", vector.About, receipt, err)
			}
			// another model than the policy gives the entry
			_, err = check(vector.Receipt, &sidecar.ComputePolicyDirectModel{Model: "glm-5.3", ProviderModelId: "glm-5.3", ZeroRetention: true}, bodySha256)
			refused(vector.About+" for another model", err)
			// another body than the device sent
			otherSha256 := sha256.Sum256([]byte("another body"))
			_, err = check(vector.Receipt, glm, otherSha256[:])
			refused(vector.About+" over another body", err)
		case "ok_without_zdr":
			if receipt, err := check(vector.Receipt, qwen, bodySha256); err != nil || receipt.ZeroRetention {
				t.Errorf("%s: %+v, %v", vector.About, receipt, err)
			}
			// served.zdr false where the policy requires it: the receipt is refused, naming what it vouched for
			receipt, err := check(vector.Receipt, &sidecar.ComputePolicyDirectModel{Model: "qwen3.6-35b-a3b", ProviderModelId: "qwen3.6-35b-a3b", ZeroRetention: true}, bodySha256)
			refused(vector.About+" where zero retention is required", err)
			if receipt == nil || receipt.ServedModelId != "qwen3.6-35b-a3b" {
				t.Errorf("the refused receipt's vouching %+v", receipt)
			}
		default:
			_, err := check(vector.Receipt, glm, bodySha256)
			refused(vector.About, err)
		}
	}
	// an alias the gate recorded is the same model
	if _, err := check(vectors.Vectors[0].Receipt, &sidecar.ComputePolicyDirectModel{Model: "glm-5.2", ProviderModelId: "engy/glm-5.2", Aliases: []string{"glm-5.2"}, ZeroRetention: true}, bodySha256); err != nil {
		t.Errorf("an alias: %v", err)
	}
	for label, receipt := range map[string]string{
		"empty":          "",
		"no signature":   strings.Split(vectors.Vectors[0].Receipt, ".")[0],
		"a short one":    strings.Split(vectors.Vectors[0].Receipt, ".")[0] + ".00ff",
		"past the bound": strings.Repeat("a", 64*1024+1),
	} {
		_, err := check(receipt, glm, bodySha256)
		refused(label, err)
	}
}

// One canned stream through the half: reasoning and text deltas, two tool calls, the second naming its tool only in
// a later delta and no id at all, the finish ending both whole, the usage block, the receipt twice as the same bytes,
// and [DONE].
func TestEngyHalfReadsToolCallsAndReasoning(t *testing.T) {
	half := testEngyHalf(t)
	stream := strings.Join([]string{
		`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{"role":"assistant"}}]}`, ``,
		`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{"reasoning_content":"Think"}}]}`, ``,
		`: keepalive`, ``,
		`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{"content":"Hel"}}]}`, ``,
		`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{"content":"lo"}}]}`, ``,
		`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"web_fetch","arguments":"{\"url\":"}}]}}]}`, ``,
		`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"{\"q\""}}]}}]}`, ``,
		`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"a\"}"}},{"index":1,"function":{"name":"web_search","arguments":":\"b\"}"}}]}}]}`, ``,
		`data: {"model":"glm-5.2","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`, ``,
		`data: {"model":"glm-5.2-1017","choices":[],"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":3}}}`, ``,
		`: engy-receipt receipt-token.0011`, ``,
		`: engy-receipt receipt-token.0011`, ``,
		`data: [DONE]`, ``,
	}, "\n")
	events := []*sidecar.InferEvent{}
	end, err := half.ReadStream(context.Background(), &sidecar.InferProviderAnswer{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream; charset=utf-8"}},
		Body:       strings.NewReader(stream),
	}, func(event *sidecar.InferEvent) { events = append(events, event) })
	if err != nil {
		t.Fatal(err)
	}
	if !end.Complete || end.ServedModelId != "glm-5.2-1017" || string(end.Receipt) != "receipt-token.0011" ||
		*end.Usage != (sidecar.InferUsage{InputTokens: 20, OutputTokens: 9, CachedTokens: 4, ReasoningTokens: 3}) {
		t.Fatalf("end %+v", end)
	}
	type seen struct {
		kind      sidecar.InferEventKind
		text      string
		id        string
		name      string
		arguments string
	}
	got, made := []seen{}, ""
	for _, event := range events {
		entry := seen{kind: event.Kind, text: event.Text}
		if event.ToolCall != nil {
			entry.id, entry.name, entry.arguments = event.ToolCall.Id, event.ToolCall.Name, event.ToolCall.Arguments
			if entry.name == "web_search" {
				// the provider names no id for this one
				made = entry.id
			}
		}
		got = append(got, entry)
	}
	if made == "" || made == "call_a" {
		t.Fatalf("a call without an id is given %q", made)
	}
	want := []seen{
		{kind: sidecar.InferEventReasoning, text: "Think"},
		{kind: sidecar.InferEventText, text: "Hel"},
		{kind: sidecar.InferEventText, text: "lo"},
		{kind: sidecar.InferEventToolCallStart, id: "call_a", name: "web_fetch"},
		{kind: sidecar.InferEventToolCallArgs, id: "call_a", arguments: `{"url":`},
		{kind: sidecar.InferEventToolCallArgs, id: "call_a", arguments: `"a"}`},
		{kind: sidecar.InferEventToolCallStart, id: made, name: "web_search"},
		{kind: sidecar.InferEventToolCallArgs, id: made, arguments: `{"q":"b"}`},
		{kind: sidecar.InferEventToolCallEnd, id: "call_a", name: "web_fetch", arguments: `{"url":"a"}`},
		{kind: sidecar.InferEventToolCallEnd, id: made, name: "web_search", arguments: `{"q":"b"}`},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("events %+v, want %+v", got, want)
	}
}

// What a stream fails as: each status by its class, an answer that is not a stream, an error chunk, a line past the
// bound, two receipts that differ and a tool call naming no tool are each the call's failure; a stream cut before its
// end is no failure of the half's, its end incomplete and its open call never ended; a context that ends is canceled.
func TestEngyHalfStreamRefusals(t *testing.T) {
	half := testEngyHalf(t)
	read := func(status int, contentType string, body string) (*sidecar.InferProviderStreamEnd, []*sidecar.InferEvent, error) {
		events := []*sidecar.InferEvent{}
		end, err := half.ReadStream(context.Background(), &sidecar.InferProviderAnswer{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{contentType}},
			Body:       strings.NewReader(body),
		}, func(event *sidecar.InferEvent) { events = append(events, event) })
		return end, events, err
	}
	statuses := []struct {
		status int
		body   string
		code   sidecar.InferErrorCode
	}{
		{status: 402, body: `{"error":"insufficient_balance"}`, code: sidecar.InferErrorCapacity},
		{status: 403, body: `{"error":"hotkey_stopped"}`, code: sidecar.InferErrorCapacity},
		{status: 429, code: sidecar.InferErrorCapacity},
		{status: 503, body: `{"error":"no_worker_meets_provider"}`, code: sidecar.InferErrorCapacity},
		{status: 404, body: `{"error":"model_not_found"}`, code: sidecar.InferErrorModelRefused},
		{status: 413, code: sidecar.InferErrorContextLength},
		{status: 400, body: `{"error":{"code":"context_length_exceeded","message":"a provider's own words"}}`, code: sidecar.InferErrorContextLength},
		{status: 400, body: `{"error":"invalid_request"}`, code: sidecar.InferErrorEngineFailed},
		{status: 500, code: sidecar.InferErrorEngineFailed},
	}
	for _, c := range statuses {
		_, _, err := read(c.status, "application/json", c.body)
		var inferError *sidecar.InferError
		if !errors.As(err, &inferError) || inferError.Code != c.code || strings.Contains(inferError.Message, "own words") {
			t.Errorf("%d %s: %v", c.status, c.body, err)
		}
	}
	failures := map[string]string{
		"an error chunk":     "data: {\"error\":{\"message\":\"upstream failed\"}}\n\n",
		"two receipts":       ": engy-receipt a.00\n\n: engy-receipt b.00\n\n",
		"a nameless call":    "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"x\",\"function\":{\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
		"not the API's json": "data: {\"choices\":\n\n",
		"a line too long":    "data: " + strings.Repeat("x", 1024*1024+1) + "\n\n",
	}
	for label, body := range failures {
		if _, _, err := read(200, "text/event-stream", body); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorEngineFailed {
			t.Errorf("%s: %v", label, err)
		}
	}
	if _, _, err := read(200, "application/json", `{"choices":[]}`); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorEngineFailed {
		t.Errorf("an answer that is no stream: %v", err)
	}
	end, events, err := read(200, "text/event-stream", "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\",\"tool_calls\":[{\"index\":0,\"id\":\"c\",\"function\":{\"name\":\"t\",\"arguments\":\"{\"}}]}}]}\n\n")
	if err != nil || end.Complete || end.Usage != nil || slices.ContainsFunc(events, func(event *sidecar.InferEvent) bool { return event.Kind == sidecar.InferEventToolCallEnd }) {
		t.Errorf("a cut stream: %+v, %v, %v", end, events, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := half.ReadStream(ctx, &sidecar.InferProviderAnswer{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}},
		Body: strings.NewReader("data: {\"choices\":[]}\n\n")}, func(event *sidecar.InferEvent) {}); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorCanceled {
		t.Errorf("an ended context: %v", err)
	}
}
