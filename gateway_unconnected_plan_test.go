//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// The unconnected-plan boundary alongside GATE-4. Ordinary
// Codex and Claude grants may still use listed models, but a plan-namespaced
// request never falls through to another provider, even for the same model
// slug and effort. These are authenticated Responses requests, not launches of
// the native clients. All paths and the recorder's sink are test fixtures.
func TestGatewayUnconnectedPlanDoesNotListOrFallBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const (
		modelSlug      = "fixture-garden-map"
		planModel      = "chatgpt-" + modelSlug + "-high"
		teeModel       = "chutes-" + modelSlug + "-high"
		directModel    = "engy-" + modelSlug + "-high"
		localModel     = "local-gemma-4-e4b-off"
		unroutedPrompt = "GATE4-ONLY-FOR-UNCONNECTED-PLAN"
		localPrompt    = "Read the map legend in the local fixture."
	)
	world := newTestGatewayFrontWorld(t, nil)
	inference := newTestInferRouterWorld(t, func(r *testInferRouterWorld) {
		r.remote = []*InferCatalogEntry{
			testInferRemoteEntry("chutes", modelSlug, ComputeLabelAp, InferEffortHigh),
			testInferRemoteEntry("engy", modelSlug, ComputeLabelNone, InferEffortHigh),
		}
	})
	world.front.router = inference.router
	for _, model := range []string{localModel, teeModel, directModel} {
		if err := inference.router.Check(ctx, testInferRequest(model, "")); err != nil {
			t.Fatalf("the ordinary %s control is not routable: %v", model, err)
		}
	}

	grants := []*GatewayGrant{world.grant}
	for _, view := range world.make(&GatewayGrantsParams{Harness: "claude-code"}).Grants {
		if view.Grant != nil && view.Grant.Harness == "claude-code" {
			grants = append(grants, view.Grant)
		}
	}
	if len(grants) != 2 || grants[0].GrantId == grants[1].GrantId {
		t.Fatal("the fixture did not create independent Codex and Claude grants")
	}
	tokens := make([]string, len(grants))
	for i, grant := range grants {
		reply, err := world.server.MintToken(ctx, &DaemonHello{Mode: DaemonModeControl},
			&GatewayTokenParams{Harness: grant.Harness, Interactive: true})
		if err != nil || reply == nil || reply.GrantId != grant.GrantId || reply.Bound ||
			!strings.HasPrefix(reply.Token, GatewayTokenPrefix) {
			t.Fatalf("mint an ordinary fixture credential for %s: %v", grant.Harness, err)
		}
		tokens[i] = reply.Token
	}
	send := func(index int, method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(ctx, method, "http://127.0.0.1"+path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+tokens[index])
		request.Header.Set("Content-Type", "application/json")
		reply := httptest.NewRecorder()
		world.server.mux.ServeHTTP(reply, request)
		return reply
	}
	bodyOf := func(model, prompt string) string {
		return fmt.Sprintf(`{"model":%q,"store":false,"stream":false,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":%q}]}]}`, model, prompt)
	}
	for i, grant := range grants {
		reply := send(i, http.MethodGet, "/v1/models", "")
		list := struct {
			Object string `json:"object"`
			Data   []struct {
				ID       string `json:"id"`
				Provider string `json:"owned_by"`
			} `json:"data"`
		}{}
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &list) != nil || list.Object != "list" {
			t.Fatalf("%s did not read the native gateway model list", grant.Harness)
		}
		owners := make(map[string]string, len(list.Data))
		for _, item := range list.Data {
			owners[item.ID] = item.Provider
		}
		if owners[localModel] != "local" || owners[teeModel] != "chutes" || owners[directModel] != "engy" {
			t.Fatalf("%s did not list the ordinary models under their own providers", grant.Harness)
		}
		for name := range owners {
			if strings.HasPrefix(name, "chatgpt-") {
				t.Fatalf("%s listed a model for the unconnected plan", grant.Harness)
			}
		}
		reply = send(i, http.MethodGet, "/v1/ur/catalog", "")
		catalog := &GatewayCatalogAnswer{}
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), catalog) != nil || catalog.Object != gatewayCatalogObject {
			t.Fatalf("%s did not read the native gateway catalog", grant.Harness)
		}
		if !slices.ContainsFunc(catalog.Entries, func(entry *GatewayCatalogEntry) bool {
			return entry != nil && slices.Contains(entry.Granted, localModel)
		}) {
			t.Fatalf("%s has no ordinary catalog control", grant.Harness)
		}
		for _, entry := range catalog.Entries {
			if entry != nil && entry.InferCatalogEntry != nil &&
				(entry.Provider == "chatgpt" || strings.HasPrefix(entry.Alias, "chatgpt-") ||
					slices.ContainsFunc(entry.Names, func(name string) bool { return strings.HasPrefix(name, "chatgpt-") })) {
				t.Fatalf("%s can see the unconnected plan in the detailed catalog", grant.Harness)
			}
		}

		reply = send(i, http.MethodPost, "/v1/responses", bodyOf(planModel, unroutedPrompt))
		refusal := struct {
			Error struct {
				Code  string `json:"code"`
				Param string `json:"param"`
			} `json:"error"`
		}{}
		if reply.Code != http.StatusForbidden || json.Unmarshal(reply.Body.Bytes(), &refusal) != nil ||
			refusal.Error.Code != string(InferErrorModelRefused) || refusal.Error.Param != "model" {
			t.Fatalf("%s did not refuse the unlisted plan model, HTTP %d", grant.Harness, reply.Code)
		}
		if bytes.Contains(reply.Body.Bytes(), []byte(unroutedPrompt)) || bytes.Contains(reply.Body.Bytes(), []byte(tokens[i])) {
			t.Fatalf("%s's refusal echoed the prompt or the fixture credential", grant.Harness)
		}
	}
	if begins, items, ends := world.recorder.snapshot(); len(begins)+len(items)+len(ends) != 0 ||
		len(inference.engine.called())+len(inference.tee.called())+len(inference.direct.called()) != 0 {
		t.Fatal("an unconnected plan request was dispatched or written as a model call")
	}

	responseIDs := make([]string, len(grants))
	for i, grant := range grants {
		reply := send(i, http.MethodPost, "/v1/responses", bodyOf(localModel, localPrompt))
		accepted := struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Usage  struct {
				Input  uint64 `json:"input_tokens"`
				Output uint64 `json:"output_tokens"`
				Total  uint64 `json:"total_tokens"`
			} `json:"usage"`
		}{}
		if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &accepted) != nil ||
			accepted.Status != "completed" || accepted.ID == "" ||
			accepted.Usage.Input != 3 || accepted.Usage.Output != 1 || accepted.Usage.Total != 4 {
			t.Fatalf("%s did not complete the separate ordinary local request with its exact usage", grant.Harness)
		}
		responseIDs[i] = accepted.ID
	}
	if responseIDs[0] == responseIDs[1] {
		t.Fatal("two independent ordinary requests reused one response ID")
	}
	begins, items, ends := world.recorder.snapshot()
	calls := inference.engine.called()
	if len(calls) != 2 || len(begins) != 2 || len(items) != 2 || len(ends) != 2 ||
		len(inference.tee.called()) != 0 || len(inference.direct.called()) != 0 {
		t.Fatal("the two ordinary local controls must be the only executed and recorded calls")
	}
	for i, grant := range grants {
		begin, end, call := begins[i], ends[i], calls[i]
		if begin == nil || end == nil || call == nil || begin.Binding == nil ||
			begin.Binding.GrantId != grant.GrantId || begin.Harness != grant.Harness ||
			begin.Model != localModel || begin.ResponseId != responseIDs[i] || end.Outcome != GatewayRecordCompleted ||
			end.Error != nil || end.Usage == nil || end.Usage.InputTokens != 3 || end.Usage.OutputTokens != 1 || end.Usage.ChargeNanoUsd != 0 {
			t.Fatalf("%s's local record seam did not carry its own response and exact zero-cost usage", grant.Harness)
		}
		modelCall, err := InferModelCall(&InferModelCallArgs{Call: call, RequestId: begin.ResponseId, Usage: end.Usage})
		if err != nil || modelCall.GetRoute() != RecordModelCallRouteLocal || modelCall.GetReportedMicroUsd() != 0 ||
			modelCall.GetInputTokens() != 3 || modelCall.GetOutputTokens() != 1 || modelCall.GetRequestId() != responseIDs[i] {
			t.Fatalf("%s's local model-call builder did not preserve its usage and route: %v", grant.Harness, err)
		}
		modelRequest, err := json.Marshal(call.Request)
		if err != nil {
			t.Fatal(err)
		}
		for _, never := range []string{unroutedPrompt, tokens[0], tokens[1]} {
			if needle := []byte(never); bytes.Contains(begin.Body, needle) || bytes.Contains(items[i], needle) ||
				bytes.Contains(modelRequest, needle) {
				t.Fatalf("%s's local model or record saw unrelated private request material", grant.Harness)
			}
		}
	}
}
