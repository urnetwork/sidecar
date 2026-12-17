//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TIER-14. Both harnesses get a non-retryable balance refusal and a fix.
// A budget refusal must not advertise more credits.
func TestGatewayTierFixInBothHarnessReplies(t *testing.T) {
	for _, test := range []struct {
		api    SessionGatewayApi
		status int
		name   string
	}{
		{api: SessionGatewayApiResponses, status: 429, name: "insufficient_quota"},
		{api: SessionGatewayApiMessages, status: 402, name: "billing_error"},
	} {
		refusal := &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBalance}
		w := httptest.NewRecorder()
		gatewayErrorOfInfer(t.Context(), refusal, nil, time.Time{}).write(w, test.api)
		if w.Code != test.status || !strings.Contains(w.Body.String(), test.name) || !strings.Contains(w.Body.String(), "Compute Pro adds 15 compute credits") || !strings.Contains(w.Body.String(), "ur compute plan") {
			t.Errorf("%d %s", w.Code, w.Body)
		}
		refusal.Reason = InferQuotaReasonBudget
		if strings.Contains(gatewayErrorOfInfer(t.Context(), refusal, nil, time.Time{}).Message, "Compute Pro") {
			t.Error("a budget cannot be raised by buying")
		}
	}
}

// Exercise the recorded Codex and Claude Code requests through their
// actual HTTP fronts before generation and after output has started.
func TestGatewayTierFixReachesTheRecordedHarnesses(t *testing.T) {
	world := newTestGatewayClaudeWorld(t, nil)
	empty := &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBalance, Model: "chutes-kimi-k3-tee-high", Message: "the network cannot pay"}
	for _, front := range []struct {
		status int
		code   string
		serve  func() *httptest.ResponseRecorder
	}{
		{status: 402, code: "billing_error", serve: func() *httptest.ResponseRecorder {
			return world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
		}},
		{status: 429, code: "insufficient_quota", serve: func() *httptest.ResponseRecorder {
			return world.serve(gatewayResponsesFront{}, testGatewayCodexBody(true), nil)
		}},
	} {
		world.router.checkRefusal = empty
		refused := front.serve()
		if refused.Code != front.status {
			t.Fatalf("%s answered %d", front.code, refused.Code)
		}
		world.router.checkRefusal = nil
		world.router.script(&testGatewayTurn{text: []string{"partial ", "answer"}, fail: empty, failAfter: 1})
		streamed := front.serve()
		for _, reply := range []*httptest.ResponseRecorder{refused, streamed} {
			body := reply.Body.String()
			if !strings.Contains(body, front.code) || !strings.Contains(body, "Compute Pro adds 15 compute credits") || !strings.Contains(body, "ur compute plan") {
				t.Errorf("%s lost the balance fix: %s", front.code, body)
			}
		}
	}
}
