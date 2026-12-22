//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// Recorded streaming requests use the same host fixtures as the messages and responses tests.
package sidecar

import (
	"net/http/httptest"
	"strings"
	"testing"
)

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
