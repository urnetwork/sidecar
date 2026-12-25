//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// A call the balance covers while open holds stand in its way is one a harness waits out, never an empty balance
// (DESIGN-COMPUTE §6.6, §9.7; D-GW-4).
package sidecar

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Each API's words for held, refused at the router's check, at its dispatch or as the call's first event: 429 with
// Retry-After and the wait in the message, a type and code its harness retries, and no word of credit. The same request
// sent again is a new call, which passes.
func TestGatewayHeldIsWaitedOut(t *testing.T) {
	const words = "open holds stand in the way"
	for _, test := range []struct {
		name string
		turn func(held *InferError) *testGatewayTurn
	}{
		{name: "refused at the check"},
		{name: "refused at the dispatch", turn: func(held *InferError) *testGatewayTurn { return &testGatewayTurn{refuse: held} }},
		{name: "failed before its output", turn: func(held *InferError) *testGatewayTurn { return &testGatewayTurn{first: held} }},
	} {
		world := newTestGatewayClaudeWorld(t, nil)
		for _, api := range []struct {
			name  string
			serve func() *httptest.ResponseRecorder
			body  string
		}{
			{name: "Messages", body: `"type":"rate_limit_error"`, serve: func() *httptest.ResponseRecorder {
				return world.serveMessages(world.caller, testGatewayClaudeBody(true), nil)
			}},
			{name: "Responses", body: `"code":"rate_limit_exceeded"`, serve: func() *httptest.ResponseRecorder {
				return world.serve(gatewayResponsesFront{}, testGatewayCodexBody(true), nil)
			}},
		} {
			held := &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonHeld, Message: words,
				RetryAtMs: world.clock.Now().Add(6200 * time.Millisecond).UnixMilli()}
			if test.turn == nil {
				world.router.checkRefusal = held
			} else {
				world.router.script(test.turn(held))
			}
			answer := api.serve()
			text := answer.Body.String()
			if answer.Code != http.StatusTooManyRequests || answer.Header().Get("Retry-After") != "7" ||
				!strings.Contains(text, api.body) || !strings.Contains(text, words+". Please try again in 7s.") {
				t.Errorf("%s, %s: %d, Retry-After %q, %s", api.name, test.name, answer.Code, answer.Header().Get("Retry-After"), text)
			}
			for _, credit := range []string{"insufficient_quota", "billing_error", "Compute Pro"} {
				if strings.Contains(text, credit) {
					t.Errorf("%s, %s: a balance that covers the call reads as an empty one: %s", api.name, test.name, text)
				}
			}
			world.router.checkRefusal = nil
			world.router.script(&testGatewayTurn{text: []string{"ok"}})
			if again := api.serve(); again.Code != http.StatusOK {
				t.Errorf("%s, %s: the harness's second try: %d %s", api.name, test.name, again.Code, again.Body.String())
			}
		}
	}
}

// The wait a held refusal names is the broker's, rounded up to the header's whole seconds, and a second where the
// broker's time is past or it gave none, so no harness asks again at once.
func TestGatewayHeldNamesItsWait(t *testing.T) {
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	for _, test := range []struct {
		retryAtMs int64
		want      string
	}{
		{want: "1"},
		{retryAtMs: now.Add(-time.Minute).UnixMilli(), want: "1"},
		{retryAtMs: now.UnixMilli(), want: "1"},
		{retryAtMs: now.Add(300 * time.Millisecond).UnixMilli(), want: "1"},
		{retryAtMs: now.Add(time.Second).UnixMilli(), want: "1"},
		{retryAtMs: now.Add(1001 * time.Millisecond).UnixMilli(), want: "2"},
		{retryAtMs: now.Add(time.Minute).UnixMilli(), want: "60"},
	} {
		held := &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonHeld, Message: "held", RetryAtMs: test.retryAtMs}
		answer := httptest.NewRecorder()
		gatewayErrorOfInfer(t.Context(), held, nil, now).write(answer, SessionGatewayApiChatCompletions)
		if got := answer.Header().Get("Retry-After"); answer.Code != http.StatusTooManyRequests || got != test.want ||
			!strings.Contains(answer.Body.String(), "try again in "+test.want+"s") {
			t.Errorf("held until %d: %d, Retry-After %q, want %s: %s", test.retryAtMs, answer.Code, got, test.want, answer.Body.String())
		}
	}
}
