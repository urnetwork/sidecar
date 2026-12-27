//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Both gateway response formats carry the same balance remedy on every supported host.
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

// A call that has to wait for another to end is a wait in both APIs, with the time to come back, and never the empty
// balance a harness gives up on: whether the balance's holds or the network's own calls stand in the way.
func TestGatewayAnswersAHeldCallAsAWait(t *testing.T) {
	now := time.Date(2027, time.January, 5, 1, 0, 0, 0, time.UTC)
	for _, heldBy := range []string{"", InferHeldNetworkCalls} {
		for _, api := range []SessionGatewayApi{SessionGatewayApiResponses, SessionGatewayApiMessages} {
			refusal := &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonHeld, HeldBy: heldBy,
				RetryAtMs: now.Add(10 * time.Second).UnixMilli(), Message: "Another call has to end first."}
			w := httptest.NewRecorder()
			gatewayErrorOfInfer(t.Context(), refusal, nil, now).write(w, api)
			if w.Code != 429 || w.Header().Get("Retry-After") != "10" || !strings.Contains(w.Body.String(), "rate_limit_error") ||
				strings.Contains(w.Body.String(), "insufficient_quota") || strings.Contains(w.Body.String(), "billing_error") ||
				!strings.Contains(w.Body.String(), "Another call has to end first.") {
				t.Errorf("held by %q on %v answered %d, Retry-After %q: %s", heldBy, api, w.Code, w.Header().Get("Retry-After"), w.Body)
			}
		}
	}
}

// A TEE call refused for the place of an instance that did pass says so, and
// never that the instance failed attestation.
func TestGatewayTeeRefusalNamesItsCause(t *testing.T) {
	cause := (inferTeePlacement{}).refusal(nil)
	refusal := newInferError(InferErrorTeeUnverified, "%s", cause)
	refusal.Model = "chutes-kimi-k3-tee-high"
	message := gatewayErrorOfInfer(t.Context(), refusal, nil, time.Time{}).Message
	if cause == "" || !strings.HasPrefix(message, refusal.Model+": "+cause+"; ") || strings.Contains(message, "attestation") {
		t.Fatalf("a refused place reads %q", message)
	}
}
