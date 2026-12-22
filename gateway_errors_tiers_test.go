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
