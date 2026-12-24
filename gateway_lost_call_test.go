//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Codex and Claude Code send a call again by themselves after a 429 or a 5xx, so a call that may have been paid answers
// neither, before its stream as within it, and says why (decision 1246). One that surely cost nothing answers as before.
func TestGatewayInvitesNoSecondPayment(t *testing.T) {
	for _, code := range []InferErrorCode{InferErrorCapacity, InferErrorEngineFailed, InferErrorTeeUnverified, InferErrorPaused, InferErrorCanceled} {
		for _, api := range []SessionGatewayApi{SessionGatewayApiResponses, SessionGatewayApiChatCompletions, SessionGatewayApiMessages} {
			free := gatewayErrorOfInfer(t.Context(), &InferError{Code: code, Model: "engy/m", Message: "no answer"}, nil, time.Time{})
			if free.status(api) < http.StatusInternalServerError || free.streamCode(false) == gatewayErrorCodeNotRetried {
				t.Errorf("%s over %s: a refusal that cost nothing answers %+v", code, api, free)
			}
			lost := gatewayErrorOfInfer(t.Context(), &InferError{Code: code, Model: "engy/m", Message: "no answer", taken: true}, nil, time.Time{})
			if lost.status(api) != http.StatusBadRequest || lost.streamCode(false) != gatewayErrorCodeNotRetried || lost.streamCode(true) != gatewayErrorCodeNotRetried || lost.RetryAfter != 0 {
				t.Errorf("%s over %s: a lost call answers %+v", code, api, lost)
			}
			recorder := httptest.NewRecorder()
			lost.write(recorder, api)
			if body := recorder.Body.String(); recorder.Code != http.StatusBadRequest || !strings.Contains(body, "may have been charged") || !strings.Contains(body, "no answer") {
				t.Errorf("%s over %s: %d %s", code, api, recorder.Code, body)
			}
		}
	}
	// a quota and an overflow keep the words that a harness acts on, and neither is sent again by itself
	for code, want := range map[InferErrorCode]string{InferErrorInsufficientQuota: GatewayErrorCodeInsufficientQuota, InferErrorContextLength: GatewayErrorCodeContextLength} {
		if got := gatewayErrorOfInfer(t.Context(), &InferError{Code: code, Message: "no", taken: true}, nil, time.Time{}); got.Code != want {
			t.Errorf("%s answers %+v", code, got)
		}
	}
}
