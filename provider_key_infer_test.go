//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Every way a call on a key ends early has its code and its reason. The key's own two, key_limit and key_refused, are what
// a tuning run and a harness act on.
func TestProviderKeyInferErrors(t *testing.T) {
	now := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	ends := time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	answered := func(fault ProviderKeyFault) error {
		return &ProviderKeyError{Fault: fault, Provider: ProviderKeyAnthropic, Status: 400, RetryAfter: 7 * time.Second, Text: NewProviderWords("words of the provider")}
	}
	wait := now.Add(7 * time.Second).UnixMilli()
	for _, test := range []struct {
		err     error
		code    InferErrorCode
		reason  string
		retryMs int64
	}{
		{err: &ProviderKeyLimitError{LimitNanoUsd: 20_000_000_123, SpentNanoUsd: 19_999_999_123, EndsMs: ends}, code: InferErrorKeyLimit, reason: "limit", retryMs: ends},
		{err: answered(ProviderKeyFaultLimit), code: InferErrorKeyLimit, reason: "provider", retryMs: wait},
		{err: answered(ProviderKeyFaultRefused), code: InferErrorKeyRefused, retryMs: wait},
		{err: answered(ProviderKeyFaultWorkspace), code: InferErrorKeyRefused, reason: "workspace", retryMs: wait},
		{err: answered(ProviderKeyFaultBusy), code: InferErrorCapacity, retryMs: wait},
		{err: answered(ProviderKeyFaultModel), code: InferErrorModelUnavailable, retryMs: wait},
		{err: answered(ProviderKeyFaultRegion), code: InferErrorKeyRegion, retryMs: wait},
		{err: answered(ProviderKeyFaultRequest), code: InferErrorRequestRefused, retryMs: wait},
		{err: answered(ProviderKeyFaultServer), code: InferErrorEngineFailed, retryMs: wait},
		{err: ErrProviderKeyRefused, code: InferErrorKeyRefused},
		{err: ErrProviderKeyTypeAgain, code: InferErrorKeyRefused, reason: "type_again"},
		{err: ErrProviderKeyNotFound, code: InferErrorKeyRefused, reason: "removed"},
		{err: ErrProviderKeyWaitingForDevice, code: InferErrorKeyRefused, reason: "waiting_for_device"},
		{err: ErrProviderKeyOff, code: InferErrorModelRefused, reason: "provider_off"},
		{err: ErrProviderKeyPriceUnknown, code: InferErrorModelRefused, reason: "price_unknown"},
		{err: ErrProviderKeyPolicyUnread, code: InferErrorModelRefused, reason: "key_unread"},
		{err: ErrProviderKeyUnadmitted, code: InferErrorModelRefused, reason: "key_unread"},
		{err: ErrProviderKeyMeterUnreadable, code: InferErrorModelRefused, reason: "key_unread"},
		{err: ErrProviderKeyUnreachable, code: InferErrorEngineFailed},
		{err: context.Canceled, code: InferErrorCanceled},
		{err: &InferError{Code: InferErrorEgressUnavailable, Message: "no exit"}, code: InferErrorEgressUnavailable},
		{err: errors.New("dial models.example: secret words"), code: InferErrorEngineFailed},
	} {
		wrapped := fmt.Errorf("a call: %w", test.err)
		got := providerKeyInferError(wrapped, "anthropickey-claude-opus-5-5-high", "your Anthropic key", now)
		if got.Code != test.code || got.Reason != test.reason || got.RetryAtMs != test.retryMs {
			t.Errorf("%v: %s, reason %q, at %d", test.err, got.Code, got.Reason, got.RetryAtMs)
		}
		// what a model may read holds no amount, no host and nothing of the provider's words
		for _, never := range []string{"20", "19", "models.example", "secret words", "words of the provider"} {
			if strings.Contains(strings.ReplaceAll(got.Error(), "claude-opus-5-5", ""), never) {
				t.Errorf("%v: %q holds %q", test.err, got, never)
			}
		}
		var isAnswer *ProviderKeyError
		if (got.ProviderText.Shown() != "") != errors.As(test.err, &isAnswer) {
			t.Errorf("%v: the provider's words %q", test.err, got.ProviderText)
		}
	}
	waits := providerKeyInferError(&DisclosureRequiredError{Id: "key:anthropic", Version: 3}, "m", "your Anthropic key", now)
	if waits.Code != InferErrorDisclosureRequired || waits.DisclosureId != "key:anthropic" || waits.DisclosureVersion != 3 {
		t.Errorf("a disclosure that waits: %+v", waits)
	}
}

// OpenAI's 401 repeats the ends of the key it was sent. Whatever reaches a screen, a log or JSON from there holds nothing
// of the key, and a limit's time stays with it.
func TestProviderKeyInferErrorHoldsNoKey(t *testing.T) {
	now := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	key := testProviderKeyCanary
	short := key[:8] + "********" + key[len(key)-4:]
	body := fmt.Sprintf(`{"error":{"message":"Incorrect API key provided: %s. Or %s.","type":"invalid_request_error","code":"invalid_api_key"}}`, short, key)
	judged := judgeProviderKeyAnswer(ProviderKeyOpenAi, http.StatusUnauthorized, http.Header{}, []byte(body), []byte(key))
	raw, err := json.Marshal(providerKeyInferError(judged, "openaikey-gpt-6-3", "your OpenAI key", now))
	if err != nil {
		t.Fatal(err)
	}
	if text := string(raw); !strings.Contains(text, "Incorrect API key provided") || strings.Contains(text, key) || strings.Contains(text, key[:8]) || strings.Contains(text, key[len(key)-4:]) {
		t.Errorf("the error as JSON: %s", text)
	}
	limit := judgeProviderKeyAnswer(ProviderKeyAnthropic, http.StatusTooManyRequests, http.Header{"Retry-After": []string{"3600"}},
		[]byte(`{"type":"error","error":{"type":"rate_limit_error","message":"x","details":{"error_code":"enforced_spend_limit_reached"}}}`), []byte(key))
	if got := providerKeyInferError(limit, "m", "your Anthropic key", now); got.Code != InferErrorKeyLimit || got.Reason != InferKeyLimitReasonProvider || got.RetryAtMs != now.Add(time.Hour).UnixMilli() {
		t.Errorf("a provider's limit with a time: %+v", got)
	}
}
