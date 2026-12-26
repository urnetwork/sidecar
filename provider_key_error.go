//go:build !ios_extension && !sidecar_http

// What a provider's error answer means for a person's own key (DESIGN-THIRD-PASS §56.7), and its words made fit to keep.
//
// The meaning is read from the status and the codes the providers document (§56's Research). A sentence is read only where
// the documents name no code: Anthropic's 400 for a key that needs its workspace named, the 400 Google and xAI give for a
// wrong key, and a 403 for a place that isn't served. Read wrongly, the first two cost one free check, since a key counts
// as refused only when that check fails too, and the last names the wrong reason for a call that failed anyway.
// Anthropic's 400 for a limit the person set in its console has neither a code nor a type of its own, so it stays
// request_refused, with Anthropic's own words.
//
// The words may hold a part of the key: OpenAI's 401 repeats the first and last characters of the one it was sent. So no
// text of an answer is kept or shown before providerKeyErrorText has taken out every word that shares anything with the key
// or was shortened with stars or dots, and what is left may still quote the person, so it is never logged (ProviderWords). Nothing else of an answer is ever kept: OpenRouter's metadata quotes
// the prompt.
//
// Functions here are safe for concurrent use.

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// What an error answer means: identifiers, which reach the harness's errors and the apps.
type ProviderKeyFault string

const (
	// The provider doesn't take the key: wrong, expired, deleted or disabled.
	ProviderKeyFaultRefused ProviderKeyFault = "key_refused"
	// The account's own money or limit is used up at the provider.
	ProviderKeyFaultLimit ProviderKeyFault = "key_limit"
	// Too many requests at once; RetryAfter says how long, where the provider did, as it may for a limit.
	ProviderKeyFaultBusy ProviderKeyFault = "key_busy"
	// The model is not there, or not for this key.
	ProviderKeyFaultModel ProviderKeyFault = "model_unavailable"
	// The provider doesn't serve the place the call left from.
	ProviderKeyFaultRegion ProviderKeyFault = "key_region"
	// Anthropic's key is scoped to the organization, so a workspace has to be named.
	ProviderKeyFaultWorkspace ProviderKeyFault = "key_workspace"
	// The provider refused this request, and another try would be refused too.
	ProviderKeyFaultRequest ProviderKeyFault = "request_refused"
	// The provider failed, or answered what nobody can read.
	ProviderKeyFaultServer ProviderKeyFault = "provider_error"
)

// The longest text of a provider's kept from one answer.
const providerKeyErrorTextMaxByteCount = 300

// What stands where a word that may hold a part of the key was.
const providerKeyErrorTextGap = "[removed]"

// The codes that say the account's money or limit is used up, by whichever provider documents each: OpenAI's (and
// insufficient_quota, the type it keeps beside them), Anthropic's and Google's.
var providerKeyLimitCodes = []string{
	"credit_balance_exhausted", "organization_spend_limit_exceeded", "project_spend_limit_exceeded",
	"api_key_spend_limit_exceeded", "organization_usage_limit_exceeded", "insufficient_quota",
	"enforced_spend_limit_reached",
	"quota_exceeded",
}

// An error answer, with nothing of the key in it.
type ProviderKeyError struct {
	Fault ProviderKeyFault
	// The provider's id, and the status of its answer, 200 for an error inside a stream.
	Provider string
	Status   int
	// How long the provider asks to wait; 0 where it didn't say.
	RetryAfter time.Duration
	// The provider's own words, cleaned (providerKeyErrorText); empty for none.
	Text ProviderWords
}

// The fault and the status. The provider's words may quote what the person sent, and an error's text reaches logs, so they
// are Text's alone.
func (self *ProviderKeyError) Error() string {
	return fmt.Sprintf("%s: %s answered %d", self.Fault, self.Provider, self.Status)
}

// ErrProviderKeyRefused for a key the provider doesn't take.
func (self *ProviderKeyError) Unwrap() error {
	if self.Fault == ProviderKeyFaultRefused {
		return ErrProviderKeyRefused
	}
	return nil
}

// The members of the providers' error bodies that are read. A code is a word at some and the status at others.
type providerKeyErrorBody struct {
	Type    string          `json:"type"`
	Code    json.RawMessage `json:"code"`
	Status  string          `json:"status"`
	Message string          `json:"message"`
	Details json.RawMessage `json:"details"`
}

// Reads an answer's body: {"error": {...}}, {"error": "words", "code": "word"}, or a list whose first is one of these,
// as Google's compatible API gives. Empty for anything else.
func parseProviderKeyErrorBody(content []byte) *providerKeyErrorBody {
	content = bytes.TrimSpace(content)
	if list := []json.RawMessage{}; json.Unmarshal(content, &list) == nil && 0 < len(list) {
		content = list[0]
	}
	outer := struct {
		Error json.RawMessage `json:"error"`
		Code  json.RawMessage `json:"code"`
	}{}
	body := &providerKeyErrorBody{}
	if json.Unmarshal(content, &outer) != nil {
		return body
	}
	if json.Unmarshal(outer.Error, body) != nil {
		body = &providerKeyErrorBody{Code: outer.Code}
		_ = json.Unmarshal(outer.Error, &body.Message)
	}
	return body
}

// Every word the body gives as a code: its code, its type, its status, and the codes and reasons among its details.
func (self *providerKeyErrorBody) codes() []string {
	codes := []string{self.Type, self.Status}
	code := ""
	if json.Unmarshal(self.Code, &code) == nil {
		codes = append(codes, code)
	}
	type detail struct {
		ErrorCode string `json:"error_code"`
		Reason    string `json:"reason"`
	}
	one := detail{}
	if json.Unmarshal(self.Details, &one) == nil {
		codes = append(codes, one.ErrorCode, one.Reason)
	}
	many := []json.RawMessage{}
	if json.Unmarshal(self.Details, &many) == nil {
		for _, each := range many {
			one := detail{}
			if json.Unmarshal(each, &one) == nil {
				codes = append(codes, one.ErrorCode, one.Reason)
			}
		}
	}
	return slices.DeleteFunc(codes, func(code string) bool { return code == "" })
}

// What an answer of status means for a key of provider, with the body's words cleaned of key. nil for a 2xx whose body
// holds no error.
func judgeProviderKeyAnswer(provider string, status int, header http.Header, content []byte, key []byte) *ProviderKeyError {
	body := parseProviderKeyErrorBody(content)
	codes := body.codes()
	has := func(code string) bool { return slices.Contains(codes, code) }
	judged := &ProviderKeyError{Provider: provider, Status: status, Text: NewProviderWords(providerKeyErrorText(body.Message, key))}
	if status/100 == 2 {
		if len(codes) == 0 && body.Message == "" {
			return nil
		}
		// an error in the middle of a stream carries the status it would have had
		number := 0
		if json.Unmarshal(body.Code, &number) == nil && 400 <= number && number <= 599 {
			status = number
		}
	}
	message := strings.ToLower(body.Message)
	limited := slices.ContainsFunc(providerKeyLimitCodes, has)
	switch {
	case limited || status == http.StatusPaymentRequired || has("billing_error"):
		judged.Fault = ProviderKeyFaultLimit
		judged.RetryAfter = providerKeyRetryAfter(header)
	case status == http.StatusUnauthorized || has("authentication_error") || has("API_KEY_INVALID"):
		judged.Fault = ProviderKeyFaultRefused
	case status == http.StatusBadRequest && provider == ProviderKeyAnthropic && strings.Contains(message, "anthropic-workspace-id"):
		judged.Fault = ProviderKeyFaultWorkspace
	case status == http.StatusBadRequest && (provider == ProviderKeyGemini || provider == ProviderKeyXai) && strings.Contains(message, "api key"):
		judged.Fault = ProviderKeyFaultRefused
	case status == http.StatusTooManyRequests || has("rate_limit_error"):
		judged.Fault = ProviderKeyFaultBusy
		judged.RetryAfter = providerKeyRetryAfter(header)
	case status == http.StatusForbidden && (strings.Contains(message, "country") || strings.Contains(message, "region") || strings.Contains(message, "location")):
		judged.Fault = ProviderKeyFaultRegion
	case status == http.StatusForbidden || status == http.StatusNotFound:
		judged.Fault = ProviderKeyFaultModel
	case status == http.StatusRequestTimeout || 500 <= status || status/100 == 3 || status/100 == 2 && !has("invalid_request_error"):
		judged.Fault = ProviderKeyFaultServer
		judged.RetryAfter = providerKeyRetryAfter(header)
	default:
		judged.Fault = ProviderKeyFaultRequest
	}
	return judged
}

// Retry-After in seconds; 0 for none, and for the date form, which would need the provider's clock.
func providerKeyRetryAfter(header http.Header) time.Duration {
	seconds, err := strconv.ParseInt(strings.TrimSpace(header.Get("Retry-After")), 10, 32)
	if err != nil || seconds < 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

// text with every word gone that may hold a part of key: one that shares providerKeyShared bytes in a row with it, that
// begins as it begins or ends as it ends, or that somebody shortened with stars, dots or an ellipsis. Control
// characters are gone too, and what is left is cut at providerKeyErrorTextMaxByteCount.
func providerKeyErrorText(text string, key []byte) string {
	cleaned := strings.Builder{}
	for _, word := range strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == utf8.RuneError }) {
		if providerKeyWordHoldsKey(word, key) {
			word = providerKeyErrorTextGap
		}
		if providerKeyErrorTextMaxByteCount < cleaned.Len()+1+len(word) {
			break
		}
		if 0 < cleaned.Len() {
			cleaned.WriteByte(' ')
		}
		cleaned.WriteString(word)
	}
	return cleaned.String()
}

const (
	// A run this long shared with the key is a part of it, wherever it stands in a word.
	providerKeySharedByteCount = 6
	// The first or last characters of a key, as the providers' pages and errors show them.
	providerKeyEndByteCount = 4
)

// Whether word may hold a part of key: see providerKeyErrorText.
func providerKeyWordHoldsKey(word string, key []byte) bool {
	if strings.Contains(word, "**") || strings.Contains(word, "..") || strings.Contains(word, "…") || strings.Contains(word, "••") {
		return true
	}
	bare := strings.TrimFunc(word, func(r rune) bool { return unicode.IsPunct(r) && r != '-' && r != '_' || unicode.IsSymbol(r) })
	if bare == "" || len(key) == 0 {
		return false
	}
	secret := string(key)
	if len(bare) <= providerKeyEndByteCount {
		return len(bare) == providerKeyEndByteCount && (strings.HasPrefix(secret, bare) || strings.HasSuffix(secret, bare))
	}
	if strings.HasPrefix(bare, secret[:min(len(secret), providerKeyEndByteCount)]) || strings.HasSuffix(bare, secret[max(0, len(secret)-providerKeyEndByteCount):]) {
		return true
	}
	for start := 0; start+providerKeySharedByteCount <= len(bare); start += 1 {
		if strings.Contains(secret, bare[start:start+providerKeySharedByteCount]) {
			return true
		}
	}
	return false
}
