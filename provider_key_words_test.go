//go:build !ios_extension && !sidecar_http

// Where a provider's words may go (DESIGN-THIRD-PASS §56.7, R-OWN-2): they may quote what the person sent, so they reach
// that person's own session and screen and no log, no error's text, no crash's text, no support log and no bundle. The
// providers here quote the support log's canary corpus (support_log_canary_test.go), which stands for a prompt.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// The keys' code is given no support log today, so this driver holds the corpus test's ring and bundle to that; code that
// begins to write events passes log on to it here.
func init() {
	registerSupportLogCanaryDriver("provider_keys", func(t *testing.T, log *SupportLog) { testProviderKeyWordsEverywhere(t) })
}

// One corpus string as a provider's error message.
func testProviderKeyQuoting(t testing.TB, quoted string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"type": "error", "error": map[string]any{"type": "invalid_request_error", "message": "you sent: " + quoted}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Every way a value of the keys' code is written as text: the verbs and flags of fmt, on the value itself and inside a
// struct, a slice, an interface and a wrapped error. %p is for those that are pointers: of any other value fmt prints what
// it holds without asking the value how, and go vet refuses such a call.
func testProviderKeyWritten(value any) string {
	written := strings.Builder{}
	holders := []any{value, []any{value}, map[string]any{"value": value}, struct{ Value any }{Value: value}}
	if err, ok := value.(error); ok {
		holders = append(holders, err.Error(), fmt.Errorf("a call: %w", err), errors.Join(err, err))
	}
	for _, holder := range holders {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T", "%p", "%z"} {
			if verb == "%p" && !slices.Contains([]reflect.Kind{reflect.Pointer, reflect.Slice, reflect.Map}, reflect.TypeOf(holder).Kind()) {
				continue
			}
			fmt.Fprintf(&written, verb+"\n", holder)
		}
		fmt.Fprintln(&written, holder)
	}
	return written.String()
}

// Drives each corpus string through a key's checks, a try at connecting it, a call's refusal and a stream that fails, as a
// provider's own words, and answers all that was logged, at the highest verbosity, and every form of what came back but
// the field the words are in.
func testProviderKeyWordsEverywhere(t *testing.T) string {
	t.Helper()
	written := strings.Builder{}
	for i, canary := range testSupportLogCanaryStrings {
		online, desktop := newTestProviderKeyOnline(t, nil)
		lines := []string{}
		desktop.keys.log = recordingLogger{recordingConnectLogger: recordingConnectLogger{lines: &lines}}
		entry := desktop.save(t, testProviderKeySave(testProviderKeyCanary))
		refusal := testProviderKeyAnswer([]int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, 529}[i%4], testProviderKeyQuoting(t, canary))
		online.serve(testProviderKeyAnthropicHost, refusal)

		// what the words' field holds, so that nothing below passes for want of words
		holds := func(what string, key string, words ProviderWords) {
			t.Helper()
			// cleaned of the key that the call used
			want := ProviderWords(providerKeyErrorText("you sent: "+canary, []byte(key)))
			if words == "" || words != want {
				t.Errorf("%s: the person reads %q, want %q", what, words.Shown(), want.Shown())
			}
		}
		_, checkErr := desktop.keys.CheckTyped(t.Context(), testProviderKeySave(testProviderKeyCanaryNext))
		answered := (*ProviderKeyError)(nil)
		if !errors.As(checkErr, &answered) {
			t.Fatalf("the check of a refused key: %v", checkErr)
		}
		holds("a check", testProviderKeyCanaryNext, answered.Text)
		view, err := providerKeyCheckView(nil, checkErr, entry.Source)
		if err != nil {
			t.Fatal(err)
		}
		holds("a check's view", testProviderKeyCanaryNext, view.ProviderText)
		_, savedErr := desktop.keys.CheckSaved(t.Context(), entry.RepoId)
		_, connectErr := desktop.keys.Connect(t.Context(), testProviderKeyDraft(testProviderKeyCanaryNext, nil), true)
		answer, ok := providerKeyAnswerOf(connectErr, entry.Source)
		if !ok {
			t.Fatalf("connecting a refused key: %v", connectErr)
		}
		holds("connecting", testProviderKeyCanaryNext, answer.ProviderText)
		failed := providerKeyInferError(checkErr, "anthropickey-claude-opus-5-5", "your Anthropic key", time.Unix(1_766_000_000, 0))
		holds("a call's error", testProviderKeyCanaryNext, failed.ProviderText)
		_, _, streamErr := testProviderKeyRead(t, testProviderKeyCall(ProviderKeyAnthropic, InferEffortHigh, testProviderKeyAsk()), testProviderKeyEvents(testProviderKeyQuoting(t, canary)), nil)
		if !errors.As(streamErr, &answered) {
			t.Fatalf("a stream that failed: %v", streamErr)
		}
		holds("a stream's error", testProviderKeyCanary, answered.Text)

		for _, value := range []any{checkErr, savedErr, connectErr, streamErr, answered, *answered, failed, *failed, view, *view, answer, *answer, &ProviderKeyConnected{ProviderKeyAnswer: *answer}, answered.Text, &answered.Text} {
			written.WriteString(testProviderKeyWritten(value))
		}
		written.WriteString(strings.Join(lines, "\n"))
		// what a crash prints of a value it was given
		func() {
			defer func() { fmt.Fprintf(&written, "panic: %v\n", recover()) }()
			panic(connectErr)
		}()
	}
	return written.String()
}

// The words are in one field, and in no log line, error or crash.
func TestProviderKeyProvidersWordsReachOnlyThePerson(t *testing.T) {
	written := testProviderKeyWordsEverywhere(t)
	for _, finding := range testSupportLogCanaryFindings("what was written", []byte(written)) {
		t.Error(finding)
	}
	if strings.Contains(written, "you sent") || !strings.Contains(written, "[a provider's words]") {
		t.Error("the provider's words stand in what was written, or nothing says there were any")
	}
	// the person's own session has them, whole, as JSON
	raw, err := json.Marshal(&InferError{Code: InferErrorRequestRefused, Message: "refused", ProviderText: "you sent: a file"})
	read := &InferError{}
	if err != nil || !strings.Contains(string(raw), `"provider_text":"you sent: a file"`) || json.Unmarshal(raw, read) != nil || read.ProviderText != "you sent: a file" {
		t.Errorf("as JSON %s, read %q: %v", raw, read.ProviderText.Shown(), err)
	}
	if words := ProviderWords(""); words.String() != "" || fmt.Sprintf("%v", words) != "" {
		t.Error("no words are said to be some")
	}
}
