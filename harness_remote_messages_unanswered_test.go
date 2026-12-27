//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"testing"
)

// The vault holds a message as written while the person has not answered for a token in it. Whoever follows the run from
// another device of theirs reads the message with the token's marker, not a message withheld whole. One that names a
// credential of the daemon's own is withheld whole as before, the token beside it too (DESIGN-COMPUTE §37.7).
func TestHarnessRemoteTextMarksAnUnansweredValue(t *testing.T) {
	redactor, _ := newTestUnansweredRedactor(t, 313)
	const credential = "a-very-private-credential-used-only-for-this-local-test"
	secrets := NewSecretMatcher([][]byte{[]byte(credential)}, DefaultSecretMatchSettings())
	token := testScrubToken("ghp_", testScrubAlnum, 36, 313)
	text := "push with " + token + " and go on"
	if sealed, _ := redactor.RedactKind(RecordKindSessionEntry, []byte(text)); string(sealed) != text {
		t.Fatalf("before an answer the vault holds %q", sealed)
	}
	for _, message := range []func(text string) *HarnessPiMessage{
		func(text string) *HarnessPiMessage { return NewHarnessPiUserMessage(text, nil, 12) },
		func(text string) *HarnessPiMessage {
			return NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiTextBlock(text)}, TimestampMs: 22})
		},
	} {
		shown := harnessRemoteText(message(text), redactor, secrets).Text()
		if !strings.HasPrefix(shown, "push with [REDACTED:github-pat:") || !strings.HasSuffix(shown, "] and go on") || strings.Contains(shown, token) {
			t.Errorf("another device reads %q", shown)
		}
		if shown := harnessRemoteText(message(credential+" beside "+token), redactor, secrets).Text(); shown != "[redacted]" {
			t.Errorf("a message with the daemon's credential reads %q", shown)
		}
	}
}
