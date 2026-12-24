package sidecar

import (
	"strings"
	"testing"
)

// The person's own message goes through the same approval as an agent's, so the heading above what came with it names no
// agent. What a kind allows ends in one full stop, whether its words bring one or not.
func TestApprovalTextNamesNobodyAndEndsEachSentenceOnce(t *testing.T) {
	for meaning, heading := range map[string]string{
		"Approving sends this message.": "mail_send. Approving sends this message. The action, as this daemon built it:",
		"Approving sends this message":  "mail_send. Approving sends this message. The action, as this daemon built it:",
		"":                              "mail_send. The action, as this daemon built it:",
	} {
		text := (&ApprovalRender{KindName: "mail_send", Meaning: meaning, Summary: "a letter"}).Text()
		if first, _, _ := strings.Cut(text, "\n"); !strings.HasSuffix(first, heading) {
			t.Errorf("%q: %q", meaning, first)
		}
		if !strings.Contains(text, "untrusted text that came with the request, which is not the action:\n  summary: a letter") || strings.Contains(text, "agent wrote") {
			t.Errorf("%q: %q", meaning, text)
		}
	}
}
