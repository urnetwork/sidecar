package cli

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A computer that can't ask names each way on, in the words of its system, and one where the person said no names none.
func TestUrSaysWhatToDoWhereThisComputerCantAsk(t *testing.T) {
	for _, test := range []struct {
		reason sidecar.PersonUnlockReason
		goos   string
		says   []string
	}{
		{sidecar.PersonUnlockNotInstalled, "linux", []string{"install the URnetwork package", "ur keys add-presence", "open ur.io"}},
		{sidecar.PersonUnlockNotSetUp, "linux", []string{"sudo passwd", "open ur.io"}},
		{sidecar.PersonUnlockNotSetUp, "windows", []string{"Sign-in options", "open ur.io"}},
		{sidecar.PersonUnlockNoAgent, "linux", []string{"pkttyagent"}},
		{sidecar.PersonUnlockNoDisplay, "windows", []string{"at the computer itself"}},
		{sidecar.ApprovalsUnlockNotSingle, "linux", []string{"ur keys add-presence", "open ur.io"}},
	} {
		text := urUnlockWaysText(test.reason, test.goos)
		for _, said := range test.says {
			if !strings.Contains(text, said) {
				t.Errorf("%s on %s: %q doesn't say %q", test.reason, test.goos, text, said)
			}
		}
		if lines := strings.Count(text, "\n  - "); lines != len(test.reason.Ways(false)) {
			t.Errorf("%s on %s: %d lines", test.reason, test.goos, lines)
		}
	}
	if text := urUnlockWaysText(sidecar.PersonUnlockDeclined, "linux"); text != "" {
		t.Errorf("a no of the person's: %q", text)
	}
	if err := (&urUnlockRefusedError{reason: sidecar.PersonUnlockNotInstalled, words: "words"}).Error(); !strings.HasPrefix(err, "nothing was approved: words\nIt still waits.") {
		t.Errorf("the refusal is %q", err)
	}
}
