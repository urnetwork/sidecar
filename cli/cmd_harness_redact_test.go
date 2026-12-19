// A personal command may suspend the next terminal read. A prompt,
// reply or unrelated command must keep its existing question binding.
package main

import "testing"

// Both the read loop and the dispatcher must agree on these boundaries.
func TestUrRedactCommandReservation(t *testing.T) {
	for _, line := range []string{"/redact", " /redact secret", "\t/redact\tvalue", "/redact "} {
		if _, matched := urHarnessRedactCommand(line); !matched {
			t.Fatal("private read not reserved", line)
		}
	}
	for _, line := range []string{"", "Other: value", "1,2", "/redactions", "/redact-all", "text /redact"} {
		if _, matched := urHarnessRedactCommand(line); matched {
			t.Fatal("ordinary read suspended", line)
		}
	}
}
