// Limit the delivery signal to the status needed for a local mail check.
package smtpproof

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// Keep exactly a local wake bit, never the server's reply text. Addresses and
// numbers embedded in free-form text are not enhanced-status signals.
func TestMailRecordsEnhancedStatus(t *testing.T) {
	for _, test := range []struct {
		line   string
		signal bool
	}{
		{line: "550 5.7.26 unauthenticated", signal: true},
		{line: "450 4.7.27", signal: true},
		{line: "550 5.7.27", signal: true},
		{line: "550-5.7.515 rejected\r\n550 5.7.515", signal: true},
		{line: "550 5.7.1 5.7.26"},
		{line: "250 5.7.26"},
		{line: "550 4.7.27"},
		{line: "550 5.7.5150"},
		{line: "550 5.7.27@sender.example"},
	} {
		replies, err := parseReplies([]byte(test.line + "\r\n"))
		if err != nil || len(replies) != 1 {
			t.Fatalf("%s: %v", test.line, err)
		}
		run := &proverRun{job: &sidecar.SmtpProofJob{}}
		run.noteReply(0, replies[0])
		if run.checkMailRecords != test.signal || len(run.replyCodes) != 1 {
			t.Fatalf("signal for %s", test.line)
		}
	}
}
