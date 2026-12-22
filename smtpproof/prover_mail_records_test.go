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

// The proved SMTP exchange must pass the local check bit through a real
// encrypted refusal, without sending any part of the message.
func TestMailRecordsProvedBounce(t *testing.T) {
	for _, sample := range []struct {
		reply   string
		trigger bool
	}{
		{reply: "550 5.7.26 Refused", trigger: true},
		{reply: "450 4.7.27 Deferred", trigger: true},
		{reply: "550 5.7.27 Refused", trigger: true},
		{reply: "550 5.7.515 Refused", trigger: true},
		{reply: "550 5.7.1 5.7.26"},
	} {
		settings := testMxDefaults()
		settings.mailReply = sample.reply
		send := testRunSend(t, testTlsLegs()[0], settings, DefaultProverSettings(), testJob("body\r\n", "bob"))
		if send.err != nil || send.result == nil || send.result.Accepted || send.result.RefusedCode != sample.reply[:3] ||
			send.result.CheckMailRecords != sample.trigger || len(send.mx.transactions()) != 0 {
			t.Fatalf("%q got %+v, %v", sample.reply, send.result, send.err)
		}
	}
}
