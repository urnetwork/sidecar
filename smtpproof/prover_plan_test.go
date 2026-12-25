// The planner on fixed inputs (DESIGN-DETAILS 3.2.4, 3.6's SMTP-M9-39 row): whole sends through the prover, the real
// gate and the scripted MX; the envelope in groups, replies too long for the msg part going in env parts of their own,
// groups that follow public values alone, and the message's parts proven several at once and submitted in index order.
// The MX writes each reply in a record of its own. prover_f2_plan_test.go counts the parts.

package smtpproof

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A header block of exactly byteCount octets: testHeaderBlock's fields, where the first record holds them
// (SMTP-M9-04's order), then filler lines to the length.
func testHeaderBlockOf(t *testing.T, byteCount int) string {
	t.Helper()
	base := strings.TrimSuffix(testHeaderBlock(), "\r\n")
	fill := byteCount - len(base) - len("\r\n")
	const prefix = "X-Padding: "
	lineMin := len(prefix) + 1 + len("\r\n")
	if fill != 0 && fill < lineMin {
		t.Fatalf("a header block of %d octets has no room for a filler line", byteCount)
	}
	var block strings.Builder
	block.WriteString(base)
	lineCount := (fill + 77) / 78
	for i := range lineCount {
		size := fill / lineCount
		if i < fill%lineCount {
			size += 1
		}
		block.WriteString(prefix + strings.Repeat("a", size-lineMin+1) + "\r\n")
	}
	block.WriteString("\r\n")
	if block.Len() != byteCount {
		t.Fatalf("a header block of %d octets, want %d", block.Len(), byteCount)
	}
	return block.String()
}

// recipientCount recipients whose RCPT records are each 47 octets, as 3.2.6's table counts them.
func testPlanRecipients(recipientCount int) []string {
	recipients := make([]string, 0, recipientCount)
	for i := range recipientCount {
		recipients = append(recipients, fmt.Sprintf("recipient-%07d", i))
	}
	return recipients
}

// A job of a header block of headerBytes octets, a body, and recipientCount recipients.
func testPlanJob(t *testing.T, recipientCount int, headerBytes int, body string) *sidecar.SmtpProofJob {
	t.Helper()
	job := testJob("", testPlanRecipients(recipientCount)...)
	job.Message = []byte(testHeaderBlockOf(t, headerBytes) + body)
	job.Preamble.MessageByteCount = uint64(len(job.Message))
	return job
}

func TestRcptRecordsAreTheTablesLength(t *testing.T) {
	command := literalRcptPrefix + testPlanRecipients(1)[0] + "@" + testRecipientDomain + ">" + literalCrlf
	if len(command) != 47 {
		t.Fatalf("an RCPT record of %d octets, want 3.2.6's 47", len(command))
	}
}

// Every part the gate verified is one the edge's check has room for, and the MX took the message whole.
func testExpectPlannedSend(t *testing.T, name string, leg *testTlsLeg, send *testSend, job *sidecar.SmtpProofJob) {
	t.Helper()
	testExpectOneTransaction(t, leg, send, job)
	for _, statement := range send.backend.statements {
		if bound := partBitBound(statement); partWitnessBitMaxCount < bound {
			t.Errorf("%s: part %d is of up to %d witness bits", name, statement.index, bound)
		}
	}
}

func TestRepliesThatFitNoMessagePartGoInPartsOfTheirOwn(t *testing.T) {
	// 63 replies of 1,300 octets beside a header block of 16 KiB cost more than the edge takes in one part, so env
	// parts that open no client record cover them, cut at a reply's end, and the msg part covers none
	mxSettings := testMxDefaults()
	mxSettings.rcptTaken = "250 2.1.5 " + strings.Repeat("x", 1300)
	leg := testTlsLegs()[0]
	job := testPlanJob(t, 63, 16383, "a body line\r\n")
	send := testRunSend(t, leg, mxSettings, DefaultProverSettings(), job)
	testExpectPlannedSend(t, "overflow", leg, send, job)
	parts := send.edge.parts
	if len(parts) < 4 {
		t.Fatalf("%d parts, want key, env, one or more over the replies, msg", len(parts))
	}
	envelope, covers, message := parts[1], parts[2:len(parts)-1], parts[len(parts)-1]
	replyCount := uint32(0)
	covered := envelope.ServerRecordCount
	for _, cover := range covers {
		if len(cover.Records) != 0 || cover.ReplyCount == 0 || cover.ServerRecordCount <= covered {
			t.Errorf("an env part over the replies: %+v", cover)
		}
		replyCount += cover.ReplyCount
		covered = cover.ServerRecordCount
	}
	if replyCount != 64 {
		t.Errorf("the parts over the replies count %d, want MAIL's and 63 RCPTs'", replyCount)
	}
	if message.ReplyCount != 0 || message.ServerRecordCount != covered || message.HeaderRecordCount != 1 {
		t.Errorf("the msg part: %+v", message)
	}
}

func TestTheEnvelopeGroupMaxBoundsEachGroup(t *testing.T) {
	// the sender's retry after EnvelopeRetry names one command a group: each env part opens one, and
	// covers the reply to the one before
	leg := testTlsLegs()[0]
	job := testPlanJob(t, 3, 831, "a body line\r\n")
	job.EnvelopeGroupMaxCount = 1
	send := testRunSend(t, leg, testMxDefaults(), DefaultProverSettings(), job)
	testExpectPlannedSend(t, "one a group", leg, send, job)
	parts := send.edge.parts
	if len(parts) != 6 {
		t.Fatalf("%d parts, want key, four env parts and msg", len(parts))
	}
	for i, part := range parts[1:5] {
		want := uint32(1)
		if len(part.Records) != 1 || part.ReplyCount != want {
			t.Errorf("env part %d: %d records, %d replies", i+2, len(part.Records), part.ReplyCount)
		}
	}
	if parts[5].ReplyCount != 1 {
		t.Errorf("the msg part covers %d replies", parts[5].ReplyCount)
	}

	// the settings' bound, where the job names none, does the same at two
	settings := DefaultProverSettings()
	settings.EnvelopeGroupMaxCount = 2
	job = testPlanJob(t, 3, 831, "a body line\r\n")
	send = testRunSend(t, leg, testMxDefaults(), settings, job)
	testExpectPlannedSend(t, "two a group", leg, send, job)
	if len(send.edge.parts) != 4 || len(send.edge.parts[1].Records) != 2 || len(send.edge.parts[2].Records) != 2 {
		t.Errorf("%d parts", len(send.edge.parts))
	}
}

// What the edge sees of a send's parts: every public field, and each record's length.
func testPublicParts(parts []*sidecar.SmtpProofPart) []string {
	var publics []string
	for _, part := range parts {
		var lengths []int
		for _, record := range part.Records {
			lengths = append(lengths, len(record))
		}
		publics = append(publics, fmt.Sprintf("index %d mode %d records %d-%d %v last %t server %d replies %d k %d key %d carry %d",
			part.Index, part.Mode, part.FirstRecord, part.LastRecord, lengths, part.Last, part.ServerRecordCount,
			part.ReplyCount, part.HeaderRecordCount, len(part.KeyCommitment), len(part.Carry)))
	}
	return publics
}

func TestTheResultCarriesEveryReplyCode(t *testing.T) {
	leg := testTlsLegs()[0]
	job := testJob("one line\r\n", "bob", "carol")
	send := testRunSend(t, leg, testMxDefaults(), DefaultProverSettings(), job)
	testExpectOneTransaction(t, leg, send, job)
	// EHLO's, MAIL's, each RCPT's and the message's, in the order read
	if !slices.Equal(send.result.ReplyCodes, []uint32{250, 250, 250, 250, 250}) || !slices.Equal(send.result.RecipientReplyCodes, []uint32{250, 250}) {
		t.Errorf("codes %v, recipients %v", send.result.ReplyCodes, send.result.RecipientReplyCodes)
	}

	// a refused recipient is named beside the one taken
	mxSettings := testMxDefaults()
	mxSettings.rcptReplies["carol"] = "550 5.1.1 No such user"
	job = testJob("one line\r\n", "bob", "carol", "dave")
	send = testRunSend(t, leg, mxSettings, DefaultProverSettings(), job)
	if send.err != nil || send.result.RefusedCode != "550" {
		t.Fatalf("%+v, %v", send.result, send.err)
	}
	if !slices.Equal(send.result.RecipientReplyCodes, []uint32{250, 550, 250}) || !slices.Equal(send.result.ReplyCodes, []uint32{250, 250, 250, 550, 250}) {
		t.Errorf("codes %v, recipients %v", send.result.ReplyCodes, send.result.RecipientReplyCodes)
	}

	// without PIPELINING the first refusal sends no more, and a recipient no reply named is 0
	mxSettings.keywords = []string{"CHUNKING"}
	job = testJob("one line\r\n", "bob", "carol", "dave")
	send = testRunSend(t, leg, mxSettings, DefaultProverSettings(), job)
	if send.err != nil || send.result.RefusedCode != "550" {
		t.Fatalf("%+v, %v", send.result, send.err)
	}
	if !slices.Equal(send.result.RecipientReplyCodes, []uint32{250, 550, 0}) {
		t.Errorf("recipients %v", send.result.RecipientReplyCodes)
	}

	// a refused MAIL: with PIPELINING the RCPT went with it and has the MX's answer, and without it the
	// RCPT never went and no recipient is named
	mxSettings = testMxDefaults()
	mxSettings.mailReply = "550 5.7.1 Refused"
	send = testRunSend(t, leg, mxSettings, DefaultProverSettings(), testJob("one line\r\n", "bob"))
	if send.err != nil || send.result.RefusedCode != "550" || !slices.Equal(send.result.RecipientReplyCodes, []uint32{503}) {
		t.Errorf("%+v, %v", send.result, send.err)
	}
	mxSettings.keywords = []string{"CHUNKING"}
	send = testRunSend(t, leg, mxSettings, DefaultProverSettings(), testJob("one line\r\n", "bob"))
	if send.err != nil || send.result.RefusedCode != "550" || send.result.RecipientReplyCodes != nil || !slices.Equal(send.result.ReplyCodes, []uint32{250, 550}) {
		t.Errorf("%+v, %v", send.result, send.err)
	}
}

// Holds the message's proofs until released, and counts how many run at once.
type testConcurrentBackend struct {
	inner   *testWitnessBackend
	target  int
	reached chan struct{}
	release chan struct{}

	stateLock   sync.Mutex
	inFlight    int
	maxInFlight int
	// reached is closed the first time target run at once: a part that starts as another ends reaches it again
	reachedOnce bool
}

func (self *testConcurrentBackend) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	roles, err := partRoles(statement)
	if err != nil {
		return nil, err
	}
	kind, err := partKindOf(statement, roles)
	if err != nil {
		return nil, err
	}
	if kind == partKindMessage || kind == partKindHeader || kind == partKindBody {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.inFlight += 1
			self.maxInFlight = max(self.maxInFlight, self.inFlight)
			if self.inFlight == self.target && !self.reachedOnce {
				self.reachedOnce = true
				close(self.reached)
			}
		}()
		select {
		case <-self.release:
		case <-ctx.Done():
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.inFlight -= 1
		}()
	}
	return self.inner.provePart(ctx, statement, witness)
}

func TestTheMessagesPartsProveTogetherAndGoInIndexOrder(t *testing.T) {
	// a header block of four records is the msg part and three hdr parts, whose statements are complete
	// once their records are sealed, so three prove at once; the gate takes them only in index order, so a
	// send it accepts went in that order
	leg := testTlsLegs()[0]
	settings := DefaultProverSettings()
	settings.ProveConcurrency = 3
	settings.testHeaderRecordByteCount = 1024
	backend := &testConcurrentBackend{inner: newTestWitnessBackend(), target: 3, reached: make(chan struct{}), release: make(chan struct{})}
	job := testPlanJob(t, 2, 4095, "a body line\r\n")
	sent := make(chan *testSend, 1)
	go func() {
		sent <- testRunSendWith(t, leg, testMxDefaults(), settings, job, backend, backend.inner)
	}()
	select {
	case <-backend.reached:
	case <-time.After(time.Minute):
		t.Fatal("three of the message's parts never proved at once")
	}
	close(backend.release)
	send := <-sent
	send.backend = backend.inner
	testExpectPlannedSend(t, "three at once", leg, send, job)
	if backend.maxInFlight != 3 {
		t.Errorf("%d proofs at once, want 3", backend.maxInFlight)
	}
	for i, part := range send.edge.parts {
		if part.Index != uint32(i+1) {
			t.Errorf("part %d went in as %d", i+1, part.Index)
		}
	}
}

func TestEnvelopeGroupSizeFollowsTheRule(t *testing.T) {
	proof := DefaultProofSettings()
	for _, c := range []struct {
		commandCount int
		groupMax     int
		want         int
	}{
		{commandCount: 4, want: 4}, {commandCount: 64, want: 64}, {commandCount: 101, want: 64},
		{commandCount: 101, groupMax: 5, want: 5}, {commandCount: 3, groupMax: 5, want: 3}, {commandCount: 0, want: 0},
	} {
		if got := partEnvelopeGroupSize(proof, c.commandCount, c.groupMax); got != c.want {
			t.Errorf("%d commands under a bound of %d: %d a group, want %d", c.commandCount, c.groupMax, got, c.want)
		}
	}
	for _, c := range []struct {
		settingsMax int
		jobMax      int
		want        int
	}{
		{want: 0}, {settingsMax: 4, want: 4}, {jobMax: 1, want: 1}, {settingsMax: 4, jobMax: 1, want: 1}, {settingsMax: 2, jobMax: 5, want: 2},
	} {
		if got := envelopeGroupMax(c.settingsMax, c.jobMax); got != c.want {
			t.Errorf("max of %d and %d: %d, want %d", c.settingsMax, c.jobMax, got, c.want)
		}
	}
}

func TestReplyCutsFallAtRepliesEnds(t *testing.T) {
	plaintext := func(content string) []byte {
		return append([]byte(content), tlsRecordApplicationData)
	}
	ticket := []byte{tlsHandshakeNewSessionTicket, 0, 0, 0, tlsRecordHandshake}
	plaintexts := [][]byte{
		plaintext("250 2.1.0 Ok\r\n"),
		ticket,
		plaintext("250-first line\r\n"),
		plaintext("250 last line\r\n250 2.1.5 Ok\r\n"),
		plaintext("250 2.1.5"),
		plaintext(" Ok\r\n"),
	}
	want := []int{0, 1, 1, -1, 3, -1, 4}
	if got := replyCuts(tlsVersion13, plaintexts); !slices.Equal(got, want) {
		t.Errorf("cuts %v, want %v", got, want)
	}
}
