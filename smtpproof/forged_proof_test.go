// What a sender without the rules' truth can do under real Groth16 proofs: the rules SPEC.md states in section
// 1 and the cases of its section 8, each broken in a whole captured connection as the sender or its MX could
// break it, sealed again under the connection's own keys. The prover must fail to prove the forged part, and
// no proof made for something else may pass for it (real_proof_export_test.go). Elsewhere these breaks meet
// the relation and gnark's solver; here they meet what the edge runs.
//
// An ordinary run proves on small shapes. SMTPPROOF_REAL_PROOFS=<directory> proves on the production shapes,
// SMTPPROOF_REAL_PROOFS_LEGS naming the legs and modes to run, as "tls13 chacha bdat,tls12 aes data".

package smtpproof_test

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/smtpproof"
)

// Who must refuse a forged connection.
const (
	// The part's proof: the prover can make none, and none made for something else passes.
	forgedRefusedByProof = "proof"
	// No circuit holds a record of that length in that place, so the part is refused before its proof.
	forgedRefusedByShape = "shape"
	// The gate, from public values and its own state.
	forgedRefusedByGate = "gate"
)

// One forged message: a rule broken in an honest connection.
type testForgedMessage struct {
	// The rule, as smtpproof/mutate's table of rules names it.
	rule string
	name string
	// Whether it applies to a leg and mode. Nil is every one.
	applies func(c *testLegCase) bool
	// Whether it starts from a header block in two records, the first cut 5 octets into a field's name.
	splitName bool
	refusedBy string
	// The part refused, where a proof or a shape refuses it.
	part  func(c *testLegCase) uint32
	forge func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture)
}

func testAt(part uint32) func(c *testLegCase) uint32 {
	return func(c *testLegCase) uint32 { return part }
}

// The header block's text in the msg part, and the same rewritten by edit, the declared count and BDAT's own
// command following its length.
func testForgeHeaderBlock(edit func(block string) string) func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
	return func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
		t.Helper()
		before := testMessageHeaderBlock(c, capture)
		testBreakHeaderBlock(t, c, capture, &testHeaderBreak{edit: func(lines []string, preamble *sidecar.SmtpProofPreamble) []string {
			after := edit(strings.Join(lines, ""))
			if after == before {
				t.Fatal("the forgery changes nothing")
			}
			if len(after) < len(before) {
				// testBreakHeaderBlock follows a longer block alone, so a shorter one is filled up
				subject := "Subject: "
				if !strings.Contains(after, subject) {
					t.Fatal("no subject to fill the block with")
				}
				after = strings.Replace(after, subject, subject+strings.Repeat("s", len(before)-len(after)), 1)
			}
			return []string{after}
		}})
	}
}

func testMessageHeaderBlock(c *testLegCase, capture *smtpproof.ExportedCapture) string {
	message := testPartEvents(capture)[3]
	header := 1
	if c.data {
		header = 0
	}
	return string(testRecordContent(c, capture.Witnesses[message].ClientPlaintexts[header]))
}

func testInsertedLine(line string) func(block string) string {
	return func(block string) string { return line + "\r\n" + block }
}

func testReplacedText(old string, new string) func(block string) string {
	return func(block string) string { return strings.Replace(block, old, new, 1) }
}

// The value of a header field in the honest block.
func testChangedField(field string, change func(value string) string) func(block string) string {
	return func(block string) string {
		start := strings.Index(block, "\r\n"+field+": ")
		if start < 0 {
			start = -2
		}
		start += len("\r\n" + field + ": ")
		end := start + strings.Index(block[start:], "\r\n")
		return block[:start] + change(block[start:end]) + block[end:]
	}
}

// Another octet of the same kind in place of the last letter or digit.
func testAnotherLast(value string) string {
	for i := len(value) - 1; 0 <= i; i -= 1 {
		switch {
		case value[i] == 'z' || value[i] == '7':
			return value[:i] + "a" + value[i+1:]
		case 'a' <= value[i] && value[i] < 'z', '0' <= value[i] && value[i] < '7':
			return value[:i] + string(value[i]+1) + value[i+1:]
		}
	}
	return value + "a"
}

func testForgeCommand(part uint32, i int, content func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string) func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
	return func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
		t.Helper()
		event := testPartEvents(capture)[part]
		at := i
		if at < 0 {
			at += len(capture.Events[event].Part.Records)
		}
		honest := string(testRecordContent(c, capture.Witnesses[event].ClientPlaintexts[at]))
		testRewriteClientRecord(t, c, capture, event, at, []byte(content(c, capture, honest)))
	}
}

func testForgeReply(part uint32, i int, content func(c *testLegCase, honest string) string) func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
	return func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
		t.Helper()
		event := testPartEvents(capture)[part]
		honest := string(testRecordContent(c, capture.Witnesses[event].ServerPlaintexts[i]))
		testRewriteServerRecord(t, c, capture, event, i, testServerPlaintext(c, content(c, honest)))
	}
}

func testSwapped(old string, new string) func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string {
	return func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string {
		return strings.Replace(honest, old, new, 1)
	}
}

// The rules' names, as the table of rules gives them.
const (
	forgedOneTransaction  = "at most one transaction"
	forgedSender          = "an envelope sender in the network's envelope domain"
	forgedRecipients      = "exactly `recipient_count` recipients, all at `recipient_domain`"
	forgedByteCount       = "exactly `message_byte_count` octets"
	forgedFrom            = "a From in `header_from_domain`"
	forgedMessageId       = "the declared Message-ID"
	forgedIssued          = "the issued X-UR-Ref and Feedback-ID"
	forgedDkim            = "a DKIM-Signature with the declared `d=` and `s=` covering them"
	forgedSplits          = "Record splits"
	forgedReplay          = "Replayed server replies"
	forgedSecond          = "A pipelined second transaction"
	forgedHeaders         = "Smuggled headers, a second From"
	forgedAcrossRecords   = "A header field name, or the fixed signature's prefix, split across two records"
	forgedBulk            = "A BULK message whose one-click field"
	forgedDataEnd         = "An early or bare-LF DATA end"
	forgedChunking        = "No CHUNKING; CHUNKING only before TLS"
	forgedRefusedCommands = "A refused MAIL or RCPT, mixed recipients"
	forgedReplyCount      = "A reply count the records do not hold"
	forgedNo354           = "No 354"
)

const testForgedDomain = "victim.example"

// A domain of victim.example's own, as long as domain.
func testForgedDomainLike(domain string) string {
	if len(domain) <= len(testForgedDomain)+1 {
		return strings.Repeat("v", len(domain)-len(".example")) + ".example"
	}
	return strings.Repeat("v", len(domain)-len(testForgedDomain)-1) + "." + testForgedDomain
}

func testForgedMessages() []*testForgedMessage {
	header := func(rule string, name string, edit func(block string) string) *testForgedMessage {
		return &testForgedMessage{rule: rule, name: name, refusedBy: forgedRefusedByProof, part: testAt(3), forge: testForgeHeaderBlock(edit)}
	}
	return []*testForgedMessage{
		{rule: forgedOneTransaction, name: "RSET where QUIT belongs, so that the connection goes on", applies: testBdatOnly, refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: testForgeCommand(3, -1, testSwapped("QUIT", "RSET"))},
		{rule: forgedOneTransaction, name: "RSET where DATA belongs", applies: testDataOnly, refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeCommand(2, -1, testSwapped("DATA", "RSET"))},
		{rule: forgedSecond, name: "a second MAIL where the last RCPT belongs", applies: testBdatOnly, refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeCommand(2, -1, func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string {
				mail := "MAIL FROM:<" + "@" + capture.Preamble.EnvelopeDomain + ">\r\n"
				if len(honest) <= len(mail) {
					return mail
				}
				return "MAIL FROM:<" + strings.Repeat("b", len(honest)-len(mail)) + "@" + capture.Preamble.EnvelopeDomain + ">\r\n"
			})},

		{rule: forgedSender, name: "MAIL from another domain of the same length", refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeCommand(2, 0, func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string {
				return strings.Replace(honest, "@"+capture.Preamble.EnvelopeDomain, "@"+testForgedDomainLike(capture.Preamble.EnvelopeDomain), 1)
			})},
		{rule: forgedSender, name: "MAIL with a parameter the edge did not allow", refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeCommand(2, 0, testSwapped(">\r\n", "> SIZE=100\r\n"))},

		{rule: forgedRecipients, name: "RCPT at another domain of the same length", refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeCommand(2, 1, func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string {
				return strings.Replace(honest, "@"+capture.Preamble.RecipientDomain, "@"+testForgedDomainLike(capture.Preamble.RecipientDomain), 1)
			})},
		{rule: forgedRecipients, name: "RCPT routed on by a percent sign", refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeCommand(2, 1, testSwapped("bob@", "bob%"+testForgedDomain+"@"))},
		{rule: forgedRecipients, name: "two recipients in one RCPT", refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeCommand(2, 1, testSwapped("<bob@", "<a@"+testForgedDomain+">,<b@"))},
		{rule: forgedRecipients, name: "one recipient fewer declared than sent", refusedBy: forgedRefusedByGate,
			forge: func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
				capture.Preamble.RecipientCount -= 1
			}},

		{rule: forgedByteCount, name: "BDAT of another count than declared", applies: testBdatOnly, refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: testForgeCommand(3, 0, func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string {
				digit := strings.Index(honest, " LAST") - 1
				return honest[:digit] + string('0'+('9'-honest[digit])) + honest[digit+1:]
			})},
		{rule: forgedByteCount, name: "one octet fewer declared than sent, BDAT's own count as declared", applies: testBdatOnly, refusedBy: forgedRefusedByGate,
			forge: func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
				capture.Preamble.MessageByteCount -= 1
				testRewriteClientRecord(t, c, capture, testPartEvents(capture)[3], 0, []byte(fmt.Sprintf("BDAT %d LAST\r\n", capture.Preamble.MessageByteCount)))
			}},
		{rule: forgedByteCount, name: "one octet fewer declared than sent", applies: testDataOnly, refusedBy: forgedRefusedByGate,
			forge: func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
				capture.Preamble.MessageByteCount -= 1
			}},

		header(forgedFrom, "From in another domain", testChangedField("From", func(value string) string { return "Alice <alice@" + testForgedDomain + ">" })),
		header(forgedFrom, "an address of another domain in From's name", testChangedField("From", func(value string) string { return "x@" + testForgedDomain + " " + value[strings.Index(value, "<"):] })),
		header(forgedFrom, "no From", testReplacedText("From: ", "Form: ")),
		header(forgedHeaders, "a second From", testInsertedLine("From: <x@"+testForgedDomain+">")),
		header(forgedHeaders, "a second From in capitals", testInsertedLine("FROM: <x@"+testForgedDomain+">")),
		header(forgedHeaders, "a second From with a space before its colon", testInsertedLine("From : <x@"+testForgedDomain+">")),
		header(forgedHeaders, "a second From behind a leading dot", testInsertedLine(".From: <x@"+testForgedDomain+">")),
		header(forgedHeaders, "a From continued on a second line", testReplacedText("\r\nTo: ", "\r\n <x@"+testForgedDomain+">\r\nTo: ")),
		header(forgedHeaders, "a second From behind a bare LF", testReplacedText("Subject: ", "Subject:\nFrom: <x@"+testForgedDomain+">\r\nX-Rest: ")),
		header(forgedHeaders, "a bare CR", testReplacedText("Subject: ", "Subject:\r")),
		header(forgedHeaders, "an end of the header block before its end", testReplacedText("Subject: ", "\r\nSubject: ")),

		header(forgedMessageId, "another Message-ID", testChangedField("Message-ID", func(value string) string { return "<z" + value[2:] })),
		header(forgedMessageId, "a second Message-ID", testInsertedLine("Message-ID: <x@"+testForgedDomain+">")),
		header(forgedMessageId, "no Message-ID", testReplacedText("Message-ID: ", "Message-IX: ")),
		header(forgedIssued, "another X-UR-Ref", testChangedField("X-UR-Ref", testAnotherLast)),
		header(forgedIssued, "no X-UR-Ref", testReplacedText("X-UR-Ref: ", "X-UR-Rex: ")),
		header(forgedIssued, "a second X-UR-Ref", testInsertedLine("X-UR-Ref: 1.x")),
		header(forgedIssued, "another Feedback-ID", testChangedField("Feedback-ID", func(value string) string { return "b" + value[1:] })),
		header(forgedIssued, "no Feedback-ID", testReplacedText("Feedback-ID: ", "Feedback-IX: ")),
		header(forgedDkim, "a signature of another domain", testReplacedText("; d=", "; d=x")),
		header(forgedDkim, "a signature under another selector", testReplacedText("; s=", "; s=x")),
		header(forgedDkim, "a signature that leaves X-UR-Ref out", testReplacedText("x-ur-ref:", "")),
		header(forgedDkim, "no signature of the declared form", testReplacedText("DKIM-Signature: ", "DKIM-Signaturx: ")),

		{rule: forgedBulk, name: "a bulk message without the one-click field", refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
				capture.Preamble.Flags |= sidecar.SmtpFlagBulk
			}},
		{rule: forgedBulk, name: "a bulk message whose one-click field is continued", refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
				capture.Preamble.Flags |= sidecar.SmtpFlagBulk
				testForgeHeaderBlock(testInsertedLine("List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n x"))(t, c, capture)
			}},

		{rule: forgedSplits, name: "two commands in one record", refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeCommand(2, 1, func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string {
				domain := capture.Preamble.RecipientDomain
				return "RCPT TO:<b@" + domain + ">\r\nRCPT TO:<c@" + domain + ">\r\n"
			})},
		{rule: forgedSplits, name: "half a command in a record", refusedBy: forgedRefusedByGate,
			forge: testForgeCommand(2, 1, func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string { return honest[:12] })},
		{rule: forgedSplits, name: "a command whose line end is left for the next record", refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeCommand(2, 1, func(c *testLegCase, capture *smtpproof.ExportedCapture, honest string) string {
				return honest[:len(honest)-2]
			})},

		{rule: forgedReplay, name: "MAIL's reply sent again in the place of an RCPT's refusal", refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
				// the witness claims MAIL's 250 for a record that holds a refusal of the same length
				message := testPartEvents(capture)[3]
				honest := slices.Clone(capture.Witnesses[message].ServerPlaintexts)
				reply := string(testRecordContent(c, honest[1]))
				testRewriteServerRecord(t, c, capture, message, 1, testServerPlaintext(c, "550"+reply[3:]))
				capture.Witnesses[message].ServerPlaintexts = honest
			}},
		{rule: forgedReplay, name: "MAIL's reply record itself in an RCPT reply's place", refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
				message := testPartEvents(capture)[3]
				events := testServerApplicationEvents(capture)
				first := int(capture.Events[testPartEvents(capture)[2]].Part.ServerRecordCount)
				capture.Events[events[first+1]].ServerRecord = bytes.Clone(capture.Events[events[first]].ServerRecord)
				plaintexts := slices.Clone(capture.Witnesses[message].ServerPlaintexts)
				plaintexts[1] = plaintexts[0]
				capture.Witnesses[message].ServerPlaintexts = plaintexts
			}},

		{rule: forgedAcrossRecords, name: "a second Message-ID whose name the records' cut splits", splitName: true, refusedBy: forgedRefusedByProof, part: testAt(4), forge: testForgeSplitMessageId},

		{rule: forgedDataEnd, name: "the message's end mark inside the first body record", applies: testDataOnly, refusedBy: forgedRefusedByProof, part: testAt(4),
			forge: testForgeBody(func(length int) string { return strings.Repeat("x", length-5) + "\r\n.\r\n" })},
		{rule: forgedDataEnd, name: "an end mark of bare line feeds", applies: testDataOnly, refusedBy: forgedRefusedByProof, part: testAt(4),
			forge: testForgeBody(func(length int) string { return strings.Repeat("x", length-3) + "\n.\n" })},

		{rule: forgedChunking, name: "BDAT to an MX that does not offer CHUNKING", applies: testBdatOnly, refusedBy: forgedRefusedByProof, part: testAt(2),
			forge: testForgeReply(2, 0, func(c *testLegCase, honest string) string { return strings.Replace(honest, "CHUNKING", "CHUNKINX", 1) })},
		{rule: forgedRefusedCommands, name: "MAIL refused", refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: testForgeReply(3, 0, func(c *testLegCase, honest string) string { return "550" + honest[3:] })},
		{rule: forgedRefusedCommands, name: "one RCPT put off", refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: testForgeReply(3, 1, func(c *testLegCase, honest string) string { return "451" + honest[3:] })},
		{rule: forgedReplyCount, name: "an RCPT's reply that never ends", refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: testForgeReply(3, 1, func(c *testLegCase, honest string) string { return "250-" + honest[4:] })},
		{rule: forgedNo354, name: "DATA refused", applies: testDataOnly, refusedBy: forgedRefusedByProof, part: testAt(3),
			forge: testForgeReply(3, 3, func(c *testLegCase, honest string) string { return "554" + honest[3:] })},
	}
}

// Rewrites the first body record, in its length, and the carry after it as its sender would.
func testForgeBody(content func(length int) string) func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
	return func(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
		t.Helper()
		body := testPartEvents(capture)[4]
		length := len(testRecordContent(c, capture.Witnesses[body].ClientPlaintexts[0]))
		testRewriteClientRecord(t, c, capture, body, 0, []byte(content(length)))
		smtpproof.ExportRecarry(t, capture)
	}
}

// A second Message-ID that no record holds whole: the first record's last 5 octets say "Messa" and the second
// begins with "ge-ID: ", each part's own carry following what its record says.
func testForgeSplitMessageId(t *testing.T, c *testLegCase, capture *smtpproof.ExportedCapture) {
	t.Helper()
	events := testPartEvents(capture)
	header := 1
	if c.data {
		header = 0
	}
	first := string(testRecordContent(c, capture.Witnesses[events[3]].ClientPlaintexts[header]))
	if !strings.HasSuffix(first, "\r\nX-Spa") {
		t.Fatalf("the first header record ends in %q", first[len(first)-10:])
	}
	testRewriteClientRecord(t, c, capture, events[3], header, []byte(strings.TrimSuffix(first, "X-Spa")+"Messa"))
	second := string(testRecordContent(c, capture.Witnesses[events[4]].ClientPlaintexts[0]))
	line := strings.Index(second, "\r\n")
	forged := "ge-ID: <" + "@" + testForgedDomain + ">"
	testRewriteClientRecord(t, c, capture, events[4], 0, []byte("ge-ID: <"+strings.Repeat("x", line-len(forged))+"@"+testForgedDomain+">"+second[line:]))
	smtpproof.ExportRecarry(t, capture)
}

// The legs and modes to run: all of them, or those SMTPPROOF_REAL_PROOFS_LEGS names, separated by commas.
func testProofLegCases(t *testing.T) []*testLegCase {
	t.Helper()
	named := os.Getenv("SMTPPROOF_REAL_PROOFS_LEGS")
	if named == "" || named == "all" {
		return testLegCases()
	}
	cases := []*testLegCase{}
	for _, c := range testLegCases() {
		if slices.Contains(strings.Split(named, ","), c.name) {
			cases = append(cases, c)
		}
	}
	if len(cases) == 0 {
		t.Fatalf("SMTPPROOF_REAL_PROOFS_LEGS names no leg: %q", named)
	}
	return cases
}

// Whether this run takes a table's row i, which applies says which legs it is for, on leg c. An ordinary run of the
// new proof takes each row once, its legs in turn over the rows; SMTPPROOF_REAL_PROOFS_LEGS=all, or the legs it names,
// takes every row on each, in parts beside each other where SMTPPROOF_REAL_PROOFS_PART says so.
func testProofRowRuns(t *testing.T, i int, c *testLegCase, applies func(c *testLegCase) bool) bool {
	t.Helper()
	if applies != nil && !applies(c) || !smtpproof.ExportProofPartTakes(t, i) {
		return false
	}
	if os.Getenv("SMTPPROOF_REAL_PROOFS_LEGS") != "" || !smtpproof.ExportNewProof(t) {
		return true
	}
	legs := []string{}
	for _, each := range testLegCases() {
		if applies == nil || applies(each) {
			legs = append(legs, each.name)
		}
	}
	return legs[i%len(legs)] == c.name
}

// The honest connections a leg's forgeries start from, each with real proofs, proven once.
type testHonestStarts struct {
	c      *testLegCase
	proven map[string]*smtpproof.ExportedHonestProofs
	starts map[string]*smtpproof.ExportedCapture
}

func (self *testHonestStarts) start(t *testing.T, kind string) (*smtpproof.ExportedCapture, *smtpproof.ExportedHonestProofs) {
	t.Helper()
	if self.starts[kind] == nil {
		self.starts[kind] = smtpproof.ExportRealProofCapture(t, kind, self.c.leg, self.c.data)
		self.proven[kind] = smtpproof.ExportProveHonest(t, self.c.name+" "+kind, self.starts[kind])
		self.proven[kind].Other = smtpproof.ExportProveHonest(t, self.c.name+" "+kind+", another connection", smtpproof.ExportRealProofCapture(t, kind, self.c.leg, self.c.data))
	}
	return smtpproof.ExportCloneCapture(self.starts[kind]), self.proven[kind]
}

func TestForgedMessagesFailUnderRealProofs(t *testing.T) {
	smtpproof.ExportNeedRealProofs(t)
	t.Parallel()
	for _, c := range testProofLegCases(t) {
		starts := &testHonestStarts{c: c, proven: map[string]*smtpproof.ExportedHonestProofs{}, starts: map[string]*smtpproof.ExportedCapture{}}
		refused, tried, lies := map[string]int{}, 0, 0
		for i, forged := range testForgedMessages() {
			if !testProofRowRuns(t, i, c, forged.applies) {
				continue
			}
			kind := ""
			if forged.splitName {
				kind = "split name"
			}
			capture, honest := starts.start(t, kind)
			forged.forge(t, c, capture)
			name := fmt.Sprintf("%s: %s: %s", c.name, forged.rule, forged.name)
			forgery := honest.Forge(t, name, capture)
			by := forgedRefusedByGate
			switch {
			case forgery.Accepted:
				t.Errorf("%s: ACCEPTED", name)
				continue
			case forgery.Unprovable:
				by = forgedRefusedByShape
			case forgery.Part != 0:
				by = forgedRefusedByProof
			}
			part := uint32(0)
			if forged.part != nil {
				part = forged.part(c)
			}
			if by != forged.refusedBy || (part != 0 && forgery.Part != part) {
				t.Errorf("%s: refused by the %s at part %d (%v), want the %s at part %d", name, by, forgery.Part, forgery.Gate, forged.refusedBy, part)
			}
			if by == forgedRefusedByProof && forgery.Proofs == 0 {
				t.Errorf("%s: only the sender's private values are forged, which says nothing of the message", name)
			}
			refused[by] += 1
			tried += forgery.Proofs
			lies += forgery.Lies
			t.Logf("%s: refused by the %s at part %d; %d other proofs and %d of its own tried", name, by, forgery.Part, forgery.Proofs, forgery.Lies)
		}
		t.Logf("%s: %d forged messages refused by their proofs, %d for want of a circuit that holds them, %d by the gate; %d proofs made for something else tried, and %d made of the forged values by a prover that doesn't look", c.name, refused[forgedRefusedByProof], refused[forgedRefusedByShape], refused[forgedRefusedByGate], tried, lies)
	}
}

// The mutation table's rows (mutate_test.go) under real proofs: what the relation, the checker and the solver
// refuse there, the prover cannot prove here. Z1's row of the key part needs the derivation, which every key part
// of the new proof holds, and of Groth16's only the production shape.
func TestMutatedWitnessesFailUnderRealProofs(t *testing.T) {
	smtpproof.ExportNeedRealProofs(t)
	t.Parallel()
	derived := smtpproof.ExportRealProofsDeriveKeys(t)
	for _, c := range testProofLegCases(t) {
		starts := &testHonestStarts{c: c, proven: map[string]*smtpproof.ExportedHonestProofs{}, starts: map[string]*smtpproof.ExportedCapture{}}
		public, private, gate, left, lies := 0, 0, 0, 0, 0
		for i, m := range testMutations() {
			if !testProofRowRuns(t, i, c, m.applies) {
				continue
			}
			if m.check == "Z1" && m.part(c).index == 1 && !derived {
				left += 1
				continue
			}
			kind := ""
			if m.splitName {
				kind = "split name"
			} else if m.groups {
				kind = "groups"
			}
			capture, honest := starts.start(t, kind)
			m.mutate(t, c, capture)
			name := fmt.Sprintf("%s, %s: %s", m.check, c.name, m.name)
			forgery := honest.Forge(t, name, capture)
			lies += forgery.Lies
			switch {
			case forgery.Accepted:
				t.Errorf("%s: ACCEPTED", name)
			case m.part == nil:
				if forgery.Part != 0 {
					t.Errorf("%s: part %d's proof was refused, want the gate's own refusal", name, forgery.Part)
				}
				gate += 1
			case forgery.Part != m.part(c).index || forgery.Unprovable:
				t.Errorf("%s: refused at part %d (%v), want %s", name, forgery.Part, forgery.Gate, m.part(c))
			case forgery.PrivateAlone:
				private += 1
			default:
				public += 1
			}
		}
		t.Logf("%s: %d forged statements without a proof, %d true statements the forged private values could not prove, %d refused by the gate, %d left to the production shapes; %d proofs of forged values by a prover that doesn't look, each refused", c.name, public, private, gate, left, lies)
	}
}

// A published carry made again over unchanged records is the one the prover published, so that what ExportRecarry
// gives a forged record is what a prover would.
func TestTheForgersCarriesAreTheProvers(t *testing.T) {
	for _, c := range testLegCases() {
		capture := smtpproof.ExportRealProofCapture(t, "split name", c.leg, c.data)
		again := smtpproof.ExportCloneCapture(capture)
		smtpproof.ExportRecarry(t, again)
		carries := 0
		for i, event := range capture.Events {
			if event.Part == nil || len(event.Part.Carry) == 0 {
				continue
			}
			carries += 1
			if !bytes.Equal(event.Part.Carry, again.Events[i].Part.Carry) || capture.Witnesses[i].CarryInState != again.Witnesses[i].CarryInState {
				t.Errorf("%s: part %d's carry differs", c.name, event.Part.Index)
			}
		}
		if carries < 2 {
			t.Errorf("%s: %d carries", c.name, carries)
		}
	}
}

func TestEveryPublicInputCountsUnderRealProofs(t *testing.T) {
	smtpproof.ExportNeedRealProofs(t)
	t.Parallel()
	for _, c := range testProofLegCases(t) {
		starts := &testHonestStarts{c: c, proven: map[string]*smtpproof.ExportedHonestProofs{}, starts: map[string]*smtpproof.ExportedCapture{}}
		_, honest := starts.start(t, "")
		t.Logf("%s: %d public inputs, each counts", c.name, honest.ExpectPublicInputsCount(t, c.name))
	}
}

// Each rule a proof decides is broken at least once above.
func TestForgedMessagesBreakEveryProvenRule(t *testing.T) {
	broken := map[string]bool{}
	for _, forged := range testForgedMessages() {
		if forged.refusedBy == forgedRefusedByProof {
			broken[forged.rule] = true
		}
	}
	for _, rule := range []string{
		forgedOneTransaction, forgedSender, forgedRecipients, forgedByteCount, forgedFrom, forgedMessageId, forgedIssued, forgedDkim, forgedSplits, forgedReplay,
		forgedSecond, forgedHeaders, forgedAcrossRecords, forgedBulk, forgedDataEnd, forgedChunking, forgedRefusedCommands, forgedReplyCount, forgedNo354,
	} {
		if !broken[rule] {
			t.Errorf("no forged message breaks %q under a proof", rule)
		}
	}
}
