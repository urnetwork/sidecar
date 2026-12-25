// Z2 to Z4 in the circuit beside the relation: one command per record, each opened against the
// template its public length fixes (SPEC.md 4.2 and section 5). Every case goes through
// relationCheckPart and the part's F2 circuit alike, and both must give the answer the case expects, so a
// circuit that refuses what the relation accepts, or the reverse, fails here as a bug in one of the two.

package smtpproof

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// What the part's F2 circuit says of a statement and witness: nil when every constraint held.
func testPartSolved(statement *partStatement, witness *partWitness) error {
	accepted, evaluator, circuit := testRunPartCircuit(statement, witness)
	switch {
	case accepted:
		return nil
	case circuit.refusal != nil:
		return circuit.refusal
	}
	return evaluator.Err()
}

// Holds the relation and the circuit to one answer for a statement and witness, and the relation, when
// checks is set, to failing exactly those checks. A statement that is false in public, which the edge
// refuses before any proof (SPEC.md reading 23), counts as the circuit's refusal.
func testCircuitAgrees(t *testing.T, name string, statement *partStatement, witness *partWitness, accept bool, checks ...relationCheck) {
	t.Helper()
	failures := relationCheckPart(statement, witness)
	if (len(failures) == 0) != accept {
		t.Errorf("%s: the relation says %v, want accepted %t", name, failures, accept)
	}
	if 0 < len(checks) {
		var named []relationCheck
		for _, failure := range failures {
			named = append(named, failure.check)
		}
		if fmt.Sprint(named) != fmt.Sprint(checks) {
			t.Errorf("%s: the relation names %v, want %v", name, named, checks)
		}
	}
	if err := testPartSolved(statement, witness); (err == nil) != accept {
		t.Errorf("%s: the circuit says %v, want accepted %t", name, err, accept)
	}
}

// Replaces client record i's whole plaintext, 1.3's type octet and any padding included, under the
// true key: what a malicious sidecar can send.
func testAuthorClientPlaintext(t *testing.T, statement *partStatement, witness *partWitness, i int, plaintext []byte) {
	t.Helper()
	witness.clientPlaintexts[i] = plaintext
	testSeal(t, statement, statement.clientRecords[i], witness.clientKey, witness.clientIv, plaintext)
}

// Recipients' local parts r0, r1 and so on.
func testRecipientLocals(count int) []string {
	locals := make([]string, 0, count)
	for i := range count {
		locals = append(locals, "r"+strconv.Itoa(i))
	}
	return locals
}

func TestEnvelopeCircuitAcceptsOneTenAndSixtyThreeRecipients(t *testing.T) {
	t.Parallel()
	// one, D-SMTP-16's ten, and sixty-three, which with MAIL are the 64 records a part may open. Past one group
	// the envelope goes in groups of parts, the planner's (SMTP-M9-39), so a hundred recipients is no one part's
	for _, count := range []int{1, 10, DefaultProofSettings().PartRecordMaxCount - 1} {
		for _, leg := range testTlsLegs() {
			name := fmt.Sprintf("%s, %d recipients", leg.name, count)
			capture := testCapture(t, leg, testMxDefaults(), DefaultProverSettings(), testJob("one line\r\n", testRecipientLocals(count)...))
			for _, index := range []uint32{1, 2} {
				statement, witness := capture.part(t, index)
				if index == 2 && len(statement.clientRecords) != 1+count {
					t.Fatalf("%s: part 2 opens %d records", name, len(statement.clientRecords))
				}
				testCircuitAgrees(t, fmt.Sprintf("%s, part %d", name, index), statement, witness, true)
			}
		}
	}
}

// One malicious client record, or an honest twin, with what the relation and the circuit must say.
type testRecordCase struct {
	name string
	// Which part, and which of its records, the case rewrites, under the true key.
	index  uint32
	record int
	// The record's content, to which 1.3's type octet is appended, or its whole plaintext.
	content   string
	plaintext []byte
	// The preamble's flags, OR'ed in.
	flags  uint32
	data   bool
	accept bool
	// What the relation must name, when set.
	checks []relationCheck
	// 1.2 has no inner type octet, so padding and other inner types are 1.3's alone.
	tls13Only bool
}

func testRecordCases() []*testRecordCase {
	rcpt := func(path string) string { return "RCPT TO:<" + path + ">\r\n" }
	mail := func(path string, parameters string) string { return "MAIL FROM:<" + path + ">" + parameters + "\r\n" }
	sender := "bounce-1@" + testEnvelopeDomain
	return []*testRecordCase{
		{name: "an honest EHLO", index: 1, record: 0, content: literalEhloPrefix + testHeloName + literalCrlf, accept: true},
		{name: "HELO for EHLO", index: 1, record: 0, content: "HELO " + testHeloName + literalCrlf, checks: []relationCheck{checkZ4}},
		{name: "another HELO name of the same length", index: 1, record: 0, content: literalEhloPrefix + "x" + testHeloName[1:] + literalCrlf, checks: []relationCheck{checkZ4}},

		{name: "an honest RCPT", index: 2, record: 1, content: rcpt("bob@" + testRecipientDomain), accept: true},
		{name: "a second recipient domain of the same length", index: 2, record: 1, content: rcpt("bob@x" + testRecipientDomain[1:]), checks: []relationCheck{checkZ4}},
		{name: "a second recipient domain of another length", index: 2, record: 1, content: rcpt("bob@another-domain.example"), checks: []relationCheck{checkZ4}},
		{name: "a percent route", index: 2, record: 1, content: rcpt("bob%other.example@" + testRecipientDomain), checks: []relationCheck{checkZ4}},
		{name: "a bang route", index: 2, record: 1, content: rcpt("other.example!bob@" + testRecipientDomain), checks: []relationCheck{checkZ4}},
		{name: "a source route", index: 2, record: 1, content: rcpt("@other.example:bob@" + testRecipientDomain), checks: []relationCheck{checkZ4}},
		{name: "a quoted local part", index: 2, record: 1, content: rcpt("\"bob carol\"@" + testRecipientDomain), checks: []relationCheck{checkZ4}},
		{name: "two paths in one RCPT", index: 2, record: 1, content: "RCPT TO:<x@other.example>,<bob@" + testRecipientDomain + ">\r\n", checks: []relationCheck{checkZ4}},
		{name: "two RCPT commands in one record", index: 2, record: 1, content: rcpt("bob@"+testRecipientDomain) + rcpt("carol@"+testRecipientDomain), checks: []relationCheck{checkZ4}},
		{name: "MAIL and RCPT in one record", index: 2, record: 0, content: mail(sender, "") + rcpt("bob@"+testEnvelopeDomain), checks: []relationCheck{checkZ4}},
		{name: "an RCPT in lower case", index: 2, record: 1, content: "rcpt to:<bob@" + testRecipientDomain + ">\r\n", checks: []relationCheck{checkZ4}},
		{name: "a local part of 64 octets", index: 2, record: 1, content: rcpt(strings.Repeat("b", 64) + "@" + testRecipientDomain), accept: true},
		{name: "a local part of 65 octets", index: 2, record: 1, content: rcpt(strings.Repeat("b", 65) + "@" + testRecipientDomain), checks: []relationCheck{checkZ4}},
		{name: "an empty local part", index: 2, record: 1, content: rcpt("@" + testRecipientDomain), checks: []relationCheck{checkZ4}},
		{name: "a padded RCPT", index: 2, record: 1, plaintext: append([]byte(rcpt("bob@"+testRecipientDomain)), tlsRecordApplicationData, 0), checks: []relationCheck{checkZ3, checkZ4}, tls13Only: true},
		{name: "an RCPT of another inner type", index: 2, record: 1, plaintext: append([]byte(rcpt("bob@"+testRecipientDomain)), tlsRecordHandshake), checks: []relationCheck{checkZ3}, tls13Only: true},

		{name: "an honest MAIL", index: 2, record: 0, content: mail(sender, ""), accept: true},
		{name: "a MAIL naming another domain", index: 2, record: 0, content: mail("bounce-1@x"+testEnvelopeDomain[1:], ""), checks: []relationCheck{checkZ4}},
		{name: "a MAIL with a parameter", index: 2, record: 0, content: mail(sender, " SIZE=100"), checks: []relationCheck{checkZ4}},
		{name: "REQUIRETLS without the flag", index: 2, record: 0, content: mail(sender, literalRequireTls), checks: []relationCheck{checkZ4}},
		{name: "REQUIRETLS with the flag", index: 2, record: 0, content: mail(sender, literalRequireTls), flags: preambleFlagRequireTls, accept: true},
		{name: "the flag without REQUIRETLS", index: 2, record: 0, content: mail(sender, ""), flags: preambleFlagRequireTls, checks: []relationCheck{checkZ4}},
		{name: "the flag with another parameter beside REQUIRETLS", index: 2, record: 0, content: mail(sender, literalRequireTls+" SIZE=1"), flags: preambleFlagRequireTls, checks: []relationCheck{checkZ4}},

		{name: "an honest DATA", index: 2, record: 3, content: literalData, data: true, accept: true},
		{name: "DATB for DATA", index: 2, record: 3, content: "DATB\r\n", data: true, checks: []relationCheck{checkZ4}},
		{name: "DATA in lower case", index: 2, record: 3, content: "data\r\n", data: true, checks: []relationCheck{checkZ4}},
		{name: "RSET in DATA's place", index: 2, record: 3, content: "RSET\r\n", data: true, checks: []relationCheck{checkZ4}},
		{name: "a second MAIL in DATA's place", index: 2, record: 3, content: mail(sender, ""), data: true, checks: []relationCheck{checkZ4}},

		{name: "RSET in QUIT's place", index: 3, record: 2, content: "RSET\r\n", checks: []relationCheck{checkZ6}},
	}
}

func TestRecordCircuitAgreesWithTheRelation(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		captures := map[bool]*testCapturedParts{false: testBdatCapture(t, leg), true: testDataCapture(t, leg)}
		for _, c := range testRecordCases() {
			if c.tls13Only && leg.suites[0] == tlsSuiteEcdheEcdsaAes128GcmSha256 {
				continue
			}
			statement, witness := captures[c.data].part(t, c.index)
			statement.session.preamble.flags |= c.flags
			if c.plaintext != nil {
				testAuthorClientPlaintext(t, statement, witness, c.record, bytes.Clone(c.plaintext))
			} else {
				testAuthorClientRecord(t, statement, witness, c.record, []byte(c.content))
			}
			testCircuitAgrees(t, leg.name+": "+c.name, statement, witness, c.accept, c.checks...)
		}
	}
}

func TestRecordCircuitChecksTheChunkCount(t *testing.T) {
	t.Parallel()
	// Z4's BDAT n is message_byte_count's decimal: another count of the same length is a literal off,
	// and one of another length no template of that length can hold
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		honest, _ := capture.part(t, 3)
		count := strconv.FormatUint(honest.session.preamble.messageByteCount, 10)
		changed := count[:len(count)-1] + string('0'+(count[len(count)-1]-'0'+1)%10)
		for _, c := range []struct {
			name    string
			content string
			accept  bool
		}{
			{name: "the declared count", content: literalBdatPrefix + count + literalBdatSuffix, accept: true},
			{name: "another count of the same length", content: literalBdatPrefix + changed + literalBdatSuffix},
			{name: "the count with a leading zero", content: literalBdatPrefix + "0" + count + literalBdatSuffix},
			{name: "the count one octet short", content: literalBdatPrefix + count[1:] + literalBdatSuffix},
			{name: "a chunk that is not the last", content: literalBdatPrefix + count + " LAZT\r\n"},
		} {
			statement, witness := capture.part(t, 3)
			testAuthorClientRecord(t, statement, witness, 0, []byte(c.content))
			testCircuitAgrees(t, leg.name+": "+c.name, statement, witness, c.accept)
		}
	}
}

func TestRecordTemplatesHoldALocalPartOfOneToSixtyFourOctets(t *testing.T) {
	// SPEC.md section 5: a record whose length leaves the local part outside 1 to 64 octets has no
	// template, and the edge refuses the part before verifying anything
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for _, c := range []struct {
			local  int
			assign bool
		}{
			{local: 0},
			{local: 1, assign: true},
			{local: 64, assign: true},
			{local: 65},
		} {
			statement, witness := capture.part(t, 2)
			testAuthorClientRecord(t, statement, witness, 1, []byte("RCPT TO:<"+strings.Repeat("b", c.local)+"@"+testRecipientDomain+">\r\n"))
			if refusal := newF2PartCircuit(statement).refusal; (refusal == nil) != c.assign {
				t.Errorf("%s: a %d-octet local part: the edge's check says %v", leg.name, c.local, refusal)
			}
			if err := testPartSolved(statement, witness); (err == nil) != c.assign {
				t.Errorf("%s: a %d-octet local part: the circuit says %v", leg.name, c.local, err)
			}
			if failures := relationCheckPart(statement, witness); (len(failures) == 0) != c.assign {
				t.Errorf("%s: a %d-octet local part: the relation says %v", leg.name, c.local, failures)
			}
		}
	}
}
