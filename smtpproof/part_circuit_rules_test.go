// Each part's F2 circuit over the parts of real connections, beside the relation: what an honest sidecar and MX send
// is accepted, and each break an author with the true keys can make is refused.

package smtpproof

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestPartCircuitAcceptsARealEhlo(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		statement, witness := capture.part(t, 1)
		if err := testPartSolved(statement, witness); err != nil {
			t.Errorf("%s: %v", leg.name, err)
		}
	}
}

func TestPartCircuitRefusesWhatTheRelationRefuses(t *testing.T) {
	t.Parallel()
	// the same mutated witnesses as relation_test.go, through the circuit
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)

		// Z2: a ciphertext that does not hold the claimed record
		statement, witness := capture.part(t, 1)
		record := statement.clientRecords[0]
		record.raw[len(record.raw)-tlsAeadTagBytes-2] ^= 1
		if err := testPartSolved(statement, witness); err == nil {
			t.Errorf("%s: Z2: accepted", leg.name)
		}

		// Z2 and Z1's substituted key. Part 1's circuit makes the keys from the secret and reads no key of the
		// witness, so there another secret; a later part's keys are the ones that C holds
		statement, witness = capture.part(t, 1)
		if statement.session.version == tlsVersion13 {
			witness.handshakeSecret[0] ^= 1
		} else {
			witness.masterSecret[0] ^= 1
		}
		if err := testPartSolved(statement, witness); err == nil {
			t.Errorf("%s: a substituted secret: accepted", leg.name)
		}
		statement, witness = capture.part(t, 2)
		witness.clientKey[0] ^= 1
		if err := testPartSolved(statement, witness); err == nil {
			t.Errorf("%s: a substituted key: accepted", leg.name)
		}

		if statement.session.version == tlsVersion13 {
			// Z2: a record at another sequence number. 1.2 carries its nonce in the record. A record's role
			// is its position, so EHLO at another has no template, and the part is refused before any proof
			statement, witness = capture.part(t, 1)
			statement.clientRecords[0].seq += 1
			if err := testPartSolved(statement, witness); err == nil {
				t.Errorf("%s: another sequence number: accepted", leg.name)
			}

			// Z3: another inner type, authored under the true key. 1.2 has none
			statement, witness = capture.part(t, 1)
			plaintext := witness.clientPlaintexts[0]
			plaintext[len(plaintext)-1] = tlsRecordHandshake
			testSeal(t, statement, statement.clientRecords[0], witness.clientKey, witness.clientIv, plaintext)
			if err := testPartSolved(statement, witness); err == nil {
				t.Errorf("%s: Z3: accepted", leg.name)
			}
		}

		// Z4: another HELO name of the same length, so the record still fits its template
		statement, witness = capture.part(t, 1)
		other := []byte("EHLO " + "x" + testHeloName[1:] + "\r\n")
		testAuthorClientRecord(t, statement, witness, 0, other)
		if err := testPartSolved(statement, witness); err == nil {
			t.Errorf("%s: Z4: accepted", leg.name)
		}
	}
}

func TestPartCircuitChecksALocalPartsOctets(t *testing.T) {
	t.Parallel()
	// MAIL's template, whose local part is the sender's and whose octets the circuit holds to Z4's set
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		solve := func(content string) error {
			t.Helper()
			statement, witness := capture.part(t, 2)
			testAuthorClientRecord(t, statement, witness, 0, []byte(content))
			return testPartSolved(statement, witness)
		}
		suffix := "@" + testEnvelopeDomain + ">\r\n"
		if err := solve("MAIL FROM:<bounce-1" + suffix); err != nil {
			t.Errorf("%s: an honest MAIL: %v", leg.name, err)
		}
		for _, local := range []string{"a,b", "a b", "a>b", "a@b", "a%b", "a!b", "a\rb", "a\x00b", "a\xc3b"} {
			if err := solve("MAIL FROM:<" + local + suffix); err == nil {
				t.Errorf("%s: local part %q: accepted", leg.name, local)
			}
		}
	}
}

func TestEnvelopeCircuitAcceptsARealEhloReply(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		statement, witness := capture.part(t, 2)
		if err := testPartSolved(statement, witness); err != nil {
			t.Errorf("%s: %v", leg.name, err)
		}
	}
}

func TestEnvelopeCircuitAgreesWithTheRelationOnReplies(t *testing.T) {
	t.Parallel()
	// Z7-Z9 differentially: each stream goes through the reference relation and the circuit, and both
	// must give the same answer. The stream is the EHLO reply, as the MX might have sent it.
	cases := []struct {
		name    string
		content string
		accept  bool
	}{
		{name: "chunking offered", content: "250-mx\r\n250-PIPELINING\r\n250-CHUNKING\r\n250 OK\r\n", accept: true},
		{name: "chunking last", content: "250-mx\r\n250 CHUNKING\r\n", accept: true},
		{name: "chunking in lower case", content: "250-mx\r\n250 chunking\r\n", accept: true},
		{name: "chunking in mixed case", content: "250-mx\r\n250-ChUnKiNg\r\n250 OK\r\n", accept: true},
		{name: "chunking absent", content: "250-mx\r\n250-PIPELINING\r\n250 OK\r\n"},
		{name: "chunking in the MX's name line", content: "250-CHUNKING\r\n250 OK\r\n"},
		{name: "chunking inside a longer keyword", content: "250-mx\r\n250-XCHUNKING\r\n250 OK\r\n"},
		{name: "a keyword starting with chunking", content: "250-mx\r\n250-CHUNKINGX\r\n250 OK\r\n"},
		{name: "a keyword only Unicode folds to chunking", content: "250-mx\r\n250-CHUN\u212aING\r\n250 OK\r\n"},
		{name: "a one-line reply", content: "250 mx\r\n"},
		{name: "another code", content: "251-mx\r\n250-CHUNKING\r\n250 OK\r\n"},
		{name: "another code on the last line", content: "250-mx\r\n250-CHUNKING\r\n251 OK\r\n"},
		{name: "a refusal", content: "550 no\r\n"},
		{name: "two replies", content: "250-mx\r\n250 CHUNKING\r\n250 OK\r\n"},
		{name: "a truncated reply", content: "250-mx\r\n250 CHUNKING"},
		{name: "a reply ending inside a multiline", content: "250-mx\r\n250-CHUNKING\r\n"},
		{name: "a bare LF", content: "250-mx\n250 CHUNKING\r\n"},
		{name: "a bare CR", content: "250-mx\r250 CHUNKING\r\n"},
		{name: "a malformed code", content: "25x-mx\r\n250 CHUNKING\r\n"},
		{name: "a malformed separator", content: "250+mx\r\n250 CHUNKING\r\n"},
	}
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for _, c := range cases {
			statement, witness := capture.part(t, 2)
			statement.serverRecords = statement.serverRecords[:1]
			witness.serverPlaintexts = witness.serverPlaintexts[:1]
			testAuthorServerRecord(t, statement, witness, 0, testServerContent(statement, c.content))
			reference := len(relationCheckPart(statement, witness)) == 0
			if reference != c.accept {
				t.Errorf("%s: %s: the relation says %v", leg.name, c.name, reference)
			}
			if err := testPartSolved(statement, witness); (err == nil) != c.accept {
				t.Errorf("%s: %s: the circuit says %v", leg.name, c.name, err)
			}
		}
	}
}

func TestEnvelopeCircuitAcceptsDataWithoutChunking(t *testing.T) {
	t.Parallel()
	// Z9 binds BDAT alone
	for _, leg := range testTlsLegs() {
		capture := testDataCapture(t, leg)
		statement, witness := capture.part(t, 2)
		statement.serverRecords = statement.serverRecords[:1]
		witness.serverPlaintexts = witness.serverPlaintexts[:1]
		testAuthorServerRecord(t, statement, witness, 0, testServerContent(statement, "250 mx\r\n"))
		if err := testPartSolved(statement, witness); err != nil {
			t.Errorf("%s: %v", leg.name, err)
		}
	}
}

func TestEnvelopeCircuitChecksRecordKinds(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs()[:2] {
		capture := testBdatCapture(t, leg)
		ticket := []byte{tlsHandshakeNewSessionTicket, 0, 0, 0, tlsRecordHandshake}

		// Z7: a ticket before the reply is skipped, and which record it was stays private
		statement, witness := capture.part(t, 2)
		record := &partRecord{seq: statement.serverRecords[0].seq + 1, raw: bytes.Clone(statement.serverRecords[0].raw)}
		reply := witness.serverPlaintexts[0]
		statement.serverRecords = append(statement.serverRecords, record)
		witness.serverPlaintexts = append(witness.serverPlaintexts, nil)
		testAuthorServerRecord(t, statement, witness, 0, ticket)
		testAuthorServerRecord(t, statement, witness, 1, reply)
		if err := testPartSolved(statement, witness); err != nil {
			t.Errorf("%s: a ticket before the reply: %v", leg.name, err)
		}

		// Z7: a KeyUpdate cannot pass as one
		statement, witness = capture.part(t, 2)
		record = &partRecord{seq: statement.serverRecords[0].seq + 1, raw: bytes.Clone(statement.serverRecords[0].raw)}
		reply = witness.serverPlaintexts[0]
		statement.serverRecords = append(statement.serverRecords, record)
		witness.serverPlaintexts = append(witness.serverPlaintexts, nil)
		testAuthorServerRecord(t, statement, witness, 0, []byte{tlsHandshakeKeyUpdate, 0, 0, 1, 0, tlsRecordHandshake})
		testAuthorServerRecord(t, statement, witness, 1, reply)
		if err := testPartSolved(statement, witness); err == nil {
			t.Errorf("%s: a KeyUpdate: accepted", leg.name)
		}

		// Z7: an alert fits neither kind
		statement, witness = capture.part(t, 2)
		testAuthorServerRecord(t, statement, witness, 0, []byte{1, 0, tlsRecordAlert})
		if err := testPartSolved(statement, witness); err == nil {
			t.Errorf("%s: an alert: accepted", leg.name)
		}

		// Z1 and Z7: the MX's replies open only under its key
		statement, witness = capture.part(t, 2)
		witness.serverKey = bytes.Clone(witness.serverKey)
		witness.serverKey[0] ^= 1
		if err := testPartSolved(statement, witness); err == nil {
			t.Errorf("%s: a substituted server key: accepted", leg.name)
		}
	}
}

func TestEnvelopeCircuitAgreesWithTheRelationOnSplitReplies(t *testing.T) {
	t.Parallel()
	// a reply may split anywhere for Z8, and only inside the keyword's window for Z9
	cases := []struct {
		name     string
		contents []string
		accept   bool
	}{
		{name: "split before the keyword's line", contents: []string{"250-mx\r\n250-PIPE", "LINING\r\n250-CHUNKING\r\n250 OK\r\n"}, accept: true},
		{name: "split inside the keyword", contents: []string{"250-mx\r\n250-CHUN", "KING\r\n250 OK\r\n"}},
		{name: "split at the keyword's line", contents: []string{"250-mx\r\n", "250-CHUNKING\r\n250 OK\r\n"}},
		{name: "split after the keyword", contents: []string{"250-mx\r\n250-CHUNKING", "\r\n250 OK\r\n"}},
	}
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for _, c := range cases {
			statement, witness := testEhloRecords(t, capture, c.contents...)
			if reference := len(relationCheckPart(statement, witness)) == 0; reference != c.accept {
				t.Errorf("%s: %s: the relation says %v", leg.name, c.name, reference)
			}
			if err := testPartSolved(statement, witness); (err == nil) != c.accept {
				t.Errorf("%s: %s: the circuit says %v", leg.name, c.name, err)
			}
		}
	}
}

func TestEnvelopeCircuitRefusesAReplayAndAPaddedRecord(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)

		// the honest twin of both
		statement, witness := capture.part(t, 2)
		if err := testPartSolved(statement, witness); err != nil {
			t.Fatalf("%s: %v", leg.name, err)
		}

		if statement.session.version == tlsVersion13 {
			// a record the MX really sent, at a sequence number it did not send it: 1.2 carries its nonce
			// in the record, and the MX's own tag refuses a replay there
			statement, witness = capture.part(t, 2)
			statement.serverRecords[0].seq += 1
			if err := testPartSolved(statement, witness); err == nil {
				t.Errorf("%s: a replayed record: accepted", leg.name)
			}

			// Z7: padding moves the type octet off the record's last position
			statement, witness = capture.part(t, 2)
			padded := append(bytes.Clone(witness.serverPlaintexts[0]), 0, 0)
			testAuthorServerRecord(t, statement, witness, 0, padded)
			testExpectOnly(t, leg.name, statement, witness, checkZ7)
			if err := testPartSolved(statement, witness); err == nil {
				t.Errorf("%s: a padded record: accepted", leg.name)
			}
		}
	}
}

func TestEnvelopeCircuitFindsNoKeywordInsideATicket(t *testing.T) {
	t.Parallel()
	// a ticket's octets are skipped, so they are no part of the reply Z9 reads, and whatever a ticket
	// holds cannot stand in for the keyword the EHLO reply lacks
	for _, leg := range testTlsLegs()[:2] {
		capture := testBdatCapture(t, leg)
		statement, witness := capture.part(t, 2)
		statement.serverRecords = append(statement.serverRecords[:1], &partRecord{seq: statement.serverRecords[0].seq + 1, raw: bytes.Clone(statement.serverRecords[0].raw)})
		witness.serverPlaintexts = append(witness.serverPlaintexts[:1], nil)
		ticket := append([]byte{tlsHandshakeNewSessionTicket, 0, 0, 16}, []byte("\r\n250-CHUNKING\r\n")...)
		testAuthorServerRecord(t, statement, witness, 0, append(ticket, tlsRecordHandshake))
		testAuthorServerRecord(t, statement, witness, 1, testServerContent(statement, "250-mx\r\n250 OK\r\n"))
		testExpectOnly(t, leg.name, statement, witness, checkZ9)
		if err := testPartSolved(statement, witness); err == nil {
			t.Errorf("%s: the circuit took a ticket's octets for the keyword", leg.name)
		}

		// the same reply with the keyword in it is what the check is for
		testAuthorServerRecord(t, statement, witness, 1, testServerContent(statement, "250-mx\r\n250 CHUNKING\r\n"))
		if err := testPartSolved(statement, witness); err != nil {
			t.Errorf("%s: a ticket beside a reply that offers it: %v", leg.name, err)
		}
	}
}

func TestEnvelopeCircuitChecksTheEnvelope(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		cases := []struct {
			name    string
			record  int
			content string
		}{
			{name: "a local part with a comma", record: 1, content: "RCPT TO:<a,b@" + testRecipientDomain + ">\r\n"},
			{name: "a percent route", record: 1, content: "RCPT TO:<a%b@" + testRecipientDomain + ">\r\n"},
			{name: "a same-length domain", record: 1, content: "RCPT TO:<bob@" + "x" + testRecipientDomain[1:] + ">\r\n"},
			{name: "a same-length sender domain", record: 0, content: "MAIL FROM:<bounce-1@x" + testEnvelopeDomain[1:] + ">\r\n"},
		}
		for _, c := range cases {
			statement, witness := capture.part(t, 2)
			testAuthorClientRecord(t, statement, witness, c.record, []byte(c.content))
			if err := testPartSolved(statement, witness); err == nil {
				t.Errorf("%s: %s: accepted", leg.name, c.name)
			}
		}
	}
}

func TestMessageCircuitAcceptsARealMessage(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		statement, witness := capture.part(t, 3)
		if err := testPartSolved(statement, witness); err != nil {
			t.Errorf("%s: %v", leg.name, err)
		}
	}
}

func TestMessageCircuitAgreesWithTheRelationOnHeaders(t *testing.T) {
	t.Parallel()
	// Z5 differentially: every smuggled header is refused by the relation and by the circuit alike
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for _, c := range testSmuggledHeaders(t) {
			statement, witness := capture.part(t, 3)
			testAuthorHeaderBlock(t, statement, witness, c.block)
			if failures := relationCheckPart(statement, witness); len(failures) != 1 || failures[0].check != checkZ5 {
				t.Errorf("%s: %s: the relation says %v", leg.name, c.name, failures)
			}
			// must reach the circuit: a statement refused in public would prove nothing of the scan
			if refusal := newF2PartCircuit(statement).refusal; refusal != nil {
				t.Errorf("%s: %s: refused before the circuit: %v", leg.name, c.name, refusal)
			}
			if err := testPartSolved(statement, witness); err == nil {
				t.Errorf("%s: %s: the circuit accepted", leg.name, c.name)
			}
		}
	}
}

func TestMessageCircuitRefusesAHostileFrom(t *testing.T) {
	t.Parallel()
	// a second address beside the network's own, in every place of the From line
	header := testHeaderBlock()
	fromLine := "From: Alice Example <alice@" + testNetworkDomain + ">\r\n"
	blocks := []string{
		strings.Replace(header, fromLine, "From: <x@victim.example>, <alice@"+testNetworkDomain+">\r\n", 1),
		strings.Replace(header, fromLine, "From: x@victim.example <alice@"+testNetworkDomain+">\r\n", 1),
		strings.Replace(header, fromLine, "From: <x@victim.example> <alice@"+testNetworkDomain+">\r\n", 1),
		strings.Replace(header, fromLine, "From: <alice@"+testNetworkDomain+"> <x@victim.example>\r\n", 1),
	}
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for _, block := range blocks {
			statement, witness := capture.part(t, 3)
			testAuthorHeaderBlock(t, statement, witness, block)
			if refusal := newF2PartCircuit(statement).refusal; refusal != nil {
				t.Errorf("%s: %q: refused before the circuit: %v", leg.name, block[:40], refusal)
			}
			if err := testPartSolved(statement, witness); err == nil {
				t.Errorf("%s: %q: accepted", leg.name, block[:40])
			}
		}
	}
}

func TestMessageCircuitAcceptsFormsAnHonestMessageUses(t *testing.T) {
	t.Parallel()
	header := testHeaderBlock()
	fromLine := "From: Alice Example <alice@" + testNetworkDomain + ">\r\n"
	blocks := []string{
		strings.Replace(header, fromLine, "From: <alice@"+testNetworkDomain+">\r\n", 1),
		strings.Replace(header, fromLine, "From: =?utf-8?q?Al=C3=ADce?= <alice@"+testNetworkDomain+">\r\n", 1),
		strings.Replace(header, "Subject: A synthetic", "Subject: A\r\n synthetic", 1),
		"Received: by example\r\n" + header,
	}
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for i, block := range blocks {
			statement, witness := capture.part(t, 3)
			testAuthorHeaderBlock(t, statement, witness, block)
			if failures := relationCheckPart(statement, witness); len(failures) != 0 {
				t.Fatalf("%s: block %d: %v", leg.name, i, failures)
			}
			if err := testPartSolved(statement, witness); err != nil {
				t.Errorf("%s: block %d: %v", leg.name, i, err)
			}
		}
	}
}

func TestMessageCircuitChecksTheReplies(t *testing.T) {
	t.Parallel()
	// Z8 for pi3: the same streams the relation's tests use
	cases := []struct {
		name    string
		content string
		accept  bool
	}{
		{name: "all accepted", content: "250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n250 2.1.5 Ok\r\n", accept: true},
		{name: "a multiline reply", content: "250-2.1.0 Ok\r\n250 go on\r\n250 2.1.5 Ok\r\n250 2.1.5 Ok\r\n", accept: true},
		{name: "a refused MAIL", content: "550 5.7.1 Refused\r\n250 2.1.5 Ok\r\n250 2.1.5 Ok\r\n"},
		{name: "a refused RCPT", content: "250 2.1.0 Ok\r\n550 5.1.1 Unknown\r\n250 2.1.5 Ok\r\n"},
		{name: "a deferred RCPT", content: "250 2.1.0 Ok\r\n451 4.3.0 Later\r\n250 2.1.5 Ok\r\n"},
		{name: "a missing reply", content: "250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n"},
		{name: "an extra reply", content: "250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n250 2.1.5 Ok\r\n250 Ok\r\n"},
		{name: "a truncated reply", content: "250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n250 2.1"},
	}
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for _, c := range cases {
			statement, witness := capture.part(t, 3)
			statement.serverRecords = statement.serverRecords[:1]
			witness.serverPlaintexts = witness.serverPlaintexts[:1]
			testAuthorServerRecord(t, statement, witness, 0, testServerContent(statement, c.content))
			if reference := len(relationCheckPart(statement, witness)) == 0; reference != c.accept {
				t.Errorf("%s: %s: the relation says %v", leg.name, c.name, reference)
			}
			if err := testPartSolved(statement, witness); (err == nil) != c.accept {
				t.Errorf("%s: %s: the circuit says %v", leg.name, c.name, err)
			}
		}
	}
}

func TestMessageCircuitChecksTheBdatEnd(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		// same-length records, so only their octets differ from what the public template wants
		for _, c := range []struct {
			record  int
			content string
		}{
			{record: 2, content: "RSET\r\n"},
			{record: 0, content: strings.Replace(string(clientContent(capture.statements[2].session.version, capture.witnesses[2].clientPlaintexts[0])), "LAST", "XXXX", 1)},
		} {
			statement, witness := capture.part(t, 3)
			testAuthorClientRecord(t, statement, witness, c.record, []byte(c.content))
			if err := testPartSolved(statement, witness); err == nil {
				t.Errorf("%s: %q: accepted", leg.name, c.content)
			}
		}
	}
}

func TestMessageCircuitChecksDataFraming(t *testing.T) {
	t.Parallel()
	// Z6 differentially: the same smuggled DATA ends as relation_test.go
	cases := []struct {
		name    string
		content string
		accept  bool
	}{
		{name: "whole lines", content: "first\r\nsecond\r\n", accept: true},
		{name: "a dot-stuffed line", content: "first\r\n..\r\n.leading dot\r\n", accept: true},
		{name: "the end mark inside the record", content: "first\r\n.\r\nMAIL FROM:<x@b.example>\r\n"},
		{name: "an end mark at the record's start", content: ".\r\nMAIL FROM:<x@b.example>\r\n"},
		{name: "a bare-LF end", content: "first\n.\nMAIL FROM:<x@b.example>\r\n"},
		{name: "a bare-LF dot before CRLF", content: "first\n.\r\n"},
		{name: "a bare-CR end", content: "first\r.\r\n"},
		{name: "a record ending inside a line", content: "first\r\nunfinished"},
	}
	for _, leg := range testTlsLegs() {
		capture := testDataCapture(t, leg)
		for _, c := range cases {
			// the body's one record, in the last part beside the end mark and QUIT
			statement, witness := capture.part(t, 4)
			testAuthorClientRecord(t, statement, witness, 0, []byte(c.content))
			// the declared count follows the body, so Z6's framing alone decides this
			if reference := relationZ6(statement, witness) == nil; reference != c.accept {
				t.Errorf("%s: %s: the relation says %v", leg.name, c.name, reference)
			}
			if err := testPartSolved(statement, witness); (err == nil) != c.accept {
				t.Errorf("%s: %s: the circuit says %v", leg.name, c.name, err)
			}
		}
	}
}

func TestMessageCircuitRequiresThe354(t *testing.T) {
	t.Parallel()
	for _, leg := range testTlsLegs() {
		capture := testDataCapture(t, leg)
		solve := func(content string) error {
			statement, witness := capture.part(t, 3)
			statement.serverRecords = statement.serverRecords[:1]
			witness.serverPlaintexts = witness.serverPlaintexts[:1]
			testAuthorServerRecord(t, statement, witness, 0, testServerContent(statement, content))
			return testPartSolved(statement, witness)
		}
		if err := solve("250 Ok\r\n250 Ok\r\n250 Ok\r\n354 Go\r\n"); err != nil {
			t.Errorf("%s: an honest 354: %v", leg.name, err)
		}
		for _, content := range []string{"250 Ok\r\n250 Ok\r\n250 Ok\r\n250 Go\r\n", "250 Ok\r\n250 Ok\r\n250 Ok\r\n355 Go\r\n", "250 Ok\r\n250 Ok\r\n354 Go\r\n354 Go\r\n"} {
			if err := solve(content); err == nil {
				t.Errorf("%s: %q: accepted", leg.name, content)
			}
		}
	}
}

func TestVerifierRefusesAPreambleATemplateCouldCarryMoreThan(t *testing.T) {
	// a template is a literal, so a declared value that can end a path or a line would put a command
	// of the sidecar's own into what the circuit then proves
	cases := []struct {
		name     string
		mutation func(preamble *sidecar.SmtpProofPreamble)
	}{
		{name: "no recipient", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.RecipientCount = 0 }},
		{name: "a recipient domain ending the path", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.RecipientDomain = "a.example>\r\nRCPT TO:<victim@other.example"
		}},
		{name: "a recipient domain with a parameter", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.RecipientDomain = "a.example> NOTIFY=NEVER"
		}},
		{name: "an empty recipient domain", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.RecipientDomain = "" }},
		{name: "a label starting with a hyphen", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.RecipientDomain = "-a.example" }},
		{name: "a label ending with a hyphen", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.RecipientDomain = "a-.example" }},
		{name: "an empty label", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.RecipientDomain = "a..example" }},
		{name: "a trailing dot", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.RecipientDomain = "a.example." }},
		{name: "a label past 63 octets", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.RecipientDomain = strings.Repeat("a", 64) + ".example"
		}},
		{name: "a domain past 255 octets", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.RecipientDomain = strings.Repeat("a.", 128) + "example"
		}},
		{name: "a From domain ending the line", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.HeaderFromDomain = "a.example>\r\nX: <b"
		}},
		{name: "a selector with a tag in it", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.DkimSelector = "s1; d=victim.example"
		}},
		{name: "a Message-ID ending the field", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.MessageId = "a@b>\r\nX: <c@d"
		}},
		{name: "a Message-ID with no @", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.MessageId = "ab" }},
		{name: "a Message-ID with two", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.MessageId = "a@b@c" }},
		{name: "an issued reference with a space", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.XUrRef = "1.A B" }},
		{name: "an issued Feedback-ID with a CRLF", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.FeedbackId = "a\r\nb" }},
		// the exact forms of plan-SMTP-small-readings #3 and #4, each broken in one place
		{name: "a reference of another version", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.XUrRef = "2." + strings.TrimPrefix(testXUrRef, "1.")
		}},
		{name: "a reference in upper case", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.XUrRef = strings.ToUpper(testXUrRef) }},
		{name: "a reference one character short", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.XUrRef = testXUrRef[:len(testXUrRef)-1] }},
		{name: "a reference one character long", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.XUrRef = testXUrRef + "a" }},
		{name: "a reference with padding", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.XUrRef = testXUrRef[:len(testXUrRef)-1] + "=" }},
		{name: "a reference outside base32", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.XUrRef = testXUrRef[:len(testXUrRef)-1] + "1" }},
		{name: "a reference with a second spelling", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			// the last character carries three bits, so a set low bit spells the same octets again
			preamble.XUrRef = testXUrRef[:len(testXUrRef)-1] + "5"
		}},
		{name: "a Feedback-ID of another class", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.FeedbackId = "x" + testFeedbackId[1:] }},
		{name: "a Feedback-ID of another tier", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.FeedbackId = "n:x" + testFeedbackId[3:] }},
		{name: "a Feedback-ID with a short token", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.FeedbackId = strings.Replace(testFeedbackId, "h4:", "h:", 1)
		}},
		{name: "a Feedback-ID with a fifth field", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.FeedbackId = testFeedbackId + ":x" }},
		{name: "a Feedback-ID with another sender field", mutation: func(preamble *sidecar.SmtpProofPreamble) {
			preamble.FeedbackId = strings.TrimSuffix(testFeedbackId, "urnetwork") + "other"
		}},
		{name: "an empty HELO name", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.HeloName = "" }},
		{name: "no envelope domain", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.EnvelopeDomain = "" }},
		{name: "no MX host", mutation: func(preamble *sidecar.SmtpProofPreamble) { preamble.MxHost = "" }},
	}
	verifier, err := NewPartVerifier(DefaultVerifierSettings(), func(ctx context.Context, statement []byte, proof []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	keySet := verifier.version
	honest := testJob("x\r\n", "bob").Preamble
	honest.ProofKeySet = keySet
	if _, err := verifier.NewSmtpProofSession(honest); err != nil {
		t.Fatalf("an honest preamble: %v", err)
	}
	for _, c := range cases {
		preamble := testJob("x\r\n", "bob").Preamble
		preamble.ProofKeySet = keySet
		c.mutation(preamble)
		if _, err := verifier.NewSmtpProofSession(preamble); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// D-SMTP-16's BDAT case, a 4 KiB header block and 10 recipients, or in DATA mode the same header block
// and a body of 6,000 octets.
func testSpeedGateJob(mode uint32) (*sidecar.SmtpProofJob, *ProverSettings) {
	settings := DefaultProverSettings()
	body := "a body line\r\n"
	if mode == partModeData {
		settings.ForceData = true
		body = strings.Repeat("a line of body text, whole and ending as a DATA record must\r\n", 100)
	}
	// the single fields and the fixed signature first (SMTP-M9-04's order), then the filler that brings the block to the gate's size
	message := strings.TrimSuffix(testHeaderBlock(), "\r\n") + strings.Repeat("X-Padding: a line of filler to reach the gate's header size\r\n", 58) + "\r\n" + body
	job := testJob("", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9")
	job.Message = []byte(message)
	job.Preamble.MessageByteCount = uint64(len(message))
	return job, settings
}

func TestTheSpeedGatesSendsStayUnderTheEdgesLimit(t *testing.T) {
	// every part of D-SMTP-16's sends is one the edge verifies, on every leg
	for _, leg := range testTlsLegs() {
		for _, mode := range []uint32{partModeBdat, partModeData} {
			job, settings := testSpeedGateJob(mode)
			send := testRunSend(t, leg, testMxDefaults(), settings, job)
			testExpectOneTransaction(t, leg, send, job)
			if send.result.Mode != mode {
				t.Errorf("%s: mode %d, want %d", leg.name, send.result.Mode, mode)
			}
			for _, statement := range send.backend.statements {
				if bound := partBitBound(statement); partWitnessBitMaxCount < bound {
					t.Errorf("%s mode %d: part %d is of up to %d witness bits", leg.name, mode, statement.index, bound)
				}
			}
		}
	}
}

func TestAnEhloReplyWrittenALinePerRecordIsSentAsData(t *testing.T) {
	// a typical post-TLS reply of nine lines, each in a record of its own. The CR LF before CHUNKING is
	// then in another record, so Z9 cannot prove it and the send is DATA (SPEC.md reading 17)
	mxSettings := testMxDefaults()
	mxSettings.keywords = []string{"PIPELINING", "SIZE 10240000", "ETRN", "ENHANCEDSTATUSCODES", "8BITMIME", "DSN", "CHUNKING"}
	mxSettings.ehloLinePerRecord = true
	for _, leg := range testTlsLegs() {
		job, settings := testSpeedGateJob(partModeBdat)
		send := testRunSend(t, leg, mxSettings, settings, job)
		testExpectOneTransaction(t, leg, send, job)
		if send.result.Mode != partModeData {
			t.Errorf("%s: mode %d", leg.name, send.result.Mode)
		}
		for _, statement := range send.backend.statements {
			if bound := partBitBound(statement); partWitnessBitMaxCount < bound {
				t.Errorf("%s: part %d is of up to %d witness bits", leg.name, statement.index, bound)
			}
		}
	}
}
