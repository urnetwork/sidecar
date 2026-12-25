// The planner under the new proof (PROOF-V2.md 12.3c): whole sends whose parts hold hash commitments, planned by
// lengths alone and without the old catalog, and the largest parts it makes against the edge's limit.

package smtpproof

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The relation as the proof, over the hash commitments of the new one.
type testHashWitnessBackend struct {
	*testWitnessBackend
}

func (self *testHashWitnessBackend) hashCommitments() bool {
	return true
}

// As testRunSend, with the new proof's commitments and planner. The catalog is empty, so that a size still read from
// it fails the send.
func testRunHashSend(t *testing.T, leg *testTlsLeg, mxSettings *testMxSettings, settings *ProverSettings, job *sidecar.SmtpProofJob) *testSend {
	t.Helper()
	settings.Proof.Shapes = nil
	backend := &testHashWitnessBackend{testWitnessBackend: newTestWitnessBackend()}
	send := testRunSendWith(t, leg, mxSettings, settings, job, backend, backend)
	send.backend = backend.testWitnessBackend
	return send
}

func TestTheNewPlannersPartsFollowTheSend(t *testing.T) {
	// a key part, a group for every 64 commands, MAIL among the first, and one part over any header block
	for _, leg := range testTlsLegs() {
		for _, c := range []struct {
			recipientCount int
			headerBytes    int
			parts          int
		}{
			{recipientCount: 1, headerBytes: 831, parts: 3},
			{recipientCount: 1, headerBytes: 16383, parts: 3},
			{recipientCount: 63, headerBytes: 4095, parts: 3},
			{recipientCount: 64, headerBytes: 4095, parts: 4},
			{recipientCount: 100, headerBytes: 16383, parts: 4},
		} {
			name := fmt.Sprintf("%s, %d recipients, a header block of %d octets", leg.name, c.recipientCount, c.headerBytes)
			job := testPlanJob(t, c.recipientCount, c.headerBytes, "a body line\r\n")
			send := testRunHashSend(t, leg, testMxDefaults(), DefaultProverSettings(), job)
			testExpectOneTransaction(t, leg, send, job)
			if len(send.edge.parts) != c.parts {
				t.Errorf("%s: %d parts, want %d", name, len(send.edge.parts), c.parts)
			}
			for _, statement := range send.backend.statements {
				if bound := partBitBound(statement); partWitnessBitMaxCount < bound {
					t.Errorf("%s: part %d: up to %d witness bits", name, statement.index, bound)
				}
			}
		}
	}
}

func TestTheNewPlannerCutsDataAtItsRecordSize(t *testing.T) {
	// 100 KiB in all: the key, the envelope and the header block, then a part each 8 KiB of the 98,305 body octets,
	// 13; and an empty body, whose one part opens the end mark and QUIT
	line := "a line of the body, whole, no dot first, ending CRLF as DATA's lines do\r\n"
	for _, leg := range testTlsLegs() {
		for _, c := range []struct {
			messageBytes int
			parts        int
		}{
			{messageBytes: 100 * 1024, parts: 3 + 13},
			{messageBytes: 4095, parts: 3 + 1},
		} {
			job := testPlanJob(t, 10, 4095, "")
			if left := c.messageBytes - len(job.Message); 0 < left {
				body := strings.Repeat(line, left/len(line)-1)
				body += strings.Repeat("b", left-len(body)-len("\r\n")) + "\r\n"
				job.Message = append(job.Message, body...)
				job.Preamble.MessageByteCount = uint64(len(job.Message))
			}
			settings := DefaultProverSettings()
			settings.ForceData = true
			send := testRunHashSend(t, leg, testMxDefaults(), settings, job)
			testExpectOneTransaction(t, leg, send, job)
			if len(send.edge.parts) != c.parts || send.result.Mode != partModeData {
				t.Errorf("%s: %d octets in %d parts in mode %d, want %d in DATA", leg.name, c.messageBytes, len(send.edge.parts), send.result.Mode, c.parts)
			}
		}
	}
}

func TestTheNewPlannerTakesALongReplyAndABoundedGroup(t *testing.T) {
	leg := testTlsLegs()[0]
	// a reply the old env shape could not hold, which ended the connection in EnvelopeRetry
	mxSettings := testMxDefaults()
	mxSettings.rcptTaken = "250 2.1.5 " + strings.Repeat("x", 1300)
	job := testPlanJob(t, 1, 831, "a body line\r\n")
	testExpectOneTransaction(t, leg, testRunHashSend(t, leg, mxSettings, DefaultProverSettings(), job), job)
	// the job's bound on a group holds, as a retry sets it
	job = testPlanJob(t, 3, 831, "a body line\r\n")
	job.EnvelopeGroupMaxCount = 1
	send := testRunHashSend(t, leg, testMxDefaults(), DefaultProverSettings(), job)
	testExpectOneTransaction(t, leg, send, job)
	if len(send.edge.parts) != 6 {
		t.Errorf("%d parts at one command a group, want key, four env parts and msg", len(send.edge.parts))
	}
}

func TestTheNewPlannersGroupsAreAFunctionOfPublicValues(t *testing.T) {
	// 3.3's K3: replies and addresses that differ in what they say and not in their lengths take the same parts
	leg := testTlsLegs()[0]
	var structures [][]string
	for _, letter := range []string{"a", "b"} {
		var locals []string
		for i := range 80 {
			locals = append(locals, fmt.Sprintf("%s-%015d", letter, i))
		}
		mxSettings := testMxDefaults()
		mxSettings.rcptTaken = "250 2.1.5 Ok, taken: " + strings.Repeat(letter, 5)
		job := testJob("", locals...)
		job.Message = []byte(testHeaderBlockOf(t, 2000) + "a body line\r\n")
		job.Preamble.MessageByteCount = uint64(len(job.Message))
		send := testRunHashSend(t, leg, mxSettings, DefaultProverSettings(), job)
		testExpectOneTransaction(t, leg, send, job)
		structures = append(structures, testPublicParts(send.edge.parts))
	}
	if !slices.Equal(structures[0], structures[1]) {
		t.Errorf("equal lengths, other parts:\n%s\n%s", strings.Join(structures[0], "\n"), strings.Join(structures[1], "\n"))
	}
}

// The largest header, body and envelope parts the planner makes, in each suite: the bound holds, and it leaves room
// under what the edge takes.
func TestTheLargestPlannedPartsStayUnderTheLimit(t *testing.T) {
	ctx := context.Background()
	for _, leg := range testTlsLegs() {
		data := DefaultProverSettings()
		data.ForceData = true
		largest := map[partKind]int{}
		for _, run := range []struct {
			settings *ProverSettings
			body     string
		}{
			{settings: DefaultProverSettings(), body: "a body line\r\n"},
			{settings: data, body: strings.Repeat("a line of 32 octets of body text\r\n", 300)},
		} {
			job := testPlanJob(t, 100, 16383, run.body)
			send := testRunHashSend(t, leg, testMxDefaults(), run.settings, job)
			testExpectOneTransaction(t, leg, send, job)
			for _, statement := range send.backend.statements {
				encoded, err := encodePartStatement(statement)
				if err != nil {
					t.Fatal(err)
				}
				witnessBits, _, _, err := partCost(ctx, DefaultPartVerifySettings(), encoded)
				if err != nil {
					t.Fatalf("%s: %s: %v", leg.name, testFormat(statement), err)
				}
				bound := partBitBound(statement)
				if bound < witnessBits || partWitnessBitMaxCount*3/4 < bound {
					t.Errorf("%s: %s: %d witness bits, the bound %d, the limit %d", leg.name, testFormat(statement), witnessBits, bound, partWitnessBitMaxCount)
				}
				kind := newF2PartCircuit(statement).kind
				largest[kind] = max(largest[kind], witnessBits)
			}
		}
		t.Logf("%s: the most witness bits by kind: %v", leg.name, largest)

		// 64 RCPTs, each of RFC 5321's longest local part and domain
		proof := DefaultProofSettings()
		command := literalRcptPrefix + strings.Repeat("a", proof.LocalMaxByteCount) + "@" + strings.Repeat("b", proof.DomainMaxByteCount) + ">" + literalCrlf
		longest := &partStatement{session: &sessionStatement{suite: leg.suites[0]}, index: 2}
		for range proof.PartRecordMaxCount {
			longest.clientRecords = append(longest.clientRecords, &partRecord{raw: make([]byte, tlsRecordHeaderBytes+tlsExplicitNonceBytes+len(command)+16+tlsInnerTypeBytes)})
		}
		if bound := partBitBound(longest); partWitnessBitMaxCount*3/4 < bound {
			t.Errorf("%s: %d of the longest RCPTs: up to %d witness bits, the limit %d", leg.name, proof.PartRecordMaxCount, bound, partWitnessBitMaxCount)
		}
	}
}

func TestMeasureUnderTheNewProofNeedsNoCatalog(t *testing.T) {
	prover, backend := testMeasuringProver(map[uint16]time.Duration{
		tlsSuiteAes128GcmSha256:        time.Second,
		tlsSuiteChacha20Poly1305Sha256: 2 * time.Second,
	})
	prover.backend = &testClockedHashBackend{testClockedBackend: backend}
	prover.settings.Proof.Shapes = nil
	measure, err := prover.Measure(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(backend.statements) != 2 || measure.UnitTime != 2*time.Second {
		t.Fatalf("%d parts, a unit of %v", len(backend.statements), measure.UnitTime)
	}
	if want := uint64(DefaultProverSettings().DataRecordByteCount / 2); measure.DataBytesPerSecond != want {
		t.Errorf("%d octets a second, want %d", measure.DataBytesPerSecond, want)
	}
	if measure.EnvelopeGroupCount != 64 || measure.HeadByteCount == 0 || measure.HeadByteCount != measure.HeaderRecordByteCount {
		t.Errorf("a send is priced by %+v", measure)
	}
}

// Real proofs through the edge of what the short mail of TestF2ProverSendsOneRealMessageThroughTheEdge leaves out: a
// header block in two records, DATA in several parts, an empty body and two envelope groups.
func TestF2ProverSendsEveryKindOfPartThroughTheEdge(t *testing.T) {
	line := "a line of the body\r\n"
	for _, c := range []struct {
		name           string
		recipientCount int
		body           string
		configure      func(settings *ProverSettings)
		kinds          []partKind
	}{
		{name: "two header records", recipientCount: 1, body: line, configure: func(settings *ProverSettings) {
			settings.testHeaderRecordByteCount = 700
		}, kinds: []partKind{partKindKey, partKindEnvelope, partKindMessage, partKindHeader}},
		{name: "DATA in three body parts", recipientCount: 1, body: strings.Repeat(line, 6), configure: func(settings *ProverSettings) {
			settings.ForceData = true
			settings.testDataRecordByteCount = 50
		}, kinds: []partKind{partKindKey, partKindEnvelope, partKindMessage, partKindBody, partKindBody, partKindBody}},
		{name: "DATA with an empty body", recipientCount: 1, configure: func(settings *ProverSettings) {
			settings.ForceData = true
		}, kinds: []partKind{partKindKey, partKindEnvelope, partKindMessage, partKindBody}},
		{name: "two envelope groups", recipientCount: 3, body: line, configure: func(settings *ProverSettings) {
			settings.EnvelopeGroupMaxCount = 2
		}, kinds: []partKind{partKindKey, partKindEnvelope, partKindEnvelope, partKindMessage}},
	} {
		for _, leg := range testTlsLegs() {
			job := testPlanJob(t, c.recipientCount, 1000, c.body)
			settings := DefaultProverSettings()
			settings.Proof.Shapes = nil
			c.configure(settings)
			verifier := &testF2KindVerifier{}
			start := time.Now()
			send := testRunSendWith(t, leg, testMxDefaults(), settings, job, newF2PartProver(nil), verifier)
			testExpectOneTransaction(t, leg, send, job)
			if !slices.Equal(verifier.kinds, c.kinds) {
				t.Errorf("%s: %s: parts of kinds %v, want %v", c.name, leg.name, verifier.kinds, c.kinds)
			}
			t.Logf("%s: %s: %v", c.name, leg.name, time.Since(start))
		}
	}
}

// testF2Verifier, keeping the kind of each part it accepted.
type testF2KindVerifier struct {
	testF2Verifier
	kinds []partKind
}

func (self *testF2KindVerifier) verifyPart(ctx context.Context, statement *partStatement, proof []byte) error {
	if err := self.testF2Verifier.verifyPart(ctx, statement, proof); err != nil {
		return err
	}
	self.kinds = append(self.kinds, newF2PartCircuit(statement).kind)
	return nil
}
