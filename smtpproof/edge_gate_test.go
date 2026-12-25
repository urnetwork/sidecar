// E3 under every order the network can give: client records, server records, parts, a late server
// record and a part that opens no client record over it, interleaved as a fuzzer chooses
// (DESIGN-DETAILS 3.2.5). Whatever the order, a message record goes only behind verified coverage of
// every server record relayed before it, records go in their stream order and only under a verified
// part, no verified part is replaced, and the MAIL record is reported forwarded exactly when it was
// handed out. And the gate's twins of ProofParts.tla's runs, one test a fence.

package smtpproof

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Where an order is in its run: what has been fed, what has come back.
type testOrderRun struct {
	t        *testing.T
	fixture  *testGateFixture
	gate     *edgeSession
	client   [][]byte
	server   [][]byte
	fedParts int
	// The latest part the gate took, as it was submitted.
	latest *sidecar.SmtpProofPart
	// Records handed back so far, which must be the client's stream in order.
	handed [][]byte
	ended  bool
	// Which relayed server records were the harness's own, a late ticket's stand-ins.
	injectedAt []bool
	// part 2's last record, and the final QUIT's: records between the two are message records.
	envelopeLast uint64
	mailSeq      uint64
	quitSeq      uint64
	firstSeq     uint64
}

func newTestOrderRun(t *testing.T, fixture *testGateFixture) *testOrderRun {
	t.Helper()
	gate := fixture.gate(&testFixedVerifier{})
	next := fixture.replayHandshake(t, gate)
	run := &testOrderRun{
		t:            t,
		fixture:      fixture,
		gate:         gate,
		client:       fixture.clientRecords(next),
		server:       fixture.serverRecords(next),
		envelopeLast: fixture.parts[1].LastRecord,
		mailSeq:      fixture.parts[1].FirstRecord,
		quitSeq:      fixture.parts[len(fixture.parts)-1].LastRecord,
	}
	if fixture.version() == tlsVersion12 {
		run.firstSeq = 1
	}
	// the handshake left server records the gate already holds as application records
	gate.stateLock.Lock()
	run.injectedAt = make([]bool, len(gate.serverRecords))
	gate.stateLock.Unlock()
	return run
}

// Checks what one call handed back, against the gate's state just after it.
func (self *testOrderRun) check(forwarded [][]byte, err error) {
	t := self.t
	t.Helper()
	if self.ended && len(forwarded) != 0 {
		t.Fatalf("%d records passed after the gate ended", len(forwarded))
	}
	if err != nil {
		self.ended = true
		return
	}
	gate := self.gate
	gate.stateLock.Lock()
	covered := gate.coveredServer
	relayed := uint64(len(gate.serverRecords))
	var lastCovered uint64
	for _, part := range gate.parts {
		if 0 < len(part.part.Records) {
			lastCovered = max(lastCovered, part.part.LastRecord)
		}
	}
	gate.stateLock.Unlock()
	for _, record := range forwarded {
		position := len(self.handed)
		if len(self.client) <= position || !bytes.Equal(record, self.client[position]) {
			t.Fatalf("record %d handed out of the stream's order", position)
		}
		seq := self.firstSeq + uint64(position)
		if lastCovered < seq {
			t.Fatalf("record %d passed with no verified part over it", seq)
		}
		// no server record arrives during a call in this one-goroutine harness, so the count after the
		// call is the count before the record went
		if self.envelopeLast < seq && seq < self.quitSeq && covered < relayed {
			t.Fatalf("message record %d passed with %d of %d server records covered", seq, covered, relayed)
		}
		self.handed = append(self.handed, record)
	}
	if mailHanded := self.mailSeq < self.firstSeq+uint64(len(self.handed)); gate.MailForwarded() != mailHanded {
		t.Fatalf("MailForwarded %v with %d records handed", gate.MailForwarded(), len(self.handed))
	}
}

// The relayed position just past the trace's count-th server record, with the harness's own records
// among them: what a fixture part's count is once late records came in between.
func (self *testOrderRun) relayedThrough(count uint64) (uint64, bool) {
	trace := uint64(0)
	for position, injected := range self.injectedAt {
		if trace == count {
			return uint64(position), true
		}
		if !injected {
			trace += 1
		}
	}
	return uint64(len(self.injectedAt)), trace == count
}

// Runs one order: each octet picks the next event.
func (self *testOrderRun) run(choices []byte) {
	for _, choice := range choices {
		switch choice % 7 {
		case 0:
			if len(self.handed) < len(self.client) {
				// records arrive in stream order, so the next is the first not yet fed: the gate holds or
				// hands those it has, and the harness feeds each once
				fed := self.fedClient()
				if fed < len(self.client) {
					self.check(self.gate.ClientRecord(self.client[fed]))
				}
			}
		case 1:
			fed := self.fedServer()
			if fed < len(self.server) {
				self.injectedAt = append(self.injectedAt, false)
				self.check(nil, self.gate.ServerRecord(self.server[fed]))
			}
		case 2:
			// a part only once its server records have been relayed, as an honest prover's is; it covers
			// the late records relayed among them, and takes the next index
			if self.fedParts < len(self.fixture.parts) {
				part := testClonePart(self.fixture.parts[self.fedParts])
				count, relayed := self.relayedThrough(part.ServerRecordCount)
				if relayed {
					self.gate.stateLock.Lock()
					part.Index = uint32(len(self.gate.parts) + 1)
					part.ServerRecordCount = max(count, self.gate.coveredServer)
					self.gate.stateLock.Unlock()
					self.fedParts += 1
					self.latest = part
					self.check(self.gate.VerifyPart(context.Background(), part))
				}
			}
		case 3:
			// a late record from the MX, as a ticket would be, which no part yet covers
			if self.injectedCount() < 3 && 0 < self.fedServer() {
				self.injectedAt = append(self.injectedAt, true)
				self.check(nil, self.gate.ServerRecord(testLateServerRecord(byte(len(self.injectedAt)), 40)))
			}
		case 4:
			// a part that opens no client record, over every late record relayed past the covered count,
			// once part 2 has landed and only late records are uncovered
			self.gate.stateLock.Lock()
			covered := self.gate.coveredServer
			relayed := uint64(len(self.gate.serverRecords))
			landed := len(self.gate.parts)
			nextRecord := self.gate.nextRecord
			self.gate.stateLock.Unlock()
			onlyLate := covered < relayed && 2 <= landed
			for position := covered; onlyLate && position < relayed; position += 1 {
				onlyLate = self.injectedAt[position]
			}
			if onlyLate {
				part := &sidecar.SmtpProofPart{
					SendId:            self.fixture.parts[0].SendId,
					Index:             uint32(landed + 1),
					Mode:              self.fixture.parts[1].Mode,
					FirstRecord:       nextRecord,
					LastRecord:        nextRecord - 1,
					ServerRecordCount: relayed,
					Proof:             []byte{byte(relayed)},
				}
				self.latest = part
				self.check(self.gate.VerifyPart(context.Background(), part))
			}
		case 5:
			// an exact resend of the latest part, which changes nothing
			if self.latest != nil {
				self.check(self.gate.VerifyPart(context.Background(), testClonePart(self.latest)))
			}
		case 6:
			// a stray client record past the stream, such as a close_notify after QUIT
			if self.fedClient() == len(self.client) {
				self.check(self.gate.ClientRecord(tlsFrameRecord(tlsRecordApplicationData, tlsVersion12, make([]byte, 30))))
			}
		}
	}
}

// Client records fed so far: those handed out and those the gate holds.
func (self *testOrderRun) fedClient() int {
	self.gate.stateLock.Lock()
	defer self.gate.stateLock.Unlock()
	return len(self.handed) + len(self.gate.heldRecords)
}

// The harness's own late records fed so far.
func (self *testOrderRun) injectedCount() int {
	count := 0
	for _, injected := range self.injectedAt {
		if injected {
			count += 1
		}
	}
	return count
}

// The trace's server records fed so far, those the handshake left included.
func (self *testOrderRun) fedServer() int {
	self.gate.stateLock.Lock()
	defer self.gate.stateLock.Unlock()
	return len(self.gate.serverRecords) - self.injectedCount()
}

func FuzzEdgeRecordOrder(f *testing.F) {
	// the honest order of a pipelined BDAT and DATA send on each leg, then that order with a late
	// record before the message and a part that opens no record over it, and parts racing ahead of
	// their records
	for leg := range 3 {
		f.Add([]byte{byte(leg), 2, 0, 1, 2, 0, 0, 0, 1, 1, 1, 2, 0, 0, 0, 0, 0, 0, 1, 2, 0, 2, 0, 2, 0, 2, 0})
		f.Add([]byte{byte(leg) | 4, 2, 0, 1, 2, 0, 0, 0, 1, 1, 1, 2, 0, 0, 2, 0, 2, 0, 2, 0, 1, 2, 0, 2, 0})
		f.Add([]byte{byte(leg), 2, 0, 1, 2, 0, 0, 0, 1, 1, 1, 3, 2, 0, 0, 0, 4, 0, 0, 5, 2, 0, 2, 0, 6})
		f.Add([]byte{byte(leg), 0, 0, 0, 0, 0, 0, 0, 2, 1, 2, 1, 1, 1, 2, 1, 2, 2, 2, 2, 2})
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) == 0 {
			return
		}
		fixture := testCachedFixture(t, int(input[0]&3), input[0]&4 != 0)
		newTestOrderRun(t, fixture).run(input[1:])
	})
}

func TestMailForwardedOnlyOnceTheMailRecordIsHanded(t *testing.T) {
	for _, leg := range testTlsLegs() {
		fixture := testBdatGateCapture(t, leg)
		open := testOpen(t, fixture, &testFixedVerifier{})
		if open.gate.MailForwarded() {
			t.Fatalf("%s: forwarded before any part", leg.name)
		}
		open.verifyThrough(t, 2)
		if open.gate.MailForwarded() {
			t.Errorf("%s: forwarded once pi2 verified, before its record came", leg.name)
		}
		if forwarded, err := open.gate.ClientRecord(open.client[0]); err != nil || len(forwarded) != 1 {
			t.Fatalf("%s: EHLO: %d forwarded, %v", leg.name, len(forwarded), err)
		}
		if open.gate.MailForwarded() {
			t.Errorf("%s: forwarded with only EHLO handed", leg.name)
		}
		if forwarded, err := open.gate.ClientRecord(open.client[1]); err != nil || len(forwarded) != 1 {
			t.Fatalf("%s: MAIL: %d forwarded, %v", leg.name, len(forwarded), err)
		}
		if !open.gate.MailForwarded() {
			t.Errorf("%s: MAIL handed and not reported", leg.name)
		}
		// it never turns back, not even once the gate ends
		open.gate.ClientRecord(tlsFrameRecord(tlsRecordHandshake, tlsVersion12, make([]byte, 40)))
		if !open.gate.MailForwarded() {
			t.Errorf("%s: MailForwarded turned false", leg.name)
		}
	}
}

func TestMailForwardedIsNotSetByACutThatTookTheBatch(t *testing.T) {
	// MAIL cleared in the same call that cuts on the next record is never handed out, so it never
	// reaches the MX, and the connection owes no unit for it
	for _, leg := range testTlsLegs() {
		fixture := testBdatGateCapture(t, leg)
		open := testOpen(t, fixture, &testFixedVerifier{})
		open.verifyThrough(t, 1)
		if _, err := open.gate.ClientRecord(open.client[0]); err != nil {
			t.Fatal(err)
		}
		for uint64(len(open.gate.serverRecords)) < fixture.parts[1].ServerRecordCount {
			if err := open.gate.ServerRecord(open.server[0]); err != nil {
				t.Fatal(err)
			}
			open.server = open.server[1:]
		}
		// MAIL honest, the first RCPT tampered, both held for pi2
		tampered := bytes.Clone(open.client[2])
		tampered[len(tampered)-1] ^= 1
		for _, record := range [][]byte{open.client[1], tampered} {
			if forwarded, err := open.gate.ClientRecord(record); err != nil || len(forwarded) != 0 {
				t.Fatalf("%s: %d forwarded before pi2, %v", leg.name, len(forwarded), err)
			}
		}
		forwarded, err := open.gate.VerifyPart(context.Background(), fixture.parts[1])
		testExpectCut(t, leg.name, err)
		if len(forwarded) != 0 || open.gate.MailForwarded() {
			t.Errorf("%s: a cut call handed %d records, MailForwarded %v", leg.name, len(forwarded), open.gate.MailForwarded())
		}
	}
}

func TestE3RefusesAServerRecordCountThatFalls(t *testing.T) {
	// a new part may cover more server records than the last, never fewer: the records it would give
	// up were the reason earlier message records were released
	for _, leg := range testTlsLegs() {
		fixture := testBdatGateCapture(t, leg)
		open := testOpen(t, fixture, &testFixedVerifier{})
		open.verifyThrough(t, 2)
		for uint64(len(open.gate.serverRecords)) < fixture.parts[2].ServerRecordCount {
			if err := open.gate.ServerRecord(open.server[0]); err != nil {
				t.Fatal(err)
			}
			open.server = open.server[1:]
		}
		fallen := *fixture.parts[2]
		fallen.ServerRecordCount = fixture.parts[1].ServerRecordCount - 1
		_, err := open.gate.VerifyPart(context.Background(), &fallen)
		testExpectCheck(t, leg.name, err, checkE3)
	}
}

func TestE3CutsAChunkOneOctetPastNAndPassesOneThatEndsAtN(t *testing.T) {
	// E3 step 4 at its boundary: the relayed body records bring BDAT's chunk to octet n exactly, and
	// pass with QUIT after them; the same records with the last one octet longer pass n by one and cut
	// there, forwarding nothing more
	for _, leg := range testTlsLegs() {
		fixture := testBdatGateCapture(t, leg)
		for _, over := range []bool{false, true} {
			open := testOpen(t, fixture, &testFixedVerifier{})
			open.verifyThrough(t, 3)
			// EHLO, MAIL, RCPT, BDAT and the header block, then the unopened body, then QUIT
			lastBody := len(open.client) - 2
			if lastBody < 5 {
				t.Fatalf("%s: %d client records, no body between the head and QUIT", leg.name, len(open.client))
			}
			handed := 0
			for i, record := range open.client {
				if over && i == lastBody {
					longer := append(bytes.Clone(record), 0)
					size := len(longer) - tlsRecordHeaderBytes
					longer[3], longer[4] = byte(size>>8), byte(size)
					forwarded, err := open.gate.ClientRecord(longer)
					if len(forwarded) != 0 {
						t.Errorf("%s: %d records passed with the chunk one octet past n", leg.name, len(forwarded))
					}
					testExpectCut(t, leg.name, err)
					break
				}
				forwarded, err := open.gate.ClientRecord(record)
				if err != nil {
					t.Fatalf("%s: record %d: %v", leg.name, i, err)
				}
				handed += len(forwarded)
			}
			if over {
				continue
			}
			open.gate.stateLock.Lock()
			chunkOctets, finished := open.gate.chunkOctets, open.gate.finished
			open.gate.stateLock.Unlock()
			if handed != len(open.client) || chunkOctets != open.fixture.preamble.messageByteCount || !finished {
				t.Errorf("%s: %d of %d records handed, chunk at %d of %d, finished %v",
					leg.name, handed, len(open.client), chunkOctets, open.fixture.preamble.messageByteCount, finished)
			}
		}
	}
}

// A part as the sidecar might send it, a copy the test can change.
func testClonePart(part *sidecar.SmtpProofPart) *sidecar.SmtpProofPart {
	clone := *part
	clone.Records = testCloneByteSlices(part.Records)
	clone.KeyCommitment = bytes.Clone(part.KeyCommitment)
	clone.Carry = bytes.Clone(part.Carry)
	return &clone
}

// A gate through part index-1 of a fixture, with every server record the part at index covers relayed,
// and what the gate says to that part changed as mutate changes it.
func testGateVerdictOn(t *testing.T, fixture *testGateFixture, index uint32, verifier partVerifier, mutate func(part *sidecar.SmtpProofPart)) error {
	t.Helper()
	open := testOpen(t, fixture, verifier)
	if 1 < index {
		open.verifyThrough(t, index-1)
	}
	part := testClonePart(fixture.parts[index-1])
	mutate(part)
	for uint64(len(open.gate.serverRecords)) < max(part.ServerRecordCount, fixture.parts[index-1].ServerRecordCount) && 0 < len(open.server) {
		if err := open.gate.ServerRecord(open.server[0]); err != nil {
			t.Fatal(err)
		}
		open.server = open.server[1:]
	}
	_, err := open.gate.VerifyPart(context.Background(), part)
	return err
}

// Fails unless the fence that says words refused. All sixteen refuse as E3 and most breaks run into several of them, so
// the check alone would not tell that one is gone.
func testExpectFence(t *testing.T, name string, err error, words string) {
	t.Helper()
	testExpectCheck(t, name, err, checkE3)
	if err != nil && !strings.Contains(err.Error(), words) {
		t.Errorf("%s: another fence refused: %v, want %q", name, err, words)
	}
}

// A send whose envelope goes a command a group: part 2 opens MAIL, and parts 3 and 4 each an RCPT over the reply to the
// command before.
func testGroupsGateCapture(t *testing.T, leg *testTlsLeg) *testGateFixture {
	t.Helper()
	job := testJob("one line\r\n", "bob", "carol")
	job.EnvelopeGroupMaxCount = 1
	fixture := testGateCapture(t, leg, testMxDefaults(), DefaultProverSettings(), job)
	if len(fixture.parts) != 5 || len(fixture.parts[2].Records) != 1 || fixture.parts[2].ReplyCount != 1 {
		t.Fatalf("%s: %d parts, want key, MAIL, two RCPT and msg", leg.name, len(fixture.parts))
	}
	return fixture
}

// A send whose header block takes two records, as a sidecar may cut it: the single fields and the fixed signature
// first, then fields that bring it past the first record.
func testTwoRecordHeaderGateCapture(t *testing.T, leg *testTlsLeg, data bool) *testGateFixture {
	t.Helper()
	settings := DefaultProverSettings()
	settings.ForceData = data
	settings.testHeaderRecordByteCount = testSplitHeaderByteCount
	job := testJob("", "bob")
	job.Message = []byte(testOrderedHeaderBlock(24) + "one line\r\n")
	job.Preamble.MessageByteCount = uint64(len(job.Message))
	if data {
		job.Preamble.MessageByteCount = uint64(len(dotStuffed(job.Message)))
	}
	fixture := testGateCapture(t, leg, testMxDefaults(), settings, job)
	if fixture.parts[2].HeaderRecordCount != 2 {
		t.Fatalf("%s: the header block takes %d records", leg.name, fixture.parts[2].HeaderRecordCount)
	}
	return fixture
}

func TestGateStep1RefusesAfterTheEndAndHoldsAPartMootOnceTheMxCloses(t *testing.T) {
	leg := testTlsLegs()[0]
	fixture := testBdatGateCapture(t, leg)
	open := testOpen(t, fixture, &testFixedVerifier{})
	open.verifyThrough(t, 1)
	open.gate.ServerClosed()
	if forwarded, err := open.gate.VerifyPart(context.Background(), fixture.parts[1]); err != nil || len(forwarded) != 0 {
		t.Errorf("a part once the MX closed: %d forwarded, %v", len(forwarded), err)
	}
	open = testOpen(t, fixture, &testFixedVerifier{})
	open.gate.end()
	if _, err := open.gate.VerifyPart(context.Background(), fixture.parts[0]); err == nil {
		t.Error("a part after the session ended passed")
	}
}

func TestOpenPartChecksAPartAndLandsNothing(t *testing.T) {
	// the gate's checks before a proof is taken in: they change nothing where the part is sound, and end the gate as
	// VerifyPart's do where it is not
	for _, leg := range testTlsLegs() {
		fixture := testBdatGateCapture(t, leg)
		open := testOpen(t, fixture, &testFixedVerifier{})
		for range 2 {
			if err := open.gate.OpenPart(fixture.parts[0]); err != nil {
				t.Fatalf("%s: %v", leg.name, err)
			}
		}
		if len(open.gate.parts) != 0 || open.gate.nextRecord != open.gate.firstSeq {
			t.Errorf("%s: an opened part landed", leg.name)
		}
		open.verifyThrough(t, 2)
		// a resend of the latest, whose proof VerifyPart tells apart
		if err := open.gate.OpenPart(testClonePart(fixture.parts[1])); err != nil {
			t.Errorf("%s: a resend: %v", leg.name, err)
		}
		changed := testClonePart(fixture.parts[1])
		changed.ServerRecordCount += 1
		testExpectFence(t, leg.name+": a changed resend", open.gate.OpenPart(changed), "changed after it was verified")
		if _, err := open.gate.VerifyPart(context.Background(), fixture.parts[1]); err == nil {
			t.Errorf("%s: the gate goes on after a refusal", leg.name)
		}
		if err := open.gate.OpenPart(fixture.parts[1]); err == nil {
			t.Errorf("%s: a part opens after the end", leg.name)
		}
		open = testOpen(t, fixture, &testFixedVerifier{})
		open.gate.ServerClosed()
		if err := open.gate.OpenPart(fixture.parts[0]); !errors.Is(err, sidecar.ErrSmtpPartMoot) {
			t.Errorf("%s: a part once the MX closed: %v", leg.name, err)
		}
	}
}

func TestGateStep2RefusesAPartBeforeTheHandshakesInputs(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	gate := fixture.gate(&testFixedVerifier{})
	_, err := gate.VerifyPart(context.Background(), fixture.parts[0])
	testExpectFence(t, "before the handshake", err, "part before the handshake finished")
}

func TestGateStep3PassesAnExactResendAndRefusesAnyOther(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	open := testOpen(t, fixture, &testFixedVerifier{})
	open.verifyThrough(t, 2)
	if forwarded, err := open.gate.VerifyPart(context.Background(), testClonePart(fixture.parts[1])); err != nil || len(forwarded) != 0 {
		t.Errorf("an exact resend: %d forwarded, %v", len(forwarded), err)
	}
	changed := testClonePart(fixture.parts[1])
	changed.Proof = []byte("another proof")
	_, err := open.gate.VerifyPart(context.Background(), changed)
	testExpectFence(t, "a changed resend", err, "changed after it was verified")
	for _, index := range []uint32{0, 4} {
		err := testGateVerdictOn(t, fixture, 3, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) { part.Index = index })
		testExpectFence(t, fmt.Sprintf("index %d at 3", index), err, "after part 2")
	}
	// the most parts of a connection, set to two
	settings := defaultEdgeSettings()
	settings.proof.PartMaxCount = 2
	gate := newEdgeSession(settings, fixture.preamble, testMxHost, &testFixedVerifier{})
	next := fixture.replayHandshake(t, gate)
	open = &testOpenGate{fixture: fixture, gate: gate, client: fixture.clientRecords(next), server: fixture.serverRecords(next)}
	open.verifyThrough(t, 2)
	_, err = open.gate.VerifyPart(context.Background(), testClonePart(fixture.parts[2]))
	testExpectFence(t, "a part past the most", err, "more than 2 parts")
}

func TestGateStep4HoldsTheKeyPartToEhloAndCToItAlone(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	const alone, commitment = "the key part opens the EHLO record alone", "the key part's commitment"
	for name, c := range map[string]struct {
		mutate func(part *sidecar.SmtpProofPart)
		words  string
	}{
		"a mode":                {mutate: func(part *sidecar.SmtpProofPart) { part.Mode = partModeBdat }, words: alone},
		"a server record":       {mutate: func(part *sidecar.SmtpProofPart) { part.ServerRecordCount = 1 }, words: alone},
		"a reply count":         {mutate: func(part *sidecar.SmtpProofPart) { part.ReplyCount = 1 }, words: alone},
		"a header record count": {mutate: func(part *sidecar.SmtpProofPart) { part.HeaderRecordCount = 1 }, words: alone},
		"a carry":               {mutate: func(part *sidecar.SmtpProofPart) { part.Carry = bytes.Clone(part.KeyCommitment) }, words: alone},
		"last":                  {mutate: func(part *sidecar.SmtpProofPart) { part.Last = true }, words: alone},
		"another record":        {mutate: func(part *sidecar.SmtpProofPart) { part.FirstRecord += 1; part.LastRecord += 1 }, words: alone},
		"a short commitment":    {mutate: func(part *sidecar.SmtpProofPart) { part.KeyCommitment = part.KeyCommitment[1:] }, words: commitment},
		"a long commitment":     {mutate: func(part *sidecar.SmtpProofPart) { part.KeyCommitment = append(part.KeyCommitment, 0) }, words: commitment},
		"no commitment":         {mutate: func(part *sidecar.SmtpProofPart) { part.KeyCommitment = nil }, words: commitment},
	} {
		testExpectFence(t, "the key part with "+name, testGateVerdictOn(t, fixture, 1, &testFixedVerifier{}, c.mutate), c.words)
	}
	err := testGateVerdictOn(t, fixture, 2, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) { part.KeyCommitment = bytes.Clone(fixture.parts[0].KeyCommitment) })
	testExpectFence(t, "part 2 with a key commitment", err, "carries a key commitment")
	err = testGateVerdictOn(t, fixture, 2, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) { part.SendId = []byte("another send") })
	testExpectFence(t, "part 2 of another send", err, "names another send")
}

func TestGateStep5HoldsTheClientRange(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	const none = "a part that opens no record has last_record"
	for name, c := range map[string]struct {
		index  uint32
		mutate func(part *sidecar.SmtpProofPart)
		words  string
	}{
		"a gap before the first record":      {index: 2, mutate: func(part *sidecar.SmtpProofPart) { part.FirstRecord += 1; part.LastRecord += 1 }, words: "part starts at record"},
		"no record with another last_record": {index: 3, mutate: func(part *sidecar.SmtpProofPart) { part.Records = nil; part.Last = false; part.Carry = nil }, words: none},
		"no record, and the last": {index: 3, mutate: func(part *sidecar.SmtpProofPart) {
			part.Records, part.LastRecord, part.Last, part.Carry = nil, part.FirstRecord-1, true, nil
		}, words: none},
		"records not reaching last_record":     {index: 2, mutate: func(part *sidecar.SmtpProofPart) { part.LastRecord += 1 }, words: "do not reach last_record"},
		"more records than a part may open":    {index: 2, mutate: func(part *sidecar.SmtpProofPart) { part.Records = slices.Repeat(part.Records[:1], 65) }, words: "a part opens at most 64"},
		"a record that is no application data": {index: 2, mutate: func(part *sidecar.SmtpProofPart) { part.Records[0][0] = tlsRecordHandshake }, words: "is not application_data"},
		"QUIT at the header block's number":    {index: 3, mutate: func(part *sidecar.SmtpProofPart) { part.LastRecord = part.FirstRecord + 1 }, words: "QUIT before the part's other records"},
	} {
		testExpectFence(t, name, testGateVerdictOn(t, fixture, c.index, &testFixedVerifier{}, c.mutate), c.words)
	}
	// after the last part, a part may open no record
	open := testOpen(t, fixture, &testFixedVerifier{})
	open.verifyThrough(t, uint32(len(fixture.parts)))
	after := testClonePart(fixture.parts[1])
	after.Index = uint32(len(fixture.parts) + 1)
	after.FirstRecord = fixture.parts[len(fixture.parts)-1].LastRecord + 1
	after.LastRecord = after.FirstRecord + uint64(len(after.Records)) - 1
	after.ReplyCount = 0
	_, err := open.gate.VerifyPart(context.Background(), after)
	testExpectFence(t, "a record after the last part", err, "after the last part")
}

func TestGateStep6HoldsTheServerRange(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	err := testGateVerdictOn(t, fixture, 3, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) { part.ServerRecordCount = 0 })
	testExpectFence(t, "a count that fell", err, "server_record_count fell")
	// and where no later fence would see it: the part after could cover the same replies and count them twice
	groups := testGroupsGateCapture(t, testTlsLegs()[0])
	err = testGateVerdictOn(t, groups, 4, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) {
		part.ServerRecordCount = groups.parts[1].ServerRecordCount
		part.ReplyCount = 0
	})
	testExpectFence(t, "a count that fell under a part of no reply", err, "server_record_count fell")
	err = testGateVerdictOn(t, fixture, 3, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) { part.ServerRecordCount += 100 })
	testExpectFence(t, "a count past what was relayed", err, "never relayed")
	// a part that opens no record covers at least one more
	open := testOpen(t, fixture, &testFixedVerifier{})
	open.verifyThrough(t, 2)
	empty := &sidecar.SmtpProofPart{SendId: fixture.parts[1].SendId, Index: 3, Mode: fixture.parts[1].Mode, FirstRecord: fixture.parts[1].LastRecord + 1, LastRecord: fixture.parts[1].LastRecord, ServerRecordCount: fixture.parts[1].ServerRecordCount}
	_, err = open.gate.VerifyPart(context.Background(), empty)
	testExpectFence(t, "a part over nothing", err, "covers at least one more server record")
}

func TestGateStep7HoldsTheMode(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	for _, mode := range []uint32{partModeNone, 3} {
		err := testGateVerdictOn(t, fixture, 2, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) { part.Mode = mode })
		testExpectFence(t, fmt.Sprintf("mode %d", mode), err, "unknown mode")
	}
	// the envelope in DATA mode, which asks the EHLO reply for no CHUNKING, and BDAT after it
	open := testOpen(t, fixture, &testFixedVerifier{})
	open.verifyThrough(t, 1)
	for uint64(len(open.gate.serverRecords)) < fixture.parts[2].ServerRecordCount {
		if err := open.gate.ServerRecord(open.server[0]); err != nil {
			t.Fatal(err)
		}
		open.server = open.server[1:]
	}
	envelope := testClonePart(fixture.parts[1])
	envelope.Mode = partModeData
	if _, err := open.gate.VerifyPart(context.Background(), envelope); err != nil {
		t.Fatal(err)
	}
	_, err := open.gate.VerifyPart(context.Background(), testClonePart(fixture.parts[2]))
	testExpectFence(t, "BDAT after an envelope in DATA mode", err, "mode changed after part 2")
}

func TestGateStep8HoldsRolesKindsAndK(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	for name, c := range map[string]struct {
		index  uint32
		mutate func(part *sidecar.SmtpProofPart)
		words  string
	}{
		"k on an env part":        {index: 2, mutate: func(part *sidecar.SmtpProofPart) { part.HeaderRecordCount = 1 }, words: "on a part that does not open the header block's first record"},
		"no k on the msg part":    {index: 3, mutate: func(part *sidecar.SmtpProofPart) { part.HeaderRecordCount = 0 }, words: "is outside 1 to 16"},
		"k past the most records": {index: 3, mutate: func(part *sidecar.SmtpProofPart) { part.HeaderRecordCount = 17 }, words: "is outside 1 to 16"},
		"BDAT's header without QUIT": {index: 3, mutate: func(part *sidecar.SmtpProofPart) {
			part.Records = part.Records[:2]
			part.LastRecord = part.FirstRecord + 1
			part.Last = false
		}, words: "the header block's last record opens QUIT"},
		"an envelope part that is last": {index: 2, mutate: func(part *sidecar.SmtpProofPart) { part.Last = true }, words: "QUIT before the message's body"},
		"the envelope and the message in one part": {index: 2, mutate: func(part *sidecar.SmtpProofPart) {
			message := testClonePart(fixture.parts[2])
			part.Records = append(part.Records, message.Records...)
			part.LastRecord, part.Last, part.HeaderRecordCount, part.Carry = message.LastRecord, true, message.HeaderRecordCount, message.Carry
		}, words: "records of more than one kind"},
	} {
		testExpectFence(t, name, testGateVerdictOn(t, fixture, c.index, &testFixedVerifier{}, c.mutate), c.words)
	}
}

func TestGateStep9CountsReplies(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	groups := testGroupsGateCapture(t, testTlsLegs()[0])
	const ehlo, unanswered = "part 2 proves the EHLO reply alone", "commands are unanswered"
	for name, c := range map[string]struct {
		fixture *testGateFixture
		index   uint32
		mutate  func(part *sidecar.SmtpProofPart)
		words   string
	}{
		"part 2 of two replies":                   {fixture: fixture, index: 2, mutate: func(part *sidecar.SmtpProofPart) { part.ReplyCount = 2 }, words: ehlo},
		"part 2 over no server record":            {fixture: fixture, index: 2, mutate: func(part *sidecar.SmtpProofPart) { part.ServerRecordCount = 0 }, words: ehlo},
		"more replies than commands":              {fixture: fixture, index: 3, mutate: func(part *sidecar.SmtpProofPart) { part.ReplyCount += 1 }, words: unanswered},
		"an envelope part of a reply too many":    {fixture: groups, index: 3, mutate: func(part *sidecar.SmtpProofPart) { part.ReplyCount += 1 }, words: unanswered},
		"a message before the envelope's replies": {fixture: fixture, index: 3, mutate: func(part *sidecar.SmtpProofPart) { part.ReplyCount -= 1 }, words: "the first message record before the envelope's"},
		"replies that no server record holds": {fixture: groups, index: 3, mutate: func(part *sidecar.SmtpProofPart) {
			part.ServerRecordCount = groups.parts[1].ServerRecordCount
		}, words: "replies with no server record"},
	} {
		testExpectFence(t, name, testGateVerdictOn(t, c.fixture, c.index, &testFixedVerifier{}, c.mutate), c.words)
	}
}

func TestGateStep10HoldsLengths(t *testing.T) {
	leg := testTlsLegs()[0]
	fixture := testTwoRecordHeaderGateCapture(t, leg, false)
	// the first of two header records in 127 octets, which a literal could straddle twice
	err := testGateVerdictOn(t, fixture, 3, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) {
		part.Records[1] = tlsFrameRecord(tlsRecordApplicationData, tlsVersion12, make([]byte, 127+tlsInnerTypeBytes+tlsAeadTagBytes))
	})
	testExpectFence(t, "a header record of 127 octets that is not the last", err, "a header record of 127 octets, under 128")
	err = testGateVerdictOn(t, fixture, 4, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) {
		part.Records[0] = tlsFrameRecord(tlsRecordApplicationData, tlsVersion12, make([]byte, 3+tlsInnerTypeBytes+tlsAeadTagBytes))
	})
	testExpectFence(t, "a last header record of 3 octets", err, "a header record of 3 octets, under 4")
	err = testGateVerdictOn(t, fixture, 1, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) {
		part.Records[0] = tlsFrameRecord(tlsRecordApplicationData, tlsVersion12, make([]byte, 400))
	})
	testExpectFence(t, "a command too long for its template", err, "cannot hold a")
	data := testTwoRecordHeaderGateCapture(t, leg, true)
	last := uint32(len(data.parts))
	err = testGateVerdictOn(t, data, last, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) {
		part.Records[0] = tlsFrameRecord(tlsRecordApplicationData, tlsVersion12, make([]byte, tlsInnerTypeBytes+tlsAeadTagBytes))
	})
	testExpectFence(t, "a body record of no octet", err, "an empty message record")
	declared := *data.preamble
	for _, c := range []struct {
		name  string
		count uint64
		words string
	}{
		{name: "DATA past the declared count", count: declared.messageByteCount - 1, words: "DATA octets pass the declared count"},
		{name: "DATA short of the declared count", count: declared.messageByteCount + 1, words: "leaves the octet count short"},
	} {
		preamble := declared
		preamble.messageByteCount = c.count
		data.preamble = &preamble
		err = testGateVerdictOn(t, data, last, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) {})
		testExpectFence(t, c.name, err, c.words)
	}
}

func TestGateStep11HoldsTheCarry(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	for name, mutate := range map[string]func(part *sidecar.SmtpProofPart){
		"no carry on the msg part": func(part *sidecar.SmtpProofPart) { part.Carry = nil },
		"a carry an octet short":   func(part *sidecar.SmtpProofPart) { part.Carry = part.Carry[1:] },
		"a carry an octet long":    func(part *sidecar.SmtpProofPart) { part.Carry = append(part.Carry, 0) },
	} {
		testExpectFence(t, name, testGateVerdictOn(t, fixture, 3, &testFixedVerifier{}, mutate), "the part's carry")
	}
	err := testGateVerdictOn(t, fixture, 2, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) { part.Carry = bytes.Clone(fixture.parts[2].Carry) })
	testExpectFence(t, "a carry on an env part", err, "a carry on a part that opens no header or body record")
}

func TestGateStep12RefusesWhatIsFalseInPublic(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	// BDAT's one header record, longer than the whole message the preamble declared: no proof is asked for
	err := testGateVerdictOn(t, fixture, 3, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) {
		part.Records[1] = tlsFrameRecord(tlsRecordApplicationData, tlsVersion12, make([]byte, 2000+tlsInnerTypeBytes+tlsAeadTagBytes))
	})
	testExpectFence(t, "a header record past the declared count", err, "no proof holds for part 3")
}

func TestGateStep13CutsOnAFailedProof(t *testing.T) {
	fixture := testBdatGateCapture(t, testTlsLegs()[0])
	testExpectCut(t, "a proof that fails", testGateVerdictOn(t, fixture, 1, &testFixedVerifier{err: errors.New("no")}, func(part *sidecar.SmtpProofPart) {}))
}

// What each verification was handed: the statement the gate built.
type testStatementLog struct {
	statements []*partStatement
}

func (self *testStatementLog) verifyPart(ctx context.Context, statement *partStatement, proof []byte) error {
	self.statements = append(self.statements, statement)
	return nil
}

// ProofParts.tla's KeyFromPart: a later part's statement takes C from the gate, the key part's, and a
// part that names its own is refused (DESIGN-DETAILS 3.3 S2).
func TestGateSuppliesTheKeyCommitment(t *testing.T) {
	for _, leg := range testTlsLegs() {
		fixture := testBdatGateCapture(t, leg)
		log := &testStatementLog{}
		open := testOpen(t, fixture, log)
		open.verifyThrough(t, uint32(len(fixture.parts)))
		for _, statement := range log.statements {
			if !bytes.Equal(statement.keyCommitment, fixture.parts[0].KeyCommitment) {
				t.Errorf("%s: part %d verified under another C", leg.name, statement.index)
			}
		}
		other, err := newHashBlind("test_blind")
		if err != nil {
			t.Fatal(err)
		}
		commitment, err := commitKeysHash(make([]byte, 16), make([]byte, 12), make([]byte, 16), make([]byte, 12), other)
		if err != nil {
			t.Fatal(err)
		}
		err = testGateVerdictOn(t, fixture, 2, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) { part.KeyCommitment = commitment })
		testExpectCheck(t, leg.name+": part 2 naming its own C", err, checkE3)
	}
}

// ProofParts.tla's CarryFromPart: a hdr or body part's statement opens the carry the part before
// published, never one of its own, and after the header block's last record the start constant.
func TestGateSuppliesTheCarry(t *testing.T) {
	for _, leg := range testTlsLegs() {
		for _, data := range []bool{false, true} {
			fixture := testTwoRecordHeaderGateCapture(t, leg, data)
			log := &testStatementLog{}
			open := testOpen(t, fixture, log)
			open.verifyThrough(t, uint32(len(fixture.parts)))
			previous := []byte(nil)
			for i, statement := range log.statements {
				part := fixture.parts[i]
				if statement.carryIn != nil && !bytes.Equal(statement.carryIn, previous) {
					t.Errorf("%s data %v: part %d opens another carry than the gate kept", leg.name, data, part.Index)
				}
				if 0 < len(part.Carry) {
					previous = part.Carry
					if part.HeaderRecordCount == 0 && i == 3 {
						// header record 2 is the block's last: the body's scan starts again
						previous = scanStartCarryHash(commitHashDomainBody)
					}
				}
			}
		}
	}
}

// ProofParts.tla's NoReplyTotal: the first message record waits for 2 + R replies (3 + R in DATA mode),
// which a part can only claim of the server records it covers.
func TestGateCountsRepliesBeforeTheMessage(t *testing.T) {
	for _, leg := range testTlsLegs() {
		fixture := testBdatGateCapture(t, leg)
		err := testGateVerdictOn(t, fixture, 3, &testFixedVerifier{}, func(part *sidecar.SmtpProofPart) {
			part.ReplyCount = 0
			part.ServerRecordCount = fixture.parts[1].ServerRecordCount
		})
		testExpectCheck(t, leg.name+": the message before its replies", err, checkE3)
	}
}

// ProofParts.tla's ReleaseUncovered: a record relayed past the parts' counts holds the message records
// behind it until a part, here one that opens no client record, covers it.
func TestGateHoldsMessageRecordsBehindALateRecord(t *testing.T) {
	TestE3HoldsAMessageRecordBehindAnUncoveredServerRecord(t)
}

// ProofParts.tla's NoCommitRecheck: of two parts that verified against one state, the second to commit
// ends the connection, and the first stands.
func TestGateRefusesASecondPartThatVerifiedBesideTheFirst(t *testing.T) {
	TestE3APartVerifiedBesideAnotherCannotReplaceIt(t)
}
