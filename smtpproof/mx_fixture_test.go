// The provers' own TLS client against sidecartest's MXs (SMTP-M9-02): ScriptedMx behind crypto/tls's
// server and RecordMx behind a server written apart from this module, so tlsClient finishes a real
// dialog with two implementations it shares no code with, through the gate and the relation. RecordMx
// also sends what crypto/tls cannot: a late NewSessionTicket, a KeyUpdate, padded records.

package smtpproof

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The edge's pre-TLS dialog by hand: banner, EHLO, STARTTLS and its 220, with nothing after it.
func testMxPreTls(t *testing.T, conn net.Conn) {
	t.Helper()
	reader := bufio.NewReader(conn)
	expect := func(code string) {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(line, code) {
				t.Fatalf("%q where %s belongs", line, code)
			}
			if len(line) < 4 || line[3] == ' ' {
				return
			}
		}
	}
	expect("220")
	conn.Write([]byte("EHLO " + testHeloName + "\r\n"))
	expect("250")
	conn.Write([]byte("STARTTLS\r\n"))
	expect("220")
	if 0 < reader.Buffered() {
		t.Fatal("octets after STARTTLS's 220")
	}
}

// What one send through a sidecartest MX left behind.
type testMxSend struct {
	edge    *testEdge
	backend *testWitnessBackend
	result  *sidecar.SmtpProofResult
	err     error
}

// The prover, the gate and the relation, as testRunSendWith runs them, against mx.
func testRunSendToMx(t *testing.T, suites []uint16, mx sidecartest.MxServer, settings *ProverSettings, job *sidecar.SmtpProofJob) *testMxSend {
	t.Helper()
	backend := newTestWitnessBackend()
	send := testRunSendToMxThrough(t, suites, mx, settings, job, backend, backend, func(edge *testEdge) sidecar.SmtpProofChannel { return edge })
	send.backend = backend
	return send
}

// As testRunSendToMx, with what proves and what verifies given, and the channel the prover hands its parts to.
func testRunSendToMxThrough(t *testing.T, suites []uint16, mx sidecartest.MxServer, settings *ProverSettings, job *sidecar.SmtpProofJob, partProver partProver, partVerifier partVerifier, channel func(edge *testEdge) sidecar.SmtpProofChannel) *testMxSend {
	t.Helper()
	sidecarConn, edgeSidecarConn := testPipe()
	edgeMxConn, mxConn := sidecartest.NewMxPipe(&net.TCPAddr{}, &net.TCPAddr{})
	mxDone := make(chan struct{})
	go func() {
		defer close(mxDone)
		mx.ServeMx(mxConn)
	}()
	testMxPreTls(t, edgeMxConn)
	edge := &testEdge{
		session:     newEdgeSession(defaultEdgeSettings(), newSessionPreamble(job.Preamble, DefaultProofSettings()), job.Preamble.MxHost, partVerifier),
		sidecarConn: edgeSidecarConn,
		mxConn:      edgeMxConn,
	}
	edge.run()
	prover := testSendingProver(settings, partProver, suites)
	result, err := prover.SendSmtp(context.Background(), sidecarConn, job, channel(edge))
	sidecarConn.Close()
	<-mxDone
	edge.fail(nil)
	edge.relays.Wait()
	return &testMxSend{edge: edge, result: result, err: err}
}

type testMxLeg struct {
	name    string
	suites  []uint16
	version uint16
	suite   uint16
}

func testMxLegs() []*testMxLeg {
	return []*testMxLeg{
		{name: "tls13 aes", suites: []uint16{tlsSuiteAes128GcmSha256}, version: tls.VersionTLS13, suite: tls.TLS_AES_128_GCM_SHA256},
		{name: "tls13 chacha", suites: []uint16{tlsSuiteChacha20Poly1305Sha256}, version: tls.VersionTLS13, suite: tls.TLS_CHACHA20_POLY1305_SHA256},
		{name: "tls12 ecdsa", suites: []uint16{tlsSuiteEcdheEcdsaAes128GcmSha256}, version: tls.VersionTLS12, suite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		{name: "tls12 rsa", suites: []uint16{tlsSuiteEcdheRsaAes128GcmSha256}, version: tls.VersionTLS12, suite: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
}

// The job's settings for a mode: DATA forced, in small parts, as ExportCapture sends it.
func testMxModeSettings(data bool) *ProverSettings {
	settings := DefaultProverSettings()
	if data {
		settings.ForceData = true
		settings.testDataRecordByteCount = 12
	}
	return settings
}

func testExpectMxTransaction(t *testing.T, name string, send *testMxSend, transactions []*sidecartest.MxTransaction, job *sidecar.SmtpProofJob) {
	t.Helper()
	if send.err != nil {
		t.Fatalf("%s: %v (edge: %v)", name, send.err, send.edge.failure())
	}
	if !send.result.Accepted {
		t.Fatalf("%s: not accepted: %+v", name, send.result)
	}
	if len(transactions) != 1 || string(transactions[0].Message) != string(job.Message) || len(transactions[0].Recipients) != len(job.RecipientLocals) {
		t.Fatalf("%s: the MX took %d transactions", name, len(transactions))
	}
}

func TestTlsClientCompletesADialogWithAScriptedMx(t *testing.T) {
	for _, leg := range testMxLegs() {
		for _, data := range []bool{false, true} {
			mx, err := sidecartest.NewScriptedMx(testMxHost, nil, &sidecartest.ScriptedMxSettings{
				MinVersion:   leg.version,
				MaxVersion:   leg.version,
				CipherSuites: []uint16{leg.suite},
				RsaKey:       leg.suite == tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			})
			if err != nil {
				t.Fatal(err)
			}
			job := testJob("one line\r\nanother line\r\n", "bob", "carol")
			if data {
				job.Preamble.MessageByteCount = uint64(len(dotStuffed(job.Message)))
			}
			send := testRunSendToMx(t, leg.suites, mx, testMxModeSettings(data), job)
			testExpectMxTransaction(t, leg.name, send, mx.Transactions(), job)
		}
	}
}

func TestTlsClientCompletesADialogWithARecordMx(t *testing.T) {
	for _, leg := range testMxLegs() {
		for _, data := range []bool{false, true} {
			mx, err := sidecartest.NewRecordMx(testMxHost, nil, &sidecartest.RecordMxSettings{Version: leg.version, Suite: leg.suite})
			if err != nil {
				t.Fatal(err)
			}
			job := testJob("one line\r\nanother line\r\n", "bob", "carol")
			if data {
				job.Preamble.MessageByteCount = uint64(len(dotStuffed(job.Message)))
			}
			send := testRunSendToMx(t, leg.suites, mx, testMxModeSettings(data), job)
			if errs := mx.HandshakeErrors(); len(errs) != 0 {
				t.Fatalf("%s: %v", leg.name, errs)
			}
			testExpectMxTransaction(t, leg.name, send, mx.Transactions(), job)
		}
	}
}

// Z7: a KeyUpdate from the MX fails the send, since this client never updates keys, and fails it
// before any message octet reaches the MX.
func TestTlsClientRefusesAKeyUpdateBeforeAnyEffect(t *testing.T) {
	for _, leg := range testMxLegs()[:2] {
		mx, err := sidecartest.NewRecordMx(testMxHost, nil, &sidecartest.RecordMxSettings{Version: leg.version, Suite: leg.suite, KeyUpdateBeforeReply: 2})
		if err != nil {
			t.Fatal(err)
		}
		send := testRunSendToMx(t, leg.suites, mx, DefaultProverSettings(), testJob("one line\r\n", "bob"))
		if send.err == nil && send.result.Accepted {
			t.Fatalf("%s: sent past a KeyUpdate", leg.name)
		}
		if transactions := mx.Transactions(); len(transactions) != 0 {
			t.Errorf("%s: the MX took %d transactions", leg.name, len(transactions))
		}
	}
}

// A late NewSessionTicket, which no compliant MX sends this client: the parts it falls under are
// covered again over it (E3's hold), and the send goes through with one transaction.
func TestTlsClientSendsPastALateTicket(t *testing.T) {
	for _, leg := range testMxLegs()[:2] {
		for _, before := range []int{1, 2, 3} {
			mx, err := sidecartest.NewRecordMx(testMxHost, nil, &sidecartest.RecordMxSettings{Version: leg.version, Suite: leg.suite, TicketBeforeReply: before})
			if err != nil {
				t.Fatal(err)
			}
			job := testJob("one line\r\n", "bob")
			send := testRunSendToMx(t, leg.suites, mx, DefaultProverSettings(), job)
			testExpectMxTransaction(t, leg.name, send, mx.Transactions(), job)
		}
	}
}

// testWitnessBackend held to the statement as a real proof is: a proof stands only for the statement's own octets,
// the part's index and its counts of server records among them (SPEC.md 5.1).
type testStatementBackend struct {
	*testWitnessBackend

	statementLock     sync.Mutex
	proofStatements   map[string][]byte
	otherStatementErr error
}

func newTestStatementBackend() *testStatementBackend {
	return &testStatementBackend{testWitnessBackend: newTestWitnessBackend(), proofStatements: map[string][]byte{}}
}

func (self *testStatementBackend) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	encoded, err := encodePartStatement(statement)
	if err != nil {
		return nil, err
	}
	proof, err := self.testWitnessBackend.provePart(ctx, statement, witness)
	if err != nil {
		return nil, err
	}
	self.statementLock.Lock()
	defer self.statementLock.Unlock()
	self.proofStatements[string(proof)] = encoded
	return proof, nil
}

func (self *testStatementBackend) verifyPart(ctx context.Context, statement *partStatement, proof []byte) error {
	encoded, err := encodePartStatement(statement)
	if err != nil {
		return err
	}
	if err := func() error {
		self.statementLock.Lock()
		defer self.statementLock.Unlock()
		if !bytes.Equal(self.proofStatements[string(proof)], encoded) {
			self.otherStatementErr = fmt.Errorf("part %d's proof is for another statement", statement.index)
		}
		return self.otherStatementErr
	}(); err != nil {
		return err
	}
	return self.testWitnessBackend.verifyPart(ctx, statement, proof)
}

// The edge, which hands over the part of one index only once the gate holds a server record that no part covers, and
// gives octets of a message past an offset only once the gate has a server record that came after the last part, each
// when the prover had time to read it, so that a late record falls inside a message. The second record may be covered
// already: the prover sends the octets before the offset meanwhile, and covers it as soon as it reads it.
type testLateRecordChannel struct {
	*testEdge
	t *testing.T
	// 0 for none
	partIndex uint32

	message *bytes.Reader
	// where a reader waits, once
	messageOffset int64
	partedCovers  atomic.Uint64
	parted        atomic.Bool
	waited        atomic.Bool
}

// Waits for a server record past those that covered answers, which it asks with the gate's lock held.
func (self *testLateRecordChannel) awaitLateRecord(covered func() uint64) {
	late := func() bool {
		self.session.stateLock.Lock()
		defer self.session.stateLock.Unlock()
		return covered() < uint64(len(self.session.serverRecords))
	}
	for end := time.Now().Add(time.Minute); !late(); runtime.Gosched() {
		if time.Now().After(end) {
			self.t.Error("the MX sent no late record")
			return
		}
	}
	time.Sleep(50 * time.Millisecond)
}

func (self *testLateRecordChannel) SubmitPart(ctx context.Context, part *sidecar.SmtpProofPart) error {
	if part.Index == self.partIndex {
		self.awaitLateRecord(func() uint64 { return self.session.coveredServer })
	}
	err := self.testEdge.SubmitPart(ctx, part)
	if part.Last && !self.parted.Load() {
		self.partedCovers.Store(uint64(part.ServerRecordCount))
		self.parted.Store(true)
	}
	return err
}

func (self *testLateRecordChannel) Size() int64 {
	return self.message.Size()
}

func (self *testLateRecordChannel) ReadAt(p []byte, offset int64) (int, error) {
	if self.message != nil && self.messageOffset <= offset && self.parted.Load() && self.waited.CompareAndSwap(false, true) {
		self.awaitLateRecord(self.partedCovers.Load)
	}
	return self.message.ReadAt(p, offset)
}

// A NewSessionTicket while a message of several parts is on its way: a part of its own covers it, and each part after it
// goes in with a proof of the index and the counts it then has, whether or not a proof for it was made before.
func TestTheProverProvesTheLaterPartsAgainPastATicketInAMessage(t *testing.T) {
	for _, leg := range testMxLegs()[:2] {
		for _, concurrency := range []int{1, 3} {
			// EHLO, MAIL, RCPT and DATA, then the header block's record, after which the ticket comes
			mx, err := sidecartest.NewRecordMx(testMxHost, nil, &sidecartest.RecordMxSettings{Version: leg.version, Suite: leg.suite, TicketAfterClientRecord: 5})
			if err != nil {
				t.Fatal(err)
			}
			job := testJob("one line\r\nanother line\r\na third line\r\nand a fourth\r\n", "bob")
			job.Preamble.MessageByteCount = uint64(len(dotStuffed(job.Message)))
			settings := testMxModeSettings(true)
			settings.ProveConcurrency = concurrency
			backend := newTestStatementBackend()
			send := testRunSendToMxThrough(t, leg.suites, mx, settings, job, backend, backend, func(edge *testEdge) sidecar.SmtpProofChannel {
				// part 4 is the body's first
				return &testLateRecordChannel{testEdge: edge, t: t, partIndex: 4}
			})
			testExpectMxTransaction(t, leg.name, send, mx.Transactions(), job)
			cover := slices.IndexFunc(send.edge.parts, func(part *sidecar.SmtpProofPart) bool { return len(part.Records) == 0 })
			if cover < 4 || len(send.edge.parts)-1 <= cover {
				t.Fatalf("%s: the part over the ticket is number %d of %d, want one between two of the body's", leg.name, cover+1, len(send.edge.parts))
			}
			for i, part := range send.edge.parts {
				if part.Index != uint32(i+1) || cover <= i && part.ServerRecordCount != send.edge.parts[cover].ServerRecordCount {
					t.Errorf("%s: part %d: index %d over %d server records", leg.name, i+1, part.Index, part.ServerRecordCount)
				}
			}
		}
	}
}

// A NewSessionTicket while a BDAT message's body goes out: the edge holds the body behind it, up to 256 KiB, so the
// prover covers it before the next record rather than once the body has gone.
func TestTheProverCoversATicketInsideABdatBody(t *testing.T) {
	for _, leg := range testMxLegs()[:2] {
		// EHLO, MAIL, RCPT and BDAT, then the header block's record, after which the ticket comes
		mx, err := sidecartest.NewRecordMx(testMxHost, nil, &sidecartest.RecordMxSettings{Version: leg.version, Suite: leg.suite, TicketAfterClientRecord: 5})
		if err != nil {
			t.Fatal(err)
		}
		job := testJob(strings.Repeat("a line of a body the edge can't hold whole\r\n", 512*1024/44), "bob")
		message := &testLateRecordChannel{t: t, message: bytes.NewReader(job.Message), messageOffset: 64 * 1024}
		job.Source = message
		backend := newTestStatementBackend()
		send := testRunSendToMxThrough(t, leg.suites, mx, DefaultProverSettings(), job, backend, backend, func(edge *testEdge) sidecar.SmtpProofChannel {
			message.testEdge = edge
			return message
		})
		testExpectMxTransaction(t, leg.name, send, mx.Transactions(), job)
		if parts := send.edge.parts; len(parts) != 4 || !parts[2].Last || len(parts[3].Records) != 0 || parts[3].ServerRecordCount != parts[2].ServerRecordCount+1 {
			t.Errorf("%s: %q", leg.name, testPublicParts(parts))
		}
	}
}

// Replies split across records: the EHLO reply's CHUNKING line spans two records, which Z9 cannot
// read as one keyword, so the send takes DATA (SPEC.md reading 17), and goes through.
func TestTlsClientSendsThroughRepliesSplitAcrossRecords(t *testing.T) {
	for _, leg := range testMxLegs()[:2] {
		// each reply in records of 16 octets: the EHLO reply then takes seven
		mx, err := sidecartest.NewRecordMx(testMxHost, nil, &sidecartest.RecordMxSettings{Version: leg.version, Suite: leg.suite, SplitRepliesAt: 16})
		if err != nil {
			t.Fatal(err)
		}
		job := testJob("one line\r\n", "bob")
		send := testRunSendToMx(t, leg.suites, mx, DefaultProverSettings(), job)
		testExpectMxTransaction(t, leg.name, send, mx.Transactions(), job)
		if send.result.Mode != partModeData {
			t.Errorf("%s: mode %d", leg.name, send.result.Mode)
		}
	}
}

// Replies in records of 5 octets, where the EHLO reply alone takes 21: a part covers as many as its replies take, so
// the send goes through.
func TestTlsClientSendsThroughRepliesInManyShortRecords(t *testing.T) {
	for _, leg := range testMxLegs()[:2] {
		mx, err := sidecartest.NewRecordMx(testMxHost, nil, &sidecartest.RecordMxSettings{Version: leg.version, Suite: leg.suite, SplitRepliesAt: 5})
		if err != nil {
			t.Fatal(err)
		}
		job := testJob("one line\r\n", "bob")
		job.Preamble.MessageByteCount = uint64(len(dotStuffed(job.Message)))
		send := testRunSendToMx(t, leg.suites, mx, DefaultProverSettings(), job)
		testExpectMxTransaction(t, leg.name, send, mx.Transactions(), job)
	}
}

// An MX that pads its records, which RFC 8446 allows: no part proves a padded record, so the send ends
// before MAIL with no effect. An interop limit the census sizes, never a way past the gate.
func TestTlsClientEndsBeforeAnyEffectAtPaddedMxRecords(t *testing.T) {
	for _, leg := range testMxLegs()[:2] {
		mx, err := sidecartest.NewRecordMx(testMxHost, nil, &sidecartest.RecordMxSettings{Version: leg.version, Suite: leg.suite, PadReplyRecords: 17})
		if err != nil {
			t.Fatal(err)
		}
		send := testRunSendToMx(t, leg.suites, mx, DefaultProverSettings(), testJob("one line\r\n", "bob"))
		if send.err == nil {
			t.Fatalf("%s: sent past padded records: %+v", leg.name, send.result)
		}
		for _, command := range mx.Accepted() {
			if strings.HasPrefix(command, "MAIL") {
				t.Errorf("%s: the MX accepted %q", leg.name, command)
			}
		}
	}
}
