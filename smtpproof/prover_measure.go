//go:build !smtpproof_part

package smtpproof

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The host's own speed (D-SMTP-20; DESIGN-DETAILS 3.2.6, 3.2.8). A part costs by its witness bits (PROOF-V2.md 12.3c),
// so a unit is one body part of DataRecordByteCount octets, the record the planner cuts DATA at, over a session made up
// for the purpose. The host proves one for each keystream it offers, and the slower one prices a send here, in units at
// its UnitTime, and sets smtp_data_proof_bytes and whether DATA is open to this host at all. The header octets it prices
// a send by are those one unit's time covers. The host records the result at p/ (§15.7), and later sends use it.
//
// Whatever the host measured, a DATA mail is held to DataProofMaxByteCount, the most this kind of device may prove
// (decision 1215); 0 or less is no DATA.

// One line of the filler a measuring part carries. Its content does not change the cost.
const measureLine = "a line of DATA text as a later part carries it, whole and ending CRLF\r\n"

// Measure of sidecar.SmtpProver. It proves a body part for each keystream offered, which takes about a second to
// minutes, so a host runs it at idle and when its hardware changes. A host without a completed one only queues.
func (self *Prover) Measure(ctx context.Context) (measure *sidecar.SmtpProverMeasure, err error) {
	proof := self.settings.Proof
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if err == nil {
			measured := *measure
			self.measured = &measured
		} else if ctx.Err() == nil {
			// A failed unit closes local proving until a later measurement succeeds. Idle work interrupted
			// for an already admitted send retains the last successful measurement.
			self.measured = nil
		}
	}()
	contentBytes := partBodyRecordBytes(self.settings)
	var slowest time.Duration
	var slowestSuite uint16
	slowestBound := 0
	suites := self.measureSuites()
	if len(suites) == 0 {
		return nil, errors.New("smtpproof: no TLS suite to measure")
	}
	for i, suite := range suites {
		statement, witness, err := newMeasureBodyPart(proof, suite, contentBytes)
		if err != nil {
			return nil, err
		}
		if failures := relationCheckPart(statement, witness); 0 < len(failures) {
			return nil, failures[0]
		}
		start := self.now()
		if _, err := self.backend.provePart(ctx, statement, witness); err != nil {
			return nil, err
		}
		elapsed := self.now().Sub(start)
		if i == 0 || slowest < elapsed {
			slowest = elapsed
			slowestSuite = suite
			slowestBound = partBitBound(statement)
		}
	}

	unitTime := max(slowest, time.Millisecond)
	bytesPerSecond := uint64(float64(contentBytes) / unitTime.Seconds())
	// a part costs what it opens: the header octets a unit's time covers, by the planner's bounds, price a send
	// and cut nothing
	headerBytes := uint64(slowestBound / partHeaderOctetBound(slowestSuite))
	result := &sidecar.SmtpProverMeasure{
		DataBytesPerSecond:    bytesPerSecond,
		MeasureTime:           self.now(),
		UnitTime:              slowest,
		HeadByteCount:         headerBytes,
		HeaderRecordByteCount: headerBytes,
		EnvelopeGroupCount:    uint64(partEnvelopeGroupSize(proof, proof.RecipientMaxCount, self.settings.EnvelopeGroupMaxCount)),
	}
	// a part must prove inside the MX's timeout, or this host sends nothing in DATA mode
	if slowest <= self.settings.DataPartTime && 0 < self.settings.DataProofMaxByteCount {
		measured := uint64(float64(bytesPerSecond) * self.settings.DataConnectionTime.Seconds())
		result.DataProofBytes = min(measured, uint64(self.settings.DataProofMaxByteCount))
	}
	return result, nil
}

// TakeMeasure of sidecar.SmtpProver: a device started again goes on with the measure its p/ record holds. The host holds
// the record to the proof version and suites of this release; what this kind of device may prove in DATA is this
// release's own word.
func (self *Prover) TakeMeasure(measure *sidecar.SmtpProverMeasure) {
	taken := *measure
	taken.DataProofBytes = min(taken.DataProofBytes, uint64(max(self.settings.DataProofMaxByteCount, 0)))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.measured = &taken
}

// The TLS 1.3 suites Measure times: one for each keystream among the suites offered, whose circuits cost TLS 1.2's
// alike.
func (self *Prover) measureSuites() []uint16 {
	var suites []uint16
	for _, suite := range self.settings.SuiteOrder {
		if suite != tlsSuiteChacha20Poly1305Sha256 {
			suite = tlsSuiteAes128GcmSha256
		}
		if !slices.Contains(suites, suite) {
			suites = append(suites, suite)
		}
	}
	return suites
}

// The settings of one send under the last measurement, or nil before the first. A measured zero admits BDAT only.
func (self *Prover) sendSettings() *ProverSettings {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.measured == nil {
		return nil
	}
	settings := *self.settings
	settings.DataProofBytes = int(min(self.measured.DataProofBytes, uint64(math.MaxInt)))
	return &settings
}

func (self *Prover) now() time.Time {
	if self.clock != nil {
		return self.clock()
	}
	return time.Now()
}

// A session no MX took part in, under a version and suite: its secrets are fresh, honest for the
// relation, and protect nothing.
func newMeasureSession(version uint16, suite uint16, preamble *sessionPreamble) (*sessionStatement, *partWitness, error) {
	random := func(size int) []byte {
		value := make([]byte, size)
		rand.Read(value)
		return value
	}
	session := &sessionStatement{version: version, suite: suite, preamble: preamble}
	witness := &partWitness{}
	if version == tlsVersion13 {
		witness.handshakeSecret = random(tlsSecretBytes)
		testHookSecret("measure_handshake_secret", witness.handshakeSecret)
		session.helloHash = random(sha256.Size)
		session.finishedHash = random(sha256.Size)
		shtsHash := sha256.Sum256(tls13TrafficSecret(witness.handshakeSecret, "s hs traffic", session.helloHash))
		session.shtsHash = shtsHash[:]
		masterSecret := tls13MasterSecret(witness.handshakeSecret)
		witness.clientKey, witness.clientIv = tls13TrafficKeys(suite, tls13TrafficSecret(masterSecret, "c ap traffic", session.finishedHash))
		witness.serverKey, witness.serverIv = tls13TrafficKeys(suite, tls13TrafficSecret(masterSecret, "s ap traffic", session.finishedHash))
	} else {
		witness.masterSecret = random(tlsMasterSecretBytes)
		testHookSecret("measure_master_secret", witness.masterSecret)
		session.clientRandom = random(tlsRandomBytes)
		session.serverRandom = random(tlsRandomBytes)
		state, err := newSha256State(random(3 * sha256.BlockSize / 2))
		if err != nil {
			return nil, nil, err
		}
		session.preFinishedState = state
		finishedHash, err := state.finish(nil)
		if err != nil {
			return nil, nil, err
		}
		resumedHash, err := state.finish(tls12FinishedMessage(witness.masterSecret, tlsLabelClientFinished, finishedHash))
		if err != nil {
			return nil, nil, err
		}
		block := tls12DeriveKeyBlock(witness.masterSecret, session.clientRandom, session.serverRandom)
		witness.clientKey, witness.clientIv = block.clientKey, block.clientSalt
		witness.serverKey, witness.serverIv = block.serverKey, block.serverSalt
		serverCipher, err := newTlsCipher(tlsVersion12, suite, block.serverKey, block.serverSalt)
		if err != nil {
			return nil, nil, err
		}
		if session.serverFinishedRecord, err = serverCipher.seal(tlsRecordHandshake, tls12FinishedMessage(witness.masterSecret, tlsLabelServerFinished, resumedHash)); err != nil {
			return nil, nil, err
		}
	}
	// the keys alone: an IV has 12 bytes, which stand in other bytes by chance, so the privacy harness takes none
	testHookSecret("measure_client_key", witness.clientKey)
	testHookSecret("measure_server_key", witness.serverKey)
	blind, err := newHashBlind("measure_key_blind")
	if err != nil {
		return nil, nil, err
	}
	witness.keyHashBlind = blind
	return session, witness, nil
}

// The C a made-up session's key part would publish, which its later parts open.
func newMeasureKeyCommitment(witness *partWitness) ([]byte, error) {
	return commitKeysHash(witness.clientKey, witness.clientIv, witness.serverKey, witness.serverIv, witness.keyHashBlind)
}

// Seals each content as an application record of one direction from seq on, returning the records
// and the plaintexts the relation reads, 1.3's type octet included.
func newMeasureRecords(session *sessionStatement, key []byte, iv []byte, seq uint64, contents ...string) ([]*partRecord, [][]byte, error) {
	sealer, err := newTlsCipher(session.version, session.suite, key, iv)
	if err != nil {
		return nil, nil, err
	}
	sealer.seq = seq
	var records []*partRecord
	var plaintexts [][]byte
	for _, content := range contents {
		record := &partRecord{seq: sealer.seq}
		if record.raw, err = sealer.seal(tlsRecordApplicationData, []byte(content)); err != nil {
			return nil, nil, err
		}
		plaintext := []byte(content)
		if session.version == tlsVersion13 {
			plaintext = append(plaintext, tlsRecordApplicationData)
		}
		records = append(records, record)
		plaintexts = append(plaintexts, plaintext)
	}
	return records, plaintexts, nil
}

// The values a measuring session declares, of the forms SPEC.md section 6 requires, which its header
// block repeats. They name no real network or sender.
const (
	measureDomain    = "measure.example"
	measureSelector  = "m1"
	measureMessageId = "measure@" + measureDomain
	// the send a measuring part's statement names: no send has it
	measureSendId = "measure"
)

// A measuring session's preamble: one recipient, and each of the issued values' exact forms.
func newMeasurePreamble(proof *ProofSettings) *sessionPreamble {
	return &sessionPreamble{
		proof:            proof,
		recipientDomain:  measureDomain,
		recipientCount:   1,
		messageId:        measureMessageId,
		headerFromDomain: measureDomain,
		dkimSelector:     measureSelector,
		heloName:         measureDomain,
		envelopeDomain:   "b." + measureDomain,
		xUrRef:           "1." + strings.Repeat("a", 34),
		feedbackId:       "n:c:" + strings.Repeat("a", 26) + ":urnetwork",
	}
}

// A body part of one record of whole lines, at most contentBytes, after a one-record header block, over a
// session made up for it: the made-up connection's fourth part, after its key part, one env part (MAIL,
// one RCPT and DATA, over the EHLO reply) and its msg part (header record 1, over the three replies).
func newMeasureBodyPart(proof *ProofSettings, suite uint16, contentBytes int) (*partStatement, *partWitness, error) {
	content := strings.Repeat(measureLine, contentBytes/len(measureLine))
	preamble := newMeasurePreamble(proof)
	preamble.messageByteCount = uint64(len(content))
	session, witness, err := newMeasureSession(tlsVersion13, suite, preamble)
	if err != nil {
		return nil, nil, err
	}
	// EHLO, MAIL, the RCPT, DATA and the header block's one record came before
	headerRecordCount := uint32(1)
	firstRecord := firstApplicationSeq(tlsVersion13) + 3 + uint64(preamble.recipientCount) + uint64(headerRecordCount)
	records, plaintexts, err := newMeasureRecords(session, witness.clientKey, witness.clientIv, firstRecord, content)
	if err != nil {
		return nil, nil, err
	}
	witness.clientPlaintexts = plaintexts
	session.sendId = []byte(measureSendId)
	keyCommitment, err := newMeasureKeyCommitment(witness)
	if err != nil {
		return nil, nil, err
	}
	// the carries a send's body part has, in the body's domain
	run := &proverRun{}
	in := run.startCarry(commitHashDomainBody)
	state, err := scanBodyRecord([]byte(content), in.state, false)
	if err != nil {
		return nil, nil, err
	}
	out, err := run.newCarry(commitHashDomainBody, state)
	if err != nil {
		return nil, nil, err
	}
	witness.carryInState = in.state
	witness.carryInHashBlind = in.hashBlind
	witness.carryOutHashBlind = out.hashBlind
	statement := &partStatement{
		session:           session,
		keyCommitment:     keyCommitment,
		index:             4,
		mode:              partModeData,
		firstRecord:       firstRecord,
		lastRecord:        firstRecord,
		repliesProven:     3 + preamble.recipientCount,
		headerRecordCount: headerRecordCount,
		carryIn:           in.commitment,
		carryOut:          out.commitment,
		clientRecords:     records,
	}
	return statement, witness, nil
}
