// A connection's parts and SHTS, off its own stream (§14.5, DESIGN-DETAILS 3.2.5 and 3.7; SMTP-M9-13; owner decision
// 1214). A part is megabytes and checking one costs about what proving it did, so everything that can refuse it runs
// before it costs anything, in this order:
//
//	take    relayClient hands over each proof record it reads (root smtp_proof_record.go) and no TLS record; a
//	        record outside its form, one the MX could send, or a part while another is still being checked ends the
//	        connection
//	head    at most ProofMaxByteCount octets, refused by its length alone
//	size    the octets the head says its proof holds, refused past ProofPartMaxByteCount
//	open    SmtpProofSession.OpenPart: every check of the gate that needs no proof, so a part out of order or
//	        malformed ends here, none of its proof read
//	charge  SmtpQuota.ChargeProof: the octets count toward the network's day, whether or not the proof then holds;
//	        past the day's the answer is QUOTA
//	room    the octets are reserved from the edge's ProofMemoryMaxByteCount, in the order asked; the stream is not
//	        read meanwhile, so what waits waits at its sender
//	read    exactly that many octets, within ProofPartTimeout and a second for each ProofPartByteRate octets of them.
//	        Whether its statement takes a proof of that length is the check's to say, which may cost what the length
//	        paid for and no more
//	turn    a place among ProofVerifyCount checks, at most ProofVerifyNetworkCount of them one network's, taken in
//	        turn by network (proof_turns.go)
//	check   SmtpProofSession.VerifyPart, which runs in a process of its own (proof_process.go), and the write of
//	        what it clears, on a goroutine of its own, so the stream is read on and its end cancels the check
//	answer  SmtpProofResult: OK; INVALID, which ends the connection, a cut where the session says so; TRY_LATER or
//	        QUOTA with retry_after_ms, which end it too and are no cut
//
// No proof, record or SHTS is kept past the check (D-SMTP-10), and nothing here logs anything of one. A proof's
// octets are no part of the octets a send relays: they count toward its network's proof day and toward no lease or
// smtp_bytes_per_day, since the sender can't make them fewer.

package smtpedgeservice

import (
	"errors"
	"math"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A part or an SHTS naming a send other than its stream's.
var errSmtpProofOtherSend = errors.New("smtp proof names another send")

// Why a part was answered as it was, urnetwork_smtpedge_proof_parts_total's result.
const (
	smtpPartResultOk        = "ok"
	smtpPartResultMalformed = "malformed"
	smtpPartResultRefused   = "refused"
	smtpPartResultTooLarge  = "too_large"
	smtpPartResultQuota     = "quota"
	smtpPartResultSlow      = "slow"
	smtpPartResultBusy      = "busy"
	smtpPartResultUnchecked = "unchecked"
	smtpPartResultGone      = "gone"
)

// One part from its first record to its answer. relayClient's goroutine alone uses it until its proof is whole, then
// its check's; answered is under the connection's stateLock, since its timer may answer first.
type smtpPartIntake struct {
	answered bool
	// the head's octets so far, its length prefix first, until part is set
	head []byte
	part *sidecar.SmtpProofPart
	// gives the memory back, once
	release func()
	// ends the wait for the rest
	stop func()
}

// Begins a part, unless one has yet to be answered.
func (self *smtpEdgeConnection) startPart() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.partBusy {
		return false
	}
	self.partBusy = true
	return true
}

// Takes the part's one answer, so that the next part may come: false once it has been taken.
func (self *smtpEdgeConnection) claimAnswer(intake *smtpPartIntake) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if intake.answered {
		return false
	}
	intake.answered = true
	self.partBusy = false
	return true
}

// Writes one whole record to the sidecar: the relayed records and the answers share the stream.
func (self *smtpEdgeConnection) writeSidecar(record []byte) error {
	self.sidecarWriteLock.Lock()
	defer self.sidecarWriteLock.Unlock()
	_, err := self.sidecarConn.Write(record)
	return err
}

// Answers a part, unless it was. An answer that cannot be written ends the connection as its broken stream does.
func (self *smtpEdgeConnection) answerPart(intake *smtpPartIntake, code protocol.SmtpProofCode, retryAfter time.Duration, why string) bool {
	if !self.claimAnswer(intake) {
		return false
	}
	self.service.metrics.proofParts.Add(1, why)
	record, err := sidecar.EncodeSmtpProofResultRecord(&protocol.SmtpProofResult{
		Code:         uint32(code),
		RetryAfterMs: uint32(min(max(retryAfter.Milliseconds(), 0), math.MaxUint32)),
	})
	if err == nil {
		err = self.writeSidecar(record)
	}
	if err != nil {
		self.end(smtpConnectionResultEnded)
	}
	return true
}

// Refuses a part, unless it was answered, with an answer the sidecar can read, then ends the connection by err: a cut
// only where the session made it one. The cut is counted even where the answer cannot be written.
func (self *smtpEdgeConnection) refusePart(intake *smtpPartIntake, code protocol.SmtpProofCode, retryAfter time.Duration, why string, err error) {
	if errors.Is(err, sidecar.ErrSmtpRecordCut) {
		self.markCut()
	}
	if self.answerPart(intake, code, retryAfter, why) {
		self.endAnswered(smtpConnectionEndOf(err))
	}
}

// A part no answer reaches any more: the connection has ended, or its MX has.
func (self *smtpEdgeConnection) forgetPart(intake *smtpPartIntake) {
	if self.claimAnswer(intake) {
		self.service.metrics.proofParts.Add(1, smtpPartResultGone)
	}
}

// Takes one proof record. False once the connection ended.
func (self *smtpEdgeConnection) takeProofRecord(record []byte) bool {
	recordType, payload, err := sidecar.DecodeSmtpProofRecord(record)
	if err != nil {
		self.end(smtpConnectionResultEnded)
		return false
	}
	switch recordType {
	case sidecar.SmtpProofRecordHandshake:
		return self.takeHandshake(payload)
	case sidecar.SmtpProofRecordPart:
		return self.takePartOctets(payload)
	}
	// the edge's own kinds, which no sidecar sends
	self.end(smtpConnectionResultEnded)
	return false
}

// TLS 1.3's disclosed SHTS (E2), which the session uses and forgets.
func (self *smtpEdgeConnection) takeHandshake(payload []byte) bool {
	handshake := &protocol.SmtpHandshake{}
	err := proto.Unmarshal(payload, handshake)
	if err == nil && string(handshake.GetSendId()) != string(self.send.SendId) {
		err = errSmtpProofOtherSend
	}
	mailNow := false
	if err == nil {
		mailNow, err = func() (bool, error) {
			self.mxWriteLock.Lock()
			defer self.mxWriteLock.Unlock()
			if self.isEnded() {
				return false, errSmtpConnectionEnded
			}
			cleared, err := self.session.DiscloseShts(handshake.GetShts())
			if err != nil {
				return false, err
			}
			return self.writeMxWithLock(cleared)
		}()
	}
	if errors.Is(err, errSmtpConnectionEnded) {
		return false
	}
	code := protocol.SmtpHandshakeCode_SMTP_HANDSHAKE_OK
	if err != nil {
		code = protocol.SmtpHandshakeCode_SMTP_HANDSHAKE_INVALID
	}
	answer, encodeErr := sidecar.EncodeSmtpHandshakeResultRecord(&protocol.SmtpHandshakeResult{Code: uint32(code)})
	if encodeErr == nil {
		encodeErr = self.writeSidecar(answer)
	}
	if err != nil || encodeErr != nil {
		self.endAnswered(smtpConnectionEndOf(err))
		return false
	}
	if mailNow {
		self.debitMail()
	}
	return true
}

// Takes the next octets of a part: its head, then its proof. The whole part goes to its check.
func (self *smtpEdgeConnection) takePartOctets(octets []byte) bool {
	intake := self.intake
	if intake == nil {
		if !self.startPart() {
			// a prover sends no part before the last one's answer
			self.end(smtpConnectionResultEnded)
			return false
		}
		intake = &smtpPartIntake{release: func() {}}
		intake.stop = self.partTimer(intake, 0)
		self.intake = intake
	}
	if intake.part == nil {
		intake.head = append(intake.head, octets...)
		part, byteCount, err := sidecar.TakeSmtpProofPartHead(intake.head, self.service.settings.ProofMaxByteCount)
		if err == nil && part != nil && string(part.SendId) != string(self.send.SendId) {
			err = errSmtpProofOtherSend
		}
		if err != nil {
			self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_INVALID, 0, smtpPartResultMalformed, err)
			return false
		}
		if part == nil {
			return true
		}
		octets = intake.head[byteCount:]
		intake.head = nil
		if !self.openPart(intake, part) {
			return false
		}
	}
	proofByteCount := int(intake.part.ProofByteCount)
	if proofByteCount < len(intake.part.Proof)+len(octets) {
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_INVALID, 0, smtpPartResultMalformed, nil)
		return false
	}
	intake.part.Proof = append(intake.part.Proof, octets...)
	if len(intake.part.Proof) < proofByteCount {
		return true
	}
	self.intake = nil
	intake.stop()
	self.checking.Add(1)
	go func() {
		defer self.checking.Done()
		defer intake.release()
		self.checkPart(intake)
	}()
	return true
}

// Ends the connection unless stop is called, once the part being read is whole, within ProofPartTimeout and its
// octets' time.
func (self *smtpEdgeConnection) partTimer(intake *smtpPartIntake, proofByteCount int) (stop func()) {
	settings := self.service.settings
	timeout := settings.ProofPartTimeout + time.Duration(proofByteCount/settings.ProofPartByteRate)*time.Second
	stopped := make(chan struct{})
	passed := self.service.clock.After(timeout)
	self.checking.Add(1)
	go func() {
		defer self.checking.Done()
		select {
		case <-stopped:
		case <-self.done:
		case <-passed:
			self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_TRY_LATER, settings.ProofRetryTimeout, smtpPartResultSlow, nil)
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(stopped) })
	}
}

// Everything between a part's head and the first octet of its proof: the file header's open, charge and room. False
// once the connection ended.
func (self *smtpEdgeConnection) openPart(intake *smtpPartIntake, part *sidecar.SmtpProofPart) bool {
	service := self.service
	settings := service.settings
	intake.stop()
	if part.ProofByteCount == 0 {
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_INVALID, 0, smtpPartResultMalformed, nil)
		return false
	}
	if uint64(settings.ProofPartMaxByteCount) < part.ProofByteCount {
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_INVALID, 0, smtpPartResultTooLarge, nil)
		return false
	}
	byteCount := int64(part.ProofByteCount)
	err := self.session.OpenPart(part)
	if errors.Is(err, sidecar.ErrSmtpPartMoot) {
		// the MX closed, which relayServer ends the connection for
		self.forgetPart(intake)
		return false
	}
	if err != nil {
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_INVALID, 0, smtpPartResultRefused, err)
		return false
	}
	charged, retryAfter := service.quota.ChargeProof(self.ctx, self.reservation, byteCount)
	if !charged {
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_QUOTA, retryAfter, smtpPartResultQuota, nil)
		return false
	}
	release, err := service.proofMemory.acquire(self.ctx, byteCount)
	if err != nil {
		// on an ended connection the answer goes nowhere
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_TRY_LATER, settings.ProofRetryTimeout, smtpPartResultBusy, nil)
		return false
	}
	intake.part = part
	intake.release = release
	part.Proof = make([]byte, 0, byteCount)
	intake.stop = self.partTimer(intake, int(byteCount))
	return true
}

// Checks a whole part in its turn, writes what it clears, and answers it.
func (self *smtpEdgeConnection) checkPart(intake *smtpPartIntake) {
	part := intake.part
	service := self.service
	settings := service.settings
	done, err := service.proofTurns.take(self.ctx, self.stream.NetworkId)
	if err != nil {
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_TRY_LATER, settings.ProofRetryTimeout, smtpPartResultBusy, nil)
		return
	}
	start := service.clock.Now()
	mailNow, err := func() (bool, error) {
		// the turn is the check's: writing to the MX must not keep the next part from its own
		var once sync.Once
		giveBack := func() { once.Do(done) }
		defer giveBack()
		self.mxWriteLock.Lock()
		defer self.mxWriteLock.Unlock()
		if self.isEnded() {
			return false, errSmtpConnectionEnded
		}
		cleared, err := self.session.VerifyPart(self.ctx, part)
		giveBack()
		if err != nil {
			return false, err
		}
		return self.writeMxWithLock(cleared)
	}()
	service.metrics.verifySeconds.Observe(service.clock.Now().Sub(start).Seconds())
	switch {
	case errors.Is(err, sidecar.ErrSmtpRecordCut):
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_INVALID, 0, smtpPartResultRefused, err)
		return
	case errors.Is(err, errSmtpConnectionEnded), err != nil && self.ctx.Err() != nil:
		// the check ended with the connection or the engine, or never began, and found nothing
		self.forgetPart(intake)
		self.end(smtpConnectionResultEnded)
		return
	case errors.Is(err, sidecar.ErrSmtpPartUnchecked):
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_TRY_LATER, settings.ProofRetryTimeout, smtpPartResultUnchecked, err)
		return
	case err != nil:
		self.refusePart(intake, protocol.SmtpProofCode_SMTP_PROOF_INVALID, 0, smtpPartResultRefused, err)
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.partCount += 1
		// DATA's connection lives DataConnectionTimeout (§14.4, D-SMTP-20)
		if sidecar.SmtpMode(part.Mode) == sidecar.SmtpModeData {
			self.dataMode = true
		}
	}()
	if mailNow {
		self.debitMail()
	}
	self.answerPart(intake, protocol.SmtpProofCode_SMTP_PROOF_OK, 0, smtpPartResultOk)
}

// Gives back what a part still being read held, once the connection has ended. relayClient's goroutine.
func (self *smtpEdgeConnection) dropPart() {
	if intake := self.intake; intake != nil {
		self.intake = nil
		intake.stop()
		intake.release()
		self.forgetPart(intake)
	}
}
