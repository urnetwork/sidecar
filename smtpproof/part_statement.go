package smtpproof

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// A part's statement as canonical bytes (PROOF-V2.md section 2): what the claim carries into the proof's
// first challenge whole, and what the verifying process decodes to build the same circuit. One encoding for
// each statement, and a decoder that takes exactly that encoding and nothing else: every length is bounded,
// nothing trails, and no input makes it panic.
//
// Format 1, big endian; a "string" is a 1-octet length and its octets, "bytes" a 2-octet length and its
// octets:
//
//	1  format, 1
//	2  TLS version, 2 cipher suite
//	   send_id (string, 1 to 64 octets): SmtpProofPart.SendId
//	   1.3: SHA-256(SHTS), H_sh, H_sf, 32 each
//	   1.2: client random, server random, 32 each; S_ckx: 8 words of 4, its tail (string), its length (8);
//	        the server Finished record (bytes)
//	   the preamble: recipient count (4), message octet count (8), flags (4), then as strings the recipient
//	        domain, Message-ID, header From domain, DKIM selector, HELO name, X-UR-Ref, Feedback-ID and the
//	        envelope domain
//	2  the local part's longest, which the circuit reads from the settings
//	   C (string), part index (4), mode (4), first record (8), last record (8), last (1), server records
//	        covered before (8) and after (8), reply count (4), replies proven (4), header record count (4),
//	        carry in (string), carry out (string)
//	2  client records, then each: seq (8), the record (bytes)
//	2  server records, likewise
const (
	partStatementFormat = 1
	partSendIdMaxBytes  = 64
)

type partStatementWriter struct {
	octets []byte
}

func (self *partStatementWriter) u8(value uint8) {
	self.octets = append(self.octets, value)
}

func (self *partStatementWriter) u16(value uint16) {
	self.octets = binary.BigEndian.AppendUint16(self.octets, value)
}

func (self *partStatementWriter) u32(value uint32) {
	self.octets = binary.BigEndian.AppendUint32(self.octets, value)
}

func (self *partStatementWriter) u64(value uint64) {
	self.octets = binary.BigEndian.AppendUint64(self.octets, value)
}

func (self *partStatementWriter) fixed(value []byte, size int) error {
	if len(value) != size {
		return fmt.Errorf("a field of %d octets where %d belong", len(value), size)
	}
	self.octets = append(self.octets, value...)
	return nil
}

func (self *partStatementWriter) short(value []byte) error {
	if 255 < len(value) {
		return errors.New("a string past 255 octets")
	}
	self.octets = append(self.octets, byte(len(value)))
	self.octets = append(self.octets, value...)
	return nil
}

func (self *partStatementWriter) long(value []byte) error {
	if 65535 < len(value) {
		return errors.New("bytes past 65,535 octets")
	}
	self.u16(uint16(len(value)))
	self.octets = append(self.octets, value...)
	return nil
}

// The canonical bytes of a part's statement.
func encodePartStatement(statement *partStatement) ([]byte, error) {
	session := statement.session
	if session == nil || session.preamble == nil || session.preamble.proof == nil {
		return nil, errors.New("a statement with no session")
	}
	writer := &partStatementWriter{}
	writer.u8(partStatementFormat)
	writer.u16(session.version)
	writer.u16(session.suite)
	if len(session.sendId) == 0 || partSendIdMaxBytes < len(session.sendId) {
		return nil, errors.New("a send_id of 1 to 64 octets")
	}
	errs := []error{writer.short(session.sendId)}
	switch session.version {
	case tlsVersion13:
		errs = append(errs, writer.fixed(session.shtsHash, 32), writer.fixed(session.helloHash, 32), writer.fixed(session.finishedHash, 32))
	case tlsVersion12:
		state := session.preFinishedState
		if state == nil {
			return nil, errors.New("a 1.2 statement with no S_ckx")
		}
		errs = append(errs, writer.fixed(session.clientRandom, 32), writer.fixed(session.serverRandom, 32))
		for _, word := range state.chaining {
			writer.u32(word)
		}
		errs = append(errs, writer.short(state.tail))
		writer.u64(state.length)
		errs = append(errs, writer.long(session.serverFinishedRecord))
	default:
		return nil, fmt.Errorf("TLS version %#x", session.version)
	}
	preamble := session.preamble
	writer.u32(preamble.recipientCount)
	writer.u64(preamble.messageByteCount)
	writer.u32(preamble.flags)
	for _, value := range []string{preamble.recipientDomain, preamble.messageId, preamble.headerFromDomain, preamble.dkimSelector,
		preamble.heloName, preamble.xUrRef, preamble.feedbackId, preamble.envelopeDomain} {
		errs = append(errs, writer.short([]byte(value)))
	}
	if preamble.proof.LocalMaxByteCount < 0 || 65535 < preamble.proof.LocalMaxByteCount {
		return nil, errors.New("a local part's longest outside 16 bits")
	}
	writer.u16(uint16(preamble.proof.LocalMaxByteCount))
	errs = append(errs, writer.short(statement.keyCommitment))
	writer.u32(statement.index)
	writer.u32(statement.mode)
	writer.u64(statement.firstRecord)
	writer.u64(statement.lastRecord)
	if statement.last {
		writer.u8(1)
	} else {
		writer.u8(0)
	}
	writer.u64(statement.previousServerRecordCount)
	writer.u64(statement.serverRecordCount)
	writer.u32(statement.replyCount)
	writer.u32(statement.repliesProven)
	writer.u32(statement.headerRecordCount)
	errs = append(errs, writer.short(statement.carryIn), writer.short(statement.carryOut))
	for _, records := range [][]*partRecord{statement.clientRecords, statement.serverRecords} {
		if 65535 < len(records) {
			return nil, errors.New("more than 65,535 records")
		}
		writer.u16(uint16(len(records)))
		for _, record := range records {
			writer.u64(record.seq)
			errs = append(errs, writer.long(record.raw))
		}
	}
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return writer.octets, nil
}

type partStatementReader struct {
	octets []byte
	err    error
}

func (self *partStatementReader) take(size int) []byte {
	if self.err != nil {
		return nil
	}
	if size < 0 || len(self.octets) < size {
		self.err = errors.New("the statement ends early")
		return nil
	}
	taken := self.octets[:size:size]
	self.octets = self.octets[size:]
	return taken
}

func (self *partStatementReader) u8() uint8 {
	if octets := self.take(1); octets != nil {
		return octets[0]
	}
	return 0
}

func (self *partStatementReader) u16() uint16 {
	if octets := self.take(2); octets != nil {
		return binary.BigEndian.Uint16(octets)
	}
	return 0
}

func (self *partStatementReader) u32() uint32 {
	if octets := self.take(4); octets != nil {
		return binary.BigEndian.Uint32(octets)
	}
	return 0
}

func (self *partStatementReader) u64() uint64 {
	if octets := self.take(8); octets != nil {
		return binary.BigEndian.Uint64(octets)
	}
	return 0
}

func (self *partStatementReader) clone(size int) []byte {
	octets := self.take(size)
	if octets == nil {
		return nil
	}
	return append([]byte{}, octets...)
}

func (self *partStatementReader) short() []byte {
	return self.clone(int(self.u8()))
}

func (self *partStatementReader) long() []byte {
	return self.clone(int(self.u16()))
}

// Decodes a statement's canonical bytes under the verifier's settings. It takes nothing but what
// encodePartStatement writes: a statement that encodes to other bytes, names other settings than proof's,
// holds more records than a part opens or a record longer than TLS's, or a preamble outside its forms, is
// refused.
func decodePartStatement(proof *ProofSettings, octets []byte) (*partStatement, error) {
	reader := &partStatementReader{octets: octets}
	if format := reader.u8(); reader.err == nil && format != partStatementFormat {
		return nil, fmt.Errorf("statement format %d", format)
	}
	session := &sessionStatement{version: reader.u16(), suite: reader.u16()}
	session.sendId = reader.short()
	if reader.err == nil && (len(session.sendId) == 0 || partSendIdMaxBytes < len(session.sendId)) {
		return nil, errors.New("a send_id of 1 to 64 octets")
	}
	switch session.version {
	case tlsVersion13:
		session.shtsHash = reader.clone(32)
		session.helloHash = reader.clone(32)
		session.finishedHash = reader.clone(32)
	case tlsVersion12:
		session.clientRandom = reader.clone(32)
		session.serverRandom = reader.clone(32)
		state := &sha256State{}
		for i := range state.chaining {
			state.chaining[i] = reader.u32()
		}
		state.tail = reader.short()
		state.length = reader.u64()
		session.serverFinishedRecord = reader.long()
		if reader.err == nil {
			if 64 <= len(state.tail) || state.length%64 != uint64(len(state.tail)) || state.length < uint64(len(state.tail)) {
				return nil, errors.New("S_ckx's tail and length disagree")
			}
			marshaled, err := marshalSha256State(state)
			if err != nil {
				return nil, err
			}
			state.marshal = marshaled
		}
		session.preFinishedState = state
	default:
		if reader.err == nil {
			return nil, fmt.Errorf("TLS version %#x", session.version)
		}
	}
	switch {
	case reader.err != nil:
	case session.version == tlsVersion13 && session.suite != tlsSuiteAes128GcmSha256 && session.suite != tlsSuiteChacha20Poly1305Sha256,
		session.version == tlsVersion12 && session.suite != tlsSuiteEcdheEcdsaAes128GcmSha256 && session.suite != tlsSuiteEcdheRsaAes128GcmSha256:
		return nil, fmt.Errorf("cipher suite %#x under TLS version %#x", session.suite, session.version)
	}
	preamble := &sessionPreamble{proof: proof, recipientCount: reader.u32(), messageByteCount: reader.u64(), flags: reader.u32()}
	for _, field := range []*string{&preamble.recipientDomain, &preamble.messageId, &preamble.headerFromDomain, &preamble.dkimSelector,
		&preamble.heloName, &preamble.xUrRef, &preamble.feedbackId, &preamble.envelopeDomain} {
		*field = string(reader.short())
	}
	session.preamble = preamble
	if localMax := reader.u16(); reader.err == nil && int(localMax) != proof.LocalMaxByteCount {
		return nil, fmt.Errorf("a statement made for a local part of %d octets, not %d", localMax, proof.LocalMaxByteCount)
	}
	statement := &partStatement{session: session}
	statement.keyCommitment = reader.short()
	statement.index = reader.u32()
	statement.mode = reader.u32()
	statement.firstRecord = reader.u64()
	statement.lastRecord = reader.u64()
	switch last := reader.u8(); {
	case reader.err != nil:
	case last == 1:
		statement.last = true
	case last != 0:
		return nil, errors.New("last is neither 0 nor 1")
	}
	statement.previousServerRecordCount = reader.u64()
	statement.serverRecordCount = reader.u64()
	statement.replyCount = reader.u32()
	statement.repliesProven = reader.u32()
	statement.headerRecordCount = reader.u32()
	statement.carryIn = reader.short()
	statement.carryOut = reader.short()
	for _, records := range []*[]*partRecord{&statement.clientRecords, &statement.serverRecords} {
		count := int(reader.u16())
		if reader.err != nil {
			break
		}
		if proof.PartRecordMaxCount < count && records == &statement.clientRecords {
			return nil, fmt.Errorf("a part opens at most %d records", proof.PartRecordMaxCount)
		}
		for range count {
			record := &partRecord{seq: reader.u64(), raw: reader.long()}
			if reader.err != nil {
				break
			}
			if proof.RecordCiphertextMaxByteCount+tlsRecordHeaderBytes < len(record.raw) {
				return nil, errors.New("a record longer than TLS's")
			}
			*records = append(*records, record)
		}
	}
	if reader.err != nil {
		return nil, reader.err
	}
	if 0 < len(reader.octets) {
		return nil, errors.New("octets past the statement")
	}
	if err := checkSessionPreamble(preamble); err != nil {
		return nil, err
	}
	// one encoding for each statement
	again, err := encodePartStatement(statement)
	if err != nil {
		return nil, err
	}
	if string(again) != string(octets) {
		return nil, errors.New("a statement in other than its canonical bytes")
	}
	return statement, nil
}
