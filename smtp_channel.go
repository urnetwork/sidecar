//go:build !sidecar_http && !ios_extension

// SmtpProofStream: the sidecar's end of a send's stream once the preamble's OK has come (§14.5, SMTP-M9-07; owner
// decision 1214). It is two things over one SmtpEdgeStream:
//
//	net.Conn          what the prover's TLS client runs on. Read gives the TLS records the edge relayed from the MX
//	                  and nothing else; Write goes out as it is
//	SmtpProofChannel  what the edge must see beside the TLS: DiscloseShts and SubmitPart, each written as proof
//	                  records on the same stream (smtp_proof_record.go) and answered by one
//
// A part is megabytes. It goes a record at a time, so the stream's own flow control paces it and nothing is copied
// whole; it is never resent, since the stream is the only way to the edge that holds the connection, and one that
// broke takes the MX's connection with it. The send then starts again from nothing, on new keys, which is safe
// until the message's last record has gone (SmtpProofResult.Unconfirmed).
//
// One goroutine reads the stream from newSmtpProofStream until it ends: TLS records wait for Read, an answer for the
// call it is owed to. An edge that answers what nothing asked, or sends more than ProofStreamMaxByteCount octets
// ahead of Read, breaks the protocol, which ends the stream. While a part goes out its refusal can already come, so
// a write that fails takes the answer as its reason where there is one.
//
// INVALID is the edge's refusal, after which it ends the connection. TRY_LATER and QUOTA are holds, SmtpProofHold:
// the edge could not check the part now, or the network's proof octets for the day are spent. A code of 0 or one
// this version does not know is §6.11's protocol error. After any of them the prover sends nothing more.
//
// Nothing here logs, and no error quotes a part, a record or the SHTS (D-SMTP-10). Safe for concurrent use as
// net.Conn is; the channel's calls are one at a time, as a prover makes them.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A TLS record's octets at most, header included: TLS 1.2's 2^14 + 2,048 of ciphertext (RFC 5246 §6.2.3), past any
// 1.3 record's. A protocol limit.
const smtpTlsRecordMaxByteCount = 5 + 16*1024 + 2048

var (
	// The edge answered INVALID: a part or the SHTS failed its check there, and the edge has ended or cut the
	// connection (§14.7).
	ErrSmtpProofRefused = errors.New("smtp proof refused by the edge")
	// The edge's answer broke §6.11: a code of 0, one this version does not know, or an answer nothing asked for.
	errSmtpProofAnswer = errors.New("smtp proof: an answer outside the protocol")
	// The edge answered a part before its last octet had gone, so the rest was not written.
	errSmtpProofPartUnread = errors.New("smtp proof: the edge answered before the part's end")
	// The edge took longer than ProofAnswerTimeout to answer.
	errSmtpProofTimeout = errors.New("smtp proof: the edge did not answer in time")
)

// The edge ended the connection without judging the part: the mail waits RetryAfter and goes again, on a new
// connection. Quota is the day's proof octets, spent (§14.7).
type SmtpProofHold struct {
	Quota      bool
	RetryAfter time.Duration
	// The part it answered. MAIL goes to the MX once part 2 is OK, so a hold up to that part cost no unit.
	PartIndex uint32
}

// Says whether the day's proof octets are spent or the edge only couldn't check now.
func (self *SmtpProofHold) Error() string {
	if self.Quota {
		return "smtp proof: the network's proof octets for the day are spent"
	}
	return "smtp proof: the edge could not check the part now"
}

// One send's stream after its preamble. See the file header.
type SmtpProofStream struct {
	conn     net.Conn
	sendId   []byte
	settings *SmtpSenderSettings
	clock    Clock

	// one record at a time, so a part's records and the TLS client's never mix
	writeLock sync.Mutex
	// the edge's answers, at most the one owed
	answers chan []byte
	// closed once the reader has ended
	done chan struct{}

	stateLock sync.Mutex
	// TLS records waiting for Read, oldest first, the first partly read
	received          [][]byte
	receivedByteCount int
	// why the reader ended
	readErr error
	// closed and replaced when received or readErr changes
	changed chan struct{}
	// the type of the answer owed, 0 for none
	owed uint8
}

var _ net.Conn = (*SmtpProofStream)(nil)
var _ SmtpProofChannel = (*SmtpProofStream)(nil)

// The stream of the send sendId names over conn, whose next octet is the first after the preamble's OK. Close ends
// conn and returns once the reader has ended. settings must have passed validate, as NewSmtpSender's do; nil clock
// is real time.
func NewSmtpProofStream(conn net.Conn, sendId []byte, settings *SmtpSenderSettings, clock Clock) *SmtpProofStream {
	self := &SmtpProofStream{
		conn:     conn,
		sendId:   bytes.Clone(sendId),
		settings: settings,
		clock:    clockOrReal(clock),
		answers:  make(chan []byte, 1),
		done:     make(chan struct{}),
		changed:  make(chan struct{}),
	}
	go func() {
		defer close(self.done)
		err := self.read()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.readErr = err
		self.wakeWithLock()
	}()
	return self
}

// Wakes whoever waits for the next record or for the end.
func (self *SmtpProofStream) wakeWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// Reads whole records until the stream ends, and says why it did.
func (self *SmtpProofStream) read() error {
	for {
		header := make([]byte, SmtpProofRecordHeaderByteCount)
		if _, err := io.ReadFull(self.conn, header); err != nil {
			return err
		}
		length := int(binary.BigEndian.Uint16(header[3:]))
		if smtpTlsRecordMaxByteCount < len(header)+length {
			return fmt.Errorf("%w: a %d-octet record", errSmtpProofAnswer, length)
		}
		record := make([]byte, len(header)+length)
		copy(record, header)
		if _, err := io.ReadFull(self.conn, record[len(header):]); err != nil {
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if IsSmtpProofRecord(record) {
			recordType, payload, err := DecodeSmtpProofRecord(record)
			if err != nil {
				return err
			}
			if !self.takeAnswer(recordType, payload) {
				return fmt.Errorf("%w: a record nothing asked for", errSmtpProofAnswer)
			}
			continue
		}
		if !self.takeRecord(record) {
			return fmt.Errorf("%w: more than the prover reads", errSmtpProofAnswer)
		}
	}
}

// Hands an answer to the call it is owed to. False when none is owed, or one of another type.
func (self *SmtpProofStream) takeAnswer(recordType uint8, payload []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.owed == 0 || self.owed != recordType {
		return false
	}
	self.owed = 0
	// room is certain: one answer is owed at a time, and a call empties the channel before it asks
	self.answers <- payload
	return true
}

// Keeps a TLS record for Read. False past ProofStreamMaxByteCount.
func (self *SmtpProofStream) takeRecord(record []byte) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settings.ProofStreamMaxByteCount < self.receivedByteCount+len(record) {
		return false
	}
	self.received = append(self.received, record)
	self.receivedByteCount += len(record)
	self.wakeWithLock()
	return true
}

// See net.Conn: the TLS records the edge relayed, and the stream's end once they are read.
func (self *SmtpProofStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		n, err, changed := func() (int, error, chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if 0 < len(self.received) {
				n := copy(p, self.received[0])
				self.received[0] = self.received[0][n:]
				self.receivedByteCount -= n
				if len(self.received[0]) == 0 {
					self.received = self.received[1:]
				}
				return n, nil, nil
			}
			return 0, self.readErr, self.changed
		}()
		if 0 < n || err != nil {
			return n, err
		}
		<-changed
	}
}

// See net.Conn: the TLS client's octets, whole records at a time as it writes them.
func (self *SmtpProofStream) Write(p []byte) (int, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	return self.conn.Write(p)
}

// Ends the stream and returns once its reader has ended.
func (self *SmtpProofStream) Close() error {
	err := self.conn.Close()
	<-self.done
	return err
}

// The addresses are conn's own.
func (self *SmtpProofStream) LocalAddr() net.Addr { return self.conn.LocalAddr() }

// See LocalAddr.
func (self *SmtpProofStream) RemoteAddr() net.Addr { return self.conn.RemoteAddr() }

// A deadline is conn's own. One that passes ends the reader, so it ends the stream for good, as a prover uses it.
func (self *SmtpProofStream) SetDeadline(t time.Time) error { return self.conn.SetDeadline(t) }

// See SetDeadline.
func (self *SmtpProofStream) SetReadDeadline(t time.Time) error { return self.conn.SetReadDeadline(t) }

// See SetDeadline.
func (self *SmtpProofStream) SetWriteDeadline(t time.Time) error {
	return self.conn.SetWriteDeadline(t)
}

// Says that one answer of recordType is owed from here on.
func (self *SmtpProofStream) owe(recordType uint8) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	select {
	case <-self.answers:
	default:
	}
	self.owed = recordType
}

// The answer owed. A write that failed (writeErr) may have failed because the edge refused and closed, so the
// answer, or the stream's end, is waited for either way.
func (self *SmtpProofStream) awaitAnswer(ctx context.Context, writeErr error) ([]byte, error) {
	timedOut := make(chan struct{})
	stop := self.clock.AfterFunc(self.settings.ProofAnswerTimeout, func() { close(timedOut) })
	defer stop()
	select {
	case payload := <-self.answers:
		return payload, nil
	case <-self.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timedOut:
		return nil, errSmtpProofTimeout
	}
	// the reader hands over an answer before it ends
	select {
	case payload := <-self.answers:
		return payload, nil
	default:
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if writeErr != nil {
		return nil, writeErr
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return nil, self.readErr
}

// Writes what reader holds as part records, each full but the last. It stops early once the edge has answered: a part
// is answered whole, so an answer that comes before its last octet is a refusal, and the rest would be read by no one.
func (self *SmtpProofStream) writePart(ctx context.Context, reader io.Reader) error {
	payload := make([]byte, SmtpProofRecordPayloadMaxByteCount)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := io.ReadFull(reader, payload)
		if errors.Is(readErr, io.EOF) {
			// its last octet has gone in a full record, so an answer that is here already is to the whole part
			return nil
		}
		if 0 < len(self.answers) {
			return errSmtpProofPartUnread
		}
		record, err := EncodeSmtpProofRecord(SmtpProofRecordPart, payload[:n])
		if err != nil {
			return err
		}
		if _, err := self.Write(record); err != nil {
			return err
		}
		if readErr != nil {
			return nil
		}
	}
}

// TLS 1.3's SHTS, which the edge uses for E2 and forgets (D-SMTP-10).
func (self *SmtpProofStream) DiscloseShts(ctx context.Context, shts []byte) error {
	record, err := encodeSmtpProofMessage(SmtpProofRecordHandshake, &protocol.SmtpHandshake{SendId: self.sendId, Shts: shts})
	if err != nil {
		return err
	}
	self.owe(SmtpProofRecordHandshakeResult)
	_, writeErr := self.Write(record)
	payload, err := self.awaitAnswer(ctx, writeErr)
	if err != nil {
		return err
	}
	result := &protocol.SmtpHandshakeResult{}
	if err := proto.Unmarshal(payload, result); err != nil {
		return fmt.Errorf("%w: the handshake's result does not decode", errSmtpProofAnswer)
	}
	switch protocol.SmtpHandshakeCode(result.GetCode()) {
	case protocol.SmtpHandshakeCode_SMTP_HANDSHAKE_OK:
		return nil
	case protocol.SmtpHandshakeCode_SMTP_HANDSHAKE_INVALID:
		return fmt.Errorf("%w: the handshake", ErrSmtpProofRefused)
	}
	return fmt.Errorf("%w: the handshake answered code %d", errSmtpProofAnswer, result.GetCode())
}

// One part: its head, then its proof, then the edge's answer once it has checked it.
func (self *SmtpProofStream) SubmitPart(ctx context.Context, part *SmtpProofPart) error {
	head, err := EncodeSmtpProofPartHead(self.sendId, part)
	if err != nil {
		return err
	}
	self.owe(SmtpProofRecordPartResult)
	writeErr := self.writePart(ctx, io.MultiReader(bytes.NewReader(head), bytes.NewReader(part.Proof)))
	payload, err := self.awaitAnswer(ctx, writeErr)
	if err != nil {
		return err
	}
	result := &protocol.SmtpProofResult{}
	if err := proto.Unmarshal(payload, result); err != nil {
		return fmt.Errorf("%w: a part's result does not decode", errSmtpProofAnswer)
	}
	code, known := readSmtpProofCode(result.GetCode())
	switch {
	case !known:
		return fmt.Errorf("%w: part %d answered code %d", errSmtpProofAnswer, part.Index, result.GetCode())
	case code == protocol.SmtpProofCode_SMTP_PROOF_OK:
		if writeErr != nil {
			return fmt.Errorf("%w: part %d was taken before its end", errSmtpProofAnswer, part.Index)
		}
		return nil
	case code == protocol.SmtpProofCode_SMTP_PROOF_TRY_LATER || code == protocol.SmtpProofCode_SMTP_PROOF_QUOTA:
		return &SmtpProofHold{
			Quota:      code == protocol.SmtpProofCode_SMTP_PROOF_QUOTA,
			RetryAfter: time.Duration(result.GetRetryAfterMs()) * time.Millisecond,
			PartIndex:  part.Index,
		}
	}
	return fmt.Errorf("%w: part %d", ErrSmtpProofRefused, part.Index)
}
