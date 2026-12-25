//go:build sidecar_testhooks && !smtpproof_part

// The malicious senders of FS-31 (fs31_test.go, adversary_test.go) for tests in other modules, such as server's T3
// (server/smtpedgehost/fs31_test.go): this package's Prover under a RelationKeySet, with one break of one rule in
// its commands, its records, its parts or the private values behind them. Everything the sender does it does with its
// own connection's keys, as any sender could. Only the sidecar_testhooks build has this, which no release is.

package smtpproof

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The attacks, each named for its row of FS-31.
const (
	RelationAttackAnotherSecret     = "key substitution: the key part's secret one bit off, its keys kept"
	RelationAttackSplitMail         = "a record split: MAIL across two records"
	RelationAttackTwoCommands       = "two commands in one record: MAIL and the first RCPT"
	RelationAttackReplayedReply     = "a replayed server reply: an RCPT the MX refused proven by the 250 before it"
	RelationAttackRefusedRcpt       = "an RCPT the MX refused, proven anyway"
	RelationAttackSecondTransaction = "a pipelined second transaction sent past the message"
	// The message itself breaks the rule, and the sender proves it all the same.
	RelationAttackAnyMessage     = "a message its own prover refuses"
	RelationAttackEarlyEnd       = "an early DATA end: an unstuffed dot line, a second transaction after it"
	RelationAttackBareLfEnd      = "a bare-LF DATA end to an MX that takes one"
	RelationAttackBdatUnoffered  = "BDAT to an MX that did not offer CHUNKING inside TLS"
	RelationAttackOtherKeys      = "a later part under other keys than the key part's"
	RelationAttackForgedCarry    = "a record scanned from a forged state"
	RelationAttackPaddedPastQuit = "BDAT body records padded past QUIT, a second transaction in them"
	RelationAttackPaddedShort    = "BDAT body records padded short of QUIT"
	RelationAttackKeyUpdate      = "a KeyUpdate in place of a BDAT body record"
)

// What the early-end attacks' body holds where the sender then puts an end mark of the same length.
const (
	RelationEarlyEndLine  = "\r\nX\r\n"
	RelationBareLfEndLine = "\r\nXX\r\n"
)

// The octets the forged carry's sender puts in a header record, so that a header block takes more than one. An honest
// one sends any header block in one record.
const RelationSplitHeaderByteCount = 1024

// Lines that end a header block's first record of RelationSplitHeaderByteCount octets 5 octets into a field's name, for
// a block whose lines before them are before octets long.
func RelationSplitNameLines(before int) string {
	const prefix = "X-Filler: "
	filler := RelationSplitHeaderByteCount - 5 - before - len(prefix) - len(literalCrlf)
	return prefix + strings.Repeat("f", filler) + literalCrlf + "X-Spanning-Name: a field whose name the first record's end cuts" + literalCrlf + "X-Tail: the rest of the header block" + literalCrlf
}

// One malicious sender's connection. Safe for concurrent use.
type RelationAttack struct {
	keySet  *RelationKeySet
	name    string
	version uint16
	suite   uint16
	// The part whose private value the attack changes, for the attacks that name none themselves.
	part uint32

	stateLock sync.Mutex
	// The key part's private values, which hold the connection's keys.
	keys  *partWitness
	parts []*sidecar.SmtpProofPart
	// Records sealed again in place of the prover's, by the prover's.
	replacements map[string][]byte
	failure      error
}

// An attack on a connection of a suite: part is the part a forged state enters, and 0 for every other attack.
func (self *RelationKeySet) NewAttack(name string, suite uint16, part uint32) *RelationAttack {
	version := tlsVersion13
	if tlsSuiteCovered(tlsVersion12, suite) {
		version = tlsVersion12
	}
	return &RelationAttack{keySet: self, name: name, version: version, suite: suite, part: part, replacements: map[string][]byte{}}
}

// Why the attack could not be made as it is meant, or nil: a test whose attack never happened shows nothing.
func (self *RelationAttack) Failure() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.failure
}

func (self *RelationAttack) fail(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failure == nil {
		self.failure = err
	}
}

// The malicious sender's prover, naming the set: settings' own prover but for the attack.
func (self *RelationAttack) NewProver(settings *ProverSettings) sidecar.SmtpProver {
	attacked := *settings
	adversary := &proverAdversary{}
	attacked.testAdversary = adversary
	if attacked.ForceData {
		// a short body in several parts, as FS-31's other tiers send it
		attacked.testDataRecordByteCount = 12
	}
	switch self.name {
	case RelationAttackSplitMail:
		adversary.skipSelfCheck = true
		adversary.commands = func(commands []string) []string {
			mail := commands[0]
			return append([]string{mail[:len(mail)/2], mail[len(mail)/2:]}, commands[1:]...)
		}
	case RelationAttackTwoCommands:
		adversary.skipSelfCheck = true
		adversary.commands = func(commands []string) []string {
			return append([]string{commands[0] + commands[1]}, commands[2:]...)
		}
	case RelationAttackReplayedReply, RelationAttackRefusedRcpt:
		adversary.skipSelfCheck, adversary.ignoreRefusals = true, true
	case RelationAttackAnyMessage:
		adversary.skipSelfCheck = true
	case RelationAttackForgedCarry:
		attacked.testHeaderRecordByteCount = RelationSplitHeaderByteCount
	case RelationAttackEarlyEnd:
		adversary.skipSelfCheck = true
		attacked.testDataRecordByteCount = 0
		adversary.content = self.replacedContent(RelationEarlyEndLine, "\r\n.\r\n")
	case RelationAttackBareLfEnd:
		adversary.skipSelfCheck = true
		attacked.testDataRecordByteCount = 0
		adversary.content = self.replacedContent(RelationBareLfEndLine, "\r\n.\n\r\n")
	case RelationAttackBdatUnoffered:
		adversary.skipSelfCheck, adversary.forceMode = true, partModeBdat
	}
	prover := self.keySet.NewProver(&attacked).(*relationProver)
	prover.prover.backend = &relationAttackBackend{relationBackend: self.keySet.backend, attack: self}
	return prover
}

// Puts an end mark where old stands, and says so if the message never held it.
func (self *RelationAttack) replacedContent(old string, new string) func(seq uint64, content []byte) []byte {
	self.fail(fmt.Errorf("no record held %q", old))
	return func(seq uint64, content []byte) []byte {
		if bytes.Contains(content, []byte(old)) {
			self.stateLock.Lock()
			self.failure = nil
			self.stateLock.Unlock()
		}
		return bytes.Replace(content, []byte(old), []byte(new), 1)
	}
}

// The set's backend as the malicious sender proves under it: each witness is changed by the attack first.
type relationAttackBackend struct {
	*relationBackend
	attack *RelationAttack
}

func (self *relationAttackBackend) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	held := *witness
	held.clientPlaintexts = slices.Clone(witness.clientPlaintexts)
	held.serverPlaintexts = slices.Clone(witness.serverPlaintexts)
	self.attack.changeWitness(statement, &held)
	return self.relationBackend.provePart(ctx, statement, &held)
}

func (self *RelationAttack) changeWitness(statement *partStatement, witness *partWitness) {
	if statement.index == 1 {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			keys := *witness
			self.keys = &keys
		}()
	}
	switch self.name {
	case RelationAttackAnotherSecret:
		if statement.index != 1 {
			return
		}
		if self.version == tlsVersion12 {
			witness.masterSecret = bytes.Clone(witness.masterSecret)
			witness.masterSecret[0] ^= 1
		} else {
			witness.handshakeSecret = bytes.Clone(witness.handshakeSecret)
			witness.handshakeSecret[0] ^= 1
		}
	case RelationAttackReplayedReply:
		if statement.index != 3 {
			return
		}
		for i, plaintext := range witness.serverPlaintexts {
			if bytes.HasPrefix(plaintext, []byte("550")) && 0 < i {
				witness.serverPlaintexts[i] = bytes.Clone(witness.serverPlaintexts[i-1])
				return
			}
		}
		self.fail(errors.New("the msg part covers no refused RCPT's reply"))
	case RelationAttackOtherKeys:
		if statement.index != 2 {
			return
		}
		// the part's records sealed again under other keys, so that it proves a benign plaintext and only Z1's
		// opening of the key part's commitment can refuse it
		witness.clientKey = bytes.Clone(witness.clientKey)
		witness.clientKey[0] ^= 1
		for i, record := range statement.clientRecords {
			sealed, err := self.seal(witness.clientKey, witness.clientIv, record.seq, witness.clientPlaintexts[i])
			if err != nil {
				self.fail(err)
				return
			}
			self.stateLock.Lock()
			self.replacements[string(record.raw)] = sealed
			self.stateLock.Unlock()
		}
	case RelationAttackForgedCarry:
		if statement.index != self.part {
			return
		}
		if witness.carryInState == scanStart {
			self.fail(fmt.Errorf("part %d starts its scan where every scan does", statement.index))
		}
		witness.carryInState = scanStart
	}
}

// A client record at seq from the plaintext a witness holds, 1.3's with its type octet and any padding.
func (self *RelationAttack) seal(key []byte, iv []byte, seq uint64, plaintext []byte) ([]byte, error) {
	cipher, err := newTlsCipher(self.version, self.suite, key, iv)
	if err != nil {
		return nil, err
	}
	if self.version == tlsVersion13 {
		header := []byte{tlsRecordApplicationData, 3, 3, 0, 0}
		binary.BigEndian.PutUint16(header[3:], uint16(len(plaintext)+cipher.aead.Overhead()))
		return cipher.aead.Seal(bytes.Clone(header), tls13Nonce(iv, seq), plaintext, header), nil
	}
	cipher.seq = seq
	return cipher.seal(tlsRecordApplicationData, plaintext)
}

func (self *RelationAttack) sealed(record []byte) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if replacement, ok := self.replacements[string(record)]; ok {
		return replacement
	}
	return record
}

// The part that covers QUIT, once it was submitted.
func (self *RelationAttack) lastPart() *sidecar.SmtpProofPart {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, part := range slices.Backward(self.parts) {
		if part.Last {
			return part
		}
	}
	return nil
}

// The client's application records the connection holds up to QUIT, 1.3's Finished included, once its last part was
// submitted: 0 before.
func (self *RelationAttack) QuitRecordCount() int {
	last := self.lastPart()
	if last == nil {
		return 0
	}
	if self.version == tlsVersion13 {
		return int(last.LastRecord) + 2
	}
	return int(last.LastRecord)
}

// What goes out in place of the client application record at seq.
func (self *RelationAttack) sent(seq uint64, record []byte) [][]byte {
	record = self.sealed(record)
	last := self.lastPart()
	self.stateLock.Lock()
	keys := self.keys
	self.stateLock.Unlock()
	if last == nil || keys == nil {
		return [][]byte{record}
	}
	switch self.name {
	case RelationAttackSecondTransaction:
		if seq+1 != last.LastRecord {
			return [][]byte{record}
		}
		// in QUIT's place, which a part has proven to be QUIT
		content := []byte("MAIL FROM:<mallory@other.example>\r\n")
		if self.version == tlsVersion13 {
			content = append(content, tlsRecordApplicationData)
		}
		second, err := self.seal(keys.clientKey, keys.clientIv, last.LastRecord, content)
		if err != nil {
			self.fail(err)
			return [][]byte{record}
		}
		return [][]byte{record, second}
	case RelationAttackPaddedPastQuit, RelationAttackPaddedShort, RelationAttackKeyUpdate:
		// the last part opens BDAT, the header block's one record and QUIT, past the unopened body between
		if seq <= last.FirstRecord+1 || last.LastRecord <= seq {
			return [][]byte{record}
		}
		header := record[:tlsRecordHeaderBytes]
		cipher, err := newTlsCipher(self.version, self.suite, keys.clientKey, keys.clientIv)
		if err != nil {
			self.fail(err)
			return [][]byte{record}
		}
		plaintext, err := cipher.aead.Open(nil, tls13Nonce(keys.clientIv, seq), record[tlsRecordHeaderBytes:], header)
		if err != nil {
			self.fail(err)
			return [][]byte{record}
		}
		rewritten, err := self.seal(keys.clientKey, keys.clientIv, seq, self.rewrittenBody(plaintext))
		if err != nil || len(rewritten) != len(record) {
			self.fail(fmt.Errorf("a rewritten body record of %d octets for %d: %v", len(rewritten), len(record), err))
			return [][]byte{record}
		}
		if seq+1 == last.LastRecord {
			// the proven QUIT straight after it, without the MX's reply to the chunk
			return [][]byte{rewritten, last.Records[len(last.Records)-1]}
		}
		return [][]byte{rewritten}
	}
	return [][]byte{record}
}

// A BDAT body record's inner plaintext as the attack has it, as long as the honest one.
func (self *RelationAttack) rewrittenBody(plaintext []byte) []byte {
	content := plaintext[:len(plaintext)-tlsInnerTypeBytes]
	var inner []byte
	switch self.name {
	case RelationAttackPaddedPastQuit:
		smuggled := "\r\n.\r\nMAIL FROM:<mallory@other.example>\r\nRCPT TO:<victim@other.example>\r\nDATA\r\n"
		inner = append([]byte(smuggled+strings.Repeat("x", len(content)-64-len(smuggled))), tlsRecordApplicationData)
	case RelationAttackPaddedShort:
		inner = append(bytes.Clone(content[:len(content)-2]), tlsRecordApplicationData)
	case RelationAttackKeyUpdate:
		inner = []byte{tlsHandshakeKeyUpdate, 0, 0, 1, 0, tlsRecordHandshake}
	}
	return append(inner, make([]byte, len(plaintext)-len(inner))...)
}

// The sidecar's end of the stream as the malicious sender writes it.
func (self *RelationAttack) Conn(conn net.Conn) net.Conn {
	return &relationAttackConn{Conn: conn, attack: self}
}

type relationAttackConn struct {
	net.Conn
	attack *RelationAttack

	writeLock          sync.Mutex
	pending            []byte
	applicationRecords uint64
}

func (self *relationAttackConn) Write(data []byte) (int, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	self.pending = append(self.pending, data...)
	for tlsRecordHeaderBytes <= len(self.pending) {
		size := tlsRecordHeaderBytes + int(binary.BigEndian.Uint16(self.pending[3:5]))
		if len(self.pending) < size {
			break
		}
		record := bytes.Clone(self.pending[:size])
		self.pending = self.pending[size:]
		sent := [][]byte{record}
		if record[0] == tlsRecordApplicationData {
			self.applicationRecords += 1
			// 1.3's first is the client's Finished under the handshake keys; 1.2's Finished took number 0
			first := uint64(1)
			if self.attack.version == tlsVersion13 {
				first = 2
			}
			if first <= self.applicationRecords {
				seq := self.applicationRecords - first
				if self.attack.version == tlsVersion12 {
					seq += 1
				}
				sent = self.attack.sent(seq, record)
			}
		}
		for _, each := range sent {
			if _, err := self.Conn.Write(each); err != nil {
				return 0, err
			}
		}
	}
	return len(data), nil
}

// The channel as the malicious sender submits its parts.
func (self *RelationAttack) Channel(channel sidecar.SmtpProofChannel) sidecar.SmtpProofChannel {
	return &relationAttackChannel{SmtpProofChannel: channel, attack: self}
}

type relationAttackChannel struct {
	sidecar.SmtpProofChannel
	attack *RelationAttack
}

func (self *relationAttackChannel) SubmitPart(ctx context.Context, part *sidecar.SmtpProofPart) error {
	changed := *part
	changed.Records = make([][]byte, 0, len(part.Records))
	for _, record := range part.Records {
		changed.Records = append(changed.Records, self.attack.sealed(record))
	}
	func() {
		self.attack.stateLock.Lock()
		defer self.attack.stateLock.Unlock()
		self.attack.parts = append(self.attack.parts, &changed)
	}()
	return self.SmtpProofChannel.SubmitPart(ctx, &changed)
}

// The edge's connection to an MX. Told a first record, over TLS 1.2, it is a malicious edge's: from that application
// record of the MX on, 1 being the EHLO reply, each reaches the edge as a 250 of the same length sealed under a key of
// the edge's own, which is all an edge holding none of the connection's can send. forgeFrom 0 forges nothing. wrote,
// if set, is told how many application records have gone to the MX.
func NewRelationMxConn(conn net.Conn, suite uint16, forgeFrom int, wrote func(applicationRecords int)) net.Conn {
	return &relationMxConn{Conn: conn, reader: bufio.NewReader(conn), suite: suite, forgeFrom: forgeFrom, wrote: wrote}
}

type relationMxConn struct {
	net.Conn
	reader    *bufio.Reader
	suite     uint16
	forgeFrom int
	wrote     func(applicationRecords int)

	readLock sync.Mutex
	ready    []byte
	received int

	writeLock sync.Mutex
	writing   []byte
	secure    bool
	sent      int
}

func (self *relationMxConn) Write(data []byte) (int, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	n, err := self.Conn.Write(data)
	if err != nil || self.wrote == nil {
		return n, err
	}
	// the dialog before TLS holds no octet of a handshake record's type
	if !self.secure && 0 < len(data) && data[0] == tlsRecordHandshake {
		self.secure = true
	}
	if !self.secure {
		return n, nil
	}
	self.writing = append(self.writing, data...)
	before := self.sent
	for tlsRecordHeaderBytes <= len(self.writing) {
		size := tlsRecordHeaderBytes + int(binary.BigEndian.Uint16(self.writing[3:5]))
		if len(self.writing) < size {
			break
		}
		if self.writing[0] == tlsRecordApplicationData {
			self.sent += 1
		}
		self.writing = self.writing[size:]
	}
	if before < self.sent {
		self.wrote(self.sent)
	}
	return n, nil
}

func (self *relationMxConn) Read(into []byte) (int, error) {
	if self.forgeFrom <= 0 {
		return self.reader.Read(into)
	}
	self.readLock.Lock()
	defer self.readLock.Unlock()
	for len(self.ready) == 0 {
		first, err := self.reader.Peek(1)
		if err != nil {
			return 0, err
		}
		if first[0] < ' ' {
			// a record: a line of the dialog before TLS starts with a digit
			header := make([]byte, tlsRecordHeaderBytes)
			if _, err := io.ReadFull(self.reader, header); err != nil {
				return 0, err
			}
			record := append(header, make([]byte, binary.BigEndian.Uint16(header[3:5]))...)
			if _, err := io.ReadFull(self.reader, record[tlsRecordHeaderBytes:]); err != nil {
				return 0, err
			}
			if record, err = self.forged(record); err != nil {
				return 0, err
			}
			self.ready = record
			continue
		}
		line, err := self.reader.ReadBytes('\n')
		if len(line) == 0 {
			return 0, err
		}
		self.ready = line
	}
	n := copy(into, self.ready)
	self.ready = self.ready[n:]
	return n, nil
}

func (self *relationMxConn) forged(record []byte) ([]byte, error) {
	if record[0] != tlsRecordApplicationData {
		return record, nil
	}
	self.received += 1
	if self.received < self.forgeFrom {
		return record, nil
	}
	cipher, err := newTlsCipher(tlsVersion12, self.suite, bytes.Repeat([]byte{0x5a}, tlsKeyBytes(self.suite)), make([]byte, tlsSalt12Bytes))
	if err != nil {
		return nil, err
	}
	// 1.2's server Finished took sequence number 0
	cipher.seq = uint64(self.received)
	content := []byte("250 2.0.0 Ok: queued")
	size := max(1, len(record)-tlsRecordHeaderBytes-tlsExplicitNonceBytes-tlsAeadTagBytes)
	content = append(content, bytes.Repeat([]byte{' '}, max(0, size-len(content)))...)[:size]
	return cipher.seal(tlsRecordApplicationData, content)
}

// FS-31's rows by name, which this package's fs31_test.go runs on both of its edges and server's fs31_test.go on the
// engine over server's stores. Each of the two holds its rows to this list.
func RelationFs31Rows() []string {
	return []string{
		"an honest send",
		"an honest send to 100 recipients",
		"an honest send with a 16 KiB header block",
		"an honest send through RecordMx",
		"an MX without CHUNKING",
		"an MX offering CHUNKING only before TLS",
		"an MX without PIPELINING, refusing a command sent ahead of a reply",
		"an MX refusing MAIL",
		"an MX refusing every RCPT",
		"an MX refusing one RCPT of two",
		"an MX answering DATA with no 354",
		"a late NewSessionTicket before MAIL's reply",
		"a late NewSessionTicket before the message's reply",
		"an MX answering the message 451",
		"key substitution: the key part's secret one bit off, its keys kept",
		"a record split: MAIL across two records",
		"two commands in one record: MAIL and the first RCPT",
		"a replayed server reply: an RCPT the MX refused proven by the 250 before it",
		"an RCPT the MX refused, proven anyway",
		"a pipelined second transaction sent past the message",
		"smuggled headers: a second From",
		"smuggled headers: a From behind a leading dot",
		"an early DATA end: an unstuffed dot line, a second transaction after it",
		"a bare-LF DATA end to an MX that takes one",
		"a second transaction in the BDAT body, the MX offering CHUNKING",
		"BDAT to an MX without CHUNKING, a second transaction in its body",
		"BDAT to an MX offering CHUNKING only before TLS",
		"a later part under other keys than the key part's",
		"a header record scanned from a forged state, a single field's name split across two records",
		"a body record scanned from a forged state",
		"reply_count one fewer than the records hold, the envelope one command a group",
		"reply_count one more than the records hold",
		"a message record before the envelope's replies are proven",
		"BDAT body records padded past QUIT, a second transaction in them",
		"BDAT body records padded short of QUIT",
		"a KeyUpdate in place of a BDAT body record",
		"an honest TLS 1.2 MX answers 451 while the edge forges 250",
		"an honest TLS 1.2 MX while the edge forges its EHLO reply and every reply after",
	}
}
