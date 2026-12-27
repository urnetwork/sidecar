//go:build !sidecar_http

// T2's sidecar.SmtpProver: a plain crypto/tls client and §14.5's dialog in miniature, for the sender
// and the engine before smtpproof's Prover, which this module cannot import. It proves nothing: each
// part carries a marker for a proof and no record ciphertexts, since crypto/tls seals as it sends, so
// only a script admits its parts (FakeSmtpProofVerifier), never the real verifier. Its parts number
// the client's application records from 1 in its own count, one record per 16 KiB of a write, which
// is how FakeSmtpProofVerifier's credit reads them.
//
// The dialog keeps the real one's order and refusals: SHTS disclosed after a 1.3 handshake; pi1, the key
// part, before EHLO; the mode from the post-TLS keywords; too_large and a mismatched count decided before
// MAIL; pi2 before MAIL, RCPT and DATA, pipelined only under PIPELINING; pi3, the last, before the
// message, and QUIT once the MX took it. A DATA send is one part here, and the envelope one group, where
// the real prover splits both (DESIGN-DETAILS 3.2.6). Parts carry DESIGN-DETAILS 3.2.5's fields with
// markers where a commitment goes, and reply counts as the parts' server records hold them.
//
// It names fixed key sets, ready after a scripted number of PrepareKeys calls, and refuses a job naming
// any other with ErrSmtpProofKeySet. A script can end a send after the envelope with EnvelopeRetry.
// Each result carries every reply code read inside TLS and each RCPT's, by the recipient's position, as
// SmtpProofResult asks of a prover. It records every send. Safe for concurrent use.

package sidecartest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

var _ sidecar.SmtpProver = (*FakeSmtpProver)(nil)

var (
	errFakeSmtpProverJob       = errors.New("fake smtp prover: the job does not hold together")
	errFakeSmtpProverSignature = errors.New("fake smtp prover: the message is signed under another name than the preamble's")
	errFakeSmtpProverNoMeasure = errors.New("fake smtp prover: no measure loaded")
)

// Z5.5's constant, which exactly one line of a sender's message begins with.
const fakeSmtpFixedSignaturePrefix = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; h=from:date:message-id:x-ur-ref:feedback-id; "

// The marker in place of a commitment, the length of one on the wire (DESIGN-DETAILS 3.2.2).
const fakeSmtpCommitmentByteCount = 64

// The key set every default fake names, an id of keyset.json's width.
func FakeSmtpProverKeySet() []byte {
	keySet := sha256.Sum256([]byte("urnetwork fake smtp key set"))
	return keySet[:]
}

// What the fake offers and allows.
type FakeSmtpProverSettings struct {
	// A record's most plaintext octets, as crypto/tls writes them with dynamic sizing off: TLS's 16 KiB.
	RecordContentMaxByteCount int
	// The highest TLS version offered: tls.VersionTLS13, or tls.VersionTLS12 to hold a send there.
	MaxVersion uint16
	// The DATA cap in dot-stuffed octets, past which a DATA send is too_large: 1 MiB, the M1
	// reference's smtp_data_proof_bytes (D-SMTP-20). 0 sends no DATA at all, as a host whose part
	// cannot prove in 2 minutes.
	DataProofByteCount uint64
	// DATA whatever the MX offers, as the interop runs force it.
	ForceData bool
	// What Measure returns. Nil fails Measure, as on a host with no keys.
	Measure *sidecar.SmtpProverMeasure
	// The key sets the fake is pinned to, newest first, each with every family ready once PrepareKeys has
	// been called PrepareShapeCount times. None: KeySet is empty and every named set is refused.
	KeySets [][]byte
	// The suites each key set has ready.
	ReadySuites []uint16
	// PrepareKeys calls, one shape each, before the key sets are ready; 0 has them ready at once.
	PrepareShapeCount int
	// Decides per send whether the MX's replies to the envelope overflow every shape, which ends the
	// send after MAIL, the RCPTs and their replies with EnvelopeRetry and no message record. Nil never.
	EnvelopeRetry func(job *sidecar.SmtpProofJob) bool
	// When set, the fixture writes MAIL before submitting its proof and waits for the test to observe the hold.
	AwaitHeldEnvelope func(ctx context.Context) error
	// After successful delivery, read the scripted MX's QUIT reply and let it close first.
	AwaitMxClose bool
	// A part's proof octets, FakeSmtpProofByteCount by default.
	ProofByteCount int
}

// The octets of a FakeSmtpProver's proof.
const FakeSmtpProofByteCount = 164

func DefaultFakeSmtpProverSettings() *FakeSmtpProverSettings {
	return &FakeSmtpProverSettings{
		ProofByteCount:            FakeSmtpProofByteCount,
		RecordContentMaxByteCount: 16 * 1024,
		MaxVersion:                tls.VersionTLS13,
		DataProofByteCount:        1024 * 1024,
		KeySets:                   [][]byte{FakeSmtpProverKeySet()},
		ReadySuites:               []uint16{tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
}

// One SendSmtp, as the fake saw it.
type FakeSmtpProverSend struct {
	Preamble *sidecar.SmtpProofPreamble
	// 1.2 or 1.3, once the handshake finished.
	TlsVersion uint16
	// The SHTS disclosed, 1.3 only.
	Shts []byte
	// Every part submitted, in order.
	Parts []*sidecar.SmtpProofPart
	// Every command line written, CRLF included, the message excepted.
	Commands []string
	// Every reply read, its last line's code first.
	Replies []string
	Result  *sidecar.SmtpProofResult
	Err     error
}

type FakeSmtpProver struct {
	settings *FakeSmtpProverSettings

	stateLock sync.Mutex
	sends     []*FakeSmtpProverSend
	// PrepareKeys calls that advanced a shape
	preparedShapeCount int
	prepareCallCount   int
}

// A nil settings takes DefaultFakeSmtpProverSettings.
func NewFakeSmtpProver(settings *FakeSmtpProverSettings) *FakeSmtpProver {
	if settings == nil {
		settings = DefaultFakeSmtpProverSettings()
	}
	return &FakeSmtpProver{settings: settings}
}

// Every send, finished or not, in the order each started.
func (self *FakeSmtpProver) Sends() []*FakeSmtpProverSend {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*FakeSmtpProverSend(nil), self.sends...)
}

// SendMeasure supplies a sender fixture with the DATA cap its scripted prover enforces.
func (self *FakeSmtpProver) SendMeasure() *sidecar.SmtpProverMeasure {
	if self.settings.Measure != nil {
		measure := *self.settings.Measure
		return &measure
	}
	return &sidecar.SmtpProverMeasure{DataProofBytes: self.settings.DataProofByteCount}
}

func (self *FakeSmtpProver) Measure(ctx context.Context) (*sidecar.SmtpProverMeasure, error) {
	if self.settings.Measure == nil {
		return nil, errFakeSmtpProverNoMeasure
	}
	measure := *self.settings.Measure
	return &measure, nil
}

// TakeMeasure of sidecar.SmtpProver: the fake's own cap stands, whatever was measured.
func (self *FakeSmtpProver) TakeMeasure(measure *sidecar.SmtpProverMeasure) {}

func (self *FakeSmtpProver) readyWithLock() bool {
	return 0 < len(self.settings.KeySets) && self.settings.PrepareShapeCount <= self.preparedShapeCount
}

// KeySet of sidecar.SmtpProver: the newest key set, once ready.
func (self *FakeSmtpProver) KeySet() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.readyWithLock() {
		return nil
	}
	return bytes.Clone(self.settings.KeySets[0])
}

// PrepareKeys of sidecar.SmtpProver: one shape a call, until PrepareShapeCount. A cancelled ctx
// advances nothing.
func (self *FakeSmtpProver) PrepareKeys(ctx context.Context) (*sidecar.SmtpProverReadiness, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.prepareCallCount += 1
	if self.preparedShapeCount < self.settings.PrepareShapeCount {
		self.preparedShapeCount += 1
	}
	readiness := &sidecar.SmtpProverReadiness{Done: self.readyWithLock() || len(self.settings.KeySets) == 0}
	if self.readyWithLock() {
		for _, keySet := range self.settings.KeySets {
			readiness.KeySets = append(readiness.KeySets, &sidecar.SmtpProverKeySet{
				Id:          bytes.Clone(keySet),
				ReadySuites: slices.Clone(self.settings.ReadySuites),
			})
		}
	}
	return readiness, nil
}

// How many times PrepareKeys ran past a live ctx.
func (self *FakeSmtpProver) PrepareCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.prepareCallCount
}

// Whether a job's key set is one the fake can prove under now. An empty one is a job from before the
// field, which the fake takes, since it proves nothing either way.
func (self *FakeSmtpProver) acceptsKeySet(keySet []byte) bool {
	if len(keySet) == 0 {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.readyWithLock() {
		return false
	}
	for _, held := range self.settings.KeySets {
		if bytes.Equal(held, keySet) {
			return true
		}
	}
	return false
}

// Takes 1.3's SHTS from the key log, the one secret a real prover discloses (E2).
type fakeSmtpKeyLog struct {
	stateLock sync.Mutex
	shts      []byte
}

func (self *fakeSmtpKeyLog) Write(line []byte) (int, error) {
	fields := strings.Fields(string(line))
	if len(fields) == 3 && fields[0] == "SERVER_HANDSHAKE_TRAFFIC_SECRET" {
		if secret, err := hex.DecodeString(fields[2]); err == nil {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.shts = secret
		}
	}
	return len(line), nil
}

func (self *fakeSmtpKeyLog) secret() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return bytes.Clone(self.shts)
}

// A message as DATA carries it: each line's leading dot doubled (RFC 5321 §4.5.2).
func fakeSmtpDotStuffed(message []byte) []byte {
	var stuffed bytes.Buffer
	lineStart := true
	for _, octet := range message {
		if lineStart && octet == '.' {
			stuffed.WriteByte('.')
		}
		stuffed.WriteByte(octet)
		lineStart = octet == '\n'
	}
	return stuffed.Bytes()
}

// One reply as read: its code and lines.
type fakeSmtpReply struct {
	code  string
	lines []string
	// a line of it refuses the sender's authentication
	checksMailRecords bool
}

// Reads one whole reply, which may run over several lines and records.
func readFakeSmtpReply(reader *bufio.Reader) (*fakeSmtpReply, error) {
	reply := &fakeSmtpReply{}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			return nil, fmt.Errorf("fake smtp prover: a short reply line %q", line)
		}
		reply.code = line[:3]
		text := ""
		if 4 <= len(line) {
			text = line[4:]
		}
		reply.lines = append(reply.lines, text)
		reply.checksMailRecords = reply.checksMailRecords || sidecar.SmtpReplyChecksMailRecords(reply.code, text)
		if len(line) == 3 || line[3] == ' ' {
			return reply, nil
		}
		if line[3] != '-' {
			return nil, fmt.Errorf("fake smtp prover: a malformed reply line %q", line)
		}
	}
}

// The state of one send.
type fakeSmtpProverRun struct {
	prover  *FakeSmtpProver
	job     *sidecar.SmtpProofJob
	channel sidecar.SmtpProofChannel
	send    *FakeSmtpProverSend
	conn    *tls.Conn
	reader  *bufio.Reader
	// application records written so far
	recordCount uint64
	nextIndex   uint32
	// every reply code read inside TLS, and each RCPT's by the recipient's position, 0 for none read
	replyCodes     []uint32
	recipientCodes []uint32
	// the message's last record went, or may have
	offered bool
	mode    sidecar.SmtpMode
	// a reply inside TLS refused the sender's authentication
	checkMailRecords bool
}

func (self *FakeSmtpProver) SendSmtp(ctx context.Context, conn net.Conn, job *sidecar.SmtpProofJob, channel sidecar.SmtpProofChannel) (*sidecar.SmtpProofResult, error) {
	send := &FakeSmtpProverSend{}
	if job != nil && job.Preamble != nil {
		preamble := *job.Preamble
		send.Preamble = &preamble
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.sends = append(self.sends, send)
	}()
	if job != nil && job.Source != nil {
		// a fake holds the message whole, as a real prover need not: the job's copy with its source read out
		whole := *job
		message, err := io.ReadAll(io.NewSectionReader(job.Source, 0, job.Source.Size()))
		if err != nil {
			return nil, err
		}
		whole.Message, whole.Source = message, nil
		job = &whole
	}
	run := &fakeSmtpProverRun{prover: self, job: job, channel: channel, send: send, nextIndex: 1}
	var result *sidecar.SmtpProofResult
	var err error
	if job != nil && !self.acceptsKeySet(job.KeySet) {
		// refused before any octet goes to the MX
		err = sidecar.ErrSmtpProofKeySet
	} else {
		result, err = run.run(ctx, conn)
	}
	if result == nil && run.offered {
		result = &sidecar.SmtpProofResult{Mode: uint32(run.mode), Unconfirmed: true}
	}
	if result != nil {
		result.ReplyCodes = slices.Clone(run.replyCodes)
		result.CheckMailRecords = run.checkMailRecords
		if slices.ContainsFunc(run.recipientCodes, func(code uint32) bool { return code != 0 }) {
			result.RecipientReplyCodes = slices.Clone(run.recipientCodes)
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		send.Result = result
		send.Err = err
	}()
	return result, err
}

func (self *fakeSmtpProverRun) run(ctx context.Context, conn net.Conn) (*sidecar.SmtpProofResult, error) {
	job := self.job
	if job == nil || job.Preamble == nil || job.VerifyPeer == nil || len(job.RecipientLocals) == 0 ||
		uint32(len(job.RecipientLocals)) != job.Preamble.RecipientCount {
		return nil, errFakeSmtpProverJob
	}
	declared := job.Preamble.MessageByteCount
	stuffed := fakeSmtpDotStuffed(job.Message)
	if declared != uint64(len(job.Message)) && declared != uint64(len(stuffed)) {
		return nil, errFakeSmtpProverJob
	}
	headerEnd := bytes.Index(job.Message, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return nil, errFakeSmtpProverJob
	}
	// Z5.5: the fixed signature goes on with the d= and s= the preamble declared
	if _, signature, signed := bytes.Cut(job.Message[:headerEnd], []byte(fakeSmtpFixedSignaturePrefix)); signed &&
		!bytes.HasPrefix(signature, []byte("d="+job.Preamble.HeaderFromDomain+"; s="+job.Preamble.DkimSelector+"; ")) {
		return nil, errFakeSmtpProverSignature
	}

	keyLog := &fakeSmtpKeyLog{}
	self.conn = tls.Client(conn, &tls.Config{
		ServerName: job.Preamble.MxHost,
		// the job's policy decides TL1-TL3, in place of crypto/tls's own roots
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			chain := make([]*x509.Certificate, 0, len(rawCerts))
			for _, raw := range rawCerts {
				certificate, err := x509.ParseCertificate(raw)
				if err != nil {
					return err
				}
				chain = append(chain, certificate)
			}
			return job.VerifyPeer(chain)
		},
		MinVersion: tls.VersionTLS12,
		MaxVersion: self.prover.settings.MaxVersion,
		// E1's 1.2 suites; 1.3's are crypto/tls's to choose
		CipherSuites:                []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
		KeyLogWriter:                keyLog,
	})
	stop := context.AfterFunc(ctx, func() { self.conn.Close() })
	defer stop()
	if err := self.conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	self.reader = bufio.NewReader(self.conn)
	version := self.conn.ConnectionState().Version
	func() {
		self.prover.stateLock.Lock()
		defer self.prover.stateLock.Unlock()
		self.send.TlsVersion = version
	}()
	if version == tls.VersionTLS13 {
		shts := keyLog.secret()
		func() {
			self.prover.stateLock.Lock()
			defer self.prover.stateLock.Unlock()
			self.send.Shts = shts
		}()
		if err := self.channel.DiscloseShts(ctx, shts); err != nil {
			return nil, err
		}
	}

	// pi1, the key part: EHLO
	ehlo := "EHLO " + job.Preamble.HeloName + "\r\n"
	if err := self.submit(ctx, &fakeSmtpPart{mode: sidecar.SmtpModeUnknown, recordCount: self.recordCountOf(ehlo), keyPart: true}); err != nil {
		return nil, err
	}
	if err := self.command(ehlo); err != nil {
		return nil, err
	}
	reply, err := self.reply()
	if err != nil {
		return nil, err
	}
	if reply.code != "250" {
		return &sidecar.SmtpProofResult{RefusedCode: reply.code}, nil
	}
	chunking, pipelining, requireTls := false, false, false
	for _, line := range reply.lines[1:] {
		switch strings.ToUpper(line) {
		case "CHUNKING":
			chunking = true
		case "PIPELINING":
			pipelining = true
		case "REQUIRETLS":
			requireTls = true
		}
	}
	mode := sidecar.SmtpModeData
	if chunking && !self.prover.settings.ForceData {
		mode = sidecar.SmtpModeBdat
	}
	if job.Preamble.Flags&sidecar.SmtpFlagRequireTls != 0 && !requireTls {
		return &sidecar.SmtpProofResult{Mode: uint32(mode), RequireTlsMissing: true}, nil
	}
	count := uint64(len(job.Message))
	if mode == sidecar.SmtpModeData {
		count = uint64(len(stuffed))
		if self.prover.settings.DataProofByteCount < count {
			return &sidecar.SmtpProofResult{Mode: uint32(mode), TooLarge: true, DataProofByteCount: self.prover.settings.DataProofByteCount}, nil
		}
	}
	if declared != count {
		return &sidecar.SmtpProofResult{Mode: uint32(mode), ReconnectByteCount: count}, nil
	}

	// pi2: the envelope
	mailCommand := "MAIL FROM:<" + job.SenderLocal + "@" + job.Preamble.EnvelopeDomain + ">"
	if job.Preamble.Flags&sidecar.SmtpFlagRequireTls != 0 {
		mailCommand += " REQUIRETLS"
	}
	commands := []string{mailCommand + "\r\n"}
	for _, local := range job.RecipientLocals {
		commands = append(commands, "RCPT TO:<"+local+"@"+job.Preamble.RecipientDomain+">\r\n")
	}
	if mode == sidecar.SmtpModeData {
		commands = append(commands, "DATA\r\n")
	}
	envelopeRecords := uint64(0)
	for _, command := range commands {
		envelopeRecords += self.recordCountOf(command)
	}
	earlyCommands := 0
	if awaitHeld := self.prover.settings.AwaitHeldEnvelope; awaitHeld != nil {
		if err := self.command(commands[0]); err != nil {
			return nil, err
		}
		if err := awaitHeld(ctx); err != nil {
			return nil, err
		}
		earlyCommands = 1
	}
	// the EHLO reply's one reply
	if err := self.submit(ctx, &fakeSmtpPart{mode: mode, recordCount: envelopeRecords, replyCount: 1}); err != nil {
		return nil, err
	}
	self.recipientCodes = make([]uint32, len(job.RecipientLocals))
	refuses := func(i int, reply *fakeSmtpReply) bool {
		if 1 <= i && i <= len(job.RecipientLocals) {
			code, _ := strconv.ParseUint(reply.code, 10, 32)
			self.recipientCodes[i-1] = uint32(code)
		}
		if mode == sidecar.SmtpModeData && i == len(commands)-1 {
			return reply.code != "354"
		}
		return reply.code[0] != '2'
	}
	if pipelining {
		// one command a record, as SPEC.md's client writes them, all before the first reply
		for _, command := range commands[earlyCommands:] {
			if err := self.command(command); err != nil {
				return nil, err
			}
		}
		var refusal *fakeSmtpReply
		for i := range commands {
			reply, err := self.reply()
			if err != nil {
				return nil, err
			}
			if refused := refuses(i, reply); refusal == nil && refused {
				refusal = reply
			}
		}
		if refusal != nil {
			return &sidecar.SmtpProofResult{Mode: uint32(mode), RefusedCode: refusal.code}, nil
		}
	} else {
		for i, command := range commands {
			if earlyCommands <= i {
				if err := self.command(command); err != nil {
					return nil, err
				}
			}
			reply, err := self.reply()
			if err != nil {
				return nil, err
			}
			if refuses(i, reply) {
				return &sidecar.SmtpProofResult{Mode: uint32(mode), RefusedCode: reply.code}, nil
			}
		}
	}

	// replies to the envelope that no shape holds end the send here, MAIL gone and no message record
	// sent (DESIGN-DETAILS 3.2.4)
	if self.prover.settings.EnvelopeRetry != nil && self.prover.settings.EnvelopeRetry(job) {
		return &sidecar.SmtpProofResult{Mode: uint32(mode), EnvelopeRetry: true}, nil
	}

	// pi3, the last: the message, then QUIT once the MX took it
	var message []string
	switch mode {
	case sidecar.SmtpModeBdat:
		message = []string{"BDAT " + strconv.Itoa(len(job.Message)) + " LAST\r\n", string(job.Message)}
	default:
		message = []string{string(stuffed), ".\r\n"}
	}
	messageRecords := self.recordCountOf("QUIT\r\n")
	for _, content := range message {
		messageRecords += self.recordCountOf(content)
	}
	// it covers the envelope's replies and opens the whole header block
	if err := self.submit(ctx, &fakeSmtpPart{mode: mode, recordCount: messageRecords, last: true, replyCount: uint32(len(commands)), opensHeader: true}); err != nil {
		return nil, err
	}
	for i, content := range message {
		if i == len(message)-1 {
			// the last of the message: the sender writes that down first, as the real prover has it do
			if job.Offer != nil {
				if err := job.Offer(ctx); err != nil {
					return nil, err
				}
			}
			self.offered, self.mode = true, mode
		}
		if i == 0 && mode == sidecar.SmtpModeBdat {
			if err := self.command(content); err != nil {
				return nil, err
			}
			continue
		}
		if err := self.write(content); err != nil {
			return nil, err
		}
	}
	reply, err = self.reply()
	if err != nil {
		return nil, err
	}
	if reply.code[0] != '2' {
		return &sidecar.SmtpProofResult{Mode: uint32(mode), RefusedCode: reply.code}, nil
	}
	accepted := &sidecar.SmtpProofResult{Mode: uint32(mode), Accepted: true}
	if err := self.command("QUIT\r\n"); err != nil {
		return accepted, fmt.Errorf("fake smtp prover: QUIT after message acceptance: %w", err)
	}
	if self.prover.settings.AwaitMxClose {
		final, err := self.reply()
		if err != nil {
			return accepted, fmt.Errorf("fake smtp prover: read the QUIT reply: %w", err)
		}
		if final.code != "221" {
			return accepted, fmt.Errorf("fake smtp prover: QUIT answered %s, expected 221", final.code)
		}
		if _, err := self.reader.ReadByte(); err == nil {
			return accepted, errors.New("fake smtp prover: more SMTP data after the QUIT reply")
		} else if !errors.Is(err, io.EOF) {
			return accepted, fmt.Errorf("fake smtp prover: wait for the MX to close after QUIT: %w", err)
		}
	}
	return accepted, nil
}

// The records crypto/tls writes for content, with dynamic sizing off.
func (self *fakeSmtpProverRun) recordCountOf(content string) uint64 {
	recordByteCount := self.prover.settings.RecordContentMaxByteCount
	return uint64((len(content) + recordByteCount - 1) / recordByteCount)
}

// What one part covers.
type fakeSmtpPart struct {
	mode        sidecar.SmtpMode
	recordCount uint64
	last        bool
	// the key part, which carries the key commitment
	keyPart bool
	// replies its server records hold
	replyCount uint32
	// it opens the header block, so it names the block's records and carries a scan's state
	opensHeader bool
}

// Submits the next part, covering the next recordCount application records.
func (self *fakeSmtpProverRun) submit(ctx context.Context, covered *fakeSmtpPart) error {
	part := &sidecar.SmtpProofPart{
		SendId:      bytes.Clone(self.job.SendId),
		Index:       self.nextIndex,
		Mode:        uint32(covered.mode),
		FirstRecord: self.recordCount + 1,
		LastRecord:  self.recordCount + covered.recordCount,
		Proof:       bytes.Repeat([]byte{0x5a}, self.prover.settings.ProofByteCount),
		Last:        covered.last,
		ReplyCount:  covered.replyCount,
	}
	if covered.keyPart {
		part.KeyCommitment = bytes.Repeat([]byte{0xc0}, fakeSmtpCommitmentByteCount)
	}
	if covered.opensHeader {
		// the fake's message is one record
		part.HeaderRecordCount = 1
		part.Carry = bytes.Repeat([]byte{0xca}, fakeSmtpCommitmentByteCount)
	}
	self.nextIndex += 1
	func() {
		self.prover.stateLock.Lock()
		defer self.prover.stateLock.Unlock()
		self.send.Parts = append(self.send.Parts, part)
	}()
	return self.channel.SubmitPart(ctx, part)
}

// Writes one command line in one write, and records it.
func (self *fakeSmtpProverRun) command(line string) error {
	func() {
		self.prover.stateLock.Lock()
		defer self.prover.stateLock.Unlock()
		self.send.Commands = append(self.send.Commands, line)
	}()
	return self.write(line)
}

func (self *fakeSmtpProverRun) write(content string) error {
	self.recordCount += self.recordCountOf(content)
	_, err := self.conn.Write([]byte(content))
	return err
}

func (self *fakeSmtpProverRun) reply() (*fakeSmtpReply, error) {
	reply, err := readFakeSmtpReply(self.reader)
	if err != nil {
		return nil, err
	}
	if code, err := strconv.ParseUint(reply.code, 10, 32); err == nil {
		self.replyCodes = append(self.replyCodes, uint32(code))
	}
	self.checkMailRecords = self.checkMailRecords || reply.checksMailRecords
	func() {
		self.prover.stateLock.Lock()
		defer self.prover.stateLock.Unlock()
		self.send.Replies = append(self.send.Replies, reply.code+" "+strings.Join(reply.lines, " / "))
	}()
	return reply, nil
}
