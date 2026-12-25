//go:build !sidecar_http

// StubSmtpEdge: a minimal smtpedge on a pipe, so the sender builds and runs before the engine does
// (SMTP-M9-07). It speaks the frames (smtp_frame.go), resolves and dials through the seams
// (SmtpMxResolver and SmtpMxDialer, MxWorld in tests), runs the pre-TLS dialog itself, and splices
// whole TLS records through a SmtpProofSession, so nothing reaches the MX that the session did not
// clear. The SHTS and the parts come as proof records on the same stream (smtp_proof_record.go) and are
// checked in its reading loop, one at a time, without the engine's limits, charge or wait.
// Dialer gives a sidecar.SmtpEdgeDialer whose streams the stub serves, keeping each SmtpOutcome.
//
// A preamble naming a key set the verifier does not hold is answered KEYS before any MX is dialed
// (DESIGN-DETAILS 3.2.5).
//
// It has no gate, quota, halt or send log, and its X-UR-Ref and Feedback-ID have the issued values'
// exact widths (plan-SMTP-small-readings#3, #4) and no MAC behind them: those are SMTP-M9-10's to
// issue. Safe for concurrent use.

package sidecartest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

var (
	errSmtpPreTlsBanner     = errors.New("smtp pre-tls: the banner refuses")
	errSmtpPreTlsNoStartTls = errors.New("smtp pre-tls: no STARTTLS offered")
	errSmtpPreTlsInjected   = errors.New("smtp pre-tls: octets after STARTTLS's 220")
	errStubSmtpEdgeNoSend   = errors.New("stub smtp edge: no such send")
	errStubSmtpEdgeAnswered = errors.New("stub smtp edge: a part answered by the settings")
)

// The lowercase unpadded base32 the issued values use.
var smtpStubBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Gives the joined dnssec_chain for a recipient domain and the MX chosen, as MxWorld does.
type MxChainSource interface {
	Chain(domain string, mxHost string) ([]byte, error)
}

// What the stub answers and as whom it sends.
type StubSmtpEdgeSettings struct {
	// Answered to every preamble without resolving or dialing, unless OK.
	Code protocol.SmtpPreambleCode
	// retry_after_ms for HALTED, QUOTA and TRY_LATER.
	RetryAfter time.Duration
	// The sending address and its PTR name, which HELO repeats (§14.6).
	SendingAddress netip.Addr
	HeloName       string
	// b.<net>.<root>, which a real edge reads from the ticket's network, never from the sidecar.
	EnvelopeDomain string
	// The frames' bound, which both ends share. Nil is sidecar.DefaultSmtpFrameSettings'.
	Frame *sidecar.SmtpFrameSettings
	// The most octets one TLS record may hold on the wire, header included: 2^14 + 2,048 of ciphertext
	// (RFC 5246 §6.2.3) and the 5-octet header, past any 1.3 record's 2^14 + 256.
	RecordMaxByteCount int
	// The most octets of a part's head: 64 KiB, the engine's.
	PartHeadMaxByteCount int
	// Answers a whole part in place of the session, which then never sees it, and ends the connection: a TRY_LATER, a
	// QUOTA or a code of no meaning. Nil, or a nil answer, leaves the part to the session.
	AnswerPart func(part *sidecar.SmtpProofPart) *protocol.SmtpProofResult
}

func DefaultStubSmtpEdgeSettings() *StubSmtpEdgeSettings {
	return &StubSmtpEdgeSettings{
		Code:               protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK,
		SendingAddress:     netip.MustParseAddr("192.0.2.25"),
		HeloName:           "o1.out.root.example",
		EnvelopeDomain:     "b.n1.root.example",
		RecordMaxByteCount: 5 + 16*1024 + 2048,

		PartHeadMaxByteCount: 64 * 1024,
	}
}

// One connection the stub spliced.
type stubSmtpConnection struct {
	sendId  []byte
	session sidecar.SmtpProofSession
	mxConn  net.Conn
	// ClientRecord, VerifyPart and DiscloseShts each write what they clear under this, so the MX
	// gets the session's order
	writeLock sync.Mutex
	closeOnce sync.Once
	sidecar   net.Conn
	// one record at a time to the sidecar: the MX's and the answers
	sidecarWriteLock sync.Mutex
	// the part being read, its head's octets and then its proof's; the loop reading the sidecar alone uses them
	gathered []byte
	part     *sidecar.SmtpProofPart
}

func (self *stubSmtpConnection) writeSidecar(record []byte) error {
	self.sidecarWriteLock.Lock()
	defer self.sidecarWriteLock.Unlock()
	_, err := self.sidecar.Write(record)
	return err
}

func (self *stubSmtpConnection) answerPart(result *protocol.SmtpProofResult) error {
	record, err := sidecar.EncodeSmtpProofResultRecord(result)
	if err != nil {
		return err
	}
	return self.writeSidecar(record)
}

func (self *stubSmtpConnection) close() {
	self.closeOnce.Do(func() {
		self.mxConn.Close()
		self.sidecar.Close()
	})
}

// Writes records the session cleared, in order, under writeLock.
func (self *stubSmtpConnection) writeClearedWithLock(records [][]byte) error {
	for _, record := range records {
		if _, err := self.mxConn.Write(record); err != nil {
			return err
		}
	}
	return nil
}

type StubSmtpEdge struct {
	resolver sidecar.SmtpMxResolver
	dialer   sidecar.SmtpMxDialer
	verifier sidecar.SmtpProofVerifier
	settings *StubSmtpEdgeSettings

	stateLock      sync.Mutex
	preambles      []*protocol.SmtpPreamble
	results        []*protocol.SmtpPreambleResult
	outcomes       []*protocol.SmtpOutcome
	handshakeCount int
	partCount      int
}

// A nil settings takes DefaultStubSmtpEdgeSettings.
func NewStubSmtpEdge(resolver sidecar.SmtpMxResolver, dialer sidecar.SmtpMxDialer, verifier sidecar.SmtpProofVerifier, settings *StubSmtpEdgeSettings) *StubSmtpEdge {
	if settings == nil {
		settings = DefaultStubSmtpEdgeSettings()
	}
	return &StubSmtpEdge{resolver: resolver, dialer: dialer, verifier: verifier, settings: settings}
}

// Every preamble read, in order.
func (self *StubSmtpEdge) Preambles() []*protocol.SmtpPreamble {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*protocol.SmtpPreamble(nil), self.preambles...)
}

// Every result answered, in order.
func (self *StubSmtpEdge) Results() []*protocol.SmtpPreambleResult {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*protocol.SmtpPreambleResult(nil), self.results...)
}

// Serves one stream from a sidecar to its end: the preamble frame, its result, and on OK the splice.
// Closes conn. An error is a reset.
func (self *StubSmtpEdge) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	preamble, err := sidecar.ReadSmtpPreamble(conn, self.settings.Frame)
	if err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.preambles = append(self.preambles, preamble)
	}()
	answer := func(result *protocol.SmtpPreambleResult) error {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.results = append(self.results, result)
		}()
		return sidecar.WriteSmtpPreambleResult(conn, result, self.settings.Frame)
	}
	refuse := func(code protocol.SmtpPreambleCode) error {
		result := &protocol.SmtpPreambleResult{Code: uint32(code)}
		if code == protocol.SmtpPreambleCode_SMTP_PREAMBLE_HALTED || code == protocol.SmtpPreambleCode_SMTP_PREAMBLE_QUOTA ||
			code == protocol.SmtpPreambleCode_SMTP_PREAMBLE_TRY_LATER {
			result.RetryAfterMs = uint32(self.settings.RetryAfter.Milliseconds())
		}
		return answer(result)
	}
	if self.settings.Code != protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK {
		return refuse(self.settings.Code)
	}
	// a key set the verifier does not hold dials no MX
	if !self.verifier.HoldsKeySet(preamble.GetProofKeySet()) {
		return refuse(protocol.SmtpPreambleCode_SMTP_PREAMBLE_KEYS)
	}
	mxConn, mxHost, keywords, code := self.connect(ctx, preamble.GetRecipientDomain())
	if code != protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK {
		return refuse(code)
	}
	chain := self.chain(ctx, preamble.GetRecipientDomain(), mxHost)

	sendId := make([]byte, 12)
	rand.Read(sendId)
	issued := make([]byte, 21)
	rand.Read(issued)
	token := make([]byte, 16)
	rand.Read(token)
	result := &protocol.SmtpPreambleResult{
		Code:           uint32(protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK),
		SendId:         sendId,
		XUrRef:         "1." + strings.ToLower(smtpStubBase32.EncodeToString(issued)),
		FeedbackId:     "n:c:" + strings.ToLower(smtpStubBase32.EncodeToString(token)) + ":urnetwork",
		HeloName:       self.settings.HeloName,
		MxHost:         mxHost,
		DnssecChain:    chain,
		EhloKeywords:   keywords,
		EnvelopeDomain: self.settings.EnvelopeDomain,
	}
	session, err := self.verifier.NewSmtpProofSession(&sidecar.SmtpProofPreamble{
		RecipientDomain:  preamble.GetRecipientDomain(),
		RecipientCount:   preamble.GetRecipientCount(),
		MessageId:        preamble.GetMessageId(),
		HeaderFromDomain: preamble.GetHeaderFromDomain(),
		DkimSelector:     preamble.GetDkimSelector(),
		MessageByteCount: preamble.GetMessageByteCount(),
		Flags:            preamble.GetFlags(),
		HeloName:         self.settings.HeloName,
		XUrRef:           result.XUrRef,
		FeedbackId:       result.FeedbackId,
		EnvelopeDomain:   self.settings.EnvelopeDomain,
		MxHost:           mxHost,
		ProofKeySet:      preamble.GetProofKeySet(),
	})
	if errors.Is(err, sidecar.ErrSmtpProofKeySet) {
		mxConn.Close()
		return refuse(protocol.SmtpPreambleCode_SMTP_PREAMBLE_KEYS)
	}
	if err != nil {
		mxConn.Close()
		return refuse(protocol.SmtpPreambleCode_SMTP_PREAMBLE_TRY_LATER)
	}
	connection := &stubSmtpConnection{sendId: sendId, session: session, mxConn: mxConn, sidecar: conn}
	if err := answer(result); err != nil {
		connection.close()
		return err
	}
	self.splice(connection)
	return nil
}

// Resolves and walks the MXs in preference order, the first that takes STARTTLS winning.
func (self *StubSmtpEdge) connect(ctx context.Context, domain string) (net.Conn, string, []string, protocol.SmtpPreambleCode) {
	answer, err := self.resolver.LookupMx(ctx, domain)
	switch {
	case errors.Is(err, sidecar.ErrSmtpMxNoSuchDomain):
		return nil, "", nil, protocol.SmtpPreambleCode_SMTP_PREAMBLE_NO_MX
	case err != nil:
		return nil, "", nil, protocol.SmtpPreambleCode_SMTP_PREAMBLE_TRY_LATER
	case answer.NullMx:
		return nil, "", nil, protocol.SmtpPreambleCode_SMTP_PREAMBLE_NO_MX
	}
	hosts := answer.Hosts
	if len(hosts) == 0 {
		hosts = []*sidecar.SmtpMxHost{{Host: domain}}
	}
	// NO_TLS only when an MX answered and offered no STARTTLS; a refusing banner or a dial that
	// failed is worth a later try
	noStartTls := false
	for _, host := range hosts {
		addresses, err := self.resolver.LookupAddresses(ctx, host.Host)
		if err != nil {
			continue
		}
		for _, address := range addresses {
			if !address.Is4() {
				continue
			}
			mxConn, err := self.dialer.DialMx(ctx, self.settings.SendingAddress, address)
			if err != nil {
				continue
			}
			keywords, err := runSmtpPreTls(mxConn, self.settings.HeloName)
			if err != nil {
				noStartTls = noStartTls || errors.Is(err, errSmtpPreTlsNoStartTls)
				mxConn.Close()
				continue
			}
			return mxConn, host.Host, keywords, protocol.SmtpPreambleCode_SMTP_PREAMBLE_OK
		}
	}
	if noStartTls {
		return nil, "", nil, protocol.SmtpPreambleCode_SMTP_PREAMBLE_NO_TLS
	}
	return nil, "", nil, protocol.SmtpPreambleCode_SMTP_PREAMBLE_TRY_LATER
}

// The joined chain when the resolver can give one and both answers validated, else none.
func (self *StubSmtpEdge) chain(ctx context.Context, domain string, mxHost string) []byte {
	source, ok := self.resolver.(MxChainSource)
	if !ok {
		return nil
	}
	if answer, err := self.resolver.LookupMx(ctx, domain); err != nil || !answer.Secure {
		return nil
	}
	if answer, err := self.resolver.LookupTlsa(ctx, mxHost); err != nil || !answer.Secure {
		return nil
	}
	chain, err := source.Chain(domain, mxHost)
	if err != nil {
		return nil
	}
	return chain
}

// The edge's own pre-TLS dialog with an MX (§14.4): a 220 banner, EHLO with the sending address's PTR
// name, then STARTTLS, which must answer 220 with nothing after it. Returns the pre-TLS keywords,
// which are hints only, and leaves conn at the point a ClientHello goes next.
func runSmtpPreTls(conn net.Conn, heloName string) ([]string, error) {
	reader := bufio.NewReader(conn)
	banner, err := readFakeSmtpReply(reader)
	if err != nil {
		return nil, err
	}
	if banner.code != "220" {
		return nil, fmt.Errorf("%w: %s", errSmtpPreTlsBanner, banner.code)
	}
	if _, err := conn.Write([]byte("EHLO " + heloName + "\r\n")); err != nil {
		return nil, err
	}
	ehlo, err := readFakeSmtpReply(reader)
	if err != nil {
		return nil, err
	}
	if ehlo.code != "250" {
		return nil, fmt.Errorf("%w: EHLO answered %s", errSmtpPreTlsBanner, ehlo.code)
	}
	keywords := ehlo.lines[1:]
	startTls := false
	for _, keyword := range keywords {
		startTls = startTls || strings.EqualFold(strings.TrimSpace(keyword), "STARTTLS")
	}
	if !startTls {
		return nil, errSmtpPreTlsNoStartTls
	}
	if _, err := conn.Write([]byte("STARTTLS\r\n")); err != nil {
		return nil, err
	}
	ready, err := readFakeSmtpReply(reader)
	if err != nil {
		return nil, err
	}
	if ready.code != "220" {
		return nil, fmt.Errorf("%w: STARTTLS answered %s", errSmtpPreTlsNoStartTls, ready.code)
	}
	// a byte here would reach the session inside TLS (CVE-2011-0411)
	if 0 < reader.Buffered() {
		return nil, errSmtpPreTlsInjected
	}
	return keywords, nil
}

// Reads one whole TLS record, header included, as it travels: at most recordMaxByteCount octets.
func readSmtpTlsRecord(reader io.Reader, recordMaxByteCount int) ([]byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[3:]))
	if recordMaxByteCount < 5+length {
		return nil, fmt.Errorf("stub smtp edge: a %d-octet record", length)
	}
	record := make([]byte, 5+length)
	copy(record, header)
	if _, err := io.ReadFull(reader, record[5:]); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	return record, nil
}

// Both directions until either ends: client records through ClientRecord and only what it clears to
// the MX, server records through ServerRecord and then to the sidecar.
func (self *StubSmtpEdge) splice(connection *stubSmtpConnection) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer connection.close()
		for {
			record, err := readSmtpTlsRecord(connection.mxConn, self.settings.RecordMaxByteCount)
			if err != nil {
				connection.session.ServerClosed()
				return
			}
			if err := connection.session.ServerRecord(record); err != nil {
				return
			}
			if err := connection.writeSidecar(record); err != nil {
				return
			}
		}
	}()
	func() {
		defer connection.close()
		for {
			record, err := readSmtpTlsRecord(connection.sidecar, self.settings.RecordMaxByteCount)
			if err != nil {
				return
			}
			if sidecar.IsSmtpProofRecord(record) {
				if err := self.takeProofRecord(connection, record); err != nil {
					return
				}
				continue
			}
			err = func() error {
				connection.writeLock.Lock()
				defer connection.writeLock.Unlock()
				cleared, err := connection.session.ClientRecord(record)
				if err != nil {
					return err
				}
				return connection.writeClearedWithLock(cleared)
			}()
			if err != nil {
				return
			}
		}
	}()
	<-done
}

// One proof record of the sidecar's stream, as the engine takes it (smtpedgeservice's proof_stream.go): the SHTS, or a
// part's next octets, whose whole part the session checks here and now. Each is answered on the stream, and an error
// ends the connection after its answer.
func (self *StubSmtpEdge) takeProofRecord(connection *stubSmtpConnection, record []byte) error {
	recordType, payload, err := sidecar.DecodeSmtpProofRecord(record)
	if err != nil {
		return err
	}
	switch recordType {
	case sidecar.SmtpProofRecordHandshake:
		handshake := &protocol.SmtpHandshake{}
		if err := proto.Unmarshal(payload, handshake); err != nil {
			return err
		}
		code := protocol.SmtpHandshakeCode_SMTP_HANDSHAKE_OK
		checked := self.clear(connection, handshake.GetSendId(), func() ([][]byte, error) {
			return connection.session.DiscloseShts(handshake.GetShts())
		})
		if checked != nil {
			code = protocol.SmtpHandshakeCode_SMTP_HANDSHAKE_INVALID
		}
		self.countProof(func() { self.handshakeCount += 1 })
		answer, err := sidecar.EncodeSmtpHandshakeResultRecord(&protocol.SmtpHandshakeResult{Code: uint32(code)})
		if err != nil {
			return err
		}
		return errors.Join(checked, connection.writeSidecar(answer))
	case sidecar.SmtpProofRecordPart:
	default:
		return fmt.Errorf("stub smtp edge: a record of type %#x from a sidecar", recordType)
	}
	connection.gathered = append(connection.gathered, payload...)
	if connection.part == nil {
		part, byteCount, err := sidecar.TakeSmtpProofPartHead(connection.gathered, self.settings.PartHeadMaxByteCount)
		if err != nil || part == nil {
			return err
		}
		if err := connection.session.OpenPart(part); err != nil {
			return errors.Join(err, connection.answerPart(&protocol.SmtpProofResult{Code: uint32(protocol.SmtpProofCode_SMTP_PROOF_INVALID)}))
		}
		connection.part = part
		connection.gathered = connection.gathered[byteCount:]
	}
	part := connection.part
	if uint64(len(connection.gathered)) < part.ProofByteCount {
		return nil
	}
	part.Proof = connection.gathered[:part.ProofByteCount]
	excess := uint64(len(connection.gathered)) - part.ProofByteCount
	connection.part, connection.gathered = nil, nil
	result := &protocol.SmtpProofResult{Code: uint32(protocol.SmtpProofCode_SMTP_PROOF_OK)}
	if self.settings.AnswerPart != nil {
		if answer := self.settings.AnswerPart(part); answer != nil {
			return errors.Join(errStubSmtpEdgeAnswered, connection.answerPart(answer))
		}
	}
	checked := self.clear(connection, part.SendId, func() ([][]byte, error) {
		if 0 < excess {
			return nil, sidecar.ErrSmtpProofRecord
		}
		return connection.session.VerifyPart(context.Background(), part)
	})
	if checked != nil {
		result.Code = uint32(protocol.SmtpProofCode_SMTP_PROOF_INVALID)
	}
	self.countProof(func() { self.partCount += 1 })
	return errors.Join(checked, connection.answerPart(result))
}

// Runs one session call for the connection's own send and writes what it clears.
func (self *StubSmtpEdge) clear(connection *stubSmtpConnection, sendId []byte, call func() ([][]byte, error)) error {
	if !bytes.Equal(sendId, connection.sendId) {
		return errStubSmtpEdgeNoSend
	}
	connection.writeLock.Lock()
	defer connection.writeLock.Unlock()
	cleared, err := call()
	if err != nil {
		return err
	}
	return connection.writeClearedWithLock(cleared)
}

func (self *StubSmtpEdge) countProof(count func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count()
}

// How many SHTS and whole parts came on the streams the stub served.
func (self *StubSmtpEdge) ProofCounts() (handshakeCount int, partCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.handshakeCount, self.partCount
}

// One stream a sender dialed to the stub: the sidecar's end of a pipe whose far end the stub serves.
type stubSmtpEdgeStream struct {
	net.Conn
	edge *StubSmtpEdge
}

func (self *stubSmtpEdgeStream) SendOutcome(ctx context.Context, outcome *protocol.SmtpOutcome) error {
	self.edge.stateLock.Lock()
	defer self.edge.stateLock.Unlock()
	self.edge.outcomes = append(self.edge.outcomes, proto.CloneOf(outcome))
	return nil
}

func (self *stubSmtpEdgeStream) Abort() error {
	return self.Conn.Close()
}

// A sidecar.SmtpEdgeDialer onto the stub, as SMTP-M9-07's driver dials ur/smtpedge. Wait joins every stream the
// dialer opened.
type StubSmtpEdgeDialer struct {
	edge    *StubSmtpEdge
	serving sync.WaitGroup

	stateLock sync.Mutex
	dialCount int
}

var _ sidecar.SmtpEdgeDialer = (*StubSmtpEdgeDialer)(nil)

// A dialer whose every stream the stub serves.
func (self *StubSmtpEdge) Dialer() *StubSmtpEdgeDialer {
	return &StubSmtpEdgeDialer{edge: self}
}

// See sidecar.SmtpEdgeDialer.
func (self *StubSmtpEdgeDialer) DialSmtpEdge(ctx context.Context) (sidecar.SmtpEdgeStream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.dialCount += 1
	}()
	sidecarEnd, edgeEnd := NewMxPipe(&net.TCPAddr{}, &net.TCPAddr{})
	self.serving.Add(1)
	go func() {
		defer self.serving.Done()
		self.edge.Serve(context.Background(), edgeEnd)
	}()
	return &stubSmtpEdgeStream{Conn: sidecarEnd, edge: self.edge}, nil
}

// How many streams were dialed.
func (self *StubSmtpEdgeDialer) DialCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.dialCount
}

// Returns once the stub has served every stream this dialer opened to its end.
func (self *StubSmtpEdgeDialer) Wait() {
	self.serving.Wait()
}

// Every SmtpOutcome a sender handed the stub, in order.
func (self *StubSmtpEdge) Outcomes() []*protocol.SmtpOutcome {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*protocol.SmtpOutcome(nil), self.outcomes...)
}
