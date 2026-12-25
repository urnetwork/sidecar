package smtpproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The prover: runs one connection through the TLS client, in the shape SPEC.md section 4 fixes, and
// proves each part before its records are sent. It holds every key and all plaintext of the
// connection, so it runs only on the sending device, and it logs nothing.
//
// Before proving anything it checks its own witness against the reference relation. A send that
// cannot satisfy the relation stops here, with no effect at the MX.

// Turns a satisfied statement into a proof. The real one refuses a part with no circuit behind it.
type partProver interface {
	provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error)
}

// How a Prover behaves. Start from DefaultProverSettings.
type ProverSettings struct {
	// The proofs' catalog and limits, which the verifier's must equal (DESIGN-DETAILS 3.2.8).
	Proof *ProofSettings
	// The TLS suites the client offers, in its order, less those whose family has no ready keys (DESIGN-DETAILS
	// 3.2.6, 3.2.7): TLS 1.3's AES-128-GCM first, since an octet under it costs 67 witness bits of keystream
	// against ChaCha20-Poly1305's 157 and an MX that follows the client's preference then takes the shorter
	// proof, then ChaCha20-Poly1305 and TLS 1.2's two AES-128-GCM suites.
	SuiteOrder []uint16
	// The memory proving may take (DESIGN-DETAILS 3.2.8), kept by charging: loaded shapes times
	// ShapeMemoryByteCount plus proofs in flight times PartMemoryByteCount stay at or under it. 2,496 MiB:
	// two loaded shapes, the one proving and the next, and one proof, which an 8 GB host can give (QD-1115).
	// A budget that cannot hold one shape and one proof refuses every part, and the host only queues.
	MemoryMaxByteCount int64
	// What a loaded shape is charged, its compiled circuit and its proving key's dump: 768 MiB, above the
	// 617 to 737 MiB measured for a unit's.
	ShapeMemoryByteCount int64
	// What a proof in flight is charged over its loaded shape, with a collection after each: 960 MiB, the
	// largest BenchmarkPartMemory measured, a ChaCha20 body unit's 935 MiB, rounded up (QD-1115), where an
	// AES-128-GCM unit's took up to 666 MiB. BenchmarkPartMemory holds it to the peak it finds.
	PartMemoryByteCount int64
	// Proofs at once in one send, each PartMemoryByteCount more: 1. Non-positive is 1.
	ProveConcurrency int
	// A loaded shape no proof has used for this long is unloaded, and when the last goes the heap is
	// returned to the system: 2 min, longer than the gap between a send's parts. Non-positive unloads a
	// shape once no proof holds it.
	ShapeIdleTimeout time.Duration
	// Commands one envelope group holds at most, below what fits the env shape: 0 for what fits. A job's
	// own EnvelopeGroupMaxCount, the sender's retry after EnvelopeRetry, bounds it too.
	EnvelopeGroupMaxCount int
	// What each reply to the first envelope group is taken to fill, a record of its own, when the group is
	// sized: 40 octets. Later groups take the mean reply of the records that held the group before's
	// replies, a public value, plus ReplyMarginByteCount, 8 octets (DESIGN-DETAILS 3.2.4).
	ReplyEstimateByteCount int
	ReplyMarginByteCount   int
	// The body octets one DATA body record holds under the new proof, and so the part that opens it: 8 KiB,
	// at most 1.6 M witness bits. Larger parts save little, since what every part costs again is then a tenth or
	// less, and a slow device must prove one inside DataPartTime.
	DataRecordByteCount int
	// The send's measured smtp_data_proof_bytes. SendSmtp sets this on its per-send settings from Measure.
	// Zero after measurement closes DATA. A prover awaiting its first measurement only queues (§14.5).
	DataProofBytes int
	// The most a DATA mail may have on this kind of device, whatever it measured: 102,400 octets (decision
	// 1215, a DATA body of at most about 100 KB). Measure caps DataProofBytes at it. 0 or less is no DATA.
	DataProofMaxByteCount int
	// How long one DATA part may take to prove: §14.5's 2 minutes, inside the MX's 5-minute timeout. A
	// host whose unit takes longer sends nothing in DATA mode.
	DataPartTime time.Duration
	// How long a DATA connection proves for: §14.4's 2 h. With the measured rate it gives
	// smtp_data_proof_bytes.
	DataConnectionTime time.Duration
	// Server octets held for parts to cover, as VerifierSettings.MaxServerBytes. A reply that never ends
	// stops here rather than growing what this send holds.
	MaxServerBytes int
	// Sends in DATA mode even where the MX offers CHUNKING, as D-SMTP-16's interop runs do.
	ForceData bool

	// A test's cut of DATA's body below what the body shape holds, so that a short body takes several
	// parts. 0, the only value outside tests, cuts each body record at the shape's capacity.
	testDataRecordByteCount int
	// The same for the header block's records under the new proof, whose planner puts any header block in one
	// record. 0 outside tests.
	testHeaderRecordByteCount int
	// A malicious sender's means on this otherwise honest prover, for FS-31's adversarial rows. Nil, the
	// only value outside tests.
	testAdversary *proverAdversary
}

// What FS-31's malicious sender (SMTP-M9-30, D-SMTP-16's corpus) changes in an honest prover: it proves a
// part its own check refuses, takes a mode the EHLO reply does not offer, goes on past a refused command,
// sends other envelope commands, each a record of its own, and seals other content into a record. Every
// record is still sealed under the connection's real keys and every part proven over what its records
// hold, as a sender holding its own keys can, so what refuses each one is the edge's checks alone, before
// the MX reads any record the part opens. Only tests make one.
type proverAdversary struct {
	// Proves and submits a part the relation refuses, or one no shape holds, where an honest prover stops.
	skipSelfCheck bool
	// The mode taken, partModeBdat or partModeData, whatever the EHLO reply offers; partModeNone for the
	// honest choice.
	forceMode uint32
	// Goes on past a refused envelope command, as if the MX had taken it.
	ignoreRefusals bool
	// The envelope's commands, MAIL's first and DATA's last in DATA mode, in place of the honest ones.
	commands func(commands []string) []string
	// The content sealed at a sequence number in place of the honest content.
	content func(seq uint64, content []byte) []byte
}

func DefaultProverSettings() *ProverSettings {
	return &ProverSettings{
		Proof:                  DefaultProofSettings(),
		SuiteOrder:             defaultTlsSuiteOrder(),
		MemoryMaxByteCount:     2496 * 1024 * 1024,
		ShapeMemoryByteCount:   768 * 1024 * 1024,
		PartMemoryByteCount:    960 * 1024 * 1024,
		ProveConcurrency:       1,
		ShapeIdleTimeout:       2 * time.Minute,
		ReplyEstimateByteCount: 40,
		ReplyMarginByteCount:   8,
		DataRecordByteCount:    8 * 1024,
		DataPartTime:           2 * time.Minute,
		DataConnectionTime:     2 * time.Hour,
		MaxServerBytes:         256 * 1024,
		DataProofMaxByteCount:  100 * 1024,
	}
}

// Implements sidecar.SmtpProver. Safe for concurrent use: all state is per send, except the last
// Measure's limits under stateLock and the key sets' readiness, which keys guards.
type Prover struct {
	settings *ProverSettings
	// What Measure proves with. With keys, the newest pinned set with a ready family; a test may give one
	// of its own and no keys, and then a job naming no key set proves under it.
	backend partProver
	// The release's pinned key sets on this host (DESIGN-DETAILS 3.2.7), or nil for a test's backend.
	keys *proverKeys
	// The suites offered, or nil for the client's default. Tests pin one to cover each.
	tlsSuites []uint16
	// Measure's clock, or nil for the wall clock. Tests give a fake one.
	clock func() time.Time

	stateLock sync.Mutex
	measured  *proverMeasured
}

// A server record as the prover keeps it: its public form, and its plaintext for the witness.
type proverServerRecord struct {
	public    *partRecord
	plaintext []byte
}

// What one send holds. Not safe for concurrent use, except that the reader goroutine owns serverIn and
// the message's proofs run beside the submitting goroutine, reading only what is fixed by then.
type proverRun struct {
	settings *ProverSettings
	backend  partProver
	job      *sidecar.SmtpProofJob
	channel  sidecar.SmtpProofChannel
	client   *tlsClient
	result   *tlsHandshakeResult
	preamble *sessionPreamble
	session  *sessionStatement
	// rho, drawn once for the connection, and C, the commitment to both directions' keys under it that
	// part 1 publishes and every later part opens (DESIGN-DETAILS 3.2.2).
	keyBlind      *big.Int
	keyCommitment []byte
	// Whether this send commits by hash (PROOF-V2.md section 8), as the new proof's backend does, and the
	// blind of C then.
	hashCommitments bool
	keyHashBlind    []byte

	serverIn chan *proverServerEvent
	records  []*proverServerRecord
	// Octets of records, against settings.MaxServerBytes.
	serverBytes int
	stream      []byte
	// What the gate holds of this connection's parts, which each next part's statement takes
	// (DESIGN-DETAILS 3.2.5): the next part's index, the next client record a part opens, the server
	// records covered, the replies proven, the mode and k.
	nextPart          uint32
	nextRecord        uint64
	covered           uint64
	repliesProven     uint32
	mode              uint32
	headerRecordCount uint32
	// The replies to the envelope's last group, and the server records read once they were whole, which
	// the message's first part, or env parts before it, cover.
	envelopeReplyCount uint32
	envelopeEnd        uint64
	// Whether the message's first part was submitted, after which a late server record is covered by a
	// part of its own, since the message's parts hold none.
	messageStarted bool
	// The message's last record went, or may have (offer).
	offered bool
	// Every reply code read inside TLS, in order, and each RCPT's, once any was read, for the result.
	replyCodes          []uint32
	recipientReplyCodes []uint32
	checkMailRecords    bool
	// The content a test's adversary sealed in place of the honest content, by sequence number, which
	// each part's witness then holds (proverAdversary.content). Nil outside tests.
	adversaryContents map[uint64][]byte
}

// The gate's state when a part reaches it, as this prover mirrors it, which the part's statement takes.
type proverGateState struct {
	index             uint32
	covered           uint64
	repliesProven     uint32
	headerRecordCount uint32
}

func (self *proverRun) gateState() proverGateState {
	return proverGateState{
		index:             self.nextPart,
		covered:           self.covered,
		repliesProven:     self.repliesProven,
		headerRecordCount: self.headerRecordCount,
	}
}

// A record from the reader goroutine, or how it ended.
type proverServerEvent struct {
	record *tlsServerRecord
	err    error
}

// The declared values of a job, in the relation's form, checked against proof.
func newSessionPreamble(preamble *sidecar.SmtpProofPreamble, proof *ProofSettings) *sessionPreamble {
	return &sessionPreamble{
		proof:            proof,
		recipientDomain:  preamble.RecipientDomain,
		recipientCount:   preamble.RecipientCount,
		messageId:        preamble.MessageId,
		headerFromDomain: preamble.HeaderFromDomain,
		dkimSelector:     preamble.DkimSelector,
		messageByteCount: preamble.MessageByteCount,
		flags:            preamble.Flags,
		heloName:         preamble.HeloName,
		xUrRef:           preamble.XUrRef,
		feedbackId:       preamble.FeedbackId,
		envelopeDomain:   preamble.EnvelopeDomain,
	}
}

// Z1's public inputs from the prover's side, which must equal what the edge computes.
func newProverSessionStatement(result *tlsHandshakeResult, preamble *sessionPreamble) (*sessionStatement, error) {
	session := &sessionStatement{version: result.version, suite: result.suite, preamble: preamble}
	if result.version == tlsVersion13 {
		shtsHash := sha256.Sum256(result.shts)
		session.shtsHash = shtsHash[:]
		session.helloHash = result.helloHash
		session.finishedHash = result.finishedHash
		return session, nil
	}
	state, err := newSha256State(result.preFinishedMessages)
	if err != nil {
		return nil, err
	}
	session.clientRandom = result.clientRandom
	session.serverRandom = result.serverRandom
	session.preFinishedState = state
	session.serverFinishedRecord = result.serverFinishedRecord
	return session, nil
}

// KeySet of sidecar.SmtpProver: the newest pinned set with a family ready on this host, or none, and
// then the host only queues (D-SMTP-18).
func (self *Prover) KeySet() []byte {
	if self.keys == nil {
		if backendHashCommitments(self.backend) {
			// the new proof has no key set: its preamble names the proof version (PROOF-V2.md section 2)
			version := PartProofVersion()
			return version[:]
		}
		return nil
	}
	if keySet := self.keys.current(); keySet != nil {
		return keySet.Id()
	}
	return nil
}

// PrepareKeys of sidecar.SmtpProver: the host's check of its pinned key sets, one shape at most a call
// (DESIGN-DETAILS 3.2.7). It fetches transcripts, so a host calls it only once mail is enabled on it
// (§2.8 smtp-7). With no pin there is nothing to check. The readiness is returned with any error.
func (self *Prover) PrepareKeys(ctx context.Context) (*sidecar.SmtpProverReadiness, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if self.keys == nil {
		readiness := &sidecar.SmtpProverReadiness{Done: true}
		if backendHashCommitments(self.backend) {
			// the new proof has nothing to fetch or check, and one circuit for each suite
			readiness.KeySets = []*sidecar.SmtpProverKeySet{{Id: self.KeySet(), ReadySuites: slices.Clone(self.settings.SuiteOrder)}}
		}
		return readiness, nil
	}
	return self.keys.prepare(ctx)
}

// What a job proves under: the backend, the catalog and the suites of the key set it names, which must be
// a pinned set with a ready family, the suites SuiteOrder's that it can prove. A Prover with no keys proves
// a job naming none under its own backend, offering SuiteOrder.
func (self *Prover) jobKeys(keySet []byte) (partProver, *ProofSettings, []uint16, error) {
	if self.keys == nil {
		if len(keySet) != 0 && !bytes.Equal(keySet, self.KeySet()) {
			return nil, nil, nil, sidecar.ErrSmtpProofKeySet
		}
		suites := self.settings.SuiteOrder
		if self.tlsSuites != nil {
			suites = self.tlsSuites
		}
		return self.backend, self.settings.Proof, suites, nil
	}
	set, suites, ok := self.keys.forJob(keySet)
	if !ok {
		return nil, nil, nil, sidecar.ErrSmtpProofKeySet
	}
	if self.tlsSuites != nil {
		suites = slices.DeleteFunc(slices.Clone(suites), func(suite uint16) bool { return !slices.Contains(self.tlsSuites, suite) })
		if len(suites) == 0 {
			return nil, nil, nil, sidecar.ErrSmtpProofKeySet
		}
	}
	return set.backend, set.proof, suites, nil
}

// SendSmtp of sidecar.SmtpProver.
func (self *Prover) SendSmtp(ctx context.Context, conn net.Conn, job *sidecar.SmtpProofJob, channel sidecar.SmtpProofChannel) (*sidecar.SmtpProofResult, error) {
	// a set this prover cannot prove under is refused before any octet goes out, and the client offers
	// only the suites of the families ready in the set it names (DESIGN-DETAILS 3.2.7)
	backend, proof, suites, err := self.jobKeys(job.KeySet)
	if err != nil {
		return nil, err
	}
	if job.Preamble == nil || uint32(len(job.RecipientLocals)) != job.Preamble.RecipientCount || len(job.RecipientLocals) == 0 {
		return nil, errors.New("smtpproof: job's recipients do not match its preamble")
	}
	// the edge refuses the same, so nothing here should reach it
	if err := checkSessionPreamble(newSessionPreamble(job.Preamble, proof)); err != nil {
		return nil, fmt.Errorf("smtpproof: %w", err)
	}
	declared := job.Preamble.MessageByteCount
	message := job.MessageSource()
	stuffedByteCount, err := dotStuffedByteCount(message)
	if err != nil {
		return nil, err
	}
	if declared != uint64(message.Size()) && declared != stuffedByteCount {
		return nil, errors.New("smtpproof: job's message does not match its declared octet count")
	}
	settings := defaultTlsClientSettings()
	settings.serverName = job.Preamble.MxHost
	settings.verifyPeer = job.VerifyPeer
	settings.recordContentMaxByteCount = proof.RecordContentMaxByteCount
	settings.recordCiphertextMaxByteCount = proof.RecordCiphertextMaxByteCount
	if len(suites) == 0 {
		return nil, errors.New("smtpproof: no TLS suite to offer")
	}
	sendSettings := self.sendSettings()
	if sendSettings == nil {
		return nil, sidecar.ErrSmtpProverUnmeasured
	}
	if self.keys != nil {
		// An older key set offered after KEYS can have families the current host did not measure.
		suites = slices.DeleteFunc(slices.Clone(suites), func(suite uint16) bool {
			return !slices.Contains(sendSettings.SuiteOrder, suite)
		})
		if len(suites) == 0 {
			return nil, sidecar.ErrSmtpProverUnmeasured
		}
	}
	settings.suites = suites
	sendSettings.Proof = proof
	run := &proverRun{
		settings: sendSettings,
		backend:  backend,
		job:      job,
		channel:  channel,
		client:   newTlsClient(conn, settings),
		preamble: newSessionPreamble(job.Preamble, proof),
		serverIn: make(chan *proverServerEvent),
		nextPart: 1,

		hashCommitments: backendHashCommitments(backend),
	}
	result, err := run.run(ctx)
	if result == nil && run.offered {
		// the MX may have the whole message, and nothing came back to say what it did
		result = &sidecar.SmtpProofResult{Mode: run.mode, Unconfirmed: true}
	}
	if result != nil {
		result.ReplyCodes = run.replyCodes
		result.CheckMailRecords = run.checkMailRecords
		result.RecipientReplyCodes = run.recipientReplyCodes
	}
	return result, err
}

func (self *proverRun) run(ctx context.Context) (*sidecar.SmtpProofResult, error) {
	result, err := self.client.handshake(ctx)
	if err != nil {
		return nil, err
	}
	self.result = result
	if self.session, err = newProverSessionStatement(result, self.preamble); err != nil {
		return nil, err
	}
	self.session.sendId = self.job.SendId
	if self.hashCommitments {
		if self.keyHashBlind, err = newHashBlind("smtp_key_blind"); err != nil {
			return nil, err
		}
		if self.keyCommitment, err = commitKeysHash(result.clientKey, result.clientIv, result.serverKey, result.serverIv, self.keyHashBlind); err != nil {
			return nil, err
		}
	} else {
		if self.keyBlind, err = newCommitBlind("smtp_key_blind"); err != nil {
			return nil, err
		}
		commitment, err := commitKeys(result.clientKey, result.clientIv, result.serverKey, result.serverIv, self.keyBlind)
		if err != nil {
			return nil, err
		}
		self.keyCommitment = encodeCommitment(commitment)
	}
	if result.version == tlsVersion13 {
		if err := self.channel.DiscloseShts(ctx, result.shts); err != nil {
			return nil, err
		}
	}
	// the one reader of the connection: it ends when the connection or ctx does
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		for {
			record, err := self.client.readRecord(runCtx)
			select {
			case self.serverIn <- &proverServerEvent{record: record, err: err}:
			case <-runCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	// the key part: EHLO, which the gate takes as the first application record
	ehloCommand := literalEhloPrefix + self.preamble.heloName + literalCrlf
	ehlo, err := self.seal([]byte(ehloCommand))
	if err != nil {
		return nil, err
	}
	self.nextRecord = ehlo.seq
	if err := self.prove(ctx, &proverPart{sealed: []*tlsSealedRecord{ehlo}, plaintexts: [][]byte{self.opened(ehlo, ehloCommand)}}, 0); err != nil {
		return nil, err
	}
	if err := self.client.writeSealed(ehlo); err != nil {
		return nil, err
	}
	replies, err := self.awaitReplies(ctx, 1)
	if err != nil {
		return nil, err
	}
	self.noteReply(-1, replies[0])
	if replies[0].code != "250" {
		return &sidecar.SmtpProofResult{RefusedCode: replies[0].code}, nil
	}

	// the mode is what Z9 can prove, which is the keyword inside one record, and not merely what the
	// reply says: an MX whose line spans two records gets DATA (SPEC.md reading 17)
	mode := partModeData
	received := make([][]byte, 0, len(self.records))
	for _, record := range self.records {
		received = append(received, record.plaintext)
	}
	if offersChunking(self.result.version, received) && !self.settings.ForceData {
		mode = partModeBdat
	}
	if adversary := self.settings.testAdversary; adversary != nil && adversary.forceMode != partModeNone {
		mode = adversary.forceMode
	}
	pipelining := false
	requireTls := false
	for _, text := range replies[0].lines[1:] {
		switch asciiLower([]byte(text)) {
		case "pipelining":
			pipelining = true
		case "requiretls":
			requireTls = true
		}
	}
	if self.preamble.flags&preambleFlagRequireTls != 0 && !requireTls {
		return &sidecar.SmtpProofResult{Mode: mode, RequireTlsMissing: true}, nil
	}
	// the count was declared before the mode was known, for the mode the sidecar expected
	// (plan-SMTP-preamble-byte-count). BDAT's n is the message's length and DATA's count its stuffed
	// length, which differ when a line starts with a dot. The mode is chosen above and never by the
	// count: where it cannot meet the count, nothing goes past EHLO and a new connection declares this
	// mode's. So an MX offering CHUNKING gets BDAT unless DATA is forced for interop, and too_large means
	// DATA was the only mode
	message := self.job.MessageSource()
	count := uint64(message.Size())
	if mode == partModeData {
		stuffedByteCount, err := dotStuffedByteCount(message)
		if err != nil {
			return nil, err
		}
		count = stuffedByteCount
		// a host whose unit cannot prove within its time has no DATA cap, and sends no DATA
		if uint64(max(self.settings.DataProofBytes, 0)) < count {
			return &sidecar.SmtpProofResult{Mode: mode, TooLarge: true, DataProofByteCount: uint64(max(self.settings.DataProofBytes, 0))}, nil
		}
	}
	if self.preamble.messageByteCount != count {
		return &sidecar.SmtpProofResult{Mode: mode, ReconnectByteCount: count}, nil
	}
	self.mode = mode

	// the envelope's commands go in groups, each with the part that covers the replies to the one before
	mailSuffix := "@" + self.preamble.envelopeDomain + ">"
	if self.preamble.flags&preambleFlagRequireTls != 0 {
		mailSuffix += literalRequireTls
	}
	commands := []string{literalMailPrefix + self.job.SenderLocal + mailSuffix + literalCrlf}
	for _, local := range self.job.RecipientLocals {
		commands = append(commands, literalRcptPrefix+local+"@"+self.preamble.recipientDomain+">"+literalCrlf)
	}
	if mode == partModeData {
		commands = append(commands, literalData)
	}
	if adversary := self.settings.testAdversary; adversary != nil && adversary.commands != nil {
		commands = adversary.commands(commands)
	}
	if result, err := self.sendEnvelope(ctx, commands, pipelining); result != nil || err != nil {
		return result, err
	}

	// the header block whole, which the header records cut by length, and the body read at offsets after it:
	// BDAT's streams out sealed a record at a time, and DATA's, each record of it a part's witness, is held to
	// the DATA cap above (owner decision 815)
	prefix := make([]byte, min(message.Size(), messageHeaderMaxByteCount))
	if read, err := message.ReadAt(prefix, 0); read != len(prefix) {
		if err == nil || errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	headerEnd := bytes.Index(prefix, []byte(literalCrlf+literalCrlf))
	if headerEnd < 0 {
		return nil, errors.New("smtpproof: message has no header block")
	}
	headerEnd += 2 * len(literalCrlf)
	body := sidecar.BlobSection(message, int64(headerEnd), message.Size()-int64(headerEnd))
	if mode == partModeData {
		stuffed := &bytes.Buffer{}
		reader := sidecar.NewBlobReader(body)
		_, err := io.Copy(&dotStuffingWriter{out: stuffed, lineStart: true}, reader)
		reader.Close()
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(stuffed.Bytes())
	}
	return self.sendMessage(ctx, prefix[:headerEnd], body)
}

// Says that the next record completes the message at the MX, once: from here on only the MX's answer tells whether it
// took it.
func (self *proverRun) offer(ctx context.Context) error {
	if self.offered {
		return nil
	}
	if self.job.Offer != nil {
		if err := self.job.Offer(ctx); err != nil {
			return err
		}
	}
	self.offered = true
	return nil
}

// The most octets of a message's header block a prover reads to find its end: past every block a send's
// assembly makes (SmtpSenderSettings.HeaderBlockMaxByteCount).
const messageHeaderMaxByteCount = 256 * 1024

// The octets message takes in DATA mode, dotStuffed's length, counted as it is read forward.
func dotStuffedByteCount(message sidecar.BlobSource) (uint64, error) {
	counter := &dotStuffingWriter{out: io.Discard, lineStart: true}
	reader := sidecar.NewBlobReader(message)
	defer reader.Close()
	if _, err := io.Copy(counter, reader); err != nil {
		return 0, err
	}
	return counter.count, nil
}

// A writer of what it is given dot-stuffed, as dotStuffed makes it, counting what it writes.
type dotStuffingWriter struct {
	out       io.Writer
	lineStart bool
	count     uint64
}

func (self *dotStuffingWriter) Write(p []byte) (int, error) {
	written := len(p)
	for 0 < len(p) {
		if self.lineStart && p[0] == '.' {
			if _, err := self.out.Write([]byte{'.'}); err != nil {
				return 0, err
			}
			self.count += 1
		}
		// the line's rest up to and with its LF, written as it is
		end := bytes.IndexByte(p, '\n')
		take := len(p)
		if 0 <= end {
			take = end + 1
		}
		if _, err := self.out.Write(p[:take]); err != nil {
			return 0, err
		}
		self.count += uint64(take)
		self.lineStart = 0 <= end
		p = p[take:]
	}
	return written, nil
}

// A message as DATA carries it: a leading dot doubled on each line (RFC 5321 §4.5.2). Z5.3 refuses a
// header line that starts with a dot, so a header block that can be proven comes through unchanged.
func dotStuffed(message []byte) []byte {
	stuffed := make([]byte, 0, len(message))
	lineStart := true
	for _, octet := range message {
		if lineStart && octet == '.' {
			stuffed = append(stuffed, '.')
		}
		stuffed = append(stuffed, octet)
		lineStart = octet == '\n'
	}
	return stuffed
}

// Whether a reply ends the send. Only DATA's own reply is 354; every other must be 2xx.
func smtpReplyRefuses(reply *smtpReply, expectsData bool) bool {
	if expectsData {
		return reply.code != "354"
	}
	return reply.code[0] != '2'
}

// The plaintext a record's witness holds: in 1.3 its content and type octet. A test's adversary may have
// sealed other content in the record, which the witness then holds.
func (self *proverRun) opened(record *tlsSealedRecord, content string) []byte {
	plaintext := []byte(content)
	if sealed, ok := self.adversaryContents[record.seq]; ok {
		plaintext = bytes.Clone(sealed)
	}
	if self.result.version == tlsVersion13 {
		plaintext = append(plaintext, tlsRecordApplicationData)
	}
	return plaintext
}

func (self *proverRun) seal(content []byte) (*tlsSealedRecord, error) {
	content = self.adversaryContent(self.client.clientCipher.seq, content)
	return self.client.sealApplication(content)
}

// seal at a sequence number reserved for it (tlsClient.reserveApplication): a BDAT body record's, sealed as it
// goes out.
func (self *proverRun) sealAt(seq uint64, content []byte) (*tlsSealedRecord, error) {
	content = self.adversaryContent(seq, content)
	return self.client.sealApplicationAt(seq, content)
}

// content as a test's adversary seals it at seq, kept for the witness where it changed it.
func (self *proverRun) adversaryContent(seq uint64, content []byte) []byte {
	if adversary := self.settings.testAdversary; adversary != nil && adversary.content != nil {
		if changed := adversary.content(seq, bytes.Clone(content)); !bytes.Equal(changed, content) {
			if self.adversaryContents == nil {
				self.adversaryContents = map[uint64][]byte{}
			}
			self.adversaryContents[seq] = bytes.Clone(changed)
			return changed
		}
	}
	return content
}

// One part as the prover builds it: the records it opens and what the gate will hold it to.
type proverPart struct {
	sealed     []*tlsSealedRecord
	plaintexts [][]byte
	// Opens QUIT, which BDAT's carries at its own sequence number, past the unopened body.
	last bool
	// The replies its server records hold.
	replyCount uint32
	// On the part that opens the header block's first record: k.
	headerRecordCount uint32
	// The scan's carries, on a part that opens a header or body record (DESIGN-DETAILS 3.2.4): the state
	// the gate's carry opens to and its blind, and the state the part leaves and the blind of its own.
	// wireCarry is false on an empty body's last part, which carries none.
	carryIn       []byte
	carryInState  scanState
	carryInBlind  *big.Int
	carryOut      []byte
	carryOutBlind *big.Int
	wireCarry     bool
	// The carries' blinds under hash commitments.
	carryInHashBlind  []byte
	carryOutHashBlind []byte
	// The records written once the part's answer is OK: what it opens, but QUIT, which waits for the
	// message's reply, with BDAT's unopened body after the last header record and DATA's end mark.
	writes []*tlsSealedRecord
	// BDAT's unopened body, sealed and written after writes a record at a time (proverBodyStream).
	body *proverBodyStream
}

// One scan record's carry: the state it leaves and a fresh blind, drawn once a carry, and the
// commitment the part publishes.
type proverCarry struct {
	state      scanState
	blind      *big.Int
	hashBlind  []byte
	commitment []byte
}

// A carry of the state under a fresh blind: a hash commitment in domain under the new proof, else a
// Pedersen one.
func (self *proverRun) newCarry(domain byte, state scanState) (*proverCarry, error) {
	if self.hashCommitments {
		blind, err := newHashBlind("smtp_carry_blind")
		if err != nil {
			return nil, err
		}
		commitment, err := commitCarryHash(domain, uint32(state), blind)
		if err != nil {
			return nil, err
		}
		return &proverCarry{state: state, hashBlind: blind, commitment: commitment}, nil
	}
	blind, err := newCommitBlind("smtp_carry_blind")
	if err != nil {
		return nil, err
	}
	commitment, err := commitCarry(uint32(state), blind)
	if err != nil {
		return nil, err
	}
	return &proverCarry{state: state, blind: blind, commitment: encodeCommitment(commitment)}, nil
}

// Where a scan starts: the start state under the zero blind, which the gate supplies as the constant
// carry (DESIGN-DETAILS 3.2.4).
func (self *proverRun) startCarry(domain byte) *proverCarry {
	if self.hashCommitments {
		return &proverCarry{state: scanStart, hashBlind: make([]byte, hashBlindBytes), commitment: scanStartCarryHash(domain)}
	}
	return &proverCarry{state: scanStart, blind: new(big.Int), commitment: scanStartCarry()}
}

// The header block's records by headerSizes, each with the carry of the state it leaves.
func (self *proverRun) headerRecords(headerBlock []byte) ([][]byte, []*proverCarry, error) {
	sizes, err := self.headerSizes(len(headerBlock))
	if err != nil {
		return nil, nil, fmt.Errorf("smtpproof: %w", err)
	}
	var contents [][]byte
	var carries []*proverCarry
	state := scanStart
	offset := 0
	for i, size := range sizes {
		content := headerBlock[offset : offset+size]
		offset += size
		if state, err = scanHeaderRecord(self.preamble, content, state, i == 0, i == len(sizes)-1); err != nil {
			// the relation refuses this header block; the part that would open it says so
			state = 0
		}
		carry, err := self.newCarry(commitHashDomainHeader, state)
		if err != nil {
			return nil, nil, err
		}
		contents = append(contents, content)
		carries = append(carries, carry)
	}
	return contents, carries, nil
}

// Covers every server record read since the last part by env parts that open no client record, when there
// is one, so that the edge's hold on message records behind them lifts (E3 step 5).
func (self *proverRun) proveLateRecords(ctx context.Context) error {
	through := uint64(len(self.records))
	if through == self.covered {
		return nil
	}
	covered, err := self.coverServerRecords(ctx, through)
	if err != nil {
		return err
	}
	if !covered {
		return errors.New("smtpproof: the MX sent a record no part can cover")
	}
	return nil
}

// The body octets one DATA body record holds, within the record bound: DataRecordByteCount under the new
// proof, else the family's body shape's, less 1.3's type octet.
func (self *proverRun) bodyRecordBytes() int {
	if self.hashCommitments {
		return partBodyRecordBytes(self.settings)
	}
	shape := self.settings.Proof.shape(ShapeKindBody, suiteFamily(self.result.suite), 0)
	if shape == nil {
		return 0
	}
	recordBytes := min(shape.recordContentBytes(shape.BodyBlocks, self.result.version), self.settings.Proof.RecordContentMaxByteCount)
	if 0 < self.settings.testDataRecordByteCount {
		recordBytes = min(recordBytes, self.settings.testDataRecordByteCount)
	}
	return recordBytes
}

// Waits for the message's reply, then sends the proven QUIT.
func (self *proverRun) finish(ctx context.Context, mode uint32, quitRecord *tlsSealedRecord) (*sidecar.SmtpProofResult, error) {
	replies, err := self.awaitReplies(ctx, 1)
	if err != nil {
		return nil, err
	}
	self.noteReply(-1, replies[0])
	if replies[0].code[0] != '2' {
		return &sidecar.SmtpProofResult{Mode: mode, RefusedCode: replies[0].code}, nil
	}
	// The final reply commits delivery. A subsequent QUIT failure only ends the session.
	accepted := &sidecar.SmtpProofResult{Mode: mode, Accepted: true}
	if err := self.client.writeSealed(quitRecord); err != nil {
		return accepted, fmt.Errorf("smtpproof: QUIT after message acceptance: %w", err)
	}
	return accepted, nil
}

// Reads server records until the stream holds count whole replies, which it consumes and returns.
//
// A ticket arriving once the message's parts have begun holds its message records at the edge (E3 step
// 5), and no message part covers a server record, so an env part that opens no client record covers it
// at once (DESIGN-DETAILS 3.2.6), after the last part too.
func (self *proverRun) awaitReplies(ctx context.Context, count int) ([]*smtpReply, error) {
	for {
		if replies, consumed := splitReplies(self.stream, count); replies != nil {
			self.stream = self.stream[consumed:]
			return replies, nil
		}
		var event *proverServerEvent
		select {
		case event = <-self.serverIn:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		ticket, err := self.takeServerRecord(event)
		if err != nil {
			return nil, err
		}
		if ticket && self.messageStarted {
			if err := self.proveLateRecords(ctx); err != nil {
				return nil, err
			}
		}
	}
}

// Keeps a server record for the parts to cover, and says whether it is a ticket, which holds no reply.
func (self *proverRun) takeServerRecord(event *proverServerEvent) (bool, error) {
	if event.err != nil {
		return false, event.err
	}
	record := event.record
	self.serverBytes += len(record.raw)
	if self.settings.MaxServerBytes < self.serverBytes {
		return false, errors.New("smtpproof: MX sent more than any part could cover")
	}
	plaintext, err := self.plaintextOf(record)
	if err != nil {
		return false, err
	}
	self.records = append(self.records, &proverServerRecord{
		public:    &partRecord{seq: record.seq, raw: record.raw},
		plaintext: plaintext,
	})
	switch record.recordType {
	case tlsRecordApplicationData:
		self.stream = append(self.stream, record.content...)
		return false, nil
	case tlsRecordHandshake:
		if len(record.content) == 0 || record.content[0] != tlsHandshakeNewSessionTicket {
			return false, errors.New("smtpproof: MX sent a handshake record other than a ticket")
		}
		return true, nil
	default:
		return false, fmt.Errorf("smtpproof: MX sent a record of type %d", record.recordType)
	}
}

// Takes every server record the reader already holds, without waiting, so the next part covers them. A
// reply during the message is the MX ending the send, and is returned. A record still on its way is
// covered once it arrives, while the final reply is awaited.
func (self *proverRun) drainServerRecords() (*smtpReply, error) {
	for {
		select {
		case event := <-self.serverIn:
			if _, err := self.takeServerRecord(event); err != nil {
				return nil, err
			}
		default:
			if replies, consumed := splitReplies(self.stream, 1); replies != nil {
				self.stream = self.stream[consumed:]
				return replies[0], nil
			}
			return nil, nil
		}
	}
}

// The first count whole replies in a stream and the octets they fill, or nil if more are needed.
func splitReplies(stream []byte, count int) ([]*smtpReply, int) {
	offset := 0
	found := 0
	for found < count {
		end := bytes.Index(stream[offset:], []byte(literalCrlf))
		if end < 0 {
			return nil, 0
		}
		line := stream[offset : offset+end]
		offset += end + len(literalCrlf)
		if len(line) <= 3 || line[3] != '-' {
			found += 1
		}
	}
	replies, err := parseReplies(stream[:offset])
	if err != nil {
		// a reply this far malformed is unprovable, so the send ends where it is reported
		return []*smtpReply{{code: "000", lineCodes: []string{"000"}, lines: []string{""}}}, offset
	}
	return replies, offset
}

// A record's witness plaintext, which in 1.3 is the inner plaintext with its type octet.
func (self *proverRun) plaintextOf(record *tlsServerRecord) ([]byte, error) {
	if self.result.version == tlsVersion12 {
		return record.content, nil
	}
	// a padded record's raw length exceeds its content's: such a record is unprovable (Z7)
	ciphertext, err := recordCiphertext(tlsVersion13, record.raw)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) != len(record.content)+tlsInnerTypeBytes {
		return nil, errors.New("smtpproof: MX padded a record, which no part can prove")
	}
	plaintext := make([]byte, 0, len(ciphertext))
	plaintext = append(plaintext, record.content...)
	return append(plaintext, record.recordType), nil
}

// The part on the wire and its statement, from the gate's state as this prover mirrors it when the part
// reaches it, covering the server records from that state's to serverRecordCount.
func (self *proverRun) statementOf(spec *proverPart, state proverGateState, serverRecordCount uint64) (*partStatement, *sidecar.SmtpProofPart) {
	part := &sidecar.SmtpProofPart{
		SendId:            self.job.SendId,
		Index:             state.index,
		Mode:              self.mode,
		FirstRecord:       self.nextRecord,
		LastRecord:        self.nextRecord - 1,
		Last:              spec.last,
		ServerRecordCount: serverRecordCount,
		ReplyCount:        spec.replyCount,
		HeaderRecordCount: spec.headerRecordCount,
	}
	if part.Index == 1 {
		part.Mode = partModeNone
		part.KeyCommitment = self.keyCommitment
	}
	if spec.wireCarry {
		part.Carry = spec.carryOut
	}
	headerRecordCount := state.headerRecordCount
	if spec.headerRecordCount != 0 {
		headerRecordCount = spec.headerRecordCount
	}
	statement := &partStatement{
		session:                   self.session,
		keyCommitment:             self.keyCommitment,
		index:                     part.Index,
		mode:                      part.Mode,
		last:                      part.Last,
		previousServerRecordCount: state.covered,
		serverRecordCount:         part.ServerRecordCount,
		replyCount:                part.ReplyCount,
		repliesProven:             state.repliesProven,
		headerRecordCount:         headerRecordCount,
		carryIn:                   spec.carryIn,
		carryOut:                  spec.carryOut,
	}
	for _, record := range spec.sealed {
		part.Records = append(part.Records, record.raw)
		statement.clientRecords = append(statement.clientRecords, &partRecord{seq: record.seq, raw: record.raw})
	}
	if 0 < len(spec.sealed) {
		part.FirstRecord = spec.sealed[0].seq
		part.LastRecord = spec.sealed[len(spec.sealed)-1].seq
	}
	statement.firstRecord = part.FirstRecord
	statement.lastRecord = part.LastRecord
	if state.covered <= serverRecordCount && serverRecordCount <= uint64(len(self.records)) {
		for _, record := range self.records[state.covered:serverRecordCount] {
			statement.serverRecords = append(statement.serverRecords, record.public)
		}
	}
	return statement, part
}

// A part's witness: the connection's keys and blind, the part's plaintexts and carries, and the plaintext
// of each server record its statement covers.
func (self *proverRun) witnessOf(spec *proverPart, statement *partStatement) *partWitness {
	witness := &partWitness{
		handshakeSecret:   self.result.handshakeSecret,
		clientKey:         self.result.clientKey,
		clientIv:          self.result.clientIv,
		serverKey:         self.result.serverKey,
		serverIv:          self.result.serverIv,
		keyBlind:          self.keyBlind,
		keyHashBlind:      self.keyHashBlind,
		carryInState:      spec.carryInState,
		carryInBlind:      spec.carryInBlind,
		carryOutBlind:     spec.carryOutBlind,
		carryInHashBlind:  spec.carryInHashBlind,
		carryOutHashBlind: spec.carryOutHashBlind,
		clientPlaintexts:  spec.plaintexts,
	}
	if self.result.version == tlsVersion12 {
		witness.masterSecret = self.result.masterSecret
	}
	if statement.previousServerRecordCount <= statement.serverRecordCount && statement.serverRecordCount <= uint64(len(self.records)) {
		for _, record := range self.records[statement.previousServerRecordCount:statement.serverRecordCount] {
			witness.serverPlaintexts = append(witness.serverPlaintexts, record.plaintext)
		}
	}
	return witness
}

// Checks a part against the relation and proves it. A part no catalog shape holds is refused at the edge
// before it verifies, so it is never sent.
func (self *proverRun) proveStatement(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	if adversary := self.settings.testAdversary; adversary == nil || !adversary.skipSelfCheck {
		if failures := relationCheckPart(statement, witness); 0 < len(failures) {
			return nil, fmt.Errorf("smtpproof: part %d does not satisfy the relation: %w", statement.index, failures[0])
		}
		if err := self.partFits(statement); err != nil {
			return nil, fmt.Errorf("smtpproof: part %d: %w", statement.index, err)
		}
	}
	return self.backend.provePart(ctx, statement, witness)
}

// Submits a proven part, then advances the gate's state as the gate does once the part is verified.
func (self *proverRun) submit(ctx context.Context, spec *proverPart, part *sidecar.SmtpProofPart) error {
	if err := self.channel.SubmitPart(ctx, part); err != nil {
		return err
	}
	self.nextPart += 1
	if 0 < len(spec.sealed) {
		self.nextRecord = part.LastRecord + 1
	}
	self.covered = part.ServerRecordCount
	self.repliesProven += part.ReplyCount
	if spec.headerRecordCount != 0 {
		self.headerRecordCount = spec.headerRecordCount
	}
	return nil
}

// Proves a part over the server records from the last covered to serverRecordCount, and submits it.
func (self *proverRun) prove(ctx context.Context, spec *proverPart, serverRecordCount uint64) error {
	statement, part := self.statementOf(spec, self.gateState(), serverRecordCount)
	proof, err := self.proveStatement(ctx, statement, self.witnessOf(spec, statement))
	if err != nil {
		return err
	}
	part.Proof = proof
	return self.submit(ctx, spec, part)
}
