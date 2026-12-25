package smtpproof

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/zk/f2"
)

// The circuit of one part over F2, for the VOLE-in-the-head proof that replaces Groth16 (owner decision
// 1214, plan PROOF-V2.md). It states SPEC.md section 7's Z1 to Z9 for exactly the part's statement, the
// relation of relation.go and nothing weaker: each record at its own length, every template, scan and
// reply rule as the reference computes it, and the commitments that tie a connection's parts together.
//
// Everything the statement fixes is worked out in Go before any gate (newF2PartCircuit): the roles, the
// part's kind, the templates and every check of public values. A statement the relation refuses for a
// public reason gives a circuit that asserts a public 1 is 0, which no witness satisfies. The circuit's
// gates are a function of the statement alone; the witness enters by Input only.
//
// Two scans and the keys cross parts by hash commitments (PROOF-V2.md section 8): SHA-256 over a domain
// octet naming the kind, a 32-octet blind from crypto/rand, then the value at the kind's fixed length.

const (
	commitHashDomainKeyAes    byte = 1
	commitHashDomainKeyChacha byte = 2
	commitHashDomainHeader    byte = 3
	commitHashDomainBody      byte = 4

	hashCommitmentBytes = sha256.Size
	hashBlindBytes      = f2.CommitBlindBytes
	carryStateBytes     = carryStateBits / 8
)

// C over a direction's keys and IVs, 1.2's salts padded with 8 zero octets as commitIv pads them: 56 octets
// of value under AES-128-GCM, 88 under ChaCha20, each length its own domain.
func commitKeysHash(clientKey []byte, clientIv []byte, serverKey []byte, serverIv []byte, blind []byte) ([]byte, error) {
	if len(clientKey) != len(serverKey) || len(commitIv(clientIv)) != tlsIv13Bytes || len(commitIv(serverIv)) != tlsIv13Bytes || len(blind) != hashBlindBytes {
		return nil, errors.New("a key commitment holds two keys of one length, two 12-octet IVs and a 32-octet blind")
	}
	domain, err := commitKeyDomain(len(clientKey))
	if err != nil {
		return nil, err
	}
	value := make([]byte, 0, 2*len(clientKey)+2*tlsIv13Bytes)
	value = append(value, clientKey...)
	value = append(value, commitIv(clientIv)...)
	value = append(value, serverKey...)
	value = append(value, commitIv(serverIv)...)
	return f2.CommitValue(domain, blind, value), nil
}

// The IV the key commitment holds for a direction: 1.3's 12-octet IV as it is, and 1.2's 4-octet salt
// followed by 8 zero octets, which is the nonce's IV with the explicit part entering by the counter.
func commitIv(iv []byte) []byte {
	if len(iv) == tlsIv13Bytes {
		return iv
	}
	padded := make([]byte, tlsIv13Bytes)
	copy(padded, iv)
	return padded
}

func commitKeyDomain(keyBytes int) (byte, error) {
	switch keyBytes {
	case tlsAes128KeyBytes:
		return commitHashDomainKeyAes, nil
	case tlsChachaKeyBytes:
		return commitHashDomainKeyChacha, nil
	}
	return 0, fmt.Errorf("no key commitment holds %d-octet keys", keyBytes)
}

// A carry over a scan's 24 state bits, least significant first, as 3 octets.
func commitCarryHash(domain byte, state uint32, blind []byte) ([]byte, error) {
	if state>>carryStateBits != 0 || len(blind) != hashBlindBytes {
		return nil, errors.New("a carry holds 24 state bits under a 32-octet blind")
	}
	return f2.CommitValue(domain, blind, carryStateOctets(state)), nil
}

func carryStateOctets(state uint32) []byte {
	octets := make([]byte, carryStateBytes)
	for i := range octets {
		octets[i] = byte(state >> (8 * i))
	}
	return octets
}

// The carry where a scan starts, the start state under a blind of zeros: public, so it needs none.
func scanStartCarryHash(domain byte) []byte {
	commitment, _ := commitCarryHash(domain, uint32(scanStart), make([]byte, hashBlindBytes))
	return commitment
}

// A fresh blind for one commitment, from crypto/rand. kind names it for the privacy harness.
func newHashBlind(kind string) ([]byte, error) {
	blind := make([]byte, hashBlindBytes)
	if _, err := rand.Read(blind); err != nil {
		return nil, err
	}
	testHookSecret(kind, blind)
	return blind, nil
}

// What a part's circuit needs from its statement, worked out before any gate.
type f2PartCircuit struct {
	statement *partStatement
	name      string
	// Why the relation refuses the statement for a public reason, if it does: the circuit is then
	// unsatisfiable.
	refusal error
	roles   []recordRole
	kind    partKind
	// Each client record's ciphertext and the high half of its nonce: seq in 1.3, the explicit nonce in 1.2.
	clientCiphertexts [][]byte
	clientHighs       []uint64
	serverCiphertexts [][]byte
	serverHighs       []uint64
	// The templates of the command records by position, nil for none.
	templates [][]f2.TemplateOctet
}

// The circuit name of a part, its kind, TLS version and cipher, and the circuit's version.
func f2PartCircuitName(statement *partStatement, kind partKind) string {
	kinds := map[partKind]string{partKindKey: "key", partKindEnvelope: "env", partKindMessage: "msg", partKindHeader: "hdr", partKindBody: "body"}
	name, ok := kinds[kind]
	if !ok || statement.session == nil {
		return "smtpproof/refused/1"
	}
	version := "13"
	if statement.session.version == tlsVersion12 {
		version = "12"
	}
	cipher := "aes"
	if statement.session.suite == tlsSuiteChacha20Poly1305Sha256 {
		cipher = "chacha"
	}
	return "smtpproof/" + name + version + "-" + cipher + "/1"
}

func newF2PartCircuit(statement *partStatement) *f2PartCircuit {
	circuit := &f2PartCircuit{statement: statement}
	circuit.refusal = circuit.prepare()
	circuit.name = f2PartCircuitName(statement, circuit.kind)
	return circuit
}

// The public checks of Z2 to Z9, in the reference's order of what it reads.
func (self *f2PartCircuit) prepare() error {
	statement := self.statement
	session := statement.session
	if session == nil || session.preamble == nil || session.preamble.proof == nil {
		return errors.New("a statement with no session")
	}
	if session.version != tlsVersion13 && session.version != tlsVersion12 {
		return fmt.Errorf("TLS version %#x", session.version)
	}
	if session.suite == tlsSuiteChacha20Poly1305Sha256 && session.version != tlsVersion13 {
		return errors.New("ChaCha20 under TLS 1.2")
	}
	roles, err := partRoles(statement)
	if err != nil {
		return err
	}
	if self.kind, err = partKindOf(statement, roles); err != nil {
		return err
	}
	self.roles = roles
	for _, record := range statement.clientRecords {
		ciphertext, high, err := recordCiphertextAndHigh(session.version, record)
		if err != nil {
			return err
		}
		// Z3: the outer type, which is public
		if record.raw[0] != tlsRecordApplicationData {
			return errors.New("record's outer type is not application_data")
		}
		if session.version == tlsVersion13 && len(ciphertext) == 0 {
			return errors.New("record does not end in the application_data type octet")
		}
		self.clientCiphertexts = append(self.clientCiphertexts, ciphertext)
		self.clientHighs = append(self.clientHighs, high)
	}
	for _, record := range statement.serverRecords {
		ciphertext, high, err := recordCiphertextAndHigh(session.version, record)
		if err != nil {
			return err
		}
		// Z7 in 1.2, where the edge passes application data alone and the outer type is the record's
		if session.version == tlsVersion12 && record.raw[0] != tlsRecordApplicationData {
			return errors.New("server record's outer type is not application_data")
		}
		self.serverCiphertexts = append(self.serverCiphertexts, ciphertext)
		self.serverHighs = append(self.serverHighs, high)
	}
	self.templates = make([][]f2.TemplateOctet, len(roles))
	for i, role := range roles {
		contentBytes := len(self.clientCiphertexts[i])
		if session.version == tlsVersion13 {
			contentBytes -= tlsInnerTypeBytes
		}
		switch role {
		case recordRoleEhlo, recordRoleMail, recordRoleRcpt, recordRoleBdat, recordRoleData, recordRoleQuit, recordRoleEndMark:
			template, err := commandTemplate(role, session.preamble, contentBytes)
			if err != nil {
				return err
			}
			self.templates[i] = make([]f2.TemplateOctet, len(template))
			for j, position := range template {
				self.templates[i][j] = f2.TemplateOctet{Local: position.kind == templateLocal, Literal: position.literal}
			}
		case recordRoleHeaderBlock:
			// SPEC.md section 6, step 10: the gate refuses it first, and in 1.2 nothing else here would
			if contentBytes < 1 {
				return errors.New("a header record holds no content octet")
			}
			// Z6: in BDAT mode the header block alone stays within the declared count
			if statement.mode == partModeBdat && session.preamble.messageByteCount < uint64(contentBytes) {
				return errors.New("a header record alone passes the declared octet count")
			}
			if len(statement.carryOut) != hashCommitmentBytes || headerOrdinal(statement, statement.clientRecords[i].seq) != 1 && len(statement.carryIn) != hashCommitmentBytes {
				return errors.New("a header record's part names its carries")
			}
		case recordRoleBody:
			if contentBytes < 1 {
				return errors.New("a body record holds no content octet")
			}
			if len(statement.carryIn) != hashCommitmentBytes || len(statement.carryOut) != hashCommitmentBytes {
				return errors.New("a body record's part names its carries")
			}
		}
	}
	if statement.mode == partModeData && statement.last && !self.opensBody() {
		if len(statement.carryIn) != hashCommitmentBytes || len(statement.carryOut) != hashCommitmentBytes {
			return errors.New("an empty body's last part names its carries")
		}
	}
	if len(statement.keyCommitment) != hashCommitmentBytes {
		return errors.New("the key commitment is not a hash commitment")
	}
	return nil
}

func (self *f2PartCircuit) opensBody() bool {
	for _, role := range self.roles {
		if role == recordRoleBody {
			return true
		}
	}
	return false
}

// A record's AEAD ciphertext and the high half of its nonce.
func recordCiphertextAndHigh(version uint16, record *partRecord) ([]byte, uint64, error) {
	ciphertext, err := recordCiphertext(version, record.raw)
	if err != nil {
		return nil, 0, err
	}
	if version == tlsVersion13 {
		return ciphertext, record.seq, nil
	}
	return ciphertext, binary.BigEndian.Uint64(record.raw[tlsRecordHeaderBytes : tlsRecordHeaderBytes+tlsExplicitNonceBytes]), nil
}

// The header scan's rules for a preamble, its literals in scanLiterals' order.
func partHeaderRules(preamble *sessionPreamble) *f2.HeaderRules {
	bulk := preamble.flags&preambleFlagBulk != 0
	literals := make([]f2.HeaderLiteral, scanLiteralCount)
	for l, entry := range scanLiterals {
		literals[l] = f2.HeaderLiteral{Octets: entry.octets, Folded: entry.folded, Single: scanLiteralSingle(l, bulk), Counts: scanLiteralCounts(l, bulk)}
	}
	literals[scanLiteralMessageId].Form = literalMessageIdPrefix + preamble.messageId + ">" + literalCrlf
	literals[scanLiteralXUrRef].Form = literalXUrRefPrefix + preamble.xUrRef + literalCrlf
	literals[scanLiteralFeedbackId].Form = literalFeedbackPrefix + preamble.feedbackId + literalCrlf
	if bulk {
		literals[scanLiteralUnsubscribe].Form = literalUnsubscribePost + literalCrlf
	}
	literals[scanLiteralDkim].Form = literalDkimPrefix + dkimTags(preamble)
	return &f2.HeaderRules{
		Literals:      literals,
		From:          scanLiteralFrom,
		FromPrefix:    literalFromPrefix,
		FromSuffix:    "@" + preamble.headerFromDomain + ">",
		LocalMaxBytes: preamble.proof.LocalMaxByteCount,
		Local:         localOctet,
	}
}

// The witness a verifier's run stands in with: every value zero, at the statement's lengths, which the
// circuit's gates never depend on.
func zeroPartWitness(statement *partStatement) *partWitness {
	keyBytes := tlsKeyBytes(statement.session.suite)
	ivBytes := tlsIv13Bytes
	if statement.session.version == tlsVersion12 {
		ivBytes = tlsSalt12Bytes
	}
	return &partWitness{
		handshakeSecret:   make([]byte, tlsSecretBytes),
		masterSecret:      make([]byte, tlsMasterSecretBytes),
		clientKey:         make([]byte, keyBytes),
		clientIv:          make([]byte, ivBytes),
		serverKey:         make([]byte, keyBytes),
		serverIv:          make([]byte, ivBytes),
		keyHashBlind:      make([]byte, hashBlindBytes),
		carryInHashBlind:  make([]byte, hashBlindBytes),
		carryOutHashBlind: make([]byte, hashBlindBytes),
	}
}

// The part's circuit over the builder. witness is nil on the verifier's side.
func (self *f2PartCircuit) define(builder f2.Builder, witness *partWitness) {
	if self.refusal != nil {
		f2.AssertBitZero(builder, f2.PublicBit(true))
		return
	}
	if witness == nil {
		witness = zeroPartWitness(self.statement)
	}
	statement := self.statement
	session := statement.session
	tls13 := session.version == tlsVersion13
	keyBytes := tlsKeyBytes(session.suite)
	domain, _ := commitKeyDomain(keyBytes)
	// padded inputs, so that a witness of the wrong length cannot change the gates
	octets := func(value []byte, size int) []f2.Octet {
		padded := make([]byte, size)
		copy(padded, value)
		return f2.InputOctets(builder, padded)
	}
	ivOctets := func(value []byte) []f2.Octet {
		if tls13 {
			return octets(value, tlsIv13Bytes)
		}
		return append(octets(value, tlsSalt12Bytes), f2.PublicOctets(make([]byte, tlsIv13Bytes-tlsSalt12Bytes))...)
	}

	// Z1
	var keys *f2.TlsKeys
	if statement.index == 1 {
		if tls13 {
			keys = f2.Tls13KeySchedule(builder, octets(witness.handshakeSecret, tlsSecretBytes), &f2.Tls13Inputs{
				ShtsHash: session.shtsHash, HelloHash: session.helloHash, FinishedHash: session.finishedHash,
			}, keyBytes)
		} else {
			inputs, err := tls12Inputs(session)
			if err != nil {
				f2.AssertBitZero(builder, f2.PublicBit(true))
				return
			}
			keys = f2.Tls12KeySchedule(builder, octets(witness.masterSecret, tlsMasterSecretBytes), inputs)
		}
	} else {
		keys = &f2.TlsKeys{
			ClientKey: octets(witness.clientKey, keyBytes),
			ClientIv:  ivOctets(witness.clientIv),
			ServerKey: octets(witness.serverKey, keyBytes),
			ServerIv:  ivOctets(witness.serverIv),
		}
	}
	value := append(append(append(append([]f2.Octet{}, keys.ClientKey...), keys.ClientIv...), keys.ServerKey...), keys.ServerIv...)
	f2.AssertCommitment(builder, domain, octets(witness.keyHashBlind, hashBlindBytes), value, statement.keyCommitment)

	keystream := func(key []f2.Octet, iv []f2.Octet) f2.Keystream {
		if session.suite == tlsSuiteChacha20Poly1305Sha256 {
			return f2.NewChachaCtr(builder, key, iv)
		}
		return f2.NewAesCtr(builder, key, iv)
	}

	// Z2 and Z3: each client record opened, unpadded application data
	var contents [][]f2.Octet
	if 0 < len(self.clientCiphertexts) {
		client := keystream(keys.ClientKey, keys.ClientIv)
		for i, ciphertext := range self.clientCiphertexts {
			plaintext := f2.XorOctets(builder, client.Record(builder, self.clientHighs[i], len(ciphertext)), f2.PublicOctets(ciphertext))
			if tls13 {
				f2.AssertOctetsEqual(builder, plaintext[len(plaintext)-1:], []byte{tlsRecordApplicationData})
				plaintext = plaintext[:len(plaintext)-1]
			}
			contents = append(contents, plaintext)
		}
	}

	// Z4 and Z6's commands: each command record its template
	for i, template := range self.templates {
		if template != nil {
			f2.AssertTemplate(builder, contents[i], template, localOctet)
		}
	}

	// Z5 and Z6's scans, each from the state the carry in opens to and committing to the state it leaves
	carry := func(domain byte, commitment []byte, blind []byte, bits []f2.Bit) {
		stateOctets := make([]f2.Octet, carryStateBytes)
		for o := range stateOctets {
			var wires [8]f2.Wire
			for b := range wires {
				if i := 8*o + b; i < len(bits) {
					wires[b] = bits[i].Wire(builder)
				} else {
					wires[b] = builder.Constant(0)
				}
			}
			stateOctets[o] = f2.PrivateOctet(wires)
		}
		f2.AssertCommitment(builder, domain, octets(blind, hashBlindBytes), stateOctets, commitment)
	}
	// the carried state as witness bits, its unused bits zero
	carriedIn := func(domain byte, used int) []f2.Bit {
		bits := make([]f2.Bit, carryStateBits)
		for i := range bits {
			bits[i] = f2.InputBit(builder, uint32(witness.carryInState)>>i&1 == 1)
		}
		for _, bit := range bits[used:] {
			f2.AssertBitZero(builder, bit)
		}
		carry(domain, statement.carryIn, witness.carryInHashBlind, bits)
		return bits[:used]
	}
	headerRules := partHeaderRules(session.preamble)
	headerUsed := 3 + f2.HeaderRunBits + scanLiteralCount + 1
	opened := false
	for i, role := range self.roles {
		switch role {
		case recordRoleHeaderBlock:
			ordinal := headerOrdinal(statement, statement.clientRecords[i].seq)
			first := ordinal == 1
			in := f2.HeaderStart(scanLiteralCount)
			if !first {
				in = f2.HeaderStateFromBits(carriedIn(commitHashDomainHeader, headerUsed), scanLiteralCount)
			}
			out := f2.ScanHeaderRecord(builder, headerRules, contents[i], in, first, ordinal == int(statement.headerRecordCount))
			carry(commitHashDomainHeader, statement.carryOut, witness.carryOutHashBlind, out.Bits())
		case recordRoleBody:
			opened = true
			in := carriedIn(commitHashDomainBody, 2)
			out := f2.ScanBodyRecord(builder, contents[i], [2]f2.Bit{in[0], in[1]}, statement.last)
			carry(commitHashDomainBody, statement.carryOut, witness.carryOutHashBlind, out[:])
		}
	}
	// an empty body's last part opens the end mark alone, at a line's start, and leaves the state as it was
	if statement.mode == partModeData && statement.last && !opened {
		in := carriedIn(commitHashDomainBody, 2)
		f2.AssertBitZero(builder, in[0])
		f2.AssertBitOne(builder, in[1])
		carry(commitHashDomainBody, statement.carryOut, witness.carryOutHashBlind, in)
	}

	// Z7 to Z9
	if 0 < len(self.serverCiphertexts) || 0 < statement.replyCount {
		var plaintexts [][]f2.Octet
		if 0 < len(self.serverCiphertexts) {
			server := keystream(keys.ServerKey, keys.ServerIv)
			for i, ciphertext := range self.serverCiphertexts {
				plaintexts = append(plaintexts, f2.XorOctets(builder, server.Record(builder, self.serverHighs[i], len(ciphertext)), f2.PublicOctets(ciphertext)))
			}
		}
		f2.CheckReplies(builder, &f2.ReplyRules{
			Tls13:           tls13,
			ReplyCount:      int(statement.replyCount),
			Every250:        statement.ehloRule(),
			Last354:         statement.last354(),
			RequireChunking: statement.requireChunking(),
		}, plaintexts)
	}
}

// TLS 1.2's Z1 inputs from the session: the randoms, S_ckx and SF.
func tls12Inputs(session *sessionStatement) (*f2.Tls12Inputs, error) {
	state := session.preFinishedState
	if state == nil || len(session.clientRandom) != 32 || len(session.serverRandom) != 32 {
		return nil, errors.New("a 1.2 session without its handshake inputs")
	}
	clientHash, err := state.finish(nil)
	if err != nil {
		return nil, err
	}
	record := &partRecord{raw: session.serverFinishedRecord}
	ciphertext, high, err := recordCiphertextAndHigh(tlsVersion12, record)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) != 4+12 {
		return nil, errors.New("server finished record has the wrong length")
	}
	return &f2.Tls12Inputs{
		ClientRandom:         session.clientRandom,
		ServerRandom:         session.serverRandom,
		ClientFinishedHash:   clientHash,
		Chaining:             state.chaining,
		Tail:                 state.tail,
		HashedBytes:          state.length,
		ServerFinishedNonce:  high,
		ServerFinishedCipher: ciphertext,
	}, nil
}
