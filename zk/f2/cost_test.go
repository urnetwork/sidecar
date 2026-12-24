package f2

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// The circuits of a gate-sized send, part by part, counted: C2's case of ten recipients, a 3,979-octet
// header block and BDAT, over TLS 1.3 with AES-128-GCM. The paper's estimate for the whole send is 1.59 M
// witness bits (M6: 32 compressions, 384 AES blocks, 60 ANDs an octet of keystream) and C2's 1.91 M.
//
// The parts are the key part (Z1, the key commitment, EHLO), one env part (MAIL and ten RCPT, the EHLO
// reply with CHUNKING) and the msg part (BDAT, the header block in one record, QUIT, the envelope's eleven
// replies, the header carry). Each later part opens the key commitment.

type testPartCount struct {
	name        string
	witnessBits int
	andGates    int
	constraints int
	sboxes      int
}

func (self *testPartCount) String() string {
	return fmt.Sprintf("%-28s %9d witness bits %9d ANDs %9d constraints %6d S-boxes", self.name, self.witnessBits, self.andGates, self.constraints, self.sboxes)
}

func testCount(t *testing.T, name string, circuit testCircuit) *testPartCount {
	t.Helper()
	evaluator := testHonest(t, circuit)
	return &testPartCount{
		name:        name,
		witnessBits: evaluator.InputCount,
		andGates:    evaluator.AndCount,
		constraints: evaluator.ConstraintCount(),
		sboxes:      evaluator.Gf8ProductCount / 2,
	}
}

// A record's ciphertext from its plaintext under a key and IV, at seq.
func testSeal(t *testing.T, key []byte, iv []byte, seq uint64, plaintext []byte) []byte {
	stream := testGcmKeystream(t, key, testNonce(iv, seq), len(plaintext))
	sealed := make([]byte, len(plaintext))
	for i := range sealed {
		sealed[i] = plaintext[i] ^ stream[i]
	}
	return sealed
}

// Opens records under a direction's keystream and returns the plaintexts as octets.
func testOpen(builder Builder, stream Keystream, seqs []uint64, ciphertexts [][]byte) [][]Octet {
	plaintexts := make([][]Octet, len(ciphertexts))
	for i, ciphertext := range ciphertexts {
		plaintexts[i] = XorOctets(builder, stream.Record(builder, seqs[i], len(ciphertext)), PublicOctets(ciphertext))
	}
	return plaintexts
}

// A header block of exactly size octets, the single fields first.
func testHeaderOfSize(size int) string {
	header := testHeader()
	head := header[:len(header)-2]
	line := "X-Padding: a line of filler past the single fields\r\n"
	for len(head)+len(line)+2 <= size {
		head += line
	}
	rest := size - len(head) - 2
	if 0 < rest {
		if rest < len("X-P: \r\n") {
			head = head[:len(head)-len(line)]
			rest += len(line)
		}
		head += "X-P: " + strings.Repeat("y", rest-len("X-P: \r\n")) + "\r\n"
	}
	return head + "\r\n"
}

func TestGateSendCost(t *testing.T) {
	const recipients = 10
	headerBytes := 3979
	handshakeSecret := testOctets(30, 32)
	helloHash := testOctets(31, 32)
	finishedHash := testOctets(32, 32)
	expand := func(secret []byte, label string, context []byte, size int) []byte {
		out, err := hkdf.Expand(sha256.New, secret, string(testHkdfLabel(label, context, size)), size)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	shts := expand(handshakeSecret, "s hs traffic", helloHash, 32)
	shtsHash := sha256.Sum256(shts)
	emptyHash := sha256.Sum256(nil)
	derived := expand(handshakeSecret, "derived", emptyHash[:], 32)
	masterSecret, err := hkdf.Extract(sha256.New, make([]byte, 32), derived)
	if err != nil {
		t.Fatal(err)
	}
	cats := expand(masterSecret, "c ap traffic", finishedHash, 32)
	sats := expand(masterSecret, "s ap traffic", finishedHash, 32)
	clientKey, clientIv := expand(cats, "key", nil, 16), expand(cats, "iv", nil, 12)
	serverKey, serverIv := expand(sats, "key", nil, 16), expand(sats, "iv", nil, 12)
	keyValue := append(append(append(append([]byte{}, clientKey...), clientIv...), serverKey...), serverIv...)
	keyBlind := testOctets(33, CommitBlindBytes)
	const keyDomain = 1
	keyCommitment := CommitValue(keyDomain, keyBlind, keyValue)
	inputs := &Tls13Inputs{ShtsHash: shtsHash[:], HelloHash: helloHash, FinishedHash: finishedHash}

	// the client's records, at seq from 0, and the server's
	withType := func(content string) []byte {
		return append([]byte(content), 23)
	}
	ehlo := "EHLO client.example\r\n"
	mail := "MAIL FROM:<bounce-1a2b3c4d@env.example>\r\n"
	rcpt := func(i int) string {
		return fmt.Sprintf("RCPT TO:<recipient%02d@rcpt.example>\r\n", i)
	}
	header := testHeaderOfSize(headerBytes)
	if len(header) != headerBytes {
		t.Fatalf("a header block of %d octets", len(header))
	}
	messageBytes := headerBytes + 2000
	bdat := fmt.Sprintf("BDAT %d LAST\r\n", messageBytes)
	ehloReply := "250-mx.rcpt.example\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250-CHUNKING\r\n250 SMTPUTF8\r\n"
	envelopeReply := "250 2.1.5 Ok\r\n"
	clientSeq := uint64(0)
	nextClient := func(content string) (uint64, []byte) {
		seq := clientSeq
		clientSeq += 1
		return seq, testSeal(t, clientKey, clientIv, seq, withType(content))
	}
	serverSeq := uint64(0)
	nextServer := func(content string) (uint64, []byte) {
		seq := serverSeq
		serverSeq += 1
		return seq, testSeal(t, serverKey, serverIv, seq, withType(content))
	}
	assertContent := func(builder Builder, plaintext []Octet) []Octet {
		AssertOctetsEqual(builder, plaintext[len(plaintext)-1:], []byte{23})
		return plaintext[:len(plaintext)-1]
	}
	openKeys := func(builder Builder) (Keystream, Keystream) {
		keys := InputOctets(builder, keyValue)
		blind := InputOctets(builder, keyBlind)
		AssertCommitment(builder, keyDomain, blind, keys, keyCommitment)
		return NewAesCtr(builder, keys[0:16], keys[16:28]), NewAesCtr(builder, keys[28:44], keys[44:56])
	}

	var counts []*testPartCount
	// part 1: Z1, C, EHLO
	ehloSeq, ehloCipher := nextClient(ehlo)
	counts = append(counts, testCount(t, "key: Z1", func(builder Builder) {
		Tls13KeySchedule(builder, InputOctets(builder, handshakeSecret), inputs, 16)
	}))
	counts = append(counts, testCount(t, "key: Z1, C, EHLO", func(builder Builder) {
		keys := Tls13KeySchedule(builder, InputOctets(builder, handshakeSecret), inputs, 16)
		value := append(append(append(append([]Octet{}, keys.ClientKey...), keys.ClientIv...), keys.ServerKey...), keys.ServerIv...)
		AssertCommitment(builder, keyDomain, InputOctets(builder, keyBlind), value, keyCommitment)
		client := NewAesCtr(builder, keys.ClientKey, keys.ClientIv)
		content := assertContent(builder, testOpen(builder, client, []uint64{ehloSeq}, [][]byte{ehloCipher})[0])
		AssertTemplate(builder, content, LiteralTemplate(ehlo), testLocal)
	}))

	// part 2: MAIL, RCPT, the EHLO reply
	var envSeqs []uint64
	var envCiphers [][]byte
	var envTemplates [][]TemplateOctet
	local := func(prefix string, localBytes int, suffix string) []TemplateOctet {
		template := LiteralTemplate(prefix)
		for range localBytes {
			template = append(template, TemplateOctet{Local: true})
		}
		return append(template, LiteralTemplate(suffix)...)
	}
	seq, cipher := nextClient(mail)
	envSeqs, envCiphers = append(envSeqs, seq), append(envCiphers, cipher)
	envTemplates = append(envTemplates, local("MAIL FROM:<", len("bounce-1a2b3c4d"), "@env.example>\r\n"))
	for i := range recipients {
		seq, cipher := nextClient(rcpt(i))
		envSeqs, envCiphers = append(envSeqs, seq), append(envCiphers, cipher)
		envTemplates = append(envTemplates, local("RCPT TO:<", len("recipient00"), "@rcpt.example>\r\n"))
	}
	ehloReplySeq, ehloReplyCipher := nextServer(ehloReply)
	counts = append(counts, testCount(t, "env: C, MAIL, 10 RCPT, reply", func(builder Builder) {
		client, server := openKeys(builder)
		for i, plaintext := range testOpen(builder, client, envSeqs, envCiphers) {
			AssertTemplate(builder, assertContent(builder, plaintext), envTemplates[i], testLocal)
		}
		replies := testOpen(builder, server, []uint64{ehloReplySeq}, [][]byte{ehloReplyCipher})
		CheckReplies(builder, &ReplyRules{Tls13: true, ReplyCount: 1, Every250: true, RequireChunking: true}, replies)
	}))

	// part 3: BDAT, the header block, QUIT, the envelope's replies, the carry
	bdatSeq, bdatCipher := nextClient(bdat)
	headerSeq, headerCipher := nextClient(header)
	quitSeq, quitCipher := nextClient("QUIT\r\n")
	var replySeqs []uint64
	var replyCiphers [][]byte
	for range 1 + recipients {
		seq, cipher := nextServer(envelopeReply)
		replySeqs, replyCiphers = append(replySeqs, seq), append(replyCiphers, cipher)
	}
	rules := testHeaderRules(false)
	const carryDomain = 3
	carryBlind := testOctets(34, CommitBlindBytes)
	var carryValue []byte
	{
		evaluator := NewEvaluator()
		out := ScanHeaderRecord(evaluator, rules, PublicOctets([]byte(header)), nil, true, true)
		carryValue = testPackState(out.Bits())
	}
	carry := CommitValue(carryDomain, carryBlind, carryValue)
	var headerCount *testPartCount
	counts = append(counts, testCount(t, "msg: C, BDAT, header, QUIT", func(builder Builder) {
		client, server := openKeys(builder)
		plaintexts := testOpen(builder, client, []uint64{bdatSeq, headerSeq, quitSeq}, [][]byte{bdatCipher, headerCipher, quitCipher})
		AssertTemplate(builder, assertContent(builder, plaintexts[0]), LiteralTemplate(bdat), testLocal)
		AssertTemplate(builder, assertContent(builder, plaintexts[2]), LiteralTemplate("QUIT\r\n"), testLocal)
		out := ScanHeaderRecord(builder, rules, assertContent(builder, plaintexts[1]), nil, true, true)
		AssertCommitment(builder, carryDomain, InputOctets(builder, carryBlind), testStateOctets(builder, out.Bits()), carry)
		replies := testOpen(builder, server, replySeqs, replyCiphers)
		CheckReplies(builder, &ReplyRules{Tls13: true, ReplyCount: 1 + recipients}, replies)
	}))
	headerCount = testCount(t, "  of which the header scan", func(builder Builder) {
		content := InputOctets(builder, []byte(header))
		ScanHeaderRecord(builder, rules, content, nil, true, true)
	})

	total := &testPartCount{name: "the send"}
	for _, count := range counts[1:] {
		total.witnessBits += count.witnessBits
		total.andGates += count.andGates
		total.constraints += count.constraints
		total.sboxes += count.sboxes
	}
	for _, count := range append(counts, headerCount, total) {
		t.Log(count)
	}
	headerCount.witnessBits -= 8 * headerBytes
	t.Logf("the header scan: %.0f witness bits a header octet", float64(headerCount.witnessBits)/float64(headerBytes))
	t.Logf("the send against the paper's 1.59 M: %.2f; against C2's 1.91 M: %.2f", float64(total.witnessBits)/1.59e6, float64(total.witnessBits)/1.91e6)
}

// A header state's bits packed as smtpproof's scanState is, least significant first, into the 3 octets of a
// carry.
func testPackState(bits []Bit) []byte {
	packed := make([]byte, 3)
	for i, bit := range bits {
		if bit.Value() {
			packed[i/8] |= 1 << (i % 8)
		}
	}
	return packed
}

func testStateOctets(builder Builder, bits []Bit) []Octet {
	octets := make([]Octet, 3)
	for o := range octets {
		var wires [8]Wire
		for b := range wires {
			i := 8*o + b
			if i < len(bits) {
				wires[b] = bits[i].Wire(builder)
			} else {
				wires[b] = builder.Constant(0)
			}
		}
		octets[o] = PrivateOctet(wires)
	}
	return octets
}
