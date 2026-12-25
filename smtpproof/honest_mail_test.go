// Honest mail of every kind through the prover and the gate: a rule that refused an ordinary message would be as
// wrong as one that let a false message by. Every message is made up here, as MAIL hands one over (§15.10's step
// 4), then assembled and signed by the sender's own code, sent on a TLS leg in a mode, and held byte for byte to
// what the MX took. No message, name or address is a person's.
//
// An ordinary run solves every part's circuit on gnark's solver, each message on one leg and mode, all six taken
// in turn. With SMTPPROOF_REAL_PROOFS=<directory> every part is proven with Groth16 on the production shape the
// edge picks for it instead (real_proof_export_test.go), each message on every leg and mode
// SMTPPROOF_REAL_PROOFS_LEGS names, and the parts and their time are reported.

package smtpproof

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// One kind of message a person or a program sends.
type testHonestMail struct {
	name string
	// The message as MAIL hands it over, with line feeds alone, for the mode it goes in.
	message func(data bool) string
	flags   uint32
	// The local parts of the recipients. Nil is one.
	recipients []string
	// The network's own domain, or a burner's label under it.
	fromDomain string
	// The MX's own way. Nil is a plain one that offers CHUNKING.
	mx func(settings *testMxSettings)
	// The MX's TLS, over the leg's.
	tls func(config *tls.Config)
	// The modes it can go in; empty is both.
	modes []uint32
	// The largest DATA message this device may prove; 0 is the test prover's own.
	dataProofBytes int
}

const testHonestDomain = testAssembleRelationDomain

// A signature under a From's own domain, as a burner's messages have.
type testHonestSigner struct {
	domain string
}

func (self testHonestSigner) DkimSelector() string { return testAssembleRelationSelector }
func (self testHonestSigner) DkimDomain() string   { return self.domain }
func (self testHonestSigner) SignDkim(digest []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(nil, testAssembleRelationKey(), crypto.SHA256, digest)
}

// Lines of made-up prose, count of them.
func testProse(count int) string {
	lines := []string{
		"The ferry leaves at nine, and the last one back is at six.",
		"I put the spare key under the blue pot, not the green one.",
		"",
		"> Did you ever find the second oar?",
		"We counted 14 herons, 3 seals and one very cross goose.",
		"From here you can see both lighthouses on a clear day.",
	}
	text := strings.Builder{}
	for i := range count {
		text.WriteString(lines[i%len(lines)] + "\n")
	}
	return text.String()
}

// A message with files, as a mail program writes it.
func testMultipart(head string, text string, files map[string]int) string {
	message := strings.Builder{}
	message.WriteString(head + "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"part-7f3a\"\n\n--part-7f3a\nContent-Type: text/plain; charset=utf-8\n\n" + text)
	names := []string{}
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		octets := make([]byte, files[name])
		for i := range octets {
			octets[i] = byte(i*i + i/7)
		}
		message.WriteString("\n--part-7f3a\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"" + name + "\"\n\n")
		encoded := base64.StdEncoding.EncodeToString(octets)
		for 0 < len(encoded) {
			line := min(76, len(encoded))
			message.WriteString(encoded[:line] + "\n")
			encoded = encoded[line:]
		}
	}
	message.WriteString("--part-7f3a--\n")
	return message.String()
}

func testHonestMails() []*testHonestMail {
	head := func(from string, extra string) string {
		return "From: " + from + "\nTo: <bob@shopping.example>\n" + extra + "Message-ID: <" + testAssembleRelationId + ">\nDate: Sun, 08 Nov 2026 12:00:00 +0000\n"
	}
	alice := "Alice <alice@" + testHonestDomain + ">"
	fixed := func(message string) func(data bool) string {
		return func(data bool) string { return message }
	}
	many := []string{}
	for i := range 23 {
		many = append(many, []string{"r%d", "first.last%d", "news+tag%d", "x_%d-y", "UPPER%d"}[i%5])
		many[i] = fmt.Sprintf(many[i], i)
	}
	return []*testHonestMail{
		{name: "one line", message: fixed(head(alice, "Subject: tonight\n") + "\nRunning late, start without me.\n")},
		{name: "a header block and nothing after it", message: fixed(head(alice, "Subject: (no text)\n"))},
		{name: "an empty body line", message: fixed(head(alice, "Subject: blank\n") + "\n\n")},
		{name: "a page of text", message: fixed(head(alice, "Subject: the island\n") + "\n" + testProse(30))},
		{name: "a long letter", message: func(data bool) string {
			// every line of a DATA body is proven, so its length is the sender's own patience there
			if data {
				return head(alice, "Subject: everything\n") + "\n" + testProse(80)
			}
			return head(alice, "Subject: everything\n") + "\n" + testProse(6000)
		}},
		{name: "files", message: func(data bool) string {
			files := map[string]int{"tide table.csv": 300, "map.png": 1200}
			if !data {
				files["map.png"] = 400000
			}
			return testMultipart(head(alice, "Subject: the map\n"), "Both are attached.\n", files)
		}},
		{name: "a reply in a long thread", message: fixed(head(alice, "Cc: <carol@shopping.example>, \"Dan, of the harbour\" <dan@shopping.example>\nSubject: Re: Re: Fwd: the oar\nIn-Reply-To: <m9@shopping.example>\nReferences: <m1@shopping.example> <m2@shopping.example>\n <m3@shopping.example> <m4@shopping.example> <m9@shopping.example>\n") +
			"\nFound it.\n\nOn Sunday Bob wrote:\n> Did you ever find the second oar?\n>> It was by the boathouse.\n")},
		{name: "23 recipients", message: fixed(head(alice, "Subject: regatta\n") + "\nSaturday at ten, all of you.\n"), recipients: many},
		{name: "names and a subject beyond ASCII", message: fixed(head("Zo\xc3\xab Br\xc3\xbbl\xc3\xa9 <zoe@"+testHonestDomain+">", "Subject: \xe6\xb8\xaf\xe3\x81\xae\xe5\xa4\x9c \xe2\x9a\x93\n") + "\nSm\xc3\xb8rrebr\xc3\xb8d p\xc3\xa5 kajen?\n")},
		{name: "a quoted name with an @ and a comma", message: fixed(head("\"Alice, at the harbour\" <alice@"+testHonestDomain+">", "Subject: \"quoted\", (comments) & <brackets>\n") + "\nok\n")},
		{name: "a folded subject and many fields", message: fixed(head(alice, "Subject: a subject that goes on\n over a second line\n\tand a third\nReply-To: <alice@"+testHonestDomain+">\nX-Mailer: made-up/1.0\nImportance: low\nAuto-Submitted: no\nContent-Language: en\nKeywords: tide, moon, oar\n") + "\nfolded\n")},
		{name: "lines that begin with dots", message: fixed(head(alice, "Subject: dots\n") + "\n.\n..\n.hidden\n...and so on\n.\nend\n")},
		{name: "text that looks like commands and headers", message: fixed(head(alice, "Subject: MAIL FROM and RCPT TO\n") + "\nFrom: someone else\nMessage-ID: none\nQUIT\nMAIL FROM:<a@b.example>\nRSET\n\nDKIM-Signature: v=1\n")},
		{name: "a line of 990 octets", message: fixed(head(alice, "Subject: long line\n") + "\n" + strings.Repeat("abcdefghi ", 99) + "\n")},
		{name: "a newsletter with one-click unsubscribe", message: fixed(head(alice, "Subject: tides this week\nList-Unsubscribe: <https://lists.example/u/1>\n") + "\nHigh water at 06:12.\n"), flags: sidecar.SmtpFlagBulk},
		{name: "a message that asks for TLS all the way", message: fixed(head(alice, "Subject: private\n") + "\nOnly over TLS.\n"), flags: sidecar.SmtpFlagRequireTls,
			mx: func(settings *testMxSettings) { settings.keywords = append(settings.keywords, "REQUIRETLS") }},
		{name: "a burner address", message: fixed("From: <q7@k3." + testHonestDomain + ">\nTo: <bob@shopping.example>\nMessage-ID: <aaaaaaaaaaaaaaaaaaaaaaaaaa@k3." + testHonestDomain + ">\nSubject: signup\n\nhello\n"), flags: sidecar.SmtpFlagBurner, fromDomain: "k3." + testHonestDomain},
		{name: "an MX without CHUNKING", message: fixed(head(alice, "Subject: old server\n") + "\n" + testProse(6)), modes: []uint32{partModeData},
			mx: func(settings *testMxSettings) { settings.keywords = []string{"PIPELINING", "8BITMIME"} }},
		{name: "an MX without PIPELINING", message: fixed(head(alice, "Subject: one at a time\n") + "\n" + testProse(3)), recipients: []string{"bob", "carol", "dan"},
			mx: func(settings *testMxSettings) { settings.keywords = []string{"CHUNKING"} }},
		{name: "an MX that writes its EHLO reply a line at a time", message: fixed(head(alice, "Subject: slowly\n") + "\n" + testProse(3)), modes: []uint32{partModeData},
			mx: func(settings *testMxSettings) { settings.ehloLinePerRecord = true }},
		{name: "an MX with long replies", message: fixed(head(alice, "Subject: chatty\n") + "\nok\n"), recipients: []string{"bob", "carol"},
			mx: func(settings *testMxSettings) {
				settings.rcptTaken = "250 2.1.5 Ok, and thank you for writing to this mail server of the harbour office"
			}},
		{name: "an MX that asks for another key share", message: fixed(head(alice, "Subject: retry\n") + "\nok\n"),
			tls: func(config *tls.Config) { config.CurvePreferences = []tls.CurveID{tls.CurveP256} }},
	}
}

// The message as the sender would send it, and the job of its proof.
func (self *testHonestMail) job(t *testing.T, mode uint32) *sidecar.SmtpProofJob {
	t.Helper()
	signTime := time.Date(2026, time.November, 8, 12, 0, 0, 0, time.UTC)
	domain := self.fromDomain
	if domain == "" {
		domain = testHonestDomain
	}
	wire, err := sidecar.AssembleSmtpMessage(&sidecar.SmtpAssembleArgs{
		Message:          []byte(strings.ReplaceAll(self.message(mode == partModeData), "\n", "\r\n")),
		HeaderFromDomain: domain,
		MessageIdDomain:  domain,
		Flags:            self.flags,
		Now:              signTime,
	})
	if err != nil {
		t.Fatalf("%s: %v", self.name, err)
	}
	defer wire.Close()
	signed, err := sidecar.SmtpDkimSign(wire, &sidecar.SmtpDkimSignArgs{
		Signer:        testHonestSigner{domain: domain},
		Issued:        &sidecar.SmtpIssuedHeaders{XUrRef: testAssembleRelationXUrRef, FeedbackId: testAssembleRelationFeedback},
		SignTime:      signTime,
		ExpireTimeout: 7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("%s: %v", self.name, err)
	}
	smtpMode := sidecar.SmtpModeBdat
	if mode == partModeData {
		smtpMode = sidecar.SmtpModeData
	}
	count, err := wire.ByteCount(smtpMode)
	if err != nil {
		t.Fatalf("%s: %v", self.name, err)
	}
	recipients := self.recipients
	if recipients == nil {
		recipients = []string{"bob"}
	}
	job := testJob("", recipients...)
	job.Message = signed
	job.Preamble.MessageId = wire.MessageId()
	job.Preamble.HeaderFromDomain = domain
	job.Preamble.DkimSelector = testAssembleRelationSelector
	job.Preamble.MessageByteCount = count
	job.Preamble.Flags = self.flags
	job.Preamble.XUrRef = testAssembleRelationXUrRef
	job.Preamble.FeedbackId = testAssembleRelationFeedback
	job.Preamble.EnvelopeDomain = "b." + testHonestDomain
	return job
}

// A proof system that counts its parts and their time.
type testCountedProofs struct {
	prover   partProver
	verifier partVerifier

	stateLock sync.Mutex
	proofs    int
	verified  int
	proving   time.Duration
	verifying time.Duration
	bytes     int
}

func (self *testCountedProofs) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	started := time.Now()
	proof, err := self.prover.provePart(ctx, statement, witness)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err == nil {
		self.proofs += 1
		self.bytes += len(proof)
		self.proving += time.Since(started)
	}
	return proof, err
}

func (self *testCountedProofs) verifyPart(ctx context.Context, statement *partStatement, proof []byte) error {
	started := time.Now()
	err := self.verifier.verifyPart(ctx, statement, proof)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err == nil {
		self.verified += 1
		self.verifying += time.Since(started)
	}
	return err
}

func (self *testHonestMail) goesIn(mode uint32) bool {
	return len(self.modes) == 0 || slices.Contains(self.modes, mode)
}

// Sends the message on a leg in a mode, every part proven by proofs, and holds what the MX took to it.
func (self *testHonestMail) send(t *testing.T, leg *testTlsLeg, mode uint32, prover partProver, verifier partVerifier) *testCountedProofs {
	t.Helper()
	name := fmt.Sprintf("%s, %s, mode %d", self.name, leg.name, mode)
	mxSettings := testMxDefaults()
	if self.mx != nil {
		self.mx(mxSettings)
	}
	over := *leg
	if self.tls != nil {
		over.serverTls = func(t *testing.T) *tls.Config {
			config := leg.serverTls(t)
			self.tls(config)
			return config
		}
	}
	settings := DefaultProverSettings()
	settings.ForceData = mode == partModeData
	settings.DataProofBytes = self.dataProofBytes
	job := self.job(t, mode)
	counted := &testCountedProofs{prover: prover, verifier: verifier}
	send := testRunSendWith(t, &over, mxSettings, settings, job, counted, counted)
	if send.err != nil {
		t.Errorf("%s: %v (edge: %v)", name, send.err, send.edge.failure())
		return counted
	}
	if !send.result.Accepted || send.result.Mode != mode {
		t.Errorf("%s: accepted %t in mode %d, refused with %q", name, send.result.Accepted, send.result.Mode, send.result.RefusedCode)
		return counted
	}
	taken := send.mx.transactions()
	if len(taken) != 1 || string(taken[0].message) != string(job.Message) || len(taken[0].recipients) != len(job.RecipientLocals) {
		t.Errorf("%s: the MX took %d transactions, or another message", name, len(taken))
		return counted
	}
	for i, local := range job.RecipientLocals {
		if want := "<" + local + "@" + testRecipientDomain + ">"; taken[0].recipients[i] != want {
			t.Errorf("%s: recipient %d is %q, want %q", name, i+1, taken[0].recipients[i], want)
		}
	}
	if counted.proofs == 0 || counted.proofs != counted.verified {
		t.Errorf("%s: %d parts proven, %d taken by the edge", name, counted.proofs, counted.verified)
	}
	return counted
}

func TestHonestMailOfEveryKindIsProvenAndAccepted(t *testing.T) {
	testNeedCircuits(t)
	t.Parallel()
	modes := []uint32{partModeBdat, partModeData}
	if testProofs().production() {
		named := os.Getenv("SMTPPROOF_REAL_PROOFS_LEGS")
		for _, leg := range testTlsLegs() {
			for _, mode := range modes {
				legName := leg.name + map[uint32]string{partModeBdat: " bdat", partModeData: " data"}[mode]
				if named != "" && !slices.Contains(strings.Split(named, ","), legName) {
					continue
				}
				sends, proofs, proving, verifying := 0, 0, time.Duration(0), time.Duration(0)
				for _, mail := range testHonestMails() {
					if !mail.goesIn(mode) {
						continue
					}
					counted := mail.send(t, leg, mode, testProofs(), testProofs())
					t.Logf("%s: %s: %d parts, %d octets of proofs, proven in %s, checked in %s", legName, mail.name, counted.proofs, counted.bytes, counted.proving.Round(time.Millisecond), counted.verifying.Round(time.Millisecond))
					sends, proofs, proving, verifying = sends+1, proofs+counted.proofs, proving+counted.proving, verifying+counted.verifying
				}
				t.Logf("%s: %d messages, %d real proofs on production shapes, all taken by the edge; %s a proof, %s a check", legName, sends, proofs, (proving / time.Duration(max(proofs, 1))).Round(time.Millisecond), (verifying / time.Duration(max(proofs, 1))).Round(time.Millisecond))
			}
		}
		return
	}
	turn, solved := 0, 0
	for _, mail := range testHonestMails() {
		for {
			leg, mode := testTlsLegs()[turn%3], modes[turn/3%2]
			turn += 1
			if !mail.goesIn(mode) {
				continue
			}
			backend := newFs31Backend(t, true)
			solved += mail.send(t, leg, mode, backend, backend).verified
			for _, verdict := range backend.verdictList() {
				if len(verdict.checks) != 0 || verdict.circuit != fs31CircuitAccepted {
					t.Errorf("%s, %s, mode %d: part %d: the relation finds %v, the circuit %q", mail.name, leg.name, mode, verdict.index, verdict.checks, verdict.circuit)
				}
			}
			break
		}
	}
	t.Logf("%d messages, %d parts, each solved by its circuit", len(testHonestMails()), solved)
}

// Every honest message under the new method's real proofs (decision 1214), each part proven by provePartF2 and
// checked as the edge checks it: each message once, on a leg and mode in turn, or every message on each leg and mode
// that SMTPPROOF_REAL_PROOFS_LEGS names ("tls13_aes/bdat,tls12_aes/data"). -test.run takes the leg, the mode and the
// message as subtests, so that the list goes in parts.
func TestHonestMailOfEveryKindUnderTheNewProof(t *testing.T) {
	proofs := testVoleProofs()
	modes := map[string]uint32{"bdat": partModeBdat, "data": partModeData}
	named := strings.Split(os.Getenv("SMTPPROOF_REAL_PROOFS_LEGS"), ",")
	turn, sends, parts, octets := 0, 0, 0, 0
	proving, verifying := time.Duration(0), time.Duration(0)
	for _, mail := range testHonestMails() {
		for _, modeName := range []string{"bdat", "data"} {
			mode := modes[modeName]
			if !mail.goesIn(mode) {
				continue
			}
			for i, leg := range testTlsLegs() {
				place := strings.ReplaceAll(leg.name, " ", "_") + "/" + modeName
				if named[0] != "" && !slices.Contains(named, place) {
					continue
				}
				if named[0] == "" && i != turn%3 {
					continue
				}
				t.Run(place+"/"+mail.name, func(t *testing.T) {
					counted := mail.send(t, leg, mode, proofs, proofs)
					if counted.proofs == 0 || counted.verified != counted.proofs {
						t.Errorf("%s, %s: %d parts proven, %d taken by the edge", mail.name, place, counted.proofs, counted.verified)
					}
					t.Logf("%s, %s: %d parts, %d octets of proofs, proven in %s, checked in %s", mail.name, place, counted.proofs, counted.bytes, counted.proving.Round(time.Millisecond), counted.verifying.Round(time.Millisecond))
					sends, parts, octets = sends+1, parts+counted.proofs, octets+counted.bytes
					proving, verifying = proving+counted.proving, verifying+counted.verifying
				})
			}
			turn += 1
		}
	}
	if sends == 0 {
		t.Fatalf("no honest message was sent (SMTPPROOF_REAL_PROOFS_LEGS %q)", named)
	}
	t.Logf("%d honest messages, %d proofs, %d octets, all taken by the edge; %s a proof, %s a check", sends, parts, octets, (proving / time.Duration(max(parts, 1))).Round(time.Millisecond), (verifying / time.Duration(max(parts, 1))).Round(time.Millisecond))
}

// A message of about size octets of body, prose lines under a plain header block.
func testSizedMail(size int) *testHonestMail {
	return &testHonestMail{
		name: fmt.Sprintf("%d KB", size/1000),
		message: func(bool) string {
			return "From: Alice <alice@" + testHonestDomain + ">\nTo: <bob@shopping.example>\nSubject: sized\nMessage-ID: <" + testAssembleRelationId + ">\nDate: Sun, 08 Nov 2026 12:00:00 +0000\n\n" + testProse(size/48)
		},
	}
}

// A message of exactly octets on the wire in mode.
func testMailOfOctets(t *testing.T, mode uint32, octets int) *testHonestMail {
	t.Helper()
	const line = 80
	mail := func(body string) *testHonestMail {
		return &testHonestMail{name: fmt.Sprintf("%d octets", octets), message: func(bool) string {
			return "From: Alice <alice@" + testHonestDomain + ">\nTo: <bob@shopping.example>\nSubject: sized\nMessage-ID: <" + testAssembleRelationId + ">\nDate: Sun, 08 Nov 2026 12:00:00 +0000\n\n" + body
		}}
	}
	// the message without its body's octets, by one line of three
	head := int(mail("x\n").job(t, mode).Preamble.MessageByteCount) - 3
	left := octets - head
	if left < 3 {
		t.Fatalf("no message of %d octets: its header block takes %d", octets, head)
	}
	// whole lines, and a last one of 3 to 82 octets
	whole := (left - 3) / line
	sized := mail(strings.Repeat(strings.Repeat("a", line-2)+"\n", whole) + strings.Repeat("b", left-whole*line-2) + "\n")
	if count := sized.job(t, mode).Preamble.MessageByteCount; count != uint64(octets) {
		t.Fatalf("a message of %d octets, want %d", count, octets)
	}
	return sized
}

// Honest mail of every size (plan/MAIL-PROOF-TESTS.md E3): DATA of 1 KB under its 1.5 KB of headers, 20 KB and
// exactly the most a device may prove, one octet more refused before anything is proven; BDAT of the same smallest,
// 200 KB and 35 MiB, whose body no part
// opens, so that the proof is as large for the largest as for the smallest.
func TestHonestMailOfEverySizeUnderTheNewProof(t *testing.T) {
	proofs := testVoleProofs()
	limit := DefaultProverSettings().DataProofMaxByteCount
	for _, leg := range testTlsLegs() {
		place := strings.ReplaceAll(leg.name, " ", "_")
		for _, octets := range []int{2_500, 20_000, limit} {
			t.Run(fmt.Sprintf("%s/data/%d", place, octets), func(t *testing.T) {
				mail := testMailOfOctets(t, partModeData, octets)
				mail.dataProofBytes = limit
				counted := mail.send(t, leg, partModeData, proofs, proofs)
				t.Logf("%s, DATA of %d octets: %d parts, %d octets of proofs, proven in %s, checked in %s", place, octets, counted.proofs, counted.bytes, counted.proving.Round(time.Millisecond), counted.verifying.Round(time.Millisecond))
			})
		}
		t.Run(place+"/data/too_large", func(t *testing.T) {
			settings := DefaultProverSettings()
			settings.ForceData = true
			settings.DataProofBytes = limit
			counted := &testCountedProofs{prover: proofs, verifier: proofs}
			send := testRunSendWith(t, leg, testMxDefaults(), settings, testMailOfOctets(t, partModeData, limit+1).job(t, partModeData), counted, counted)
			if send.err != nil || send.result == nil || !send.result.TooLarge || send.result.DataProofByteCount != uint64(limit) {
				t.Errorf("%s: a DATA message one octet too large: %+v, %v", place, send.result, send.err)
			}
			if taken := send.mx.transactions(); len(taken) != 0 || 2 < counted.proofs {
				t.Errorf("%s: %d messages taken and %d parts proven", place, len(taken), counted.proofs)
			}
		})
		t.Run(place+"/bdat", func(t *testing.T) {
			parts, octetsOfProofs := 0, 0
			for _, octets := range []int{2_500, 200_000, 35 << 20} {
				counted := testMailOfOctets(t, partModeBdat, octets).send(t, leg, partModeBdat, proofs, proofs)
				t.Logf("%s, BDAT of %d octets: %d parts, %d octets of proofs, proven in %s, checked in %s", place, octets, counted.proofs, counted.bytes, counted.proving.Round(time.Millisecond), counted.verifying.Round(time.Millisecond))
				if parts == 0 {
					parts, octetsOfProofs = counted.proofs, counted.bytes
				}
				// the count's own digits are all that differs
				if counted.proofs != parts || counted.bytes < octetsOfProofs || octetsOfProofs+octetsOfProofs/50 < counted.bytes {
					t.Errorf("%s: BDAT of %d octets takes %d parts and %d octets of proofs, the smallest %d and %d", place, octets, counted.proofs, counted.bytes, parts, octetsOfProofs)
				}
			}
		})
	}
}

// One message proven twice (plan/MAIL-PROOF-TESTS.md E4): both proofs of each part hold, and they share neither the
// iv, nor the masked witness, nor an opened seed.
func TestTheSameMailProvenTwiceUnderTheNewProof(t *testing.T) {
	proofs := testVoleProofs()
	for i, leg := range testTlsLegs() {
		capture := exportLinesCapture(t, i, i == 1, 0, true)
		first := ExportProveHonest(t, leg.name, capture).ordered()
		second := ExportProveHonest(t, leg.name+" again", capture).ordered()
		if len(first) == 0 || len(first) != len(second) {
			t.Fatalf("%s: %d and %d parts", leg.name, len(first), len(second))
		}
		for j := range first {
			a, b := first[j].encoded, second[j].encoded
			if !bytes.Equal(first[j].public, second[j].public) || len(a) != len(b) {
				t.Fatalf("%s: part %d is another statement", leg.name, first[j].index)
			}
			// the head's counts and the format are the same; from the iv on, every 16 octets differ
			for at := testVolePartIv; at+16 <= len(a); at += 16 {
				if bytes.Equal(a[at:at+16], b[at:at+16]) {
					t.Errorf("%s: part %d: octets %d to %d are the same in both proofs", leg.name, first[j].index, at, at+16)
					break
				}
			}
			for _, crossed := range []*testProvenPart{{statement: first[j].statement, encoded: b}, {statement: second[j].statement, encoded: a}} {
				if err := proofs.verifyPart(context.Background(), crossed.statement, crossed.encoded); err != nil {
					t.Errorf("%s: part %d: %v", leg.name, first[j].index, err)
				}
			}
		}
	}
}

// Each message in both modes and on every leg through the gate, its parts held to the relation: quick, so all of
// them run in every leg of the tests.
func TestHonestMailOfEveryKindSatisfiesTheRelation(t *testing.T) {
	for _, mail := range testHonestMails() {
		for _, leg := range testTlsLegs() {
			for _, mode := range []uint32{partModeBdat, partModeData} {
				if mail.goesIn(mode) {
					backend := newTestWitnessBackend()
					mail.send(t, leg, mode, backend, backend)
				}
			}
		}
	}
}
