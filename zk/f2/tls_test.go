package f2

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// The gadgets against real crypto/tls traffic: a crypto/tls client and server talk over a pipe, every
// octet each writes is recorded, and the circuit derives keys from the key log's secrets and opens the
// recorded records, which must give what each side wrote. TLS 1.3's derivation from HS itself, which
// crypto/tls does not export, is tested in package smtpproof against its own TLS client.

// Every octet one side wrote, in order.
type testRecordingConn struct {
	net.Conn
	stateLock sync.Mutex
	written   bytes.Buffer
}

func (self *testRecordingConn) Write(data []byte) (int, error) {
	self.stateLock.Lock()
	self.written.Write(data)
	self.stateLock.Unlock()
	return self.Conn.Write(data)
}

func (self *testRecordingConn) octets() []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return bytes.Clone(self.written.Bytes())
}

type testTlsRecord struct {
	recordType byte
	payload    []byte
	raw        []byte
}

func testParseRecords(t *testing.T, octets []byte) []*testTlsRecord {
	t.Helper()
	var records []*testTlsRecord
	for 0 < len(octets) {
		if len(octets) < 5 {
			t.Fatal("a torn record")
		}
		length := int(binary.BigEndian.Uint16(octets[3:5]))
		records = append(records, &testTlsRecord{recordType: octets[0], payload: octets[5 : 5+length], raw: octets[:5+length]})
		octets = octets[5+length:]
	}
	return records
}

func testSelfSigned(t *testing.T, rsaKey bool) tls.Certificate {
	t.Helper()
	var signer crypto.Signer
	if rsaKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		signer = key
	} else {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer = key
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mx.example"},
		DNSNames:     []string{"mx.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer}
}

// What a session left: each side's records, each side's application lines, and the key log.
type testTlsSession struct {
	clientRecords []*testTlsRecord
	serverRecords []*testTlsRecord
	clientLines   []string
	serverLines   []string
	keyLog        map[string][]byte
	clientRandom  []byte
}

// Runs a short SMTP-like dialog over crypto/tls and records it.
func testTlsDialog(t *testing.T, version uint16, suite uint16, rsaKey bool) *testTlsSession {
	t.Helper()
	clientPipe, serverPipe := net.Pipe()
	clientConn := &testRecordingConn{Conn: clientPipe}
	serverConn := &testRecordingConn{Conn: serverPipe}
	var keyLog bytes.Buffer
	serverConfig := &tls.Config{
		Certificates:           []tls.Certificate{testSelfSigned(t, rsaKey)},
		MinVersion:             version,
		MaxVersion:             version,
		SessionTicketsDisabled: true,
	}
	clientConfig := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "mx.example",
		MinVersion:         version,
		MaxVersion:         version,
		KeyLogWriter:       &keyLog,
	}
	if version == tls.VersionTLS12 {
		clientConfig.CipherSuites = []uint16{suite}
		serverConfig.CipherSuites = []uint16{suite}
	}
	session := &testTlsSession{
		clientLines: []string{"EHLO client.example\r\n", "MAIL FROM:<a@b.example>\r\n", strings.Repeat("x", 300) + "\r\n", "QUIT\r\n"},
		serverLines: []string{"250-mx.example\r\n250 CHUNKING\r\n", "250 2.1.0 Ok\r\n", "250 Ok\r\n", "221 Bye\r\n"},
	}
	done := make(chan error, 1)
	go func() {
		server := tls.Server(serverConn, serverConfig)
		reader := bufio.NewReader(server)
		for _, line := range session.serverLines {
			if _, err := reader.ReadString('\n'); err != nil {
				done <- err
				return
			}
			if _, err := server.Write([]byte(line)); err != nil {
				done <- err
				return
			}
		}
		// no close_notify: over a synchronous pipe nobody would read it
		done <- nil
	}()
	client := tls.Client(clientConn, clientConfig)
	reader := bufio.NewReader(client)
	for i, line := range session.clientLines {
		if _, err := client.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
		for range strings.Count(session.serverLines[i], "\n") {
			if _, err := reader.ReadString('\n'); err != nil {
				t.Fatal(err)
			}
		}
	}
	if state := client.ConnectionState(); state.CipherSuite != suite {
		t.Fatalf("the session took suite %04x, not %04x", state.CipherSuite, suite)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	clientPipe.Close()
	serverPipe.Close()
	session.clientRecords = testParseRecords(t, clientConn.octets())
	session.serverRecords = testParseRecords(t, serverConn.octets())
	session.keyLog = map[string][]byte{}
	for _, line := range strings.Split(strings.TrimSpace(keyLog.String()), "\n") {
		fields := strings.Fields(line)
		secret, err := hex.DecodeString(fields[2])
		if err != nil {
			t.Fatal(err)
		}
		session.keyLog[fields[0]] = secret
		if fields[0] == "CLIENT_RANDOM" {
			session.clientRandom, _ = hex.DecodeString(fields[1])
		}
	}
	return session
}

// TLS 1.3, AES-128-GCM: the circuit takes each direction's application traffic secret as its witness, derives
// key and IV by HKDF-Expand-Label, and opens every application record to what that side wrote and its inner
// type 23. A secret one bit off is refused.
func TestTls13RecordsOpenUnderTheCircuitsKeys(t *testing.T) {
	session := testTlsDialog(t, tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256, false)
	for _, direction := range []struct {
		label   string
		records []*testTlsRecord
		lines   []string
	}{
		{"CLIENT_TRAFFIC_SECRET_0", session.clientRecords, session.clientLines},
		{"SERVER_TRAFFIC_SECRET_0", session.serverRecords, session.serverLines},
	} {
		secret := session.keyLog[direction.label]
		if secret == nil {
			t.Fatalf("no %s in the key log", direction.label)
		}
		key, err := hkdfExpandLabelReference(secret, "key", 16)
		if err != nil {
			t.Fatal(err)
		}
		iv, _ := hkdfExpandLabelReference(secret, "iv", 12)
		block, _ := aes.NewCipher(key)
		aead, _ := cipher.NewGCM(block)
		// the application records are those that open under the application key, at seq from 0
		type opened struct {
			seq       uint64
			cipher    []byte
			plaintext []byte
		}
		var records []opened
		seq := uint64(0)
		var content []byte
		for _, record := range direction.records {
			if record.recordType != 23 {
				continue
			}
			plaintext, err := aead.Open(nil, testNonce(iv, seq), record.payload, record.raw[:5])
			if err != nil {
				continue
			}
			records = append(records, opened{seq: seq, cipher: record.payload[:len(record.payload)-16], plaintext: plaintext})
			if plaintext[len(plaintext)-1] == 23 {
				content = append(content, plaintext[:len(plaintext)-1]...)
			}
			seq += 1
		}
		if !strings.HasPrefix(string(content), strings.Join(direction.lines, "")) {
			t.Fatalf("%s: the reference opened %q", direction.label, content)
		}
		circuit := func(builder Builder, lie bool) {
			witness := bytes.Clone(secret)
			if lie {
				witness[7] ^= 0x10
			}
			trafficSecret := NewHmacKey(builder, InputOctets(builder, witness))
			stream := NewAesCtr(builder, trafficSecret.ExpandLabel(builder, "key", nil, 16), trafficSecret.ExpandLabel(builder, "iv", nil, 12))
			for _, record := range records {
				opened := XorOctets(builder, stream.Record(builder, record.seq, len(record.cipher)), PublicOctets(record.cipher))
				AssertOctetsEqual(builder, opened, record.plaintext)
			}
		}
		evaluator := testHonest(t, func(builder Builder) { circuit(builder, false) })
		t.Logf("%s: %d records opened in %d witness bits", direction.label, len(records), evaluator.InputCount)
		lying := NewEvaluator()
		circuit(lying, true)
		if lying.Err() == nil {
			t.Fatalf("%s: a secret one bit off opened the records", direction.label)
		}
	}
}

// RFC 8446 7.1's HKDF-Expand-Label with an empty context, through crypto/hkdf.
func hkdfExpandLabelReference(secret []byte, label string, size int) ([]byte, error) {
	return hkdf.Expand(sha256.New, secret, string(testHkdfLabel(label, nil, size)), size)
}

// The S_ckx and SF that the edge would compute over a recorded TLS 1.2 handshake.
func testTls12Inputs(t *testing.T, session *testTlsSession) *Tls12Inputs {
	t.Helper()
	// the handshake messages through ClientKeyExchange: the client's before its change_cipher_spec and the
	// server's before its own, in the protocol's order, ClientHello, the server's flight, ClientKeyExchange
	plainHandshake := func(records []*testTlsRecord) [][]byte {
		var messages [][]byte
		for _, record := range records {
			if record.recordType == 20 {
				break
			}
			if record.recordType == 22 {
				payload := record.payload
				for 0 < len(payload) {
					length := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
					messages = append(messages, payload[:4+length])
					payload = payload[4+length:]
				}
			}
		}
		return messages
	}
	clientMessages := plainHandshake(session.clientRecords)
	serverMessages := plainHandshake(session.serverRecords)
	if len(clientMessages) != 2 || clientMessages[0][0] != 1 || clientMessages[1][0] != 16 {
		t.Fatalf("the client's flight is not ClientHello, ClientKeyExchange")
	}
	transcript := append([]byte{}, clientMessages[0]...)
	for _, message := range serverMessages {
		transcript = append(transcript, message...)
	}
	transcript = append(transcript, clientMessages[1]...)
	hash := sha256.New()
	hash.Write(transcript)
	marshaled, err := hash.(interface{ MarshalBinary() ([]byte, error) }).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// crypto/sha256's state: "sha\x03", eight big-endian words, the 64-octet buffer, the length
	inputs := &Tls12Inputs{ClientRandom: session.clientRandom, ServerRandom: serverMessages[0][6 : 6+32]}
	for i := range inputs.Chaining {
		inputs.Chaining[i] = binary.BigEndian.Uint32(marshaled[4+4*i:])
	}
	inputs.HashedBytes = binary.BigEndian.Uint64(marshaled[len(marshaled)-8:])
	if inputs.HashedBytes != uint64(len(transcript)) {
		t.Fatal("crypto/sha256's state is not in the form read here")
	}
	inputs.Tail = marshaled[36 : 36+int(inputs.HashedBytes%64)]
	inputs.ClientFinishedHash = hash.Sum(nil)
	// SF: the server's first record after its change_cipher_spec
	for i, record := range session.serverRecords {
		if record.recordType == 20 {
			finished := session.serverRecords[i+1].payload
			inputs.ServerFinishedNonce = binary.BigEndian.Uint64(finished[:8])
			inputs.ServerFinishedCipher = finished[8 : 8+16]
			return inputs
		}
	}
	t.Fatal("no server change_cipher_spec")
	return nil
}

// TLS 1.2, both AES-128-GCM suites the design accepts: Z1 over the recorded handshake holds with the key
// log's master secret, and is refused one bit off; the keys it gives open every application record at its
// explicit nonce.
func TestTls12KeyScheduleHoldsOverARealHandshake(t *testing.T) {
	for _, c := range []struct {
		suite  uint16
		rsaKey bool
	}{{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, false}, {tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, true}} {
		session := testTlsDialog(t, tls.VersionTLS12, c.suite, c.rsaKey)
		masterSecret := session.keyLog["CLIENT_RANDOM"]
		inputs := testTls12Inputs(t, session)
		circuit := func(builder Builder, secret []byte) {
			keys := Tls12KeySchedule(builder, InputOctets(builder, secret), inputs)
			for _, direction := range []struct {
				records []*testTlsRecord
				lines   []string
				key     []Octet
				iv      []Octet
			}{
				{session.clientRecords, session.clientLines, keys.ClientKey, keys.ClientIv},
				{session.serverRecords, session.serverLines, keys.ServerKey, keys.ServerIv},
			} {
				stream := NewAesCtr(builder, direction.key, direction.iv)
				var content []Octet
				for _, record := range direction.records {
					if record.recordType != 23 {
						continue
					}
					nonce := binary.BigEndian.Uint64(record.payload[:8])
					cipherText := record.payload[8 : len(record.payload)-16]
					content = append(content, XorOctets(builder, stream.Record(builder, nonce, len(cipherText)), PublicOctets(cipherText))...)
				}
				want := []byte(strings.Join(direction.lines, ""))
				if len(content) < len(want) {
					t.Fatalf("the records held %d octets, fewer than the %d written", len(content), len(want))
				}
				AssertOctetsEqual(builder, content[:len(want)], want)
			}
		}
		evaluator := testHonest(t, func(builder Builder) { circuit(builder, masterSecret) })
		t.Logf("suite %04x: Z1 and every record in %d witness bits", c.suite, evaluator.InputCount)
		other := bytes.Clone(masterSecret)
		other[47] ^= 1
		lying := NewEvaluator()
		Tls12KeySchedule(lying, InputOctets(lying, other), inputs)
		if lying.Err() == nil {
			t.Fatalf("suite %04x: a master secret one bit off passed Z1", c.suite)
		}
	}
}

// The ChaCha20 keystream against real traffic. crypto/tls offers no way to make a TLS 1.3 session take
// ChaCha20 where AES is in hardware, so this uses TLS 1.2's ChaCha20-Poly1305 suite, whose nonce is the same
// IV XOR seq (RFC 7905). The design takes ChaCha20 only under TLS 1.3; this tests the keystream, not that
// suite.
func TestChachaRecordsOpenUnderTheCircuitsKeys(t *testing.T) {
	session := testTlsDialog(t, tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, false)
	inputs := testTls12Inputs(t, session)
	keyBlock := testTls12Prf(session.keyLog["CLIENT_RANDOM"], "key expansion", append(append([]byte{}, inputs.ServerRandom...), inputs.ClientRandom...), 2*32+2*12)
	clientKey, serverKey, clientIv, serverIv := keyBlock[:32], keyBlock[32:64], keyBlock[64:76], keyBlock[76:88]
	for _, direction := range []struct {
		records []*testTlsRecord
		lines   []string
		key     []byte
		iv      []byte
	}{{session.clientRecords, session.clientLines, clientKey, clientIv}, {session.serverRecords, session.serverLines, serverKey, serverIv}} {
		aead, err := chacha20poly1305.New(direction.key)
		if err != nil {
			t.Fatal(err)
		}
		evaluator := testHonest(t, func(builder Builder) {
			stream := NewChachaCtr(builder, InputOctets(builder, direction.key), InputOctets(builder, direction.iv))
			// past the change_cipher_spec, the Finished is seq 0 under these keys and application data follows
			seq := uint64(0)
			changed := false
			var content []byte
			for _, record := range direction.records {
				switch {
				case record.recordType == 20:
					changed = true
					continue
				case !changed || record.recordType == 21:
					continue
				case record.recordType == 22:
					seq += 1
					continue
				}
				cipherText := record.payload[:len(record.payload)-16]
				additional := binary.BigEndian.AppendUint64(nil, seq)
				additional = append(additional, 23, 3, 3, byte(len(cipherText)>>8), byte(len(cipherText)))
				plaintext, err := aead.Open(nil, testNonce(direction.iv, seq), record.payload, additional)
				if err != nil {
					t.Fatalf("the reference did not open record %d", seq)
				}
				AssertOctetsEqual(builder, XorOctets(builder, stream.Record(builder, seq, len(cipherText)), PublicOctets(cipherText)), plaintext)
				content = append(content, plaintext...)
				seq += 1
			}
			if !strings.HasPrefix(string(content), strings.Join(direction.lines, "")) {
				t.Fatalf("the records held %q", content)
			}
		})
		t.Logf("ChaCha20 records in %d witness bits", evaluator.InputCount)
	}
}
