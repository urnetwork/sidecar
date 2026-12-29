// §9.6's tickets and §6.11's rule for §9's two signed types. testdata/socket/tickets.json came from §9.6's
// text by a separate implementation, with Ed25519 from RFC 8032 and protobuf written by hand, so a
// mistake in how this code composes them fails here rather than being written into the file.
//
// The file is built into the test binary, because this runs on the sidecar_http leg too, whose Worker has
// no file system (TestHttpLegPassesInAWorker names these).

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

//go:embed testdata/socket/tickets.json
var socketTicketVectorFile []byte

// A service key: its seed signs here, and a verifier holds the rest.
type testSocketTicketKeyVector struct {
	Name             string `json:"name"`
	KeyId            string `json:"key_id"`
	Seed             string `json:"seed"`
	PublicKey        string `json:"public_key"`
	ExpireTimeMillis uint64 `json:"expire_time_millis"`
}

// A ticket's fields as the file writes them, bytes in hex.
type testSocketTicketFields struct {
	TicketId              string `json:"ticket_id"`
	NetworkId             string `json:"network_id"`
	Name                  string `json:"name"`
	ListenerClientId      string `json:"listener_client_id"`
	ListenId              string `json:"listen_id"`
	DialerClientId        string `json:"dialer_client_id"`
	DialerNetworkId       string `json:"dialer_network_id"`
	IssueTimeMillis       uint64 `json:"issue_time_millis"`
	ExpireTimeMillis      uint64 `json:"expire_time_millis"`
	PolicyVersion         uint64 `json:"policy_version"`
	GrantId               string `json:"grant_id"`
	Backup                bool   `json:"backup"`
	GrantExpireTimeMillis uint64 `json:"grant_expire_time_millis"`
	NameToken             string `json:"name_token"`
	DialerSidecarId       string `json:"dialer_sidecar_id"`
}

// A ticket that verifies, with each stage of its encoding.
type testSocketTicketVector struct {
	Name        string                  `json:"name"`
	Fields      *testSocketTicketFields `json:"fields"`
	Ticket      string                  `json:"ticket"`
	SignedBytes string                  `json:"signed_bytes"`
	Signature   string                  `json:"signature"`
	Received    string                  `json:"received"`
	// No marshal writes this encoding.
	ReencodesApart bool `json:"reencodes_apart"`
}

// Bytes a verifier refuses, and the error that says why.
type testSocketTicketRefusal struct {
	Name     string `json:"name"`
	Received string `json:"received"`
	Refusal  string `json:"refusal"`
}

// A ticket's MAC under a lease's ticket_key (D-SOCK-23), and the named ticket's received bytes with it.
type testSocketTicketMacVector struct {
	Name      string `json:"name"`
	Ticket    string `json:"ticket"`
	TicketKey string `json:"ticket_key"`
	Mac       string `json:"mac"`
	Received  string `json:"received"`
}

type testSocketTicketVectors struct {
	NowMillis uint64                       `json:"now_millis"`
	Keys      []*testSocketTicketKeyVector `json:"keys"`
	Tickets   []*testSocketTicketVector    `json:"tickets"`
	Refusals  []*testSocketTicketRefusal   `json:"refusals"`
	Macs      []*testSocketTicketMacVector `json:"macs"`
}

// A lease's ticket_key for a test, from label.
func testSocketLeaseKey(label string) []byte {
	digest := sha256.Sum256([]byte("socket lease key " + label))
	return digest[:]
}

// The file's ticket by its name.
func (self *testSocketTicketVectors) ticket(t testing.TB, name string) *testSocketTicketVector {
	t.Helper()
	for _, vector := range self.Tickets {
		if vector.Name == name {
			return vector
		}
	}
	t.Fatalf("no ticket %q", name)
	return nil
}

// The file, parsed.
func testReadSocketTicketVectors(t testing.TB) *testSocketTicketVectors {
	t.Helper()
	vectors := &testSocketTicketVectors{}
	if err := json.Unmarshal(socketTicketVectorFile, vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Tickets) == 0 || len(vectors.Refusals) == 0 || len(vectors.Keys) == 0 {
		t.Fatal("the vector file is empty, so this would prove nothing")
	}
	return vectors
}

// What a holder of the file's keys verifies under.
func (self *testSocketTicketVectors) ticketKeys(t testing.TB) []*SocketTicketKey {
	t.Helper()
	keys := []*SocketTicketKey{}
	for _, key := range self.Keys {
		keys = append(keys, &SocketTicketKey{
			KeyId:            key.KeyId,
			PublicKey:        testSocketHex(t, key.PublicKey),
			ExpireTimeMillis: key.ExpireTimeMillis,
		})
	}
	return keys
}

// The file's key by its name.
func (self *testSocketTicketVectors) key(t testing.TB, name string) *testSocketTicketKeyVector {
	t.Helper()
	for _, key := range self.Keys {
		if key.Name == name {
			return key
		}
	}
	t.Fatalf("no key %q", name)
	return nil
}

func (self *testSocketTicketKeyVector) privateKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(testSocketHex(t, self.Seed))
}

func (self *testSocketTicketFields) ticket(t testing.TB) *protocol.SocketTicket {
	t.Helper()
	return &protocol.SocketTicket{
		TicketId:              testSocketHex(t, self.TicketId),
		NetworkId:             testSocketHex(t, self.NetworkId),
		Name:                  self.Name,
		ListenerClientId:      testSocketHex(t, self.ListenerClientId),
		ListenId:              testSocketHex(t, self.ListenId),
		DialerClientId:        testSocketHex(t, self.DialerClientId),
		DialerNetworkId:       testSocketHex(t, self.DialerNetworkId),
		IssueTimeMillis:       self.IssueTimeMillis,
		ExpireTimeMillis:      self.ExpireTimeMillis,
		PolicyVersion:         self.PolicyVersion,
		GrantId:               testSocketHex(t, self.GrantId),
		Backup:                self.Backup,
		GrantExpireTimeMillis: self.GrantExpireTimeMillis,
		NameToken:             testSocketHex(t, self.NameToken),
		DialerSidecarId:       testSocketHex(t, self.DialerSidecarId),
	}
}

// The sentinel a refusal names.
func testSocketTicketRefusalError(t testing.TB, refusal string) error {
	t.Helper()
	switch refusal {
	case "malformed":
		return ErrSocketTicketMalformed
	case "key_unknown":
		return ErrSocketTicketKeyUnknown
	case "key_expired":
		return ErrSocketTicketKeyExpired
	case "signature":
		return bridge.ErrSignedSignature
	}
	t.Fatalf("no refusal %q", refusal)
	return nil
}

// A fixed key of the kind a service holds, apart from the file's.
var testSocketTicketPrivateKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize))

const (
	testSocketTicketKeyId   = "synthetic-key"
	testSocketTicketNow     = uint64(1_000_000)
	testSocketTicketExpires = testSocketTicketNow + 1_000_000
)

// What verifies testSocketTicketPrivateKey's tickets.
func testSocketTicketPublicKeys() []*SocketTicketKey {
	return []*SocketTicketKey{{
		KeyId:            testSocketTicketKeyId,
		PublicKey:        testSocketTicketPrivateKey.Public().(ed25519.PublicKey),
		ExpireTimeMillis: testSocketTicketExpires,
	}}
}

// A ticket with every field but the name set, at its widest where that has a limit: §8.8's grant_id is a
// SHA-256, and a time here takes all a varint holds.
func testSocketTicket() *protocol.SocketTicket {
	id := func(fill byte) []byte {
		return bytes.Repeat([]byte{fill}, socketTicketIdByteCount)
	}
	return &protocol.SocketTicket{
		TicketId:              id(0x01),
		NetworkId:             id(0x02),
		ListenerClientId:      id(0x03),
		ListenId:              id(0x04),
		DialerClientId:        id(0x05),
		DialerNetworkId:       id(0x06),
		IssueTimeMillis:       math.MaxUint64 - 1,
		ExpireTimeMillis:      math.MaxUint64,
		PolicyVersion:         math.MaxUint64,
		GrantId:               bytes.Repeat([]byte{0x07}, 32),
		Backup:                true,
		GrantExpireTimeMillis: math.MaxUint64,
	}
}

// As testSocketTicket, naming a tls/ host.
func testNamedSocketTicket() *protocol.SocketTicket {
	ticket := testSocketTicket()
	ticket.Name = "tls/443/blog"
	return ticket
}

// As testSocketTicket, naming a token path of segmentCount segments.
func testTokenSocketTicket(segmentCount int) *protocol.SocketTicket {
	ticket := testSocketTicket()
	ticket.NameToken = bytes.Repeat([]byte{0x08}, segmentCount*socketTokenByteCount)
	return ticket
}

// As testSocketTicket, naming evs/store and marked direct-only, as a spent network's Find signs it (D-SOCK-17;
// storage-plan-spent-direct-path, QD-1573).
func testStoreSocketTicket() *protocol.SocketTicket {
	ticket := testSocketTicket()
	ticket.Name = SocketStoreName
	ticket.DirectOnly = true
	return ticket
}

// As testSocketTicket, naming ur/smtpedge and the dialer's sidecar, as a ur/ Find signs it (QD-989).
func testUrSocketTicket() *protocol.SocketTicket {
	ticket := testSocketTicket()
	ticket.Name = "ur/smtpedge"
	ticket.DialerSidecarId = bytes.Repeat([]byte{0x09}, socketTicketIdByteCount)
	return ticket
}

// A plaintext name of exactly byteCount bytes, in the widest shape the grammar allows.
func testLongEdgeName(byteCount int) string {
	prefix := "tls/443/" + strings.Repeat("a", socketSegmentMaxByteCount) + "/"
	return prefix + strings.Repeat("b", byteCount-len(prefix))
}

// As testLongEdgeName under ur/, which the ticket check reads by its first segment alone.
func testLongPlatformName(byteCount int) string {
	prefix := "ur/" + strings.Repeat("a", socketSegmentMaxByteCount) + "/"
	return prefix + strings.Repeat("b", byteCount-len(prefix))
}

// What a Find hands a dialer for ticket: the bytes StreamOpen.ticket carries.
func testSignedSocketTicketBytes(t testing.TB, ticket *protocol.SocketTicket) []byte {
	t.Helper()
	signedTicket, err := SignSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, ticket)
	if err != nil {
		t.Fatal(err)
	}
	received, err := proto.Marshal(signedTicket)
	if err != nil {
		t.Fatal(err)
	}
	return received
}

// A SignedSocketTicket of raw ticket bytes, signed under purpose and signedType by key, with no check
// on what those bytes hold, as a service gone wrong might write.
func testSignRawSocketTicket(t testing.TB, key ed25519.PrivateKey, purpose string, signedType bridge.SignedType, ticketBytes []byte) []byte {
	t.Helper()
	received, err := proto.Marshal(&protocol.SignedSocketTicket{
		KeyId:     testSocketTicketKeyId,
		Ticket:    ticketBytes,
		Signature: ed25519.Sign(key, bridge.SignedBytes(purpose, signedType, ticketBytes)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return received
}

// Signing reproduces every encoding a marshal can write, byte for byte, stage by stage.
func TestSocketTicketVectorsSign(t *testing.T) {
	vectors := testReadSocketTicketVectors(t)
	key := vectors.key(t, "current")
	signedCount := 0
	for _, vector := range vectors.Tickets {
		if vector.ReencodesApart {
			continue
		}
		signedCount += 1
		signedTicket, err := SignSocketTicket(key.KeyId, key.privateKey(t), vector.Fields.ticket(t))
		if err != nil {
			t.Errorf("%s: %v", vector.Name, err)
			continue
		}
		if want := testSocketHex(t, vector.Ticket); !bytes.Equal(signedTicket.GetTicket(), want) {
			t.Errorf("%s: ticket bytes %x, want %x", vector.Name, signedTicket.GetTicket(), want)
		}
		signedBytes := bridge.SignedBytes(SocketTicketPurpose, bridge.SignedType_SIGNED_SOCKET_TICKET, signedTicket.GetTicket())
		if want := testSocketHex(t, vector.SignedBytes); !bytes.Equal(signedBytes, want) {
			t.Errorf("%s: signed bytes %x, want %x", vector.Name, signedBytes, want)
		}
		if want := testSocketHex(t, vector.Signature); !bytes.Equal(signedTicket.GetSignature(), want) {
			t.Errorf("%s: signature %x, want %x", vector.Name, signedTicket.GetSignature(), want)
		}
		received, err := proto.MarshalOptions{Deterministic: true}.Marshal(signedTicket)
		if err != nil {
			t.Fatal(err)
		}
		if want := testSocketHex(t, vector.Received); !bytes.Equal(received, want) {
			t.Errorf("%s: received %x, want %x", vector.Name, received, want)
		}
	}
	if signedCount == 0 {
		t.Fatal("no vector was signed")
	}
}

// Each MAC vector, from Python's hmac over the named ticket's bytes (D-SOCK-23): MacSocketTicket writes the same tag
// and the same received bytes, AdmitSocketTicket admits them under the vector's key alone, and SocketTicketMacHolds
// agrees.
func TestSocketTicketMacVectors(t *testing.T) {
	vectors := testReadSocketTicketVectors(t)
	if len(vectors.Macs) == 0 {
		t.Fatal("the file has no MAC vector, so this would prove nothing")
	}
	key := vectors.key(t, "current")
	keys := vectors.ticketKeys(t)
	for _, vector := range vectors.Macs {
		ticketVector := vectors.ticket(t, vector.Ticket)
		ticketKey := testSocketHex(t, vector.TicketKey)
		signedTicket, err := SignSocketTicket(key.KeyId, key.privateKey(t), ticketVector.Fields.ticket(t))
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if err := MacSocketTicket(signedTicket, ticketKey); err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if want := testSocketHex(t, vector.Mac); !bytes.Equal(signedTicket.GetMac(), want) {
			t.Errorf("%s: mac %x, want %x", vector.Name, signedTicket.GetMac(), want)
		}
		received, err := proto.MarshalOptions{Deterministic: true}.Marshal(signedTicket)
		if err != nil {
			t.Fatal(err)
		}
		want := testSocketHex(t, vector.Received)
		if !bytes.Equal(received, want) {
			t.Errorf("%s: received %x, want %x", vector.Name, received, want)
		}
		ticket, err := AdmitSocketTicket(want, [][]byte{testSocketLeaseKey("another"), ticketKey}, keys, vectors.NowMillis)
		if err != nil {
			t.Errorf("%s: %v", vector.Name, err)
		} else if !proto.Equal(ticket, ticketVector.Fields.ticket(t)) {
			t.Errorf("%s: %v", vector.Name, ticket)
		}
		if !SocketTicketMacHolds(want, ticketKey) || SocketTicketMacHolds(want, testSocketLeaseKey("another")) {
			t.Errorf("%s: SocketTicketMacHolds disagrees", vector.Name)
		}
		if _, err := AdmitSocketTicket(want, [][]byte{testSocketLeaseKey("another")}, keys, vectors.NowMillis); !errors.Is(err, ErrSocketTicketMac) {
			t.Errorf("%s: under another key: %v", vector.Name, err)
		}
		// the evidence alone still reads, and admits nothing by itself
		if _, err := VerifySocketTicket(want, keys, vectors.NowMillis); err != nil {
			t.Errorf("%s: evidence: %v", vector.Name, err)
		}
	}
}

// What admits is the MAC under the lease's ticket_key (owner decision 821, D-SOCK-23): the true signature beside a
// false MAC, or none, is refused as a MAC failure; a forged signature beside the true MAC is refused by its evidence;
// a key of another length MACs nothing and admits nothing; and each of the MAC's bytes is covered.
func TestSocketTicketMacIsWhatAdmits(t *testing.T) {
	keys := testSocketTicketPublicKeys()
	leaseKey := testSocketLeaseKey("lease")
	issued, err := IssueSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, leaseKey, testNamedSocketTicket())
	if err != nil {
		t.Fatal(err)
	}
	received, err := proto.Marshal(issued)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdmitSocketTicket(received, [][]byte{leaseKey}, keys, testSocketTicketNow); err != nil {
		t.Fatalf("the issued ticket: %v", err)
	}

	// the true signature, a MAC under another lease's key
	other, err := IssueSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, testSocketLeaseKey("another lease"), testNamedSocketTicket())
	if err != nil {
		t.Fatal(err)
	}
	otherReceived, err := proto.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdmitSocketTicket(otherReceived, [][]byte{leaseKey}, keys, testSocketTicketNow); !errors.Is(err, ErrSocketTicketMac) {
		t.Errorf("a true signature beside a false MAC: %v", err)
	}
	if _, err := VerifySocketTicket(otherReceived, keys, testSocketTicketNow); err != nil {
		t.Errorf("its evidence is the service's word all the same: %v", err)
	}

	// the true signature and no MAC; and no key held
	unmaced, err := SignSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, testNamedSocketTicket())
	if err != nil {
		t.Fatal(err)
	}
	unmacedReceived, err := proto.Marshal(unmaced)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdmitSocketTicket(unmacedReceived, [][]byte{leaseKey}, keys, testSocketTicketNow); !errors.Is(err, ErrSocketTicketMac) {
		t.Errorf("no MAC: %v", err)
	}
	if _, err := AdmitSocketTicket(received, nil, keys, testSocketTicketNow); !errors.Is(err, ErrSocketTicketMac) {
		t.Errorf("no lease key held: %v", err)
	}
	if _, err := AdmitSocketTicket(received, [][]byte{leaseKey[:16]}, keys, testSocketTicketNow); !errors.Is(err, ErrSocketTicketMac) {
		t.Errorf("a lease key of 16 bytes: %v", err)
	}

	// a forged signature, by a key that holds the service's key id, beside the true MAC
	forger := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5f}, ed25519.SeedSize))
	forged, err := IssueSocketTicket(testSocketTicketKeyId, forger, leaseKey, testNamedSocketTicket())
	if err != nil {
		t.Fatal(err)
	}
	forgedReceived, err := proto.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdmitSocketTicket(forgedReceived, [][]byte{leaseKey}, keys, testSocketTicketNow); !errors.Is(err, bridge.ErrSignedSignature) {
		t.Errorf("a forged signature beside the true MAC: %v", err)
	}

	// every bit of the MAC
	for index := range issued.GetMac() {
		tampered := proto.Clone(issued).(*protocol.SignedSocketTicket)
		tampered.Mac[index] ^= 0x80
		tamperedReceived, err := proto.Marshal(tampered)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := AdmitSocketTicket(tamperedReceived, [][]byte{leaseKey}, keys, testSocketTicketNow); !errors.Is(err, ErrSocketTicketMac) {
			t.Errorf("byte %d of the MAC: %v", index, err)
		}
	}
	// a MAC over other ticket bytes: the ticket changed under it
	moved := proto.Clone(issued).(*protocol.SignedSocketTicket)
	moved.Ticket = append(bytes.Clone(moved.Ticket), 0x00)
	movedReceived, err := proto.Marshal(moved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AdmitSocketTicket(movedReceived, [][]byte{leaseKey}, keys, testSocketTicketNow); !errors.Is(err, ErrSocketTicketMac) {
		t.Errorf("a MAC over other bytes: %v", err)
	}

	// MacSocketTicket refuses a key no listener was given
	for _, badKey := range [][]byte{nil, leaseKey[:31], append(bytes.Clone(leaseKey), 0x00)} {
		signed, err := SignSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, testNamedSocketTicket())
		if err != nil {
			t.Fatal(err)
		}
		if err := MacSocketTicket(signed, badKey); !errors.Is(err, ErrSocketTicketMac) || signed.GetMac() != nil {
			t.Errorf("a key of %d bytes: %v", len(badKey), err)
		}
	}
	if _, err := IssueSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, nil, testNamedSocketTicket()); !errors.Is(err, ErrSocketTicketMac) {
		t.Errorf("issued under no key: %v", err)
	}
}

// Each vector verifies from the bytes alone, to the fields the file states.
func TestSocketTicketVectorsVerify(t *testing.T) {
	vectors := testReadSocketTicketVectors(t)
	keys := vectors.ticketKeys(t)
	for _, vector := range vectors.Tickets {
		received := testSocketHex(t, vector.Received)
		ticket, err := VerifySocketTicket(received, keys, vectors.NowMillis)
		if err != nil {
			t.Errorf("%s: %v", vector.Name, err)
			continue
		}
		if vector.ReencodesApart {
			if len(ticket.ProtoReflect().GetUnknown()) == 0 {
				t.Errorf("%s: its unknown fields are gone", vector.Name)
			}
			ticket.ProtoReflect().SetUnknown(nil)
		}
		if want := vector.Fields.ticket(t); !proto.Equal(ticket, want) {
			t.Errorf("%s: %v, want %v", vector.Name, ticket, want)
		}
	}
}

// §22.6: only the bytes received verify. The vector's encoding is one no marshal writes, so the same
// signature over its re-encoding has to fail, which a verifier that re-marshals would get backward.
func TestSocketTicketVerifiesOverReceivedBytes(t *testing.T) {
	vectors := testReadSocketTicketVectors(t)
	keys := vectors.ticketKeys(t)
	checkedCount := 0
	for _, vector := range vectors.Tickets {
		if !vector.ReencodesApart {
			continue
		}
		checkedCount += 1
		ticket, err := VerifySocketTicket(testSocketHex(t, vector.Received), keys, vectors.NowMillis)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		reencoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(ticket)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(reencoded, testSocketHex(t, vector.Ticket)) {
			t.Fatalf("%s: a marshal wrote this encoding, so this proves nothing", vector.Name)
		}
		received, err := proto.Marshal(&protocol.SignedSocketTicket{
			KeyId:     vectors.key(t, "current").KeyId,
			Ticket:    reencoded,
			Signature: testSocketHex(t, vector.Signature),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySocketTicket(received, keys, vectors.NowMillis); !errors.Is(err, bridge.ErrSignedSignature) {
			t.Errorf("%s re-encoded: %v", vector.Name, err)
		}
	}
	if checkedCount == 0 {
		t.Fatal("no vector re-encodes apart")
	}
}

func TestSocketTicketVectorRefusals(t *testing.T) {
	vectors := testReadSocketTicketVectors(t)
	keys := vectors.ticketKeys(t)
	for _, vector := range vectors.Refusals {
		ticket, err := VerifySocketTicket(testSocketHex(t, vector.Received), keys, vectors.NowMillis)
		if ticket != nil {
			t.Errorf("%s: a ticket came back with %v", vector.Name, err)
		}
		if want := testSocketTicketRefusalError(t, vector.Refusal); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", vector.Name, err, want)
		}
	}
}

// A ticket fits within §9.6's bounds at both of its limits, a ur/ ticket's dialer_sidecar_id included (QD-989), and
// the next step past either is refused.
func TestSocketTicketSizeBoundsAtBothLimits(t *testing.T) {
	longest := testSocketTicket()
	longest.Name = testLongEdgeName(socketNameMaxByteCount)
	if len(longest.GetName()) != socketNameMaxByteCount {
		t.Fatalf("a %d-byte name", len(longest.GetName()))
	}
	longestUr := testUrSocketTicket()
	longestUr.Name = testLongPlatformName(socketNameMaxByteCount)
	if len(longestUr.GetName()) != socketNameMaxByteCount {
		t.Fatalf("a %d-byte ur/ name", len(longestUr.GetName()))
	}
	for _, ticket := range []*protocol.SocketTicket{longest, longestUr, testTokenSocketTicket(socketNameMaxSegmentCount)} {
		signedTicket, err := SignSocketTicket(strings.Repeat("k", 64), testSocketTicketPrivateKey, ticket)
		if err != nil {
			t.Fatal(err)
		}
		if size := len(signedTicket.GetTicket()); socketTicketMaxByteCount < size {
			t.Errorf("a ticket of %d bytes", size)
		}
		if size := proto.Size(signedTicket); signedSocketTicketMaxByteCount < size {
			t.Errorf("a signed ticket of %d bytes", size)
		}
	}

	tooLong := testSocketTicket()
	tooLong.Name = testLongEdgeName(socketNameMaxByteCount + 1)
	for _, ticket := range []*protocol.SocketTicket{tooLong, testTokenSocketTicket(socketNameMaxSegmentCount + 1)} {
		if _, err := SignSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, ticket); !errors.Is(err, ErrSocketTicketMalformed) {
			t.Errorf("past a limit: %v", err)
		}
	}
}

// What rides beside a ticket counts toward StreamOpen.ticket too, the MAC included (D-SOCK-23), so a key_id past what
// fits is refused at signing, and the verifier takes exactly 512 bytes and not one more.
func TestSocketTicketSignedBoundIsExact(t *testing.T) {
	ticket := testNamedSocketTicket()
	body := testSignedTicketBody(t, ticket)
	// the key id's length is a varint, so the size skips a value where it takes a second byte: search
	fitting := ""
	for keyIdByteCount := 1; keyIdByteCount < signedSocketTicketMaxByteCount && fitting == ""; keyIdByteCount += 1 {
		keyId := strings.Repeat("k", keyIdByteCount)
		size := proto.Size(&protocol.SignedSocketTicket{
			KeyId:     keyId,
			Ticket:    body,
			Signature: make([]byte, ed25519.SignatureSize),
			Mac:       make([]byte, SocketTicketMacByteCount),
		})
		if size == signedSocketTicketMaxByteCount {
			fitting = keyId
		}
	}
	if fitting == "" {
		t.Fatal("no key id brings this ticket to the bound")
	}
	leaseKey := testSocketLeaseKey("bound")
	signedTicket, err := IssueSocketTicket(fitting, testSocketTicketPrivateKey, leaseKey, ticket)
	if err != nil {
		t.Fatal(err)
	}
	received, err := proto.Marshal(signedTicket)
	if err != nil {
		t.Fatal(err)
	}
	if len(received) != signedSocketTicketMaxByteCount {
		t.Fatalf("%d bytes, and this needs exactly the bound", len(received))
	}
	keys := []*SocketTicketKey{{
		KeyId:            fitting,
		PublicKey:        testSocketTicketPrivateKey.Public().(ed25519.PublicKey),
		ExpireTimeMillis: testSocketTicketExpires,
	}}
	if _, err := VerifySocketTicket(received, keys, testSocketTicketNow); err != nil {
		t.Errorf("at the bound: %v", err)
	}
	if _, err := AdmitSocketTicket(received, [][]byte{leaseKey}, keys, testSocketTicketNow); err != nil {
		t.Errorf("admitted at the bound: %v", err)
	}

	if _, err := SignSocketTicket(fitting+"k", testSocketTicketPrivateKey, ticket); !errors.Is(err, ErrSocketTicketMalformed) {
		t.Errorf("signing past the bound: %v", err)
	}
	if _, err := VerifySocketTicket(append(received, 0x00), keys, testSocketTicketNow); !errors.Is(err, ErrSocketTicketMalformed) {
		t.Errorf("verifying past the bound: %v", err)
	}
	if _, err := AdmitSocketTicket(append(received, 0x00), [][]byte{leaseKey}, keys, testSocketTicketNow); !errors.Is(err, ErrSocketTicketMalformed) {
		t.Errorf("admitting past the bound: %v", err)
	}
}

// A ticket's own bytes, as signing would write them.
func testSignedTicketBody(t testing.TB, ticket *protocol.SocketTicket) []byte {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(ticket)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// Each byte of what is signed is covered, and a flip anywhere in a ticket or its signature refuses it.
func TestSocketTicketTamperingRefused(t *testing.T) {
	keys := testSocketTicketPublicKeys()
	signedTicket, err := SignSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, testNamedSocketTicket())
	if err != nil {
		t.Fatal(err)
	}
	verify := func(tampered *protocol.SignedSocketTicket) error {
		received, err := proto.Marshal(tampered)
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifySocketTicket(received, keys, testSocketTicketNow)
		return err
	}
	if err := verify(signedTicket); err != nil {
		t.Fatal(err)
	}
	for index := range signedTicket.GetTicket() {
		tampered := proto.CloneOf(signedTicket)
		tampered.Ticket[index] ^= 0x01
		if err := verify(tampered); !errors.Is(err, bridge.ErrSignedSignature) {
			t.Errorf("ticket byte %d: %v", index, err)
		}
	}
	for index := range signedTicket.GetSignature() {
		tampered := proto.CloneOf(signedTicket)
		tampered.Signature[index] ^= 0x01
		if err := verify(tampered); !errors.Is(err, bridge.ErrSignedSignature) {
			t.Errorf("signature byte %d: %v", index, err)
		}
	}
}

func TestVerifySocketTicketRefusesAnUnknownKeyId(t *testing.T) {
	received := testSignedSocketTicketBytes(t, testNamedSocketTicket())
	keys := testSocketTicketPublicKeys()
	keys[0].KeyId = "another-key"
	if _, err := VerifySocketTicket(received, keys, testSocketTicketNow); !errors.Is(err, ErrSocketTicketKeyUnknown) {
		t.Errorf("another key's id: %v", err)
	}
	if _, err := VerifySocketTicket(received, nil, testSocketTicketNow); !errors.Is(err, ErrSocketTicketKeyUnknown) {
		t.Errorf("no keys: %v", err)
	}
	if _, err := VerifySocketTicket(received, []*SocketTicketKey{nil}, testSocketTicketNow); !errors.Is(err, ErrSocketTicketKeyUnknown) {
		t.Errorf("a nil key: %v", err)
	}
}

// A key holds up to its expiry and not at it, and a key with none has already expired.
func TestVerifySocketTicketRefusesAnExpiredKey(t *testing.T) {
	received := testSignedSocketTicketBytes(t, testNamedSocketTicket())
	keys := testSocketTicketPublicKeys()
	if _, err := VerifySocketTicket(received, keys, testSocketTicketExpires-1); err != nil {
		t.Errorf("before its expiry: %v", err)
	}
	if _, err := VerifySocketTicket(received, keys, testSocketTicketExpires); !errors.Is(err, ErrSocketTicketKeyExpired) {
		t.Errorf("at its expiry: %v", err)
	}
	keys[0].ExpireTimeMillis = 0
	if _, err := VerifySocketTicket(received, keys, 0); !errors.Is(err, ErrSocketTicketKeyExpired) {
		t.Errorf("no expiry: %v", err)
	}
}

// §9.8's rotation overlap: whichever listed key a ticket names is the one it verifies under, and a key
// another ticket's id does not name is never tried.
func TestVerifySocketTicketTakesTheKeyItNames(t *testing.T) {
	received := testSignedSocketTicketBytes(t, testNamedSocketTicket())
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, ed25519.SeedSize))
	keys := append([]*SocketTicketKey{{
		KeyId:            "newer-key",
		PublicKey:        otherKey.Public().(ed25519.PublicKey),
		ExpireTimeMillis: testSocketTicketExpires,
	}}, testSocketTicketPublicKeys()...)
	if _, err := VerifySocketTicket(received, keys, testSocketTicketNow); err != nil {
		t.Errorf("an older listed key: %v", err)
	}

	keys[1].PublicKey = otherKey.Public().(ed25519.PublicKey)
	if _, err := VerifySocketTicket(received, keys, testSocketTicketNow); !errors.Is(err, bridge.ErrSignedSignature) {
		t.Errorf("the named key changed: %v", err)
	}
	keys[1].PublicKey = []byte{0x01}
	if _, err := VerifySocketTicket(received, keys, testSocketTicketNow); !errors.Is(err, bridge.ErrSignedKey) {
		t.Errorf("a key of no length: %v", err)
	}
}

// A ticket's expiry is admission step 4's, after steps whose refusals differ, so an expired ticket still
// verifies here and comes back for the caller to refuse in order.
func TestVerifySocketTicketLeavesTheTicketsExpiryToItsCaller(t *testing.T) {
	ticket := testNamedSocketTicket()
	ticket.IssueTimeMillis = 1
	ticket.ExpireTimeMillis = 2
	verified, err := VerifySocketTicket(testSignedSocketTicketBytes(t, ticket), testSocketTicketPublicKeys(), testSocketTicketNow)
	if err != nil {
		t.Fatal(err)
	}
	if verified.GetExpireTimeMillis() != 2 {
		t.Errorf("expiry %d", verified.GetExpireTimeMillis())
	}
}

// Between a named, a ur/, a tokened and a direct-only evs/store ticket every field of the message is set, and each
// comes back whole.
func TestSocketTicketEveryFieldRoundTrips(t *testing.T) {
	seenNumbers := map[protoreflect.FieldNumber]bool{}
	for _, ticket := range []*protocol.SocketTicket{testNamedSocketTicket(), testUrSocketTicket(), testTokenSocketTicket(2), testStoreSocketTicket()} {
		verified, err := VerifySocketTicket(testSignedSocketTicketBytes(t, ticket), testSocketTicketPublicKeys(), testSocketTicketNow)
		if err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(verified, ticket) {
			t.Errorf("%v came back as %v", ticket, verified)
		}
		ticket.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
			seenNumbers[field.Number()] = true
			return true
		})
	}
	fields := (&protocol.SocketTicket{}).ProtoReflect().Descriptor().Fields()
	for index := range fields.Len() {
		if field := fields.Get(index); !seenNumbers[field.Number()] {
			t.Errorf("%s never reached the wire", field.Name())
		}
	}
}

// Field 15 was policy_delta_seq, and no field may take its number. A signer that still wrote one
// would verify, and nothing reads it.
func TestSocketTicketFieldFifteenStaysReserved(t *testing.T) {
	descriptor := (&protocol.SocketTicket{}).ProtoReflect().Descriptor()
	const withdrawnNumber = protoreflect.FieldNumber(15)
	if !descriptor.ReservedRanges().Has(withdrawnNumber) {
		t.Error("15 is not reserved")
	}
	if descriptor.Fields().ByNumber(withdrawnNumber) != nil {
		t.Error("a field took 15")
	}

	body := testSignedTicketBody(t, testNamedSocketTicket())
	body = protowire.AppendTag(body, protowire.Number(withdrawnNumber), protowire.VarintType)
	body = protowire.AppendVarint(body, 3)
	received := testSignRawSocketTicket(t, testSocketTicketPrivateKey, SocketTicketPurpose, bridge.SignedType_SIGNED_SOCKET_TICKET, body)
	ticket, err := VerifySocketTicket(received, testSocketTicketPublicKeys(), testSocketTicketNow)
	if err != nil {
		t.Fatal(err)
	}
	ticket.ProtoReflect().SetUnknown(nil)
	if !proto.Equal(ticket, testNamedSocketTicket()) {
		t.Errorf("%v", ticket)
	}
}

// Everything §9.6 refuses of a ticket, at the signer. The verifier refuses each of these too, as a
// signature from a service gone wrong, and neither says what the name was (I-13).
func TestSocketTicketShapeRefusals(t *testing.T) {
	cases := []struct {
		name   string
		change func(ticket *protocol.SocketTicket)
	}{
		{name: "both a name and a token path", change: func(ticket *protocol.SocketTicket) {
			ticket.NameToken = bytes.Repeat([]byte{0x08}, socketTokenByteCount)
		}},
		{name: "neither a name nor a token path", change: func(ticket *protocol.SocketTicket) { ticket.Name = "" }},
		{name: "an application name", change: func(ticket *protocol.SocketTicket) { ticket.Name = "secretdb/primary" }},
		{name: "a share name", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = "share/" + testSocketShareToken
		}},
		{name: "a reserved name", change: func(ticket *protocol.SocketTicket) { ticket.Name = "sys/secret" }},
		{name: "an uppercase name", change: func(ticket *protocol.SocketTicket) { ticket.Name = "tls/443/Secret" }},
		{name: "a name outside the grammar", change: func(ticket *protocol.SocketTicket) { ticket.Name = "tls/443/se cret" }},
		{name: "a token path of half a segment", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = ""
			ticket.NameToken = make([]byte, socketTokenByteCount/2)
		}},
		{name: "a short ticket_id", change: func(ticket *protocol.SocketTicket) { ticket.TicketId = ticket.TicketId[1:] }},
		{name: "a short network_id", change: func(ticket *protocol.SocketTicket) { ticket.NetworkId = ticket.NetworkId[1:] }},
		{name: "a long listener_client_id", change: func(ticket *protocol.SocketTicket) {
			ticket.ListenerClientId = append(ticket.ListenerClientId, 0x00)
		}},
		{name: "no listen_id", change: func(ticket *protocol.SocketTicket) { ticket.ListenId = nil }},
		{name: "no dialer_client_id", change: func(ticket *protocol.SocketTicket) { ticket.DialerClientId = nil }},
		{name: "no dialer_network_id", change: func(ticket *protocol.SocketTicket) { ticket.DialerNetworkId = nil }},
		{name: "an expiry at its issue time", change: func(ticket *protocol.SocketTicket) {
			ticket.ExpireTimeMillis = ticket.GetIssueTimeMillis()
		}},
		{name: "an expiry before its issue time", change: func(ticket *protocol.SocketTicket) {
			ticket.ExpireTimeMillis = ticket.GetIssueTimeMillis() - 1
		}},
		// QD-989: only a ur/ ticket names its dialer's sidecar, and as a whole id
		{name: "a dialer sidecar on a tls/ name", change: func(ticket *protocol.SocketTicket) {
			ticket.DialerSidecarId = bytes.Repeat([]byte{0x09}, socketTicketIdByteCount)
		}},
		{name: "a dialer sidecar on an smtp/ name", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = "smtp/25/mx"
			ticket.DialerSidecarId = bytes.Repeat([]byte{0x09}, socketTicketIdByteCount)
		}},
		{name: "a dialer sidecar on a token path", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = ""
			ticket.NameToken = bytes.Repeat([]byte{0x08}, socketTokenByteCount)
			ticket.DialerSidecarId = bytes.Repeat([]byte{0x09}, socketTicketIdByteCount)
		}},
		{name: "a short dialer_sidecar_id", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = "ur/smtpedge"
			ticket.DialerSidecarId = bytes.Repeat([]byte{0x09}, socketTicketIdByteCount-1)
		}},
		{name: "a long dialer_sidecar_id", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = "ur/smtpedge"
			ticket.DialerSidecarId = bytes.Repeat([]byte{0x09}, socketTicketIdByteCount+1)
		}},
		// D-SOCK-17: evs/store is its namespace's one name, and names no dialer sidecar
		{name: "an evs/ name other than evs/store", change: func(ticket *protocol.SocketTicket) { ticket.Name = "evs/secret" }},
		{name: "a dialer sidecar on evs/store", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = SocketStoreName
			ticket.DialerSidecarId = bytes.Repeat([]byte{0x09}, socketTicketIdByteCount)
		}},
		// QD-1573: only an evs/store ticket is direct-only
		{name: "a direct-only tls/ ticket", change: func(ticket *protocol.SocketTicket) { ticket.DirectOnly = true }},
		{name: "a direct-only smtp/ ticket", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = "smtp/25/mx"
			ticket.DirectOnly = true
		}},
		{name: "a direct-only ur/ ticket", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = "ur/smtpedge"
			ticket.DialerSidecarId = bytes.Repeat([]byte{0x09}, socketTicketIdByteCount)
			ticket.DirectOnly = true
		}},
		{name: "a direct-only token path", change: func(ticket *protocol.SocketTicket) {
			ticket.Name = ""
			ticket.NameToken = bytes.Repeat([]byte{0x08}, socketTokenByteCount)
			ticket.DirectOnly = true
		}},
	}
	for _, c := range cases {
		ticket := testNamedSocketTicket()
		c.change(ticket)
		signedTicket, err := SignSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, ticket)
		if !errors.Is(err, ErrSocketTicketMalformed) || signedTicket != nil {
			t.Errorf("%s signed: %v", c.name, err)
		} else if strings.Contains(err.Error(), "ecret") {
			t.Errorf("%s: the name is in %q", c.name, err)
		}

		received := testSignRawSocketTicket(
			t,
			testSocketTicketPrivateKey,
			SocketTicketPurpose,
			bridge.SignedType_SIGNED_SOCKET_TICKET,
			testSignedTicketBody(t, ticket),
		)
		verified, err := VerifySocketTicket(received, testSocketTicketPublicKeys(), testSocketTicketNow)
		if !errors.Is(err, ErrSocketTicketMalformed) || verified != nil {
			t.Errorf("%s verified: %v", c.name, err)
		} else if strings.Contains(err.Error(), "ecret") {
			t.Errorf("%s: the name is in %q", c.name, err)
		}
	}
}

// QD-989: a ur/ ticket carries its dialer's sidecar through signing and verifying, and a ur/ ticket naming none is
// well formed too, since what no subject means is its listener's to refuse.
func TestSocketTicketCarriesADialerSidecarOnUr(t *testing.T) {
	named := testUrSocketTicket()
	verified, err := VerifySocketTicket(testSignedSocketTicketBytes(t, named), testSocketTicketPublicKeys(), testSocketTicketNow)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(verified.GetDialerSidecarId(), named.GetDialerSidecarId()) {
		t.Fatalf("the dialer's sidecar came back as %x", verified.GetDialerSidecarId())
	}

	none := testUrSocketTicket()
	none.DialerSidecarId = nil
	verified, err = VerifySocketTicket(testSignedSocketTicketBytes(t, none), testSocketTicketPublicKeys(), testSocketTicketNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(verified.GetDialerSidecarId()) != 0 {
		t.Fatalf("a ticket naming no sidecar came back naming %x", verified.GetDialerSidecarId())
	}
}

// evs/store reaches a ticket in the clear (D-SOCK-17), unmarked or, for a spent network, marked direct-only
// (storage-plan-spent-direct-path, QD-1573), and the mark comes back as it was signed.
func TestSocketTicketTakesEvsStore(t *testing.T) {
	for _, directOnly := range []bool{false, true} {
		ticket := testStoreSocketTicket()
		ticket.DirectOnly = directOnly
		verified, err := VerifySocketTicket(testSignedSocketTicketBytes(t, ticket), testSocketTicketPublicKeys(), testSocketTicketNow)
		if err != nil {
			t.Fatalf("direct-only %v: %v", directOnly, err)
		}
		if verified.GetName() != SocketStoreName || verified.GetDirectOnly() != directOnly {
			t.Fatalf("direct-only %v came back as %v", directOnly, verified)
		}
	}
}

// Each edge namespace reaches a ticket in the clear (§9.4's table).
func TestSocketTicketTakesEachEdgeNamespace(t *testing.T) {
	for _, name := range []string{"tls/443/blog", "tls/8443/@", "smtp/25/mx", "ur/smtpedge"} {
		ticket := testSocketTicket()
		ticket.Name = name
		verified, err := VerifySocketTicket(testSignedSocketTicketBytes(t, ticket), testSocketTicketPublicKeys(), testSocketTicketNow)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if verified.GetName() != name {
			t.Errorf("%s came back as %s", name, verified.GetName())
		}
	}
}

func TestSignSocketTicketRefusesABadKey(t *testing.T) {
	if _, err := SignSocketTicket("", testSocketTicketPrivateKey, testNamedSocketTicket()); !errors.Is(err, ErrSocketTicketMalformed) {
		t.Errorf("no key id: %v", err)
	}
	if _, err := SignSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey[:ed25519.SeedSize], testNamedSocketTicket()); !errors.Is(err, bridge.ErrSignedKey) {
		t.Errorf("a seed for a key: %v", err)
	}
	if _, err := SignSocketTicket(testSocketTicketKeyId, nil, testNamedSocketTicket()); !errors.Is(err, bridge.ErrSignedKey) {
		t.Errorf("no key: %v", err)
	}
	if _, err := SignSocketTicket(testSocketTicketKeyId, testSocketTicketPrivateKey, nil); !errors.Is(err, ErrSocketTicketMalformed) {
		t.Errorf("no ticket: %v", err)
	}
}

// One body that parses as both of §9's signed messages, with every id readable as text, since a claim's
// name and protocol are strings.
func testSocketDualBody(t testing.TB) []byte {
	t.Helper()
	ticket := testNamedSocketTicket()
	for _, id := range []*[]byte{&ticket.TicketId, &ticket.NetworkId, &ticket.ListenerClientId, &ticket.ListenId, &ticket.DialerClientId, &ticket.DialerNetworkId} {
		*id = bytes.Repeat([]byte{'a'}, socketTicketIdByteCount)
	}
	ticket.IssueTimeMillis = 1
	ticket.ExpireTimeMillis = 2
	ticket.PolicyVersion = 0
	ticket.GrantId = nil
	ticket.Backup = false
	ticket.GrantExpireTimeMillis = 0
	body := testSignedTicketBody(t, ticket)
	if err := proto.Unmarshal(body, &protocol.SocketRegistrationClaim{}); err != nil {
		t.Fatalf("the fixture must parse as a claim too, or this proves nothing: %v", err)
	}
	return body
}

// §6.11: a body parses only as its registered type. These two encode alike, so nothing in the body tells
// them apart, and each is refused as the other however a relay relabels it. A claim is a sidecar's identity
// statement, a double signature (§6.9), and a ticket's signature the service's Ed25519 evidence, which no
// VerifySigned takes (§2.6's Algorithms): so the service's key, signing a claim's bytes, makes no claim, and
// what it signs under the claim's purpose and type is no ticket either.
func TestSocketTicketAndClaimParseOnlyAsTheirRegisteredTypes(t *testing.T) {
	body := testSocketDualBody(t)
	identity := bridge.TestSigningKey("socket claimant")
	ticketType := bridge.SignedType_SIGNED_SOCKET_TICKET
	claimType := bridge.SignedType_SIGNED_SOCKET_REGISTRATION

	// a ticket, shown as a claim
	received := testSignRawSocketTicket(t, testSocketTicketPrivateKey, SocketTicketPurpose, ticketType, body)
	if _, err := VerifySocketTicket(received, testSocketTicketPublicKeys(), testSocketTicketNow); err != nil {
		t.Fatal(err)
	}
	signed := &bridge.Signed{
		Body:      body,
		Signature: ed25519.Sign(testSocketTicketPrivateKey, bridge.SignedBytes(SocketTicketPurpose, ticketType, body)),
		Type:      uint32(ticketType),
	}
	err := bridge.VerifySigned(signed, SocketRegistrationPurpose, claimType, bridge.SignedKeyAlgDouble, identity.PublicKey())
	if !errors.Is(err, bridge.ErrSignedTypeMismatch) {
		t.Errorf("a ticket as a claim: %v", err)
	}
	signed.Type = uint32(claimType)
	err = bridge.VerifySigned(signed, SocketRegistrationPurpose, claimType, bridge.SignedKeyAlgDouble, identity.PublicKey())
	if !errors.Is(err, bridge.ErrSignedSignature) {
		t.Errorf("a ticket relabeled a claim: %v", err)
	}

	// a claim, under the claimant's identity key
	claim := &bridge.Signed{
		Body:      body,
		Signature: identity.Sign(SocketRegistrationPurpose, claimType, body),
		Type:      uint32(claimType),
	}
	if err := bridge.VerifySigned(claim, SocketRegistrationPurpose, claimType, bridge.SignedKeyAlgDouble, identity.PublicKey()); err != nil {
		t.Fatal(err)
	}

	// the service's key signing the claim's purpose and type: no claim, and shown as a ticket, no ticket
	serviceClaim := &bridge.Signed{
		Body:      body,
		Signature: ed25519.Sign(testSocketTicketPrivateKey, bridge.SignedBytes(SocketRegistrationPurpose, claimType, body)),
		Type:      uint32(claimType),
	}
	ticketPublicKey := testSocketTicketPrivateKey.Public().(ed25519.PublicKey)
	err = bridge.VerifySigned(serviceClaim, SocketRegistrationPurpose, claimType, bridge.SignedKeyAlgDouble, ticketPublicKey)
	if !errors.Is(err, bridge.ErrSignedKey) {
		t.Errorf("the service's key as a claimant's: %v", err)
	}
	received, err = proto.Marshal(&protocol.SignedSocketTicket{
		KeyId:     testSocketTicketKeyId,
		Ticket:    serviceClaim.GetBody(),
		Signature: serviceClaim.GetSignature(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySocketTicket(received, testSocketTicketPublicKeys(), testSocketTicketNow); !errors.Is(err, bridge.ErrSignedSignature) {
		t.Errorf("a claim as a ticket: %v", err)
	}
}

// §9.5's tuple, every field of it, through the Signed a claim rides in.
func TestSocketRegistrationClaimRoundTrips(t *testing.T) {
	claims := []*protocol.SocketRegistrationClaim{
		{
			NetworkId: bytes.Repeat([]byte{0x01}, socketTicketIdByteCount),
			Name:      "tls/443/blog",
			ListenId:  bytes.Repeat([]byte{0x02}, socketTicketIdByteCount),
			Protocol:  "tls",
			AppMode:   "raw",
		},
		{
			NetworkId: bytes.Repeat([]byte{0x01}, socketTicketIdByteCount),
			NameToken: bytes.Repeat([]byte{0x03}, 2*socketTokenByteCount),
			ListenId:  bytes.Repeat([]byte{0x02}, socketTicketIdByteCount),
			Protocol:  "tcp",
		},
		// an evs/store registration's, its mark and its store Genesis's hash under the claim (owner decision 816's
		// answer 23)
		{
			NetworkId:    bytes.Repeat([]byte{0x01}, socketTicketIdByteCount),
			Name:         SocketStoreName,
			ListenId:     bytes.Repeat([]byte{0x02}, socketTicketIdByteCount),
			Protocol:     SocketStoreProtocol,
			AppMode:      SocketStoreAppModeNetwork,
			StoreGenesis: bytes.Repeat([]byte{0x04}, 32),
		},
		// a program page's, whose host the claim says (DESIGN-COMPUTE §29.11)
		{
			NetworkId: bytes.Repeat([]byte{0x01}, socketTicketIdByteCount),
			Name:      "tls/443/programs-xzc4wjqf",
			ListenId:  bytes.Repeat([]byte{0x02}, socketTicketIdByteCount),
			Protocol:  "tcp",
			AppMode:   "http",
			ProgramShare: &protocol.SocketProgramShareClaim{
				MemberId: bytes.Repeat([]byte{0x05}, 16), StoreGenesis: bytes.Repeat([]byte{0x06}, 32),
				IssueTimeMillis: 1, ExpireTimeMillis: 2,
			},
		},
	}
	seenNumbers := map[protoreflect.FieldNumber]bool{}
	// a claim is signed by the sidecar's identity key, through the signing seam
	identityKey := testSigningKeyFromSeed(testSocketTicketPrivateKey.Seed())
	publicKey := identityKey.PublicKey()
	claimType := bridge.SignedType_SIGNED_SOCKET_REGISTRATION
	for _, claim := range claims {
		body, err := proto.Marshal(claim)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := proto.Marshal(&bridge.Signed{
			Body:      body,
			Signature: identityKey.Sign(SocketRegistrationPurpose, claimType, body),
			Type:      uint32(claimType),
		})
		if err != nil {
			t.Fatal(err)
		}

		signed := &bridge.Signed{}
		if err := proto.Unmarshal(encoded, signed); err != nil {
			t.Fatal(err)
		}
		if err := bridge.VerifySigned(signed, SocketRegistrationPurpose, claimType, bridge.SignedKeyAlgSigning, publicKey); err != nil {
			t.Fatal(err)
		}
		parsed := &protocol.SocketRegistrationClaim{}
		if err := proto.Unmarshal(signed.GetBody(), parsed); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(parsed, claim) {
			t.Errorf("%v came back as %v", claim, parsed)
		}
		claim.ProtoReflect().Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
			seenNumbers[field.Number()] = true
			return true
		})
	}
	fields := (&protocol.SocketRegistrationClaim{}).ProtoReflect().Descriptor().Fields()
	for index := range fields.Len() {
		if field := fields.Get(index); !seenNumbers[field.Number()] {
			t.Errorf("%s never reached the wire", field.Name())
		}
	}
}

// §9.6's five codes one to one, and §6.11's zero, with anything else a sender may write, taken as
// invalid: a stream never reads an unknown code as retry or success.
func TestSocketRejectCode(t *testing.T) {
	cases := []struct {
		code uint32
		want protocol.StreamRejectCode
	}{
		{code: 0, want: protocol.StreamRejectCode_SR_INVALID},
		{code: 1, want: protocol.StreamRejectCode_SR_RETRY},
		{code: 2, want: protocol.StreamRejectCode_SR_BUSY},
		{code: 3, want: protocol.StreamRejectCode_SR_DENIED},
		{code: 4, want: protocol.StreamRejectCode_SR_INVALID},
		{code: 5, want: protocol.StreamRejectCode_SR_QUOTA},
		{code: 6, want: protocol.StreamRejectCode_SR_INVALID},
		{code: math.MaxInt32, want: protocol.StreamRejectCode_SR_INVALID},
		{code: math.MaxInt32 + 1, want: protocol.StreamRejectCode_SR_INVALID},
		{code: math.MaxUint32, want: protocol.StreamRejectCode_SR_INVALID},
	}
	for _, c := range cases {
		if got := SocketRejectCode(c.code); got != c.want {
			t.Errorf("%d is %s, want %s", c.code, got, c.want)
		}
	}
}
