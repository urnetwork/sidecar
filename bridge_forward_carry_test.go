//go:build !sidecar_http

// A window client's delegation goes to API in its out-of-band CreateContract (§17.9 and owner decision 821).
// API copies it unchanged into StoredContract.window_delegation and echoes the request in CreateContractResult
// for current stream versions. Connect retains the original request and result frames, each with a 32 KiB limit,
// and separately holds its original-work StoredContract to 16 KiB.
//
// A forwarding delegation is about 5.6 KB. The share case measures §17.9's 11 KB estimate and the roughly 13 KB
// encoding for hash-only pins, with the pinned ShareKey in the ShareCert. The contract reaches the peer in an
// encrypted H1 head Pack, which Connect checks against the 16 KiB transport limit before opening it. The test
// counts the head with all presence bits set and the longest sequence and timestamp varints, before any application
// frame.

package sidecar

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math"
	"math/big"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One transport message: connect's H1 ceiling and its MinimumMessageLenLimit.
const testCarryMessageByteCount = 16 * 1024

// connect's encryption of a head: the AEAD nonce and tag around the plain TransferFrame (transfer_encrypt_record.go,
// transfer_h1_envelope.go).
const (
	testCarryAeadNonceByteCount = 12
	testCarryAeadTagByteCount   = 16
)

// A double signing key of a label, for the share link's keys.
func testCarryKey(t *testing.T, label string) *bridge.SigningKey {
	t.Helper()
	seed := sha256.Sum256([]byte("test carry key " + label))
	key, err := bridge.NewSigningKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// A double-signed share delegation with the ShareSigner in the outer envelope. The hash-only pin requires the
// ShareKey in the certificate. Omitting it reproduces §17.9's 11 KB estimate. Build the envelopes here so this
// test can run before the share verifier switches to double signatures.
func testCarryShareDelegation(t *testing.T, now time.Time, carryShareKey bool) []byte {
	t.Helper()
	shareId := NewId()
	shareKey, shareSigner := testCarryKey(t, "share key"), testCarryKey(t, "share signer")
	certBody, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.ShareCert{
		ShareId:          shareId.Bytes(),
		ConfigGeneration: 1 << 20,
		SignerPublicKey:  shareSigner.PublicKey(),
		NotAfterMs:       now.Add(7 * 24 * time.Hour).UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	certSignature, err := shareKey.Sign(bridge.SignedPurposeWindowDelegation, bridge.SignedType_SIGNED_SHARE_CERT, certBody)
	if err != nil {
		t.Fatal(err)
	}
	sharePublicKey := shareKey.PublicKey()
	shareKeyHash := bridge.SigningKeyHash(sharePublicKey)
	signedCert := &bridge.Signed{
		Body:      certBody,
		SignerId:  shareId.Bytes(),
		KeyId:     shareKeyHash[:],
		Signature: certSignature,
		Type:      uint32(bridge.SignedType_SIGNED_SHARE_CERT),
	}
	if carryShareKey {
		signedCert.PublicKey = sharePublicKey
	}
	cert, err := proto.MarshalOptions{Deterministic: true}.Marshal(signedCert)
	if err != nil {
		t.Fatal(err)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.WindowDelegation{
		NetworkId:             NewId().Bytes(),
		SubjectSidecarId:      NewId().Bytes(),
		WindowClientId:        NewId().Bytes(),
		WindowClientPublicKey: bytes.Repeat([]byte{9}, 32),
		TargetSidecarId:       NewId().Bytes(),
		NotAfterMs:            now.Add(168 * time.Hour).UnixMilli(),
		ShareId:               shareId.Bytes(),
		ShareCert:             cert,
	})
	if err != nil {
		t.Fatal(err)
	}
	signature, err := shareSigner.Sign(bridge.SignedPurposeWindowDelegation, bridge.SignedType_SIGNED_WINDOW_DELEGATION, body)
	if err != nil {
		t.Fatal(err)
	}
	signerHash := bridge.SigningKeyHash(shareSigner.PublicKey())
	signed, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body:      body,
		SignerId:  shareId.Bytes(),
		KeyId:     signerHash[:],
		Signature: signature,
		Type:      uint32(bridge.SignedType_SIGNED_WINDOW_DELEGATION),
		PublicKey: shareSigner.PublicKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// A destination's sequence certificate chain as connect publishes it and api seals it into each contract: one
// self-signed ECDSA P-256 leaf of connect's template (transfer_encrypt.go's generateSequenceTlsCertificateForSettings),
// in PEM.
func testCarryCertificateChain(t *testing.T, now time.Time) [][]byte {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		// the longest serial connect draws, 64 bits
		SerialNumber: new(big.Int).SetUint64(math.MaxUint64),
		Subject:      pkix.Name{CommonName: "urnetwork-sequence"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"urnetwork-sequence"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// The bytes the head Pack carrying contract takes on the wire, as connect counts a full head before it opens a
// contract. It takes the larger of the current and legacy Pack encodings in a TransferFrame with the session's role
// and companion bit. The encrypted outer frame carries the nonce, the plaintext frame and the authentication tag.
func testCarryHeadByteCount(t *testing.T, contract *connectprotocol.Contract) int {
	t.Helper()
	contractBytes, err := proto.Marshal(contract)
	if err != nil {
		t.Fatal(err)
	}
	contractId := NewId()
	// the highest lane connect opens
	logicalLane := uint32(8)
	pack := &connectprotocol.Pack{
		MessageId:      NewId().Bytes(),
		SequenceId:     NewId().Bytes(),
		SequenceNumber: math.MaxUint64,
		Head:           true,
		Nack:           true,
		ContractFrame: &connectprotocol.Frame{
			MessageType:  connectprotocol.MessageType_TransferContract,
			MessageBytes: contractBytes,
		},
		Tag:                &connectprotocol.Tag{SendTime: math.MaxUint64},
		ContractId:         contractId.Bytes(),
		ForceStream:        true,
		CompanionContract:  true,
		LogicalLane:        logicalLane,
		ContractAhead:      true,
		DeliverImmediately: true,
		ConnectRace:        true,
	}
	path := &connectprotocol.TransferPath{SourceId: NewId().Bytes(), DestinationId: NewId().Bytes()}
	role := connectprotocol.SequenceRole_SequenceRoleServer
	companion := true
	messageType := connectprotocol.MessageType_TransferPack
	plain := &connectprotocol.TransferFrame{
		TransferPath:     path,
		MessageType:      &messageType,
		Pack:             pack,
		SessionRole:      &role,
		SessionCompanion: &companion,
	}
	currentByteCount := proto.Size(plain)
	legacyPack, err := connect.ToFrame(pack, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer connect.MessagePoolReturn(legacyPack.MessageBytes)
	plain.Frame = legacyPack
	plain.MessageType = nil
	plain.Pack = nil
	plainByteCount := max(currentByteCount, proto.Size(plain))
	return proto.Size(&connectprotocol.TransferFrame{
		TransferPath:           path,
		EncryptedTransferFrame: make([]byte, testCarryAeadNonceByteCount+plainByteCount+testCarryAeadTagByteCount),
		SessionRole:            &role,
		SessionCompanion:       &companion,
	})
}

// The carry's sizes for one delegation.
type testCarrySizes struct {
	delegation     int
	createContract int
	createFrame    int
	createPack     int
	stored         int
	resultFrame    int
	resultPack     int
	contract       int
	head           int
}

// delegation in a CreateContract as a window client's ContractManager builds one, and in the contract api answers
// it with, each field at a realistic size.
func testCarry(t *testing.T, delegation []byte, now time.Time) testCarrySizes {
	t.Helper()
	sizes := testCarrySizes{delegation: len(delegation)}
	forceStream, streamVersion := true, uint32(connect.DefaultStreamVersion)
	senderRole := connectprotocol.SequenceRole_SequenceRoleServer
	usedContractIds := [][]byte{}
	for range 16 {
		usedContractIds = append(usedContractIds, NewId().Bytes())
	}
	createContract := &connectprotocol.CreateContract{
		DestinationId:     NewId().Bytes(),
		TransferByteCount: 128 * 1024 * 1024,
		UsedContractIds:   usedContractIds,
		IntermediaryIds:   [][]byte{NewId().Bytes(), NewId().Bytes()},
		ForceStream:       &forceStream,
		StreamVersion:     &streamVersion,
		SenderRole:        &senderRole,
		WindowDelegation:  delegation,
	}
	sizes.createContract = proto.Size(createContract)
	createFrame, err := connect.ToFrame(createContract, connect.DefaultProtocolVersion)
	if err != nil {
		t.Fatal(err)
	}
	defer connect.MessagePoolReturn(createFrame.MessageBytes)
	sizes.createFrame = proto.Size(createFrame)
	sizes.createPack = proto.Size(&connectprotocol.Pack{Frames: []*connectprotocol.Frame{createFrame}})

	chain := testCarryCertificateChain(t, now)
	destinationKey := bytes.Repeat([]byte{0x44}, 32)
	chainSignature := bytes.Repeat([]byte{0x45}, 64)
	priority := uint32(math.MaxUint32)
	expiration := now.Add(time.Hour).UnixMilli()
	storedBytes, err := proto.Marshal(&connectprotocol.StoredContract{
		ContractId:                               NewId().Bytes(),
		TransferByteCount:                        128 * 1024 * 1024,
		SourceId:                                 NewId().Bytes(),
		DestinationId:                            createContract.DestinationId,
		StreamId:                                 NewId().Bytes(),
		Priority:                                 &priority,
		ProvideTlsCertificate:                    chain,
		DestinationClientPublicKey:               destinationKey,
		DestinationClientKeySignedTlsCertificate: chainSignature,
		Roles:                                    []string{"member", "network-admin"},
		Principal:                                NewId().String(),
		ExpirationTimeUnixMilli:                  &expiration,
		SourceSubjectClientId:                    NewId().Bytes(),
		SourceNetworkId:                          NewId().Bytes(),
		ContractClass:                            connectprotocol.ContractClass_ContractClassData,
		WindowDelegation:                         delegation,
	})
	if err != nil {
		t.Fatal(err)
	}
	sizes.stored = len(storedBytes)
	contract := &connectprotocol.Contract{
		StoredContractBytes: storedBytes,
		// HMAC-SHA256, the tag's form since its cutover (connect's SignStoredContract)
		StoredContractHmac:                       bytes.Repeat([]byte{0x46}, 32),
		ProvideMode:                              connectprotocol.ProvideMode_Network,
		ProvideTlsCertificate:                    chain,
		DestinationClientPublicKey:               destinationKey,
		DestinationClientKeySignedTlsCertificate: chainSignature,
	}
	resultFrame, err := connect.ToFrame(&connectprotocol.CreateContractResult{
		Contract:       contract,
		CreateContract: createContract,
	}, connect.DefaultProtocolVersion)
	if err != nil {
		t.Fatal(err)
	}
	defer connect.MessagePoolReturn(resultFrame.MessageBytes)
	sizes.resultFrame = proto.Size(resultFrame)
	sizes.resultPack = proto.Size(&connectprotocol.Pack{Frames: []*connectprotocol.Frame{resultFrame}})

	// The peer's contract head may also attach the forwarding offer, a version and an X25519 key.
	contract.StreamForwardingOffer = bytes.Repeat([]byte{0x47}, 33)
	sizes.contract = proto.Size(contract)
	sizes.head = testCarryHeadByteCount(t, contract)
	return sizes
}

// The forwarding and share delegations fit the CreateContract request and the peer's encrypted H1 head.
// The echoed response fits the original-frame retention bound with both copies of the delegation.
func TestADoubleSignedDelegationFitsTheContractCarry(t *testing.T) {
	world := newTestForwardingSigner(t)
	forwarding, err := world.signer.SignWindowDelegation(world.request())
	if err != nil {
		t.Fatal(err)
	}
	now := world.clock.Now()
	windowDelegationLimit := bridge.DefaultWindowDelegationSettings().MaxByteCount
	for _, c := range []struct {
		name       string
		delegation []byte
		about      int
	}{
		{name: "a forwarding delegation", delegation: forwarding, about: 5600},
		{name: "a share link's delegation at the design's estimate", delegation: testCarryShareDelegation(t, now, false), about: 11000},
		{name: "a share link's delegation with the pinned ShareKey", delegation: testCarryShareDelegation(t, now, true), about: 13000},
	} {
		if len(c.delegation) < c.about-1000 || c.about+1000 < len(c.delegation) {
			t.Fatalf("%s takes %d bytes, expected about %d", c.name, len(c.delegation), c.about)
		}
		sizes := testCarry(t, c.delegation, now)
		t.Logf("%s of %d B. CreateContract %d B, its frame %d B and out-of-band Pack %d B. StoredContract %d B. "+
			"Echoed response frame %d B and out-of-band Pack %d B. Peer Contract %d B and H1 head %d B.",
			c.name, sizes.delegation, sizes.createContract, sizes.createFrame, sizes.createPack, sizes.stored,
			sizes.resultFrame, sizes.resultPack, sizes.contract, sizes.head)
		for _, bound := range []struct {
			name  string
			size  int
			limit int
		}{
			{name: "the signed delegation", size: sizes.delegation, limit: windowDelegationLimit},
			{name: "the CreateContract Pack", size: sizes.createPack, limit: testCarryMessageByteCount},
			{name: "the StoredContract", size: sizes.stored, limit: connectprotocol.MaximumOriginalWorkContractBytes},
			{name: "the original request frame", size: sizes.createFrame, limit: connectprotocol.MaximumOriginalContractFrameBytes},
			{name: "the original result frame", size: sizes.resultFrame, limit: connectprotocol.MaximumOriginalContractFrameBytes},
			{name: "the encrypted H1 head", size: sizes.head, limit: testCarryMessageByteCount},
		} {
			if bound.size > bound.limit {
				t.Errorf("%s takes %d bytes for %s, past %d", c.name, bound.size, bound.name, bound.limit)
			}
		}
	}
}
