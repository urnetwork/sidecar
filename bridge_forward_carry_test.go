// The contract carry (R-PROTO-6; §17.9's sign and cost rows; owner decision 821). A window client's delegation goes
// to api in its CreateContract, out of band, and api copies it unchanged into StoredContract.window_delegation. The
// Contract around those bytes then reaches the host in the head Pack's contract frame: one H1 transport message of at
// most 16 KiB, which connect's sender checks a contract against before it opens it. connect's original-work inventory
// also holds a StoredContract to 16 KiB (connect/protocol's MaximumOriginalWorkContractBytes).
//
// Under double signatures a forwarding delegation is about 5.6 KB, and a share link's, with its ShareCert, about 11 KB
// once share keys are double keys too. Each one, in a CreateContract and in a contract as api writes them, with every
// other field at a realistic size, fits each of those 16 KiB bounds. So does the longest delegation the format admits
// by default (WindowDelegationSettings.MaxByteCount): a limit raised past what a contract can carry fails here, not as
// a delegation a host would admit and no contract brings it. The head is counted as connect counts it
// (h1FullHeadEnvelopeByteCount in connect's transfer_h1_envelope.go): its largest form, with every presence bit set,
// every varint at its longest, and encryption, before any application frame. The test logs the sizes.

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

// A share link's delegation as §17.9's share signers write one once share keys are double keys: the ShareKey's
// ShareCert of g's ShareSigner, inside a delegation the ShareSigner signs, which carries its key in public_key. Built
// by hand here, for its size alone: this build's share path still verifies a single key.
func testCarryShareDelegation(t *testing.T, now time.Time) []byte {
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
	shareKeyHash := bridge.SigningKeyHash(shareKey.PublicKey())
	cert, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body:      certBody,
		SignerId:  shareId.Bytes(),
		KeyId:     shareKeyHash[:],
		Signature: certSignature,
		Type:      uint32(bridge.SignedType_SIGNED_SHARE_CERT),
	})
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
// contract (h1FullHeadEnvelopeByteCount with no application frame): the Pack with every field a head may set and
// every varint at its longest, its TransferFrame with the session's role and companion bit, then the encrypted outer
// TransferFrame around the nonce, that plain frame and the tag.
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
	plain := proto.Size(&connectprotocol.TransferFrame{
		TransferPath:     path,
		MessageType:      &messageType,
		Pack:             pack,
		SessionRole:      &role,
		SessionCompanion: &companion,
	})
	return proto.Size(&connectprotocol.TransferFrame{
		TransferPath:           path,
		EncryptedTransferFrame: make([]byte, testCarryAeadNonceByteCount+plain+testCarryAeadTagByteCount),
		SessionRole:            &role,
		SessionCompanion:       &companion,
	})
}

// The carry's sizes for one delegation.
type testCarrySizes struct {
	delegation     int
	createContract int
	// the CreateContract as connect sends it out of band: a Pack of its one frame
	createPack int
	stored     int
	contract   int
	head       int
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
		// version and an X25519 key (connect's streamForwardingOfferByteCount)
		StreamForwardingOffer: bytes.Repeat([]byte{0x47}, 33),
	}
	sizes.contract = proto.Size(contract)
	sizes.head = testCarryHeadByteCount(t, contract)
	return sizes
}

// A forwarding delegation, about 5.6 KB, and a share link's, about 11 KB, each fit a 16 KiB message wherever a
// contract carries them: in the CreateContract, the StoredContract and the head that opens the contract. So does a
// delegation as long as the format's default limit admits.
func TestADoubleSignedDelegationFitsTheContractCarry(t *testing.T) {
	world := newTestForwardingSigner(t)
	forwarding, err := world.signer.SignWindowDelegation(world.request())
	if err != nil {
		t.Fatal(err)
	}
	now := world.clock.Now()
	share := testCarryShareDelegation(t, now)
	maxByteCount := bridge.DefaultWindowDelegationSettings().MaxByteCount
	if len(share) > maxByteCount {
		t.Fatalf("a share link's delegation takes %d bytes, past the format's %d-byte default", len(share), maxByteCount)
	}
	// the longest delegation the format admits by default, for its length alone: the carry reads none of its bytes
	longest := bytes.Repeat([]byte{0xff}, maxByteCount)
	for _, c := range []struct {
		name string
		// the delegation and the size §17.9's cost row gives it, within a KB; 0 for none
		delegation []byte
		about      int
	}{
		{name: "a forwarding delegation", delegation: forwarding, about: 5600},
		{name: "a share link's delegation", delegation: share, about: 11000},
		{name: "the longest delegation the format admits", delegation: longest},
	} {
		if 0 < c.about && (len(c.delegation) < c.about-1000 || c.about+1000 < len(c.delegation)) {
			t.Fatalf("%s of %d bytes, not about %d", c.name, len(c.delegation), c.about)
		}
		sizes := testCarry(t, c.delegation, now)
		t.Logf("%s of %d B: CreateContract %d B, its out-of-band Pack %d B; StoredContract %d B; Contract %d B; "+
			"the head that opens it %d B of %d", c.name, sizes.delegation, sizes.createContract, sizes.createPack,
			sizes.stored, sizes.contract, sizes.head, testCarryMessageByteCount)
		for name, size := range map[string]int{
			"the CreateContract":            sizes.createContract,
			"the CreateContract's Pack":     sizes.createPack,
			"the StoredContract":            sizes.stored,
			"the head that opens the carry": sizes.head,
		} {
			if testCarryMessageByteCount < size {
				t.Errorf("%s: %s takes %d bytes, past %d", c.name, name, size, testCarryMessageByteCount)
			}
		}
		if connectprotocol.MaximumOriginalWorkContractBytes < sizes.stored {
			t.Errorf("%s: a StoredContract of %d bytes, past the original-work inventory's %d", c.name, sizes.stored,
				connectprotocol.MaximumOriginalWorkContractBytes)
		}
	}
}
