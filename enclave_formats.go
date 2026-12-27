//go:build !ios_extension && !sidecar_http

// The enclave's formats as code (DESIGN-COMPUTE §11.4, §11.7, §11.10, §12.5; R-ENC-6, D-ENC-1, D-ENC-9, IC-3;
// ENC-M14-01), over protocol/enclave.proto's messages:
//
//	B          §11.7's bootstrap bundle, made by the device that runs steps 2-9 (NewEnclaveBootstrap) and hashed over
//	           its bytes as sent (EnclaveBootstrapSha256): the launch data, the report data, compute-4's bootstrap
//	           hash and the setup statement all hash that one byte string. ParseEnclaveBootstrap reads it only when it
//	           is the one deterministic encoding of its fields, refusing unknown fields, a non-minimal encoding and
//	           trailing bytes, so no two byte strings name one B. Nothing secret rides it. A broker's enclave names its
//	           broker's https url; an enclave in the person's own cloud (D-ENC-20) names its cloud, gcp or aws, and no
//	           broker url, since no broker takes part (§11.7's steps there), and B naming both or neither is refused
//	keys       step 4's public keys, in H's order: H = SHA-256(P ‖ SSH host key ‖ identity key ‖ ClientKey ‖
//	           ReaderKey), each of a fixed size, so the concatenation has one reading (EnclavePublicKeysSha256). The
//	           identity key is a double key like any sidecar's (§6.9; owner decision 821), and the keys and H hold its
//	           32-byte hash (bridge.SigningKeyHash), so H and the evidence keep their sizes (QD-1736)
//	bundle     step 7's seal to P: HPKE base mode, the repository's one suite (X-Wing, HKDF-SHA256, AES-128-GCM), info
//	           "ur enclave bundle v1", the AAD "urnetwork-sidecar-v1/enclave-bundle" ‖ 0x00 ‖ enclave_id ‖
//	           u64be(incarnation) ‖ SHA-256(B), the plaintext EnclaveProvisionBundle in deterministic protobuf; the
//	           encapsulation, then the ciphertext. A bundle sealed to another P, enclave, incarnation or B does not open
//	setup      §11.7's setup statement, a §6.9 Signed of purpose enclave-setup (SIGNED_ENCLAVE_SETUP) by the setting-up
//	           device's identity key (Sidecar.SignEnclaveSetupStatement), which rides whole in its Signed.public_key, so
//	           a member's device that holds only the hash its signer's row keeps checks it (QD-1736); verified over its
//	           body as received, never re-marshaled, against what the verifier computes itself from B, the payload's
//	           root hash, the keys, the evidence and the installed SSH keys (VerifyEnclaveSetupStatement)
//	ssh keys   the installed SSH keys' hash: each key's wire blob, sorted bytewise, each as u32be(length) ‖ blob, under
//	           SHA-256 (EnclaveSshKeysSha256), the plan's reading of "SHA-256 of the installed SSH keys sorted"
//	EVIDENCE   the peer RPC a member's device makes to an incarnation (0x1406, 0x1407): a request carrying a fresh
//	           32-byte nonce, a result carrying the answer, B and the role's health (CheckEnclaveEvidenceResult reads
//	           its B and keys; verifying the evidence is ENC-M14-07's)
//	attach     the attach origin is HARN-M14-01's HarnessAttachOrigin (CONTRACTS C-46); an incarnation's SSH server
//	           holds a session's origin to its own B's network, enclave and incarnation (EnclaveAttachExpect)
//	tag        tag:enclave-<id>, <id> the enclave id in 32 lowercase hex digits (EnclaveTagName)
//
// Every limit is an EnclaveFormatSettings field (QD-702), the protocol's values its defaults, one object both ends read.
// Everything here is a value, so safe for concurrent use. testHookSecret sees the auth key where a bundle is sealed and
// where it is opened.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The formats' identifiers and cryptographic constants.
const (
	// The purpose an incarnation's setup statement's Signed takes (§6.9, §6.11).
	EnclaveSetupStatementPurpose = "enclave-setup"
	// The enclave's own tag and the prefix of each enclave's (§11.4).
	EnclaveTagNameAll    = "tag:enclave"
	enclaveTagNamePrefix = "tag:enclave-"

	enclaveBundleHpkeInfo  = "ur enclave bundle v1"
	enclaveBundleAadDomain = "urnetwork-sidecar-v1/enclave-bundle"
	// An X-Wing encapsulation's bytes (HPKE's MLKEM768X25519).
	enclaveXWingEncapsulationByteCount = gkmXWingEncapsulationByteCount
	// An X-Wing public key's bytes.
	enclaveXWingPublicKeyByteCount = gkmXWingPublicKeyByteCount
)

// The formats' limits, which both ends read alike: the device that makes B and the incarnation's init that reads it,
// the sender of an EVIDENCE call and its answerer.
type EnclaveFormatSettings struct {
	// B at most, encoded. 4 KiB.
	BootstrapMaxByteCount int
	// B's image_version at most. 64.
	ImageVersionMaxByteCount int
	// B's broker_url at most. 512.
	BrokerUrlMaxByteCount int
	// A nonce step 5 and EVIDENCE carry: 32 bytes (§11.7).
	NonceByteCount int
	// Each SSH key the setup installed, as its wire blob, at most. 1 KiB.
	SshKeyMaxByteCount int
	// The SSH keys a setup statement hashes at most. 16.
	SshKeyMaxCount int
	// A sealed provisioning bundle at most, its encapsulation included. 64 KiB.
	BundleMaxByteCount int
	// An evidence answer's evidence, event log, certificate table and each GPU report at most. 1 MiB.
	EvidenceMaxByteCount int
	// Google's Shielded VM vTPM's quote: a certificate, TPMS_ATTEST or TPMT_SIGNATURE at most, 16 KiB; the certificates
	// beside the attestation key's at most, 8; and the PCRs of its bank, 24. AttestSettings bounds the same pieces where
	// the device verifies them.
	VtpmPieceMaxByteCount int
	VtpmChainMaxCount     int
	VtpmPcrMaxCount       int
}

// The protocol's values.
func DefaultEnclaveFormatSettings() *EnclaveFormatSettings {
	return &EnclaveFormatSettings{
		BootstrapMaxByteCount:    4 * 1024,
		ImageVersionMaxByteCount: 64,
		BrokerUrlMaxByteCount:    512,
		NonceByteCount:           32,
		SshKeyMaxByteCount:       1024,
		SshKeyMaxCount:           16,
		BundleMaxByteCount:       64 * 1024,
		EvidenceMaxByteCount:     1024 * 1024,
		VtpmPieceMaxByteCount:    16 * 1024,
		VtpmChainMaxCount:        8,
		VtpmPcrMaxCount:          24,
	}
}

var (
	// B is not one this build reads: an unknown field, a non-minimal or reordered encoding, trailing bytes, a field
	// outside its form, or more bytes than the format allows.
	ErrEnclaveBootstrapInvalid = errors.New("enclave: the bootstrap is malformed")
	// The public keys are not step 4's: a key missing or of the wrong size.
	ErrEnclaveKeysInvalid = errors.New("enclave: the public keys are malformed")
	// A bundle cannot be sealed or opened: a provisioning key that is not X-Wing, a binding that names no enclave, a
	// sealed bundle of the wrong size, or one that does not open under its binding.
	ErrEnclaveBundleInvalid = errors.New("enclave: the provisioning bundle does not open")
	// The setup statement does not verify as this incarnation's: its signature, type or purpose, its signer, or a
	// field naming another enclave, incarnation, B, payload, keys, evidence or installed keys.
	ErrEnclaveSetupStatementRefused = errors.New("enclave: the setup statement is not this incarnation's")
	// An EVIDENCE request or result outside its form.
	ErrEnclaveEvidenceInvalid = errors.New("enclave: the evidence message is malformed")
	// The broker held an ask for a room's evidence as long as it holds one, and the room gave none yet: ask again for the
	// same nonce.
	ErrEnclaveEvidencePending = errors.New("enclave: the machine has given no evidence yet")
)

// What NewEnclaveBootstrap writes into B (§11.7 step 2).
type EnclaveBootstrapArgs struct {
	// 16 random bytes, drawn once per enclave (NewEnclaveId).
	EnclaveId   Id
	Incarnation uint64
	NetworkId   Id
	Role        protocol.EnclaveRole
	// The ur-enclave release and the payload root hash the policy pins for it.
	ImageVersion      string
	PayloadRootSha256 []byte
	// A broker's enclave: the broker's https url, Cloud empty.
	BrokerUrl string
	// The device that makes B and runs steps 2-9.
	SidecarId Id
	// An enclave in the person's own cloud: EnclaveProviderGcp or EnclaveProviderAws, BrokerUrl empty (§11.7's steps in
	// the person's own cloud).
	Cloud string
	// The start of an indexer enclave whose disk holds the network's storage already (enclave_store_reopen.go).
	ReopensStore bool
}

// A new enclave's id: 16 random bytes, not a ULID, so it orders nothing and says nothing of when it was made.
func NewEnclaveId() Id {
	var enclaveId Id
	// never fails: since Go 1.24 a broken system generator crashes the program instead
	cryptorand.Read(enclaveId[:])
	return enclaveId
}

// tag:enclave-<id>, <id> the enclave id in 32 lowercase hex digits (§11.4).
func EnclaveTagName(enclaveId Id) string {
	return enclaveTagNamePrefix + hex.EncodeToString(enclaveId[:])
}

// The enclave id a tag:enclave-<id> name carries, false for any other name, an upper-case digit included.
func ParseEnclaveTagName(name string) (Id, bool) {
	if len(name) != len(enclaveTagNamePrefix)+2*len(Id{}) || name[:len(enclaveTagNamePrefix)] != enclaveTagNamePrefix {
		return Id{}, false
	}
	digits := name[len(enclaveTagNamePrefix):]
	var enclaveId Id
	if _, err := hex.Decode(enclaveId[:], []byte(digits)); err != nil || hex.EncodeToString(enclaveId[:]) != digits {
		return Id{}, false
	}
	return enclaveId, true
}

// B's bytes for args, in deterministic protobuf, the one encoding ParseEnclaveBootstrap reads, refusing args outside
// the format.
func NewEnclaveBootstrap(args *EnclaveBootstrapArgs, settings *EnclaveFormatSettings) ([]byte, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no fields", ErrEnclaveBootstrapInvalid)
	}
	bootstrap := &protocol.EnclaveBootstrap{
		EnclaveId:         args.EnclaveId.Bytes(),
		Incarnation:       args.Incarnation,
		NetworkId:         args.NetworkId.Bytes(),
		Role:              args.Role,
		ImageVersion:      args.ImageVersion,
		PayloadRootSha256: bytes.Clone(args.PayloadRootSha256),
		BrokerUrl:         args.BrokerUrl,
		SidecarId:         args.SidecarId.Bytes(),
		Cloud:             args.Cloud,
		ReopensStore:      args.ReopensStore,
	}
	if err := enclaveBootstrapCheck(bootstrap, settings); err != nil {
		return nil, err
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(bootstrap)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBootstrapInvalid, err)
	}
	if settings.BootstrapMaxByteCount < len(encoded) {
		return nil, fmt.Errorf("%w: %d bytes", ErrEnclaveBootstrapInvalid, len(encoded))
	}
	return encoded, nil
}

// SHA-256(B), over B's bytes as sent: never over a re-encoding.
func EnclaveBootstrapSha256(bootstrap []byte) [sha256.Size]byte {
	return sha256.Sum256(bootstrap)
}

// B as its bytes say, read only when they are the one deterministic encoding of fields in their form: an unknown
// field, a field given twice or out of order, a non-minimal varint, a zero written out, trailing bytes and more than
// BootstrapMaxByteCount are each refused, so the hash a device, a broker and an incarnation take of B is of one byte
// string whatever reads it.
func ParseEnclaveBootstrap(bootstrapBytes []byte, settings *EnclaveFormatSettings) (*protocol.EnclaveBootstrap, error) {
	if len(bootstrapBytes) == 0 || settings.BootstrapMaxByteCount < len(bootstrapBytes) {
		return nil, fmt.Errorf("%w: %d bytes", ErrEnclaveBootstrapInvalid, len(bootstrapBytes))
	}
	bootstrap := &protocol.EnclaveBootstrap{}
	if err := proto.Unmarshal(bootstrapBytes, bootstrap); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBootstrapInvalid, err)
	}
	if 0 < len(bootstrap.ProtoReflect().GetUnknown()) {
		return nil, fmt.Errorf("%w: an unknown field", ErrEnclaveBootstrapInvalid)
	}
	// the one encoding: what deterministic protobuf writes for these fields, byte for byte. This compares an encoding
	// with the bytes received to refuse any other; the hash stays over the bytes received.
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(bootstrap)
	if err != nil || !bytes.Equal(canonical, bootstrapBytes) {
		return nil, fmt.Errorf("%w: not the one encoding of its fields", ErrEnclaveBootstrapInvalid)
	}
	if err := enclaveBootstrapCheck(bootstrap, settings); err != nil {
		return nil, err
	}
	return bootstrap, nil
}

// Each of B's fields in its form: 16-byte ids, an incarnation from 1, a known role, a release named, a 32-byte root
// hash, and either an https broker url without user info or fragment and no cloud, or one of the person's clouds and no
// broker url.
func enclaveBootstrapCheck(bootstrap *protocol.EnclaveBootstrap, settings *EnclaveFormatSettings) error {
	switch {
	case len(bootstrap.GetEnclaveId()) != len(Id{}) || bytes.Equal(bootstrap.GetEnclaveId(), make([]byte, len(Id{}))):
		return fmt.Errorf("%w: enclave_id", ErrEnclaveBootstrapInvalid)
	case bootstrap.GetIncarnation() == 0:
		return fmt.Errorf("%w: incarnation 0", ErrEnclaveBootstrapInvalid)
	case len(bootstrap.GetNetworkId()) != len(Id{}):
		return fmt.Errorf("%w: network_id", ErrEnclaveBootstrapInvalid)
	case len(bootstrap.GetSidecarId()) != len(Id{}):
		return fmt.Errorf("%w: sidecar_id", ErrEnclaveBootstrapInvalid)
	case bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS && bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER:
		return fmt.Errorf("%w: role %d", ErrEnclaveBootstrapInvalid, bootstrap.GetRole())
	case bootstrap.GetImageVersion() == "" || settings.ImageVersionMaxByteCount < len(bootstrap.GetImageVersion()):
		return fmt.Errorf("%w: image_version", ErrEnclaveBootstrapInvalid)
	case len(bootstrap.GetPayloadRootSha256()) != sha256.Size:
		return fmt.Errorf("%w: payload_root_sha256", ErrEnclaveBootstrapInvalid)
	case settings.BrokerUrlMaxByteCount < len(bootstrap.GetBrokerUrl()):
		return fmt.Errorf("%w: broker_url of %d bytes", ErrEnclaveBootstrapInvalid, len(bootstrap.GetBrokerUrl()))
	case bootstrap.GetReopensStore() && (bootstrap.GetCloud() == "" || bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER ||
		bootstrap.GetIncarnation() < 2):
		// the first start of an enclave has no disk that holds anything, and a broker's enclave none of the person's
		return fmt.Errorf("%w: reopens_store", ErrEnclaveBootstrapInvalid)
	}
	if bootstrap.GetCloud() != "" {
		// the person's own cloud: no broker takes part, so a broker url would name one the device never chose
		if !EnclaveCloudKnown(bootstrap.GetCloud()) || bootstrap.GetBrokerUrl() != "" {
			return fmt.Errorf("%w: cloud %q with a broker url of %d bytes", ErrEnclaveBootstrapInvalid,
				bootstrap.GetCloud(), len(bootstrap.GetBrokerUrl()))
		}
		return nil
	}
	brokerUrl, err := url.Parse(bootstrap.GetBrokerUrl())
	if err != nil || brokerUrl.Scheme != "https" || brokerUrl.Host == "" || brokerUrl.User != nil || brokerUrl.Fragment != "" ||
		brokerUrl.RawQuery != "" || brokerUrl.Opaque != "" {
		return fmt.Errorf("%w: broker_url is no https url", ErrEnclaveBootstrapInvalid)
	}
	return nil
}

// Whether cloud is one of the person's own clouds B may name (D-ENC-20).
func EnclaveCloudKnown(cloud string) bool {
	return cloud == EnclaveProviderGcp || cloud == EnclaveProviderAws
}

// H = SHA-256(P ‖ SSH host key ‖ identity key ‖ ClientKey ‖ ReaderKey) (§11.7 step 5), refusing keys of any other size:
// P and the ReaderKey X-Wing's 1,216 bytes, the identity key its 32-byte hash (QD-1736), the others Ed25519's 32.
func EnclavePublicKeysSha256(keys *protocol.EnclavePublicKeys) ([sha256.Size]byte, error) {
	if err := enclavePublicKeysCheck(keys); err != nil {
		return [sha256.Size]byte{}, err
	}
	hash := sha256.New()
	hash.Write(keys.GetProvisioningPublicKey())
	hash.Write(keys.GetSshHostPublicKey())
	hash.Write(keys.GetIdentityPublicKey())
	hash.Write(keys.GetClientPublicKey())
	hash.Write(keys.GetReaderPublicKey())
	var digest [sha256.Size]byte
	hash.Sum(digest[:0])
	return digest, nil
}

// Each key present and of its algorithm's size, and P not the ReaderKey, since P is one use and erased at step 8.
func enclavePublicKeysCheck(keys *protocol.EnclavePublicKeys) error {
	switch {
	case keys == nil:
		return fmt.Errorf("%w: no keys", ErrEnclaveKeysInvalid)
	case len(keys.GetProvisioningPublicKey()) != enclaveXWingPublicKeyByteCount:
		return fmt.Errorf("%w: P of %d bytes", ErrEnclaveKeysInvalid, len(keys.GetProvisioningPublicKey()))
	case len(keys.GetSshHostPublicKey()) != ed25519.PublicKeySize:
		return fmt.Errorf("%w: the SSH host key of %d bytes", ErrEnclaveKeysInvalid, len(keys.GetSshHostPublicKey()))
	case len(keys.GetIdentityPublicKey()) != bridge.SigningKeyHashSize:
		return fmt.Errorf("%w: the identity key's hash of %d bytes", ErrEnclaveKeysInvalid, len(keys.GetIdentityPublicKey()))
	case len(keys.GetClientPublicKey()) != ed25519.PublicKeySize:
		return fmt.Errorf("%w: the ClientKey of %d bytes", ErrEnclaveKeysInvalid, len(keys.GetClientPublicKey()))
	case len(keys.GetReaderPublicKey()) != enclaveXWingPublicKeyByteCount:
		return fmt.Errorf("%w: the ReaderKey of %d bytes", ErrEnclaveKeysInvalid, len(keys.GetReaderPublicKey()))
	case bytes.Equal(keys.GetProvisioningPublicKey(), keys.GetReaderPublicKey()):
		return fmt.Errorf("%w: P is the ReaderKey", ErrEnclaveKeysInvalid)
	}
	return nil
}

// SHA-256 of the SSH keys a setup installed, each its wire blob: sorted bytewise, each written as u32be(length) ‖ blob,
// so one set of keys has one hash in any order, and a key cannot run into the next. Refuses none, more than
// SshKeyMaxCount, an empty key, one past SshKeyMaxByteCount and a key given twice.
func EnclaveSshKeysSha256(sshKeys [][]byte, settings *EnclaveFormatSettings) ([sha256.Size]byte, error) {
	if len(sshKeys) == 0 || settings.SshKeyMaxCount < len(sshKeys) {
		return [sha256.Size]byte{}, fmt.Errorf("%w: %d installed keys", ErrEnclaveSetupStatementRefused, len(sshKeys))
	}
	sorted := make([][]byte, 0, len(sshKeys))
	for _, sshKey := range sshKeys {
		if len(sshKey) == 0 || settings.SshKeyMaxByteCount < len(sshKey) {
			return [sha256.Size]byte{}, fmt.Errorf("%w: an installed key of %d bytes", ErrEnclaveSetupStatementRefused, len(sshKey))
		}
		sorted = append(sorted, sshKey)
	}
	slices.SortFunc(sorted, bytes.Compare)
	hash := sha256.New()
	for i, sshKey := range sorted {
		if 0 < i && bytes.Equal(sorted[i-1], sshKey) {
			return [sha256.Size]byte{}, fmt.Errorf("%w: an installed key given twice", ErrEnclaveSetupStatementRefused)
		}
		hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(sshKey))))
		hash.Write(sshKey)
	}
	var digest [sha256.Size]byte
	hash.Sum(digest[:0])
	return digest, nil
}

// What a setup statement binds (§11.7's setup over SSH), as the setting-up device, and later each member's device,
// computes it for itself from what it holds: B's bytes as received, the payload's root hash, the keys step 5's evidence
// bound, the evidence's bytes as received, and the SSH keys the setup installed.
type EnclaveSetupBinding struct {
	Bootstrap         []byte
	PayloadRootSha256 []byte
	Keys              *protocol.EnclavePublicKeys
	Evidence          []byte
	InstalledSshKeys  [][]byte
}

// The statement over binding, for the device that set the incarnation up to sign (Sidecar.SignEnclaveSetupStatement).
// Refuses a B, keys or installed keys outside their forms and a payload root hash B does not name.
func NewEnclaveSetupStatement(binding *EnclaveSetupBinding, settings *EnclaveFormatSettings) (*protocol.EnclaveSetupStatement, error) {
	if binding == nil {
		return nil, fmt.Errorf("%w: nothing bound", ErrEnclaveSetupStatementRefused)
	}
	bootstrap, err := ParseEnclaveBootstrap(binding.Bootstrap, settings)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(bootstrap.GetPayloadRootSha256(), binding.PayloadRootSha256) {
		return nil, fmt.Errorf("%w: a payload B does not name", ErrEnclaveSetupStatementRefused)
	}
	keysSha256, err := EnclavePublicKeysSha256(binding.Keys)
	if err != nil {
		return nil, err
	}
	if len(binding.Evidence) == 0 || settings.EvidenceMaxByteCount < len(binding.Evidence) {
		return nil, fmt.Errorf("%w: evidence of %d bytes", ErrEnclaveSetupStatementRefused, len(binding.Evidence))
	}
	sshKeysSha256, err := EnclaveSshKeysSha256(binding.InstalledSshKeys, settings)
	if err != nil {
		return nil, err
	}
	bootstrapSha256 := EnclaveBootstrapSha256(binding.Bootstrap)
	evidenceSha256 := sha256.Sum256(binding.Evidence)
	return &protocol.EnclaveSetupStatement{
		EnclaveId:         bytes.Clone(bootstrap.GetEnclaveId()),
		Incarnation:       bootstrap.GetIncarnation(),
		BootstrapSha256:   bootstrapSha256[:],
		PayloadRootSha256: bytes.Clone(binding.PayloadRootSha256),
		KeysSha256:        keysSha256[:],
		EvidenceSha256:    evidenceSha256[:],
		SshKeysSha256:     sshKeysSha256[:],
	}, nil
}

// statement signed by this sidecar's identity key, purpose enclave-setup, type SIGNED_ENCLAVE_SETUP (Sidecar.Sign), in
// deterministic protobuf, the double key riding whole in its public_key (SignedCarriesSignerKey; QD-1736): the indexer
// incarnation's sponsor's word for what its device installed over SSH (§11.7, D-ENC-9). A device that is no
// config_signer signs none in effect, since members' devices take the statement only from the incarnation's admitting
// Owner or Admin (ENC-M14-26).
func (self *Sidecar) SignEnclaveSetupStatement(statement *protocol.EnclaveSetupStatement) (*bridge.Signed, error) {
	if statement == nil {
		return nil, fmt.Errorf("%w: no statement", ErrEnclaveSetupStatementRefused)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		return nil, err
	}
	return self.Sign(EnclaveSetupStatementPurpose, bridge.SignedType_SIGNED_ENCLAVE_SETUP, body, nil)
}

// Verifies signed as the incarnation's setup statement: its double signature under signerKey, the identity key the
// config holds for signerId, whole or as the 32-byte hash its row keeps, the key then the one the statement carries
// (QD-1736), over its body as received, as purpose enclave-setup and type SIGNED_ENCLAVE_SETUP; its signer_id
// signerId; and every field equal to what binding gives when this verifier computes it: the enclave id and incarnation
// B names, SHA-256 of B's bytes, the payload root hash, H of the keys, SHA-256 of the evidence and of the installed
// keys. Whether signerId is one whose word members take (the incarnation's admitting Owner or Admin, the member a grant
// accepted) is the caller's. Anything else is ErrEnclaveSetupStatementRefused.
func VerifyEnclaveSetupStatement(signed *bridge.Signed, signerId Id, signerKey []byte, binding *EnclaveSetupBinding, settings *EnclaveFormatSettings) (*protocol.EnclaveSetupStatement, error) {
	if signed == nil {
		return nil, fmt.Errorf("%w: unsigned", ErrEnclaveSetupStatementRefused)
	}
	if err := bridge.VerifySigned(signed, EnclaveSetupStatementPurpose, bridge.SignedType_SIGNED_ENCLAVE_SETUP,
		bridge.SignedKeyAlgDouble, signerKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveSetupStatementRefused, err)
	}
	if !bytes.Equal(signed.GetSignerId(), signerId.Bytes()) {
		return nil, fmt.Errorf("%w: another signer's", ErrEnclaveSetupStatementRefused)
	}
	statement := &protocol.EnclaveSetupStatement{}
	if err := proto.Unmarshal(signed.GetBody(), statement); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveSetupStatementRefused, err)
	}
	if 0 < len(statement.ProtoReflect().GetUnknown()) {
		return nil, fmt.Errorf("%w: an unknown field", ErrEnclaveSetupStatementRefused)
	}
	expected, err := NewEnclaveSetupStatement(binding, settings)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveSetupStatementRefused, err)
	}
	switch {
	case !bytes.Equal(statement.GetEnclaveId(), expected.GetEnclaveId()) || statement.GetIncarnation() != expected.GetIncarnation():
		return nil, fmt.Errorf("%w: another enclave's or incarnation's", ErrEnclaveSetupStatementRefused)
	case !bytes.Equal(statement.GetBootstrapSha256(), expected.GetBootstrapSha256()):
		return nil, fmt.Errorf("%w: another bootstrap's", ErrEnclaveSetupStatementRefused)
	case !bytes.Equal(statement.GetPayloadRootSha256(), expected.GetPayloadRootSha256()):
		return nil, fmt.Errorf("%w: another payload's", ErrEnclaveSetupStatementRefused)
	case !bytes.Equal(statement.GetKeysSha256(), expected.GetKeysSha256()):
		return nil, fmt.Errorf("%w: other keys'", ErrEnclaveSetupStatementRefused)
	case !bytes.Equal(statement.GetEvidenceSha256(), expected.GetEvidenceSha256()):
		return nil, fmt.Errorf("%w: other evidence's", ErrEnclaveSetupStatementRefused)
	case !bytes.Equal(statement.GetSshKeysSha256(), expected.GetSshKeysSha256()):
		return nil, fmt.Errorf("%w: other installed keys'", ErrEnclaveSetupStatementRefused)
	}
	return statement, nil
}

// What a bundle is bound to besides P (§11.7 step 7): the enclave, the incarnation and B, which the incarnation reads
// from its own B and the device from the B it made.
type EnclaveBundleBinding struct {
	EnclaveId       Id
	Incarnation     uint64
	BootstrapSha256 [sha256.Size]byte
}

// The binding of a B the caller parsed and the bytes it parsed it from.
func NewEnclaveBundleBinding(bootstrap *protocol.EnclaveBootstrap, bootstrapBytes []byte) (*EnclaveBundleBinding, error) {
	enclaveId, err := IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil || bootstrap.GetIncarnation() == 0 {
		return nil, fmt.Errorf("%w: a binding naming no enclave", ErrEnclaveBundleInvalid)
	}
	return &EnclaveBundleBinding{
		EnclaveId:       enclaveId,
		Incarnation:     bootstrap.GetIncarnation(),
		BootstrapSha256: EnclaveBootstrapSha256(bootstrapBytes),
	}, nil
}

// The binding's AAD: the domain, 0x00, the enclave id, u64be(incarnation) and SHA-256(B).
func (self *EnclaveBundleBinding) aad() ([]byte, error) {
	if self == nil || self.EnclaveId == (Id{}) || self.Incarnation == 0 {
		return nil, fmt.Errorf("%w: a binding naming no enclave", ErrEnclaveBundleInvalid)
	}
	aad := make([]byte, 0, len(enclaveBundleAadDomain)+1+len(Id{})+8+sha256.Size)
	aad = append(aad, enclaveBundleAadDomain...)
	aad = append(aad, 0)
	aad = append(aad, self.EnclaveId[:]...)
	aad = binary.BigEndian.AppendUint64(aad, self.Incarnation)
	aad = append(aad, self.BootstrapSha256[:]...)
	return aad, nil
}

// bundle sealed to P, provisioningPublicKey the X-Wing key step 5's evidence bound, under binding: the encapsulation,
// then the ciphertext. The caller erases what it no longer needs of bundle, the auth key above all.
func SealEnclaveProvisionBundle(provisioningPublicKey []byte, bundle *protocol.EnclaveProvisionBundle, binding *EnclaveBundleBinding, settings *EnclaveFormatSettings) ([]byte, error) {
	if len(provisioningPublicKey) != enclaveXWingPublicKeyByteCount || bundle == nil {
		return nil, fmt.Errorf("%w: no X-Wing key or no bundle", ErrEnclaveBundleInvalid)
	}
	publicKey, err := hpke.MLKEM768X25519().NewPublicKey(provisioningPublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBundleInvalid, err)
	}
	aad, err := binding.aad()
	if err != nil {
		return nil, err
	}
	plaintext, err := proto.MarshalOptions{Deterministic: true}.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBundleInvalid, err)
	}
	defer clear(plaintext)
	if bundle.GetAuthKey() != "" {
		// a cloud incarnation's settings carry none
		testHookSecret("enclave_auth_key", []byte(bundle.GetAuthKey()))
	}
	encapsulation, sender, err := hpke.NewSender(publicKey, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte(enclaveBundleHpkeInfo))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBundleInvalid, err)
	}
	ciphertext, err := sender.Seal(aad, plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBundleInvalid, err)
	}
	sealed := append(encapsulation, ciphertext...)
	if settings.BundleMaxByteCount < len(sealed) {
		return nil, fmt.Errorf("%w: a sealed bundle of %d bytes", ErrEnclaveBundleInvalid, len(sealed))
	}
	return sealed, nil
}

// The bundle sealed under binding, opened with P's private key; ErrEnclaveBundleInvalid for another key, another
// binding, changed bytes or a plaintext outside its form.
func OpenEnclaveProvisionBundle(provisioningPrivateKey hpke.PrivateKey, sealed []byte, binding *EnclaveBundleBinding, settings *EnclaveFormatSettings) (*protocol.EnclaveProvisionBundle, error) {
	bundle, err := openEnclaveBundle(provisioningPrivateKey, sealed, binding, settings)
	if err != nil {
		return nil, err
	}
	if bundle.GetAuthKey() == "" {
		return nil, fmt.Errorf("%w: no auth key", ErrEnclaveBundleInvalid)
	}
	testHookSecret("enclave_auth_key", []byte(bundle.GetAuthKey()))
	return bundle, nil
}

// A cloud incarnation's settings bundle (ENCLAVE_SETTINGS, QD-1543), opened with P as OpenEnclaveProvisionBundle opens
// a broker's, but carrying no auth key: the VM enrolled with its invite before admission, so a bundle naming one is
// refused, and no credential crosses the overlay.
func OpenEnclaveSettingsBundle(provisioningPrivateKey hpke.PrivateKey, sealed []byte, binding *EnclaveBundleBinding, settings *EnclaveFormatSettings) (*protocol.EnclaveProvisionBundle, error) {
	bundle, err := openEnclaveBundle(provisioningPrivateKey, sealed, binding, settings)
	if err != nil {
		return nil, err
	}
	if bundle.GetAuthKey() != "" {
		testHookSecret("enclave_auth_key", []byte(bundle.GetAuthKey()))
		bundle.AuthKey = ""
		return nil, fmt.Errorf("%w: a cloud incarnation's settings carry no auth key", ErrEnclaveBundleInvalid)
	}
	return bundle, nil
}

// The sealed bundle opened under binding and read in its form but for the auth key, which each caller rules on: the
// genesis anchor and the sidecar present.
func openEnclaveBundle(provisioningPrivateKey hpke.PrivateKey, sealed []byte, binding *EnclaveBundleBinding, settings *EnclaveFormatSettings) (*protocol.EnclaveProvisionBundle, error) {
	if provisioningPrivateKey == nil || provisioningPrivateKey.KEM().ID() != hpke.MLKEM768X25519().ID() {
		return nil, fmt.Errorf("%w: no X-Wing key", ErrEnclaveBundleInvalid)
	}
	if len(sealed) <= enclaveXWingEncapsulationByteCount || settings.BundleMaxByteCount < len(sealed) {
		return nil, fmt.Errorf("%w: a sealed bundle of %d bytes", ErrEnclaveBundleInvalid, len(sealed))
	}
	aad, err := binding.aad()
	if err != nil {
		return nil, err
	}
	recipient, err := hpke.NewRecipient(sealed[:enclaveXWingEncapsulationByteCount], provisioningPrivateKey, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte(enclaveBundleHpkeInfo))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBundleInvalid, err)
	}
	plaintext, err := recipient.Open(aad, sealed[enclaveXWingEncapsulationByteCount:])
	if err != nil {
		return nil, fmt.Errorf("%w: it does not open under its binding", ErrEnclaveBundleInvalid)
	}
	defer clear(plaintext)
	bundle := &protocol.EnclaveProvisionBundle{}
	if err := proto.Unmarshal(plaintext, bundle); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveBundleInvalid, err)
	}
	if len(bundle.GetGenesisSha256()) != sha256.Size || len(bundle.GetSidecarId()) != len(Id{}) {
		if bundle.GetAuthKey() != "" {
			testHookSecret("enclave_auth_key", []byte(bundle.GetAuthKey()))
			bundle.AuthKey = ""
		}
		return nil, fmt.Errorf("%w: no genesis anchor or sidecar", ErrEnclaveBundleInvalid)
	}
	return bundle, nil
}

// An EVIDENCE request on nonce, which must be NonceByteCount fresh random bytes the caller drew.
func NewEnclaveEvidenceRequest(nonce []byte, settings *EnclaveFormatSettings) (*protocol.EnclaveEvidenceRequest, error) {
	request := &protocol.EnclaveEvidenceRequest{Nonce: bytes.Clone(nonce)}
	if err := CheckEnclaveEvidenceRequest(request, settings); err != nil {
		return nil, err
	}
	return request, nil
}

// An EVIDENCE request in its form: a nonce of NonceByteCount bytes that is not all zeros.
func CheckEnclaveEvidenceRequest(request *protocol.EnclaveEvidenceRequest, settings *EnclaveFormatSettings) error {
	if request == nil || len(request.GetNonce()) != settings.NonceByteCount || bytes.Equal(request.GetNonce(), make([]byte, settings.NonceByteCount)) {
		return fmt.Errorf("%w: a nonce is %d random bytes", ErrEnclaveEvidenceInvalid, settings.NonceByteCount)
	}
	return nil
}

// An EVIDENCE result read for its B and keys before any verification: the answer's evidence present and in bounds, its
// event log and certificate table in bounds, its keys in their form, its B the one encoding. Returns B as parsed.
// Whether the evidence verifies, binds the nonce, B and H, and comes from the provider and profile expected is
// ENC-M14-07's, which takes nothing here as verified, the certificate table included (ATTEST's SEV-SNP verifier holds it
// to its own bound and reads it only where the report names a VLEK).
func CheckEnclaveEvidenceResult(result *protocol.EnclaveEvidenceResult, settings *EnclaveFormatSettings) (*protocol.EnclaveBootstrap, error) {
	if len(result.GetAnswer().GetIdentityPublicKey()) != 0 {
		return nil, ErrEnclaveEvidenceInvalid
	}
	if err := CheckEnclaveEvidenceAnswer(result.GetAnswer(), settings); err != nil {
		return nil, err
	}
	return ParseEnclaveBootstrap(result.GetBootstrap(), settings)
}

// Step 5's answer in its form, however it arrived (the broker's relay or an EVIDENCE result): the evidence present
// and in bounds, its event log, certificate table and each GPU report in bounds, a vTPM's quote and its keys in their
// form. Nothing in it
// is taken as verified; EnclaveVerifier.Verify is what verifies it.
func CheckEnclaveEvidenceAnswer(answer *protocol.EnclaveEvidenceAnswer, settings *EnclaveFormatSettings) error {
	if answer == nil || (len(answer.GetIdentityPublicKey()) != 0 && !enclaveProvisionIdentity(answer)) || len(answer.GetEvidence()) == 0 || settings.EvidenceMaxByteCount < len(answer.GetEvidence()) ||
		settings.EvidenceMaxByteCount < len(answer.GetEventLog()) || settings.EvidenceMaxByteCount < len(answer.GetCertificateTable()) {
		return fmt.Errorf("%w: no evidence in bounds", ErrEnclaveEvidenceInvalid)
	}
	for _, gpuEvidence := range answer.GetGpuEvidence() {
		if len(gpuEvidence) == 0 || settings.EvidenceMaxByteCount < len(gpuEvidence) {
			return fmt.Errorf("%w: GPU evidence of %d bytes", ErrEnclaveEvidenceInvalid, len(gpuEvidence))
		}
	}
	if answer.GetVtpmQuote() != nil {
		if err := checkEnclaveVtpmQuote(answer.GetVtpmQuote(), settings); err != nil {
			return err
		}
	}
	return enclavePublicKeysCheck(answer.GetKeys())
}

// A vTPM's quote in its form: each piece present and in bounds, and its PCRs ascending, each once, of the bank and 32
// bytes, so one quote has one encoding. Whether it verifies is attest_gce_vtpm.go's.
func checkEnclaveVtpmQuote(quote *protocol.EnclaveVtpmQuote, settings *EnclaveFormatSettings) error {
	if settings.VtpmChainMaxCount < len(quote.GetAkChain()) || len(quote.GetPcrs()) == 0 || settings.VtpmPcrMaxCount < len(quote.GetPcrs()) {
		return fmt.Errorf("%w: a vTPM quote of %d certificates and %d PCRs", ErrEnclaveEvidenceInvalid, len(quote.GetAkChain()), len(quote.GetPcrs()))
	}
	for _, piece := range slices.Concat([][]byte{quote.GetAkCertificate(), quote.GetAttest(), quote.GetSignature()}, quote.GetAkChain()) {
		if len(piece) == 0 || settings.VtpmPieceMaxByteCount < len(piece) {
			return fmt.Errorf("%w: a vTPM quote's piece of %d bytes", ErrEnclaveEvidenceInvalid, len(piece))
		}
	}
	for i, pcr := range quote.GetPcrs() {
		if settings.VtpmPcrMaxCount <= int(pcr.GetIndex()) || len(pcr.GetValue()) != sha256.Size ||
			0 < i && pcr.GetIndex() <= quote.GetPcrs()[i-1].GetIndex() {
			return fmt.Errorf("%w: a vTPM quote's PCRs are not ascending SHA-256 values", ErrEnclaveEvidenceInvalid)
		}
	}
	return nil
}

// What the incarnation's SSH server holds a session's attach origin to (§12.5's step 5, CONTRACTS C-46): its own B's
// network, enclave and incarnation, the calling sidecar its checks 1 and 2 verified, and this session's exchange hash,
// for VerifyHarnessAttachOrigin. An origin made for another network, enclave, incarnation, caller or session fails there.
func EnclaveAttachExpect(bootstrap *protocol.EnclaveBootstrap, callerSidecarId Id, exchangeHash []byte) (*HarnessAttachExpect, error) {
	networkId, err := IdFromBytes(bootstrap.GetNetworkId())
	if err != nil {
		return nil, fmt.Errorf("%w: network_id", ErrEnclaveBootstrapInvalid)
	}
	enclaveId, err := IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil || bootstrap.GetIncarnation() == 0 {
		return nil, fmt.Errorf("%w: enclave_id or incarnation", ErrEnclaveBootstrapInvalid)
	}
	if len(exchangeHash) == 0 || callerSidecarId == (Id{}) {
		return nil, fmt.Errorf("%w: no session to hold it to", ErrHarnessAttachOriginRefused)
	}
	return &HarnessAttachExpect{
		NetworkId:    networkId,
		SidecarId:    callerSidecarId,
		EnclaveId:    enclaveId,
		Incarnation:  bootstrap.GetIncarnation(),
		ExchangeHash: bytes.Clone(exchangeHash),
	}, nil
}

// QD-2075 discloses only the brokered boot's public double key. Its
// fixed-width encoding and the 32-byte hash already in H must agree.
func enclaveProvisionIdentity(answer *protocol.EnclaveEvidenceAnswer) bool {
	key := answer.GetIdentityPublicKey()
	if len(key) != bridge.SigningPublicKeySize || bytes.Equal(key, make([]byte, len(key))) {
		return false
	}
	hash := bridge.SigningKeyHash(key)
	return bytes.Equal(hash[:], answer.GetKeys().GetIdentityPublicKey())
}
