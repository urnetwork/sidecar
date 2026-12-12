//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where B's vectors are, and the variable that rewrites them from this build.
const (
	testEnclaveBootstrapVectorsPath       = "testdata/enclave/formats/bootstrap.json"
	testEnclaveFormatVectorsRegenerateEnv = "SIDECAR_REGENERATE_ENCLAVE_FORMAT_VECTORS"
)

// One B: its fields in hex and text, and the bytes and SHA-256 every leg must make of them.
type testEnclaveBootstrapVector struct {
	Name              string `json:"name"`
	EnclaveId         string `json:"enclave_id"`
	Incarnation       uint64 `json:"incarnation"`
	NetworkId         string `json:"network_id"`
	Role              string `json:"role"`
	ImageVersion      string `json:"image_version"`
	PayloadRootSha256 string `json:"payload_root_sha256"`
	BrokerUrl         string `json:"broker_url"`
	SidecarId         string `json:"sidecar_id"`
	Bootstrap         string `json:"bootstrap"`
	BootstrapSha256   string `json:"bootstrap_sha256"`
}

// The fields every vector holds, in its order: an agents' B and an indexer's.
func testEnclaveBootstrapVectorFields() []*testEnclaveBootstrapVector {
	return []*testEnclaveBootstrapVector{
		{
			Name:              "agents",
			EnclaveId:         "8f0c2a4e6b1d3f5a7c9e0b2d4f6a8c1e",
			Incarnation:       1,
			NetworkId:         "0190b2c4d6e8fa0c1e3f5a7b9c0d2e4f",
			Role:              "agents",
			ImageVersion:      "2027.1.3",
			PayloadRootSha256: "5f3a8c1e9b2d4f6a0c8e1b3d5f7a9c2e4b6d8f0a1c3e5b7d9f2a4c6e8b0d1f3a",
			BrokerUrl:         "https://compute.example.test/v1",
			SidecarId:         "0190b2c4d6e8fa0c1e3f5a7b9c0d2e50",
		},
		{
			Name:              "indexer",
			EnclaveId:         "c1d2e3f405162738495a6b7c8d9eafb0",
			Incarnation:       7,
			NetworkId:         "0190b2c4d6e8fa0c1e3f5a7b9c0d2e4f",
			Role:              "indexer",
			ImageVersion:      "2027.2.0",
			PayloadRootSha256: "a0b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f5061728394a5b6c7d8e9f",
			BrokerUrl:         "https://compute.example.test/v1",
			SidecarId:         "0190b2c4d6e8fa0c1e3f5a7b9c0d2e51",
		},
	}
}

func testEnclaveVectorId(t *testing.T, digits string) Id {
	t.Helper()
	decoded, err := hex.DecodeString(digits)
	if err != nil {
		t.Fatal(err)
	}
	id, err := IdFromBytes(decoded)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func testEnclaveVectorBytes(t *testing.T, digits string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(digits)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// The vector's fields as NewEnclaveBootstrap takes them.
func (self *testEnclaveBootstrapVector) args(t *testing.T) *EnclaveBootstrapArgs {
	t.Helper()
	role := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
	if self.Role == "indexer" {
		role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	}
	return &EnclaveBootstrapArgs{
		EnclaveId:         testEnclaveVectorId(t, self.EnclaveId),
		Incarnation:       self.Incarnation,
		NetworkId:         testEnclaveVectorId(t, self.NetworkId),
		Role:              role,
		ImageVersion:      self.ImageVersion,
		PayloadRootSha256: testEnclaveVectorBytes(t, self.PayloadRootSha256),
		BrokerUrl:         self.BrokerUrl,
		SidecarId:         testEnclaveVectorId(t, self.SidecarId),
	}
}

// SHA-256(B) for an agents' and an indexer B, byte-equal on every leg: each vector's fields make exactly its bytes, the
// bytes hash to its digest and parse back to its fields. SIDECAR_REGENERATE_ENCLAVE_FORMAT_VECTORS=1 rewrites the file
// from this build, for a reviewed format change.
func TestEnclaveBootstrapVectors(t *testing.T) {
	settings := DefaultEnclaveFormatSettings()
	if os.Getenv(testEnclaveFormatVectorsRegenerateEnv) != "" {
		vectors := testEnclaveBootstrapVectorFields()
		for _, vector := range vectors {
			bootstrap, err := NewEnclaveBootstrap(vector.args(t), settings)
			if err != nil {
				t.Fatal(err)
			}
			digest := EnclaveBootstrapSha256(bootstrap)
			vector.Bootstrap, vector.BootstrapSha256 = hex.EncodeToString(bootstrap), hex.EncodeToString(digest[:])
		}
		encoded, err := json.MarshalIndent(vectors, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(testEnclaveBootstrapVectorsPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(testEnclaveBootstrapVectorsPath, append(encoded, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(testEnclaveBootstrapVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	vectors := []*testEnclaveBootstrapVector{}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 2 {
		t.Fatalf("%d vectors, want an agents' and an indexer's", len(vectors))
	}
	for _, vector := range vectors {
		bootstrap, err := NewEnclaveBootstrap(vector.args(t), settings)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if hex.EncodeToString(bootstrap) != vector.Bootstrap {
			t.Errorf("%s: B is %x, want %s", vector.Name, bootstrap, vector.Bootstrap)
		}
		digest := EnclaveBootstrapSha256(testEnclaveVectorBytes(t, vector.Bootstrap))
		if hex.EncodeToString(digest[:]) != vector.BootstrapSha256 {
			t.Errorf("%s: SHA-256(B) is %x, want %s", vector.Name, digest, vector.BootstrapSha256)
		}
		parsed, err := ParseEnclaveBootstrap(testEnclaveVectorBytes(t, vector.Bootstrap), settings)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		args := vector.args(t)
		if !bytes.Equal(parsed.GetEnclaveId(), args.EnclaveId.Bytes()) || parsed.GetIncarnation() != args.Incarnation ||
			!bytes.Equal(parsed.GetNetworkId(), args.NetworkId.Bytes()) || parsed.GetRole() != args.Role ||
			parsed.GetImageVersion() != args.ImageVersion || !bytes.Equal(parsed.GetPayloadRootSha256(), args.PayloadRootSha256) ||
			parsed.GetBrokerUrl() != args.BrokerUrl || !bytes.Equal(parsed.GetSidecarId(), args.SidecarId.Bytes()) {
			t.Errorf("%s: parsed back as %v", vector.Name, parsed)
		}
	}
}

// A valid agents' B for the refusal tests.
func testEnclaveBootstrap(t *testing.T) ([]byte, *EnclaveBootstrapArgs) {
	t.Helper()
	args := testEnclaveBootstrapVectorFields()[0].args(t)
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap, args
}

// ParseEnclaveBootstrap reads only the one deterministic encoding of fields in their form: an unknown field, trailing
// bytes, a field given twice, fields out of order, a non-minimal varint, an oversized B and each field outside its form
// are refused, with ErrEnclaveBootstrapInvalid.
func TestParseEnclaveBootstrapRefusesUnknownAndTrailing(t *testing.T) {
	settings := DefaultEnclaveFormatSettings()
	bootstrap, args := testEnclaveBootstrap(t)
	if _, err := ParseEnclaveBootstrap(bootstrap, settings); err != nil {
		t.Fatal(err)
	}

	// field 2, incarnation 1, as a two-byte varint
	nonMinimal := []byte{}
	nonMinimal = protowire.AppendTag(nonMinimal, 1, protowire.BytesType)
	nonMinimal = protowire.AppendBytes(nonMinimal, args.EnclaveId.Bytes())
	nonMinimal = append(nonMinimal, byte(2<<3|protowire.VarintType), 0x81, 0x00)
	nonMinimal = append(nonMinimal, bootstrap[len(protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), args.EnclaveId.Bytes()))+2:]...)

	// fields 1 and 2 swapped
	enclaveField := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), args.EnclaveId.Bytes())
	incarnationField := protowire.AppendVarint(protowire.AppendTag(nil, 2, protowire.VarintType), args.Incarnation)
	rest := bootstrap[len(enclaveField)+len(incarnationField):]
	reordered := append(append(append([]byte{}, incarnationField...), enclaveField...), rest...)

	cases := []struct {
		name      string
		bootstrap []byte
	}{
		{name: "empty", bootstrap: nil},
		{name: "unknown field", bootstrap: protowire.AppendVarint(protowire.AppendTag(bytes.Clone(bootstrap), 99, protowire.VarintType), 1)},
		{name: "trailing zero byte", bootstrap: append(bytes.Clone(bootstrap), 0)},
		{name: "field given twice", bootstrap: append(bytes.Clone(bootstrap), incarnationField...)},
		{name: "fields reordered", bootstrap: reordered},
		{name: "non-minimal varint", bootstrap: nonMinimal},
		{name: "oversized", bootstrap: append(bytes.Clone(bootstrap), protowire.AppendBytes(protowire.AppendTag(nil, 98, protowire.BytesType), make([]byte, settings.BootstrapMaxByteCount))...)},
	}
	for _, c := range cases {
		if _, err := ParseEnclaveBootstrap(c.bootstrap, settings); !errors.Is(err, ErrEnclaveBootstrapInvalid) {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	fieldCases := []struct {
		name   string
		mutate func(args *EnclaveBootstrapArgs)
	}{
		{name: "zero enclave id", mutate: func(args *EnclaveBootstrapArgs) { args.EnclaveId = Id{} }},
		{name: "incarnation 0", mutate: func(args *EnclaveBootstrapArgs) { args.Incarnation = 0 }},
		{name: "no role", mutate: func(args *EnclaveBootstrapArgs) { args.Role = protocol.EnclaveRole_ENCLAVE_ROLE_UNSPECIFIED }},
		{name: "unknown role", mutate: func(args *EnclaveBootstrapArgs) { args.Role = protocol.EnclaveRole(9) }},
		{name: "no image version", mutate: func(args *EnclaveBootstrapArgs) { args.ImageVersion = "" }},
		{name: "short root hash", mutate: func(args *EnclaveBootstrapArgs) { args.PayloadRootSha256 = args.PayloadRootSha256[:31] }},
		{name: "http broker", mutate: func(args *EnclaveBootstrapArgs) { args.BrokerUrl = "http://compute.example.test/v1" }},
		{name: "broker with user info", mutate: func(args *EnclaveBootstrapArgs) { args.BrokerUrl = "https://u:p@compute.example.test/v1" }},
		{name: "broker with query", mutate: func(args *EnclaveBootstrapArgs) { args.BrokerUrl = "https://compute.example.test/v1?x=1" }},
	}
	for _, c := range fieldCases {
		mutated := *args
		mutated.PayloadRootSha256 = bytes.Clone(args.PayloadRootSha256)
		c.mutate(&mutated)
		if _, err := NewEnclaveBootstrap(&mutated, settings); !errors.Is(err, ErrEnclaveBootstrapInvalid) {
			t.Errorf("%s: made %v", c.name, err)
		}
		// written past NewEnclaveBootstrap's checks, the parse refuses it too
		forged, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveBootstrap{
			EnclaveId: mutated.EnclaveId.Bytes(), Incarnation: mutated.Incarnation, NetworkId: mutated.NetworkId.Bytes(),
			Role: mutated.Role, ImageVersion: mutated.ImageVersion, PayloadRootSha256: mutated.PayloadRootSha256,
			BrokerUrl: mutated.BrokerUrl, SidecarId: mutated.SidecarId.Bytes(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseEnclaveBootstrap(forged, settings); !errors.Is(err, ErrEnclaveBootstrapInvalid) {
			t.Errorf("%s: parsed %v", c.name, err)
		}
	}
}

// Step 4's keys for a test incarnation: fresh X-Wing keys for P and the ReaderKey, a fresh identity key through the
// signing seam, and fresh Ed25519 keys for the SSH host key and the ClientKey, which stay Ed25519.
func testEnclaveKeys(t *testing.T) (*protocol.EnclavePublicKeys, hpke.PrivateKey) {
	t.Helper()
	provisioningKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	readerKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	edKey := func() []byte {
		publicKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return publicKey
	}
	identityKey := func() []byte {
		seed := make([]byte, bridge.SigningSeedByteCount)
		if _, err := rand.Read(seed); err != nil {
			t.Fatal(err)
		}
		return testConfigSigningKeyOfSeed(seed).PublicKey()
	}
	return &protocol.EnclavePublicKeys{
		ProvisioningPublicKey: provisioningKey.PublicKey().Bytes(),
		SshHostPublicKey:      edKey(),
		IdentityPublicKey:     identityKey(),
		ClientPublicKey:       edKey(),
		ReaderPublicKey:       readerKey.PublicKey().Bytes(),
	}, provisioningKey
}

// H over the five keys in order; a key of the wrong size or missing, and P given as the ReaderKey, refused.
func TestEnclavePublicKeysSha256(t *testing.T) {
	keys, _ := testEnclaveKeys(t)
	digest, err := EnclavePublicKeysSha256(keys)
	if err != nil {
		t.Fatal(err)
	}
	concatenated := bytes.Join([][]byte{keys.ProvisioningPublicKey, keys.SshHostPublicKey, keys.IdentityPublicKey,
		keys.ClientPublicKey, keys.ReaderPublicKey}, nil)
	if digest != sha256.Sum256(concatenated) {
		t.Errorf("H is not SHA-256 of the keys in order")
	}
	mutations := []func(keys *protocol.EnclavePublicKeys){
		func(keys *protocol.EnclavePublicKeys) { keys.ProvisioningPublicKey = keys.ProvisioningPublicKey[1:] },
		func(keys *protocol.EnclavePublicKeys) { keys.SshHostPublicKey = nil },
		func(keys *protocol.EnclavePublicKeys) { keys.IdentityPublicKey = append(keys.IdentityPublicKey, 0) },
		func(keys *protocol.EnclavePublicKeys) { keys.ClientPublicKey = keys.ClientPublicKey[:16] },
		func(keys *protocol.EnclavePublicKeys) { keys.ReaderPublicKey = nil },
		func(keys *protocol.EnclavePublicKeys) { keys.ReaderPublicKey = keys.ProvisioningPublicKey },
	}
	for i, mutate := range mutations {
		mutated := proto.Clone(keys).(*protocol.EnclavePublicKeys)
		mutate(mutated)
		if _, err := EnclavePublicKeysSha256(mutated); !errors.Is(err, ErrEnclaveKeysInvalid) {
			t.Errorf("mutation %d: %v", i, err)
		}
	}
	if _, err := EnclavePublicKeysSha256(nil); !errors.Is(err, ErrEnclaveKeysInvalid) {
		t.Errorf("no keys: %v", err)
	}
}

// The installed keys' hash is one for a set in any order, and refuses none, an empty key and a key twice.
func TestEnclaveSshKeysSha256(t *testing.T) {
	settings := DefaultEnclaveFormatSettings()
	a, b := []byte("ssh-ed25519 key a"), []byte("ssh-ed25519 key b")
	first, err := EnclaveSshKeysSha256([][]byte{a, b}, settings)
	if err != nil {
		t.Fatal(err)
	}
	second, err := EnclaveSshKeysSha256([][]byte{b, a}, settings)
	if err != nil || first != second {
		t.Errorf("the order changed the hash: %v", err)
	}
	// u32be(length) ‖ key, so moving a byte between two keys changes the hash
	shifted, err := EnclaveSshKeysSha256([][]byte{[]byte("ssh-ed25519 key "), []byte("ab")}, settings)
	if err != nil || shifted == first {
		t.Errorf("a byte moved between keys kept the hash: %v", err)
	}
	for name, sshKeys := range map[string][][]byte{"none": nil, "empty key": {a, {}}, "twice": {a, a}} {
		if _, err := EnclaveSshKeysSha256(sshKeys, settings); !errors.Is(err, ErrEnclaveSetupStatementRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What a test incarnation set up over SSH binds: its B, the payload root hash B names, its keys, its evidence and the
// device's one-use key installed.
func testEnclaveSetupBinding(t *testing.T) *EnclaveSetupBinding {
	t.Helper()
	bootstrap, args := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	return &EnclaveSetupBinding{
		Bootstrap:         bootstrap,
		PayloadRootSha256: bytes.Clone(args.PayloadRootSha256),
		Keys:              keys,
		Evidence:          []byte("a provider image's report, as received"),
		InstalledSshKeys:  [][]byte{[]byte("the device's one-use ssh-ed25519 key blob")},
	}
}

// A setup statement signed by the setting-up device verifies against what the verifier computes; another signer,
// another enclave or incarnation, an H not matching the keys, changed evidence or installed keys, a body re-marshaled
// or given an unknown field, and an unsigned statement are each refused.
func TestEnclaveSetupStatementRefusals(t *testing.T) {
	settings := DefaultEnclaveFormatSettings()
	sidecar, _, keys := newIdentityTestSidecar(t)
	signerId := sidecar.currentIdentity().SidecarId
	binding := testEnclaveSetupBinding(t)
	statement, err := NewEnclaveSetupStatement(binding, settings)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sidecar.SignEnclaveSetupStatement(statement)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyEnclaveSetupStatement(signed, signerId, keys.identityPublicKey(), binding, settings)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(verified, statement) {
		t.Errorf("verified %v, signed %v", verified, statement)
	}

	otherSidecar, _, otherKeys := newIdentityTestSidecar(t)
	otherSigned, err := otherSidecar.SignEnclaveSetupStatement(statement)
	if err != nil {
		t.Fatal(err)
	}
	otherBootstrapArgs := testEnclaveBootstrapVectorFields()[0].args(t)
	otherBootstrapArgs.EnclaveId = testEnclaveVectorId(t, "00112233445566778899aabbccddeeff")
	otherEnclave, err := NewEnclaveBootstrap(otherBootstrapArgs, settings)
	if err != nil {
		t.Fatal(err)
	}
	otherIncarnationArgs := testEnclaveBootstrapVectorFields()[0].args(t)
	otherIncarnationArgs.Incarnation = 2
	otherIncarnation, err := NewEnclaveBootstrap(otherIncarnationArgs, settings)
	if err != nil {
		t.Fatal(err)
	}
	otherKeysBound, _ := testEnclaveKeys(t)

	// the body with an unknown field, and the body's fields written in another order: other bytes over one statement
	withUnknown := protowire.AppendVarint(protowire.AppendTag(bytes.Clone(signed.Body), 50, protowire.VarintType), 1)
	reencoded := []byte{}
	for _, field := range []struct {
		number protowire.Number
		value  []byte
	}{
		{number: 7, value: statement.SshKeysSha256}, {number: 6, value: statement.EvidenceSha256},
		{number: 5, value: statement.KeysSha256}, {number: 4, value: statement.PayloadRootSha256},
		{number: 3, value: statement.BootstrapSha256},
	} {
		reencoded = protowire.AppendBytes(protowire.AppendTag(reencoded, field.number, protowire.BytesType), field.value)
	}
	reencoded = protowire.AppendVarint(protowire.AppendTag(reencoded, 2, protowire.VarintType), statement.Incarnation)
	reencoded = protowire.AppendBytes(protowire.AppendTag(reencoded, 1, protowire.BytesType), statement.EnclaveId)
	if bytes.Equal(reencoded, signed.Body) {
		t.Fatal("the reordered body is the signed one")
	}

	cases := []struct {
		name      string
		signed    *bridge.Signed
		signerId  Id
		publicKey []byte
		mutate    func(binding *EnclaveSetupBinding)
	}{
		{name: "another signer's key", signed: otherSigned, signerId: signerId, publicKey: keys.identityPublicKey()},
		{name: "another signer named", signed: otherSigned, signerId: otherSidecar.currentIdentity().SidecarId, publicKey: keys.identityPublicKey()},
		{name: "signer id not the key's", signed: signed, signerId: otherSidecar.currentIdentity().SidecarId, publicKey: otherKeys.identityPublicKey()},
		{name: "another enclave", signed: signed, signerId: signerId, publicKey: keys.identityPublicKey(),
			mutate: func(binding *EnclaveSetupBinding) { binding.Bootstrap = otherEnclave }},
		{name: "another incarnation", signed: signed, signerId: signerId, publicKey: keys.identityPublicKey(),
			mutate: func(binding *EnclaveSetupBinding) { binding.Bootstrap = otherIncarnation }},
		{name: "H not the keys'", signed: signed, signerId: signerId, publicKey: keys.identityPublicKey(),
			mutate: func(binding *EnclaveSetupBinding) { binding.Keys = otherKeysBound }},
		{name: "changed evidence", signed: signed, signerId: signerId, publicKey: keys.identityPublicKey(),
			mutate: func(binding *EnclaveSetupBinding) { binding.Evidence = []byte("another report") }},
		{name: "changed installed keys", signed: signed, signerId: signerId, publicKey: keys.identityPublicKey(),
			mutate: func(binding *EnclaveSetupBinding) {
				binding.InstalledSshKeys = append(binding.InstalledSshKeys, []byte("a second key"))
			}},
		{name: "a payload B does not name", signed: signed, signerId: signerId, publicKey: keys.identityPublicKey(),
			mutate: func(binding *EnclaveSetupBinding) { binding.PayloadRootSha256 = make([]byte, sha256.Size) }},
		{name: "body with an unknown field", signed: &bridge.Signed{Type: signed.Type, SignerId: signed.SignerId, KeyId: signed.KeyId,
			Body: withUnknown, Signature: signed.Signature}, signerId: signerId, publicKey: keys.identityPublicKey()},
		{name: "body re-marshaled", signed: &bridge.Signed{Type: signed.Type, SignerId: signed.SignerId, KeyId: signed.KeyId,
			Body: reencoded, Signature: signed.Signature}, signerId: signerId, publicKey: keys.identityPublicKey()},
		{name: "unsigned", signed: &bridge.Signed{Type: signed.Type, SignerId: signed.SignerId, KeyId: signed.KeyId,
			Body: signed.Body}, signerId: signerId, publicKey: keys.identityPublicKey()},
		{name: "no statement", signed: nil, signerId: signerId, publicKey: keys.identityPublicKey()},
	}
	for _, c := range cases {
		caseBinding := *binding
		caseBinding.InstalledSshKeys = append([][]byte{}, binding.InstalledSshKeys...)
		if c.mutate != nil {
			c.mutate(&caseBinding)
		}
		if _, err := VerifyEnclaveSetupStatement(c.signed, c.signerId, c.publicKey, &caseBinding, settings); !errors.Is(err, ErrEnclaveSetupStatementRefused) {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	// a statement signed under another purpose's type never verifies as a setup statement
	attach, err := sidecar.Sign(HarnessAttachOriginPurpose, bridge.SignedType_SIGNED_ATTACH_ORIGIN, signed.Body, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEnclaveSetupStatement(attach, signerId, keys.identityPublicKey(), binding, settings); !errors.Is(err, ErrEnclaveSetupStatementRefused) {
		t.Errorf("an attach origin's type verified: %v", err)
	}
}

// The enclave's side of the attach origin (CONTRACTS C-46): an origin a caller signs for this incarnation's B and
// session verifies through EnclaveAttachExpect, carried and stamped; another exchange hash, network, enclave or
// incarnation, and an unsigned origin, are refused.
func TestAttachOriginRefusals(t *testing.T) {
	settings := DefaultEnclaveFormatSettings()
	caller, _, keys := newIdentityTestSidecar(t)
	callerId := caller.currentIdentity().SidecarId
	bootstrapBytes, args := testEnclaveBootstrap(t)
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, settings)
	if err != nil {
		t.Fatal(err)
	}
	exchangeHash := bytes.Repeat([]byte{0x5a}, 32)
	expect, err := EnclaveAttachExpect(bootstrap, callerId, exchangeHash)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(t *testing.T, statementArgs *HarnessAttachOriginArgs) *bridge.Signed {
		t.Helper()
		statement, err := NewHarnessAttachOrigin(statementArgs)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := caller.SignHarnessAttachOrigin(statement)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	carried := &HarnessAttachOriginArgs{
		NetworkId: args.NetworkId, SidecarId: callerId, EnclaveId: args.EnclaveId, Incarnation: args.Incarnation,
		ExchangeHash: exchangeHash, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin(),
	}
	header, err := VerifyHarnessAttachOrigin(sign(t, carried), keys.identityPublicKey(), expect)
	if err != nil || header.Mode != HarnessAttachModeCarried || header.Origin.Kind != HarnessOriginPerson || header.SidecarId != callerId {
		t.Fatalf("carried: %v, %v", header, err)
	}
	runId, agentId := NewId(), NewId()
	carriedRun := *carried
	carriedRun.Origin = HarnessRunOrigin(runId, agentId, true)
	header, err = VerifyHarnessAttachOrigin(sign(t, &carriedRun), keys.identityPublicKey(), expect)
	if err != nil || header.Origin.Kind != HarnessOriginRun || *header.Origin.RunId != runId || !header.Origin.Tainted {
		t.Fatalf("carried run: %v, %v", header, err)
	}
	stamped := *carried
	stamped.Mode, stamped.Origin = HarnessAttachModeStamped, nil
	header, err = VerifyHarnessAttachOrigin(sign(t, &stamped), keys.identityPublicKey(), expect)
	if err != nil || header.Mode != HarnessAttachModeStamped || header.Origin != nil {
		t.Fatalf("stamped: %v, %v", header, err)
	}

	otherExchange := *carried
	otherExchange.ExchangeHash = bytes.Repeat([]byte{0x6b}, 32)
	otherNetwork := *carried
	otherNetwork.NetworkId = NewId()
	otherEnclave := *carried
	otherEnclave.EnclaveId = NewEnclaveId()
	otherIncarnation := *carried
	otherIncarnation.Incarnation = args.Incarnation + 1
	unsigned := sign(t, carried)
	unsigned.Signature = nil
	cases := map[string]*bridge.Signed{
		"another exchange hash": sign(t, &otherExchange),
		"another network":       sign(t, &otherNetwork),
		"another enclave":       sign(t, &otherEnclave),
		"another incarnation":   sign(t, &otherIncarnation),
		"unsigned":              unsigned,
	}
	for name, signed := range cases {
		if _, err := VerifyHarnessAttachOrigin(signed, keys.identityPublicKey(), expect); !errors.Is(err, ErrHarnessAttachOriginRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := EnclaveAttachExpect(bootstrap, callerId, nil); err == nil {
		t.Errorf("an expectation with no session")
	}
}

// 0x1808 and 0x180A are registered with their purposes: the identity key signs each only under its own, and a
// statement of one never verifies as the other.
func TestSignedRegistryEnclaveTypes(t *testing.T) {
	cases := []struct {
		signedType bridge.SignedType
		number     int32
		purpose    string
	}{
		{signedType: bridge.SignedType_SIGNED_ATTACH_ORIGIN, number: 0x1808, purpose: HarnessAttachOriginPurpose},
		{signedType: bridge.SignedType_SIGNED_ENCLAVE_SETUP, number: 0x180A, purpose: EnclaveSetupStatementPurpose},
	}
	sidecar, _, _ := newIdentityTestSidecar(t)
	for _, c := range cases {
		if int32(c.signedType) != c.number {
			t.Errorf("%s is %#x", c.signedType, int32(c.signedType))
		}
		purpose, ok := sidecarIdentitySignedPurpose(c.signedType)
		if !ok || purpose != c.purpose {
			t.Errorf("%s signs under %q, %v", c.signedType, purpose, ok)
		}
		for _, other := range cases {
			if other.purpose == c.purpose {
				continue
			}
			if _, err := sidecar.Sign(other.purpose, c.signedType, []byte("body"), nil); !errors.Is(err, ErrSidecarSignRefused) {
				t.Errorf("%s signed under %s: %v", c.signedType, other.purpose, err)
			}
		}
	}
}

// A bundle sealed to P under its binding opens with P alone, for that enclave, incarnation and B: another P, enclave,
// incarnation or B, a changed byte and a truncated seal are refused, and nothing of it reads in the sealed bytes.
func TestEnclaveProvisionBundleSeal(t *testing.T) {
	settings := DefaultEnclaveFormatSettings()
	bootstrapBytes, _ := testEnclaveBootstrap(t)
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, settings)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := NewEnclaveBundleBinding(bootstrap, bootstrapBytes)
	if err != nil {
		t.Fatal(err)
	}
	keys, provisioningKey := testEnclaveKeys(t)
	genesisSha256 := sha256.Sum256([]byte("a signed genesis"))
	bundle := &protocol.EnclaveProvisionBundle{
		AuthKey:         "urak_single_use_test_key",
		GenesisSha256:   genesisSha256[:],
		Head:            &bridge.AuthPin{Version: 12, Chain: make([]byte, sha256.Size)},
		EnclaveSettings: []byte(`{"name":"build"}`),
		HarnessConfig:   []byte(`{"models":{"tee_only":true}}`),
		SidecarId:       NewId().Bytes(),
	}
	sealed, err := SealEnclaveProvisionBundle(keys.ProvisioningPublicKey, bundle, binding, settings)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte(bundle.AuthKey)) || bytes.Contains(sealed, bundle.EnclaveSettings) {
		t.Fatal("the sealed bundle carries its plaintext")
	}
	opened, err := OpenEnclaveProvisionBundle(provisioningKey, sealed, binding, settings)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(opened, bundle) {
		t.Errorf("opened %v", opened)
	}

	otherKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	otherEnclave := *binding
	otherEnclave.EnclaveId = NewEnclaveId()
	otherIncarnation := *binding
	otherIncarnation.Incarnation += 1
	otherBootstrap := *binding
	otherBootstrap.BootstrapSha256 = sha256.Sum256([]byte("another B"))
	flipped := bytes.Clone(sealed)
	flipped[len(flipped)-1] ^= 1
	cases := []struct {
		name    string
		key     hpke.PrivateKey
		sealed  []byte
		binding *EnclaveBundleBinding
	}{
		{name: "another P", key: otherKey, sealed: sealed, binding: binding},
		{name: "another enclave", key: provisioningKey, sealed: sealed, binding: &otherEnclave},
		{name: "another incarnation", key: provisioningKey, sealed: sealed, binding: &otherIncarnation},
		{name: "another B", key: provisioningKey, sealed: sealed, binding: &otherBootstrap},
		{name: "a changed byte", key: provisioningKey, sealed: flipped, binding: binding},
		{name: "truncated", key: provisioningKey, sealed: sealed[:enclaveXWingEncapsulationByteCount], binding: binding},
		{name: "no binding", key: provisioningKey, sealed: sealed, binding: nil},
	}
	for _, c := range cases {
		if _, err := OpenEnclaveProvisionBundle(c.key, c.sealed, c.binding, settings); !errors.Is(err, ErrEnclaveBundleInvalid) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := SealEnclaveProvisionBundle(keys.ReaderPublicKey[:100], bundle, binding, settings); !errors.Is(err, ErrEnclaveBundleInvalid) {
		t.Errorf("sealed to a short key: %v", err)
	}
}

// tag:enclave-<id> carries the id in 32 lowercase hex digits and parses back; other names are no enclave's tag.
func TestEnclaveTagName(t *testing.T) {
	enclaveId := NewEnclaveId()
	name := EnclaveTagName(enclaveId)
	if name != "tag:enclave-"+hex.EncodeToString(enclaveId[:]) || len(name) != len("tag:enclave-")+32 {
		t.Fatalf("name %q", name)
	}
	parsed, ok := ParseEnclaveTagName(name)
	if !ok || parsed != enclaveId {
		t.Errorf("parsed %v, %v", parsed, ok)
	}
	upper := "tag:enclave-" + hex.EncodeToString(enclaveId[:8]) + "ABCDEF0123456789"
	for _, other := range []string{EnclaveTagNameAll, "tag:enclave-", "tag:enclave-xyz", name + "0", upper, "tag:server"} {
		if _, ok := ParseEnclaveTagName(other); ok {
			t.Errorf("%q parsed as an enclave's tag", other)
		}
	}
}

// An EVIDENCE request carries NonceByteCount random bytes, and a result's B and keys are read in their forms before any
// verification.
func TestEnclaveEvidenceMessages(t *testing.T) {
	settings := DefaultEnclaveFormatSettings()
	nonce := make([]byte, settings.NonceByteCount)
	rand.Read(nonce)
	if _, err := NewEnclaveEvidenceRequest(nonce, settings); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{"short": nonce[:16], "long": append(bytes.Clone(nonce), 0), "zeros": make([]byte, settings.NonceByteCount)} {
		if _, err := NewEnclaveEvidenceRequest(bad, settings); !errors.Is(err, ErrEnclaveEvidenceInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bootstrapBytes, args := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	result := &protocol.EnclaveEvidenceResult{
		Answer:         &protocol.EnclaveEvidenceAnswer{Evidence: []byte("a quote"), Keys: keys},
		Bootstrap:      bootstrapBytes,
		MailReceiverUp: true,
		SearchUp:       true,
	}
	bootstrap, err := CheckEnclaveEvidenceResult(result, settings)
	if err != nil || !bytes.Equal(bootstrap.GetEnclaveId(), args.EnclaveId.Bytes()) {
		t.Fatalf("%v, %v", bootstrap, err)
	}
	mutations := map[string]func(result *protocol.EnclaveEvidenceResult){
		"no answer":     func(result *protocol.EnclaveEvidenceResult) { result.Answer = nil },
		"no evidence":   func(result *protocol.EnclaveEvidenceResult) { result.Answer.Evidence = nil },
		"short key":     func(result *protocol.EnclaveEvidenceResult) { result.Answer.Keys.IdentityPublicKey = nil },
		"bad bootstrap": func(result *protocol.EnclaveEvidenceResult) { result.Bootstrap = append(result.Bootstrap, 0) },
		"empty gpu":     func(result *protocol.EnclaveEvidenceResult) { result.Answer.GpuEvidence = [][]byte{{}} },
	}
	for name, mutate := range mutations {
		mutated := proto.Clone(result).(*protocol.EnclaveEvidenceResult)
		mutate(mutated)
		if _, err := CheckEnclaveEvidenceResult(mutated, settings); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}
