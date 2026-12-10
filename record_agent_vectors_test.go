//go:build !ios_extension

// RecordEntry versions 2 and 3's agent signatures as fixed inputs and the exact bytes they give
// (testdata/record/agent_signed.json; RECORD.md section 5.3's agent key row; D-RECORD-17; owner decision 815's
// follow-up 17): each body's SHA-256, taken a chunk at a time; version 2's signature over log_id || entry_id || body
// under record-agent and version 3's over log_id || entry_id || SHA-256(body) under record-agent-hash, which Ed25519
// makes deterministically; and the AgentSignedBody the writer frames by hand around each body, the bytes proto.Marshal
// writes. Then the refusals: version 3's signature presented as version 2 over its 32-byte hash, and version 2's over
// that hash presented as version 3 over the body, each over the same message bytes, so that only the tags keep the
// versions apart; and through RecordAgentBodyOpen, under a certificate the identity key signs, each signed body
// verified at its own version and refused at the other's, and a body changed after signing refused at either. A format
// change regenerates the file:
//
//	go test -run TestRecordAgentSignedVectors . -args -update-record-agent-vectors

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

//go:embed testdata/record/agent_signed.json
var recordAgentVectorsJson []byte

var updateRecordAgentVectors = flag.Bool("update-record-agent-vectors", false, "rewrite testdata/record/agent_signed.json")

// The vectors' file: the subkey and the entry every vector signs for, then the vectors.
type testRecordAgentVectorFile struct {
	Comment string `json:"comment"`
	// The agent subkey's Ed25519 seed, and its public key's SHA-256.
	AgentSeed hexBytes                 `json:"agent_seed"`
	AgentId   hexBytes                 `json:"agent_id"`
	KeyId     hexBytes                 `json:"key_id"`
	LogId     hexBytes                 `json:"log_id"`
	EntryId   hexBytes                 `json:"entry_id"`
	Vectors   []*testRecordAgentVector `json:"vectors"`
}

// One body: its bytes, or a pattern repeated to a count, then what it gives.
type testRecordAgentVector struct {
	Name          string   `json:"name"`
	Body          hexBytes `json:"body,omitempty"`
	BodyPattern   string   `json:"body_pattern,omitempty"`
	BodyByteCount int      `json:"body_byte_count,omitempty"`

	BodySha256         hexBytes `json:"body_sha256"`
	V2Signature        hexBytes `json:"v2_signature"`
	V2SignedBodySha256 hexBytes `json:"v2_signed_body_sha256"`
	V3Message          hexBytes `json:"v3_message"`
	V3Signature        hexBytes `json:"v3_signature"`
	V3SignedBodySha256 hexBytes `json:"v3_signed_body_sha256"`
	// version 2's signature over a 32-byte body equal to BodySha256, whose message is V3Message's bytes
	V2SignatureOverHash hexBytes `json:"v2_signature_over_hash"`
}

// The vector's body.
func (self *testRecordAgentVector) body() []byte {
	if self.BodyPattern == "" {
		return bytes.Clone(self.Body)
	}
	pattern := []byte(self.BodyPattern)
	return bytes.Repeat(pattern, self.BodyByteCount/len(pattern)+1)[:self.BodyByteCount]
}

// An AgentSignedBody of body as the writer frames it, checked against what proto.Marshal writes.
func testRecordAgentSignedBody(t *testing.T, body []byte, agentId []byte, keyId []byte, signature []byte, cert []byte) []byte {
	t.Helper()
	framed := newRecordAgentFraming(int64(len(body)), agentId, keyId, signature, cert).around(body)
	marshaled, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.AgentSignedBody{
		Body: body, AgentId: agentId, KeyId: keyId, Signature: signature, AgentCert: cert,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(framed, marshaled) {
		t.Fatalf("the AgentSignedBody framed around a body of %d bytes is not what proto.Marshal writes", len(body))
	}
	return framed
}

func TestRecordAgentSignedVectors(t *testing.T) {
	file := &testRecordAgentVectorFile{}
	if err := json.Unmarshal(recordAgentVectorsJson, file); err != nil {
		t.Fatal(err)
	}
	if len(file.AgentSeed) != ed25519.SeedSize || len(file.LogId) != len(Id{}) || len(file.EntryId) != len(Id{}) || len(file.Vectors) == 0 {
		t.Fatal("the vectors' inputs are not a seed, two ids and vectors")
	}
	key := ed25519.NewKeyFromSeed(file.AgentSeed)
	publicKey := key.Public().(ed25519.PublicKey)
	keyId := sha256.Sum256(publicKey)
	logId, entryId := Id(file.LogId), Id(file.EntryId)
	computed := &testRecordAgentVectorFile{
		Comment: file.Comment, AgentSeed: file.AgentSeed, AgentId: file.AgentId, KeyId: keyId[:], LogId: file.LogId, EntryId: file.EntryId,
	}
	for _, vector := range file.Vectors {
		body := vector.body()
		bodySha256, err := recordSourceSha256(BlobOf(body))
		if err != nil {
			t.Fatal(err)
		}
		v3Message := RecordAgentBodyHashMessage(logId, entryId, bodySha256)
		v2Signature := ed25519.Sign(key, AgentProvenanceSignedBytes(AgentProvenancePurposeRecord, RecordAgentBodyMessage(logId, entryId, body)))
		v3Signature := ed25519.Sign(key, AgentProvenanceSignedBytes(AgentProvenancePurposeRecordHash, v3Message))
		v2OverHash := ed25519.Sign(key, AgentProvenanceSignedBytes(AgentProvenancePurposeRecord, RecordAgentBodyMessage(logId, entryId, bodySha256)))
		v2SignedBody := sha256.Sum256(testRecordAgentSignedBody(t, body, file.AgentId, keyId[:], v2Signature, nil))
		v3SignedBody := sha256.Sum256(testRecordAgentSignedBody(t, body, file.AgentId, keyId[:], v3Signature, nil))
		computed.Vectors = append(computed.Vectors, &testRecordAgentVector{
			Name: vector.Name, Body: vector.Body, BodyPattern: vector.BodyPattern, BodyByteCount: vector.BodyByteCount,
			BodySha256: bodySha256, V2Signature: v2Signature, V2SignedBodySha256: v2SignedBody[:], V3Message: v3Message,
			V3Signature: v3Signature, V3SignedBodySha256: v3SignedBody[:], V2SignatureOverHash: v2OverHash,
		})

		// the two messages over a 32-byte body equal to the hash are the same bytes, and only the tags differ
		if !bytes.Equal(RecordAgentBodyMessage(logId, entryId, bodySha256), v3Message) {
			t.Fatalf("%s: version 2's message over the hash is not version 3's", vector.Name)
		}
		if ed25519.Verify(publicKey, AgentProvenanceSignedBytes(AgentProvenancePurposeRecord, v3Message), v3Signature) {
			t.Errorf("%s: version 3's signature verifies as version 2's over its 32-byte hash", vector.Name)
		}
		if ed25519.Verify(publicKey, AgentProvenanceSignedBytes(AgentProvenancePurposeRecordHash, v3Message), v2OverHash) {
			t.Errorf("%s: version 2's signature over the hash verifies as version 3's over the body", vector.Name)
		}
	}
	encoded, err := json.MarshalIndent(computed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if *updateRecordAgentVectors {
		if err := os.WriteFile("testdata/record/agent_signed.json", append(encoded, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(computed.KeyId, file.KeyId) {
		t.Error("the subkey's key id moved")
	}
	for index, vector := range file.Vectors {
		got := computed.Vectors[index]
		for name, pair := range map[string][2][]byte{
			"body_sha256":            {vector.BodySha256, got.BodySha256},
			"v2_signature":           {vector.V2Signature, got.V2Signature},
			"v2_signed_body_sha256":  {vector.V2SignedBodySha256, got.V2SignedBodySha256},
			"v3_message":             {vector.V3Message, got.V3Message},
			"v3_signature":           {vector.V3Signature, got.V3Signature},
			"v3_signed_body_sha256":  {vector.V3SignedBodySha256, got.V3SignedBodySha256},
			"v2_signature_over_hash": {vector.V2SignatureOverHash, got.V2SignatureOverHash},
		} {
			if !bytes.Equal(pair[0], pair[1]) {
				t.Errorf("%s: %s moved: this leg computes other bytes than testdata/record/agent_signed.json holds", vector.Name, name)
			}
		}
	}

	// through the reader's open, each signed body under a certificate the identity key signs for this subkey
	identityKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x12}, bridge.SigningSeedByteCount))
	writerId := Id(bytes.Repeat([]byte{0x11}, len(Id{})))
	const timeMillis = 1762387200000
	certBody, err := proto.Marshal(&protocol.AgentCert{
		SidecarId: writerId.Bytes(), AgentId: file.AgentId, PublicKey: publicKey, NotAfterMs: timeMillis + 24*60*60*1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := proto.Marshal(&bridge.Signed{
		Body:      certBody,
		SignerId:  writerId.Bytes(),
		Signature: testRecordSigningKey(identityKey).Sign(AgentCertPurpose, bridge.SignedType_SIGNED_AGENT_CERT, certBody),
		Type:      uint32(bridge.SignedType_SIGNED_AGENT_CERT),
	})
	if err != nil {
		t.Fatal(err)
	}
	headerBytes, err := proto.Marshal(&protocol.RecordHeader{
		EntryId: entryId.Bytes(), LogId: logId.Bytes(), WriterSidecarId: writerId.Bytes(), Seq: 1, PrevSha256: make([]byte, sha256.Size),
		Kind: uint32(RecordKindNote), TimeMillis: timeMillis, Source: uint32(RecordSourceAgent),
		AgentSource: uint32(RecordAgentSourceAsserted), AgentId: file.AgentId, Tainted: true,
		BodyCommitment: make([]byte, sha256.Size), PolicyVersion: 7,
	})
	if err != nil {
		t.Fatal(err)
	}
	header, err := ParseStoredRecordHeader(headerBytes)
	if err != nil {
		t.Fatal(err)
	}
	identityPublicKey := identityKey.Public().(ed25519.PublicKey)
	for _, vector := range computed.Vectors {
		body := vector.body()
		changed := append(bytes.Clone(body), '!')
		for _, c := range []struct {
			name      string
			body      []byte
			signature []byte
			version   uint32
			want      RecordAgentProvenance
		}{
			{name: "version 3 at its own version", body: body, signature: vector.V3Signature, version: 3, want: RecordAgentProvenanceVerified},
			{name: "version 2 at its own version", body: body, signature: vector.V2Signature, version: 2, want: RecordAgentProvenanceVerified},
			{name: "version 2 over the hash at its own version", body: vector.BodySha256, signature: vector.V2SignatureOverHash, version: 2, want: RecordAgentProvenanceVerified},
			{name: "version 3 presented as version 2 over its 32-byte hash", body: vector.BodySha256, signature: vector.V3Signature, version: 2, want: RecordAgentProvenanceInvalid},
			{name: "version 2 over the hash presented as version 3 over the body", body: body, signature: vector.V2SignatureOverHash, version: 3, want: RecordAgentProvenanceInvalid},
			{name: "version 3 read as version 2", body: body, signature: vector.V3Signature, version: 2, want: RecordAgentProvenanceInvalid},
			{name: "version 2 read as version 3", body: body, signature: vector.V2Signature, version: 3, want: RecordAgentProvenanceInvalid},
			{name: "version 3 over a body changed after signing", body: changed, signature: vector.V3Signature, version: 3, want: RecordAgentProvenanceInvalid},
			{name: "version 2 over a body changed after signing", body: changed, signature: vector.V2Signature, version: 2, want: RecordAgentProvenanceInvalid},
		} {
			committed := testRecordAgentSignedBody(t, c.body, file.AgentId, keyId[:], c.signature, cert)
			opened, err := RecordAgentBodyOpen(header, committed, c.version, identityPublicKey, nil)
			if err != nil || opened.Provenance != c.want || !bytes.Equal(opened.Body, c.body) {
				t.Errorf("%s: %s reads %+v, not %q: %v", vector.Name, c.name, opened, c.want, err)
			}
		}
	}
}
