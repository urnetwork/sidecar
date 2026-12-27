//go:build !js && !ios_extension

// An agent's session body past 1 MiB signed and sealed at RecordEntry.version 3 within the iOS working set (owner
// decision 815's follow-up 17; D-RECORD-17; R-EVS-14): the writer streams the body through its SHA-256 for the
// agent's subkey to sign, then through the seal as a view inside the AgentSignedBody's framing, and pushes it from
// its journal-body file, the heap growing under 4 MiB. The code before read the body whole to sign it, pure Ed25519
// over log_id || entry_id || body at version 2, then marshaled the AgentSignedBody around it and sealed it whole,
// holding it several times over. The js leg opens no files and runs no child, and the ios_extension legs sign no agent
// bodies, so it stays off them.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"sync"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// One agent's subkey as Sidecar.SignProvenance signs with it, keeping what it was asked to sign; no certificate, so a
// reader would read the agent asserted.
type testRecordAgentSigner struct {
	agentId Id
	key     ed25519.PrivateKey

	stateLock sync.Mutex
	purposes  []string
	messages  [][]byte
}

func newTestRecordAgentSigner() *testRecordAgentSigner {
	return &testRecordAgentSigner{
		agentId: Id(bytes.Repeat([]byte{0xa1}, len(Id{}))),
		key:     ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize)),
	}
}

// RecordAgentSignFunction.
func (self *testRecordAgentSigner) sign(agentId Id, purpose string, message []byte) (*AgentProvenanceSignature, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.purposes = append(self.purposes, purpose)
	self.messages = append(self.messages, bytes.Clone(message))
	keyId := sha256.Sum256(self.key.Public().(ed25519.PublicKey))
	return &AgentProvenanceSignature{
		AgentId:   agentId,
		KeyId:     keyId[:],
		Signature: ed25519.Sign(self.key, AgentProvenanceSignedBytes(purpose, message)),
	}, nil
}

// A session_blob of 6 MiB from a source on disk, filed by an agent through a writer with a subkey: the body streams
// through its SHA-256 and the subkey signs log_id || entry_id || that hash under record-agent-hash, once; the entry
// seals at version 3, its commitment over the AgentSignedBody framed around the body, which the push carries from its
// journal-body file and which checks as it streams by. The heap grows under the iOS working set.
func TestRecordWriterSignsALargeAgentSessionBodyAsItStreams(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const contentByteCount = 6 * 1024 * 1024
	world := newTestRecordBodyWorld()
	store := evsTestDiskStore(t)
	content := testRecordBodyContent(t, store, contentByteCount)
	signer := newTestRecordAgentSigner()
	record := world.recordWith(t, store, func(args *SidecarRecordArgs) {
		args.SignProvenance = func(agentId Id, purpose string, message []byte, _ int64) (*AgentProvenanceSignature, error) {
			return signer.sign(agentId, purpose, message)
		}
	})
	draft := testRecordBodyDraft(content)
	draft.AgentId = &signer.agentId
	var appendErr, flushErr error
	growth := evsHeapGrowthWhile(t, func() {
		if _, appendErr = record.Writer().Append(draft); appendErr != nil {
			return
		}
		flushErr = record.Flush(t.Context())
	})
	t.Logf("an agent's session_blob of %d bytes signed, sealed and pushed: the heap grew %d bytes", contentByteCount, growth)
	if appendErr != nil || flushErr != nil {
		t.Fatalf("append %v, push %v", appendErr, flushErr)
	}
	pushes := world.streams.pushes
	if len(pushes) != 1 || len(pushes[0].entries) != 1 || len(pushes[0].bodies) != 1 {
		t.Fatalf("%d pushes, not one carrying the entry and its body", len(pushes))
	}
	path, err := RecordBodyPath(1)
	if err != nil {
		t.Fatal(err)
	}
	checked, opening := pushes[0].bodies[path], world.streams.openings[1]
	if checked == nil || checked.err != nil || opening == nil {
		t.Fatalf("the agent's body at %s: %+v", path, checked)
	}
	if opening.version != recordEntryVersionAgentHash {
		t.Fatalf("the agent's entry sealed at version %d", opening.version)
	}

	// signed once, under version 3's tag, over log_id || entry_id || SHA-256 of the body as stored
	stored := testRecordBodyStored(t, content)
	storedSha256, err := recordSourceSha256(stored)
	if err != nil {
		t.Fatal(err)
	}
	header := opening.header.Header
	message := RecordAgentBodyHashMessage(recordIdOf(header.GetLogId()), recordIdOf(header.GetEntryId()), storedSha256)
	if len(signer.messages) != 1 || signer.purposes[0] != AgentProvenancePurposeRecordHash || !bytes.Equal(signer.messages[0], message) {
		t.Fatalf("the subkey signed %d messages, not log_id || entry_id || SHA-256(body) under record-agent-hash once", len(signer.messages))
	}
	signature := ed25519.Sign(signer.key, AgentProvenanceSignedBytes(AgentProvenancePurposeRecordHash, message))

	// the commitment covers the AgentSignedBody around the body as proto.Marshal writes it, and the body sealed that
	keyId := sha256.Sum256(signer.key.Public().(ed25519.PublicKey))
	framing := newRecordAgentFraming(stored.Size(), signer.agentId.Bytes(), keyId[:], signature, nil)
	signedBody := framing.aroundSource(stored)
	if !bytes.Equal(testRecordCommitmentOf(t, opening.salt, signedBody), header.GetBodyCommitment()) {
		t.Error("the entry commits to other bytes than the AgentSignedBody around its body")
	}
	if sealedByteCount := int64(RecordSealNonceByteCount) + signedBody.Size() + chacha20poly1305.Overhead; checked.byteCount != sealedByteCount {
		t.Errorf("the body sealed %d bytes, not %d", checked.byteCount, sealedByteCount)
	}
	testRecordBodyFilesGone(t, store, recordJournalBodyDirectory)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the writer grew the heap %d bytes", growth)
	}
}
