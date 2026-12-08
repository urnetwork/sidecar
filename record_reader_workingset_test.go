//go:build !js && !ios_extension

// The reader's working set for a body past ReadBodyByteCount (owner decision 815's follow-up 17; D-RECORD-17;
// D-MCP-40; §22.9's memory row): a version-3 agent's body streams through its open, its commitment, its framing and
// its hash, checked without being held, on record_open_stream_test.go's hand-sealed entries. The js leg opens no files
// and runs no child, and the ios_extension legs link no agent subkeys, so it stays off them.

package sidecar

import (
	"crypto/ed25519"
	"crypto/sha256"
	"runtime"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The reader verifies a version-3 agent's session body of 6 MiB as it streams: open, commitment, framing, the
// subkey's signature over its hash and its kind's caps, the body left in BodyBlob, the heap growing under 4 MiB; and
// a version-3 entry of 24 MiB opens and verifies by its hash under the same bound. Opened whole, as openBody did
// before (RecordOpen of the sealed body read whole, then the AgentSignedBody unmarshaled), the 24 MiB entry grows the
// heap by more than half its size, so the probe shows the code before failing.
func TestRecordReaderVerifiesALargeAgentBodyAsItStreams(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	store := evsTestDiskStore(t)
	world := newTestOpenStreamWorld(store)
	const sessionByteCount, largeByteCount = 6 * 1024 * 1024, 24 * 1024 * 1024
	session := world.entry(t, RecordKindSessionBlob, recordEntryVersionAgentHash, recordEntryVersionAgentHash,
		testOpenStreamSessionBlob(t, testRecordBodyContent(t, store, sessionByteCount)))
	// past the kind's caps: what is measured is its open and its signature, which come before them
	largeStored := testRecordBodyContent(t, store, largeByteCount)
	large := world.entry(t, RecordKindNote, recordEntryVersionAgentHash, recordEntryVersionAgentHash, largeStored)
	alarms := []SidecarRecordAlarm{}
	reader := world.reader(&alarms)
	// the store's keys and the chunk pool warmed first
	if _, err := world.open(t, reader, session); err != nil {
		t.Fatal(err)
	}
	identity := world.identity.Public().(ed25519.PublicKey)

	var read *RecordReadEntry
	var readErr error
	growth := evsHeapGrowthWhile(t, func() {
		read, readErr = world.open(t, reader, session)
	})
	t.Logf("a version-3 session body of %d bytes read: the heap grew %d bytes", sessionByteCount, growth)
	if readErr != nil || read.BodyInvalid || read.AgentProvenance != RecordAgentProvenanceVerified || read.Body != nil || read.BodyBlob == nil {
		t.Fatalf("the session body read %s, invalid %t, held whole %t: %v", read.AgentProvenance, read.BodyInvalid, read.Body != nil, readErr)
	}
	if want := testOpenStreamSessionBlob(t, BlobOf(nil)).Size() + sessionByteCount + 3; read.BodyBlob.Size() < sessionByteCount || want < read.BodyBlob.Size() {
		t.Fatalf("the session body is %d bytes", read.BodyBlob.Size())
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the reader grew the heap %d bytes reading a %d-byte body", growth, sessionByteCount)
	}
	read.CommittedBlob.Close()

	var provenance RecordAgentProvenance
	var largeErr error
	largeGrowth := evsHeapGrowthWhile(t, func() {
		committed, err := RecordOpenStream(large.header, large.sealed, large.key, large.salt, store, NewBlobBudget(int64(reader.settings.ReadBodyByteCount)))
		if err != nil {
			largeErr = err
			return
		}
		defer committed.Close()
		opened, err := RecordAgentBodyOpenSource(large.header, committed, large.version, identity, DefaultSidecarAgentSubkeySettings(), nil)
		if err != nil {
			largeErr = err
			return
		}
		provenance = opened.Provenance
	})
	t.Logf("a version-3 entry of %d bytes opened and verified: the heap grew %d bytes", largeByteCount, largeGrowth)
	if largeErr != nil || provenance != RecordAgentProvenanceVerified {
		t.Fatalf("the large entry read %s: %v", provenance, largeErr)
	}
	if evsTestWorkingSetByteCount <= largeGrowth {
		t.Errorf("the streamed open grew the heap %d bytes for a %d-byte entry", largeGrowth, largeByteCount)
	}

	// the code before: the sealed body read whole, opened whole, the AgentSignedBody unmarshaled
	var before RecordAgentProvenance
	control := evsHeapGrowthWhile(t, func() {
		sealed, err := RecordStreamBytes(large.sealed)
		if err != nil {
			largeErr = err
			return
		}
		committed, err := RecordOpen(large.header, sealed, large.key, large.salt)
		if err != nil {
			largeErr = err
			return
		}
		signedBody := &protocol.AgentSignedBody{}
		if err := proto.Unmarshal(committed, signedBody); err != nil {
			largeErr = err
			return
		}
		bodySha256 := sha256.Sum256(signedBody.GetBody())
		message := RecordAgentBodyHashMessage(world.logId, recordIdOf(large.header.Header.GetEntryId()), bodySha256[:])
		if ed25519.Verify(world.subkey.Public().(ed25519.PublicKey), AgentProvenanceSignedBytes(AgentProvenancePurposeRecordHash, message), signedBody.GetSignature()) {
			before = RecordAgentProvenanceVerified
		}
		runtime.KeepAlive(sealed)
		runtime.KeepAlive(committed)
		runtime.KeepAlive(signedBody)
	})
	t.Logf("the same entry opened whole: the heap grew %d bytes", control)
	if largeErr != nil || before != RecordAgentProvenanceVerified {
		t.Fatalf("the whole open read %s: %v", before, largeErr)
	}
	if control < largeByteCount/2 {
		t.Errorf("the whole open grew the heap only %d bytes: the probe would not show it", control)
	}
	runtime.KeepAlive(reader)
	runtime.KeepAlive(largeStored)
}
