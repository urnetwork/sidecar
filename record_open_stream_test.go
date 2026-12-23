//go:build !js && !ios_extension

// record_open_stream.go's streamed open and the readers that take it (owner decision 815's follow-up 17; D-RECORD-17;
// D-MCP-40): RecordOpenStream opens what RecordOpen opens and refuses what it refuses; an AgentSignedBody read from
// its framing reads as proto.Unmarshal reads it; a version-3 body is verified by its hash as it streams through the
// reader, an Opening and a packet's step 4, the heap growing under §11.15's 4 MiB where the whole open grows by the
// body; and neither version's signature passes as the other's. The js leg opens no files and runs no child, and the
// ios_extension legs link no agent subkeys, so it stays off them.

package sidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A writer, its identity key, and an agent whose subkey its identity certified, sealing entries by hand.
type testOpenStreamWorld struct {
	store    SidecarStore
	logId    Id
	writerId Id
	identity ed25519.PrivateKey
	agentId  Id
	subkey   ed25519.PrivateKey
	time     time.Time
	sealed   int
}

func newTestOpenStreamWorld(store SidecarStore) *testOpenStreamWorld {
	return &testOpenStreamWorld{
		store:    store,
		logId:    Id(bytes.Repeat([]byte{0x44}, 16)),
		writerId: Id(bytes.Repeat([]byte{0x11}, 16)),
		identity: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x12}, bridge.SigningSeedByteCount)),
		agentId:  Id(bytes.Repeat([]byte{0xa1}, 16)),
		subkey:   ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, ed25519.SeedSize)),
		time:     time.UnixMilli(1762387200000),
	}
}

// One sealed entry: its header, its sealed body in a blob of the store's, past any budget so on disk, and its keys.
type testOpenStreamEntry struct {
	header       *StoredRecordHeader
	signedHeader []byte
	sealed       *Blob
	key          []byte
	salt         []byte
	version      uint32
}

// The agent's certificate naming the writer, with no signature of its own: the header's double signature covers it
// (owner decision 821).
func (self *testOpenStreamWorld) cert(t *testing.T) []byte {
	t.Helper()
	cert, err := proto.Marshal(&protocol.AgentCert{
		SidecarId:  self.writerId.Bytes(),
		AgentId:    self.agentId.Bytes(),
		PublicKey:  self.subkey.Public().(ed25519.PublicKey),
		NotAfterMs: self.time.Add(24 * time.Hour).UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// Seals stored, kind's body as stored, at version: at 1 as itself, at 2 and 3 inside an AgentSignedBody whose subkey
// signs as signAs says, 2 over the body whole, 3 over its SHA-256, each under its own tag. The plaintext streams
// through the seal (recordSealBody), so nothing here is whole but a version-2 body's signed message.
func (self *testOpenStreamWorld) entry(t *testing.T, kind RecordKind, version uint32, signAs uint32, stored BlobSource) *testOpenStreamEntry {
	t.Helper()
	self.sealed += 1
	entryId := Id(bytes.Repeat([]byte{byte(self.sealed)}, 16))
	plaintext := stored
	agentSource := RecordAgentSourceNone
	var agentId []byte
	if version != recordEntryVersion {
		agentSource, agentId = RecordAgentSourceAsserted, self.agentId.Bytes()
		purpose := AgentProvenancePurposeRecordHash
		var message []byte
		if signAs == recordEntryVersionAgent {
			whole, err := RecordStreamBytes(stored)
			if err != nil {
				t.Fatal(err)
			}
			purpose, message = AgentProvenancePurposeRecord, RecordAgentBodyMessage(self.logId, entryId, whole)
		} else {
			bodySha256, err := recordSourceSha256(stored)
			if err != nil {
				t.Fatal(err)
			}
			message = RecordAgentBodyHashMessage(self.logId, entryId, bodySha256)
		}
		keyId := sha256.Sum256(self.subkey.Public().(ed25519.PublicKey))
		signature := ed25519.Sign(self.subkey, AgentProvenanceSignedBytes(purpose, message))
		plaintext = newRecordAgentFraming(stored.Size(), self.agentId.Bytes(), keyId[:], signature, self.cert(t)).aroundSource(stored)
	}
	key := bytes.Repeat([]byte{0x4b, byte(self.sealed)}, RecordKeyByteCount/2)
	salt := bytes.Repeat([]byte{0x5a, byte(self.sealed)}, RecordSaltByteCount/2)
	nonce := bytes.Repeat([]byte{0x4e}, RecordSealNonceByteCount)
	name := fmt.Sprintf("open-stream-test-%d", self.sealed)
	file, commitment, err := recordSealBody(self.store, name, plaintext, key, salt, nonce, recordSealAad(self.logId[:], entryId[:]))
	if err != nil {
		t.Fatal(err)
	}
	sealed := func() *Blob {
		reader, err := self.store.Open(file.name)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		blob, err := CopyToBlob(self.store, nil, reader, -1)
		if err != nil {
			t.Fatal(err)
		}
		return blob
	}()
	self.store.Remove(file.name)
	t.Cleanup(func() { sealed.Close() })
	headerBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.RecordHeader{
		EntryId: entryId.Bytes(), LogId: self.logId.Bytes(), WriterSidecarId: self.writerId.Bytes(), Seq: uint64(self.sealed),
		PrevSha256: make([]byte, 32), Kind: uint32(kind), TimeMillis: self.time.UnixMilli(), Source: uint32(RecordSourceObserved),
		BodyCommitment: commitment[:], AgentId: agentId, AgentSource: uint32(agentSource),
	})
	if err != nil {
		t.Fatal(err)
	}
	header, err := ParseStoredRecordHeader(headerBytes)
	if err != nil {
		t.Fatal(err)
	}
	signedHeader, err := proto.Marshal(&bridge.Signed{
		Body:      headerBytes,
		SignerId:  self.writerId.Bytes(),
		Signature: testRecordSigningKey(self.identity).Sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, headerBytes),
		Type:      uint32(bridge.SignedType_SIGNED_RECORD_HEADER),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &testOpenStreamEntry{header: header, signedHeader: signedHeader, sealed: sealed, key: key, salt: salt, version: version}
}

// The writer's identity key as the reader's state admits it.
type testOpenStreamAuth struct {
	RecordAuthUnavailable
	world *testOpenStreamWorld
}

func (self testOpenStreamAuth) IdentityKey(sidecarId Id) []byte {
	if sidecarId == self.world.writerId {
		return testIdentityPublicKey(self.world.identity)
	}
	return nil
}

// A reader of the world's log on its store, whose alarms land in alarms.
func (self *testOpenStreamWorld) reader(alarms *[]SidecarRecordAlarm) *RecordReader {
	return NewRecordReader(&RecordReaderArgs{
		SidecarId: Id(bytes.Repeat([]byte{0x22}, 16)),
		Store:     self.store,
		Auth:      func() RecordAuthView { return testOpenStreamAuth{world: self} },
		Alarm: func(alarm *RecordAlarm) {
			*alarms = append(*alarms, alarm.Reason)
		},
		AgentSubkeys: DefaultSidecarAgentSubkeySettings(),
	})
}

// The reader's step 5 for entry, as a fetched body-apart copy reaches it.
func (self *testOpenStreamWorld) open(t *testing.T, reader *RecordReader, entry *testOpenStreamEntry) (*RecordReadEntry, error) {
	t.Helper()
	read := &RecordReadEntry{LogId: self.logId, Header: entry.header, State: RecordEntryLive}
	row, err := RecordSlotRowJoin(entry.key, entry.salt)
	if err != nil {
		t.Fatal(err)
	}
	fields := &recordEntryFields{keyIndex: 3, version: entry.version}
	err = reader.openBody(self.logId, self.writerId, read, fields, entry.sealed, map[uint32][]byte{3: row}, true)
	return read, err
}

// A session_blob of content's bytes as the writer stores it, a view around content.
func testOpenStreamSessionBlob(t *testing.T, content BlobSource) BlobSource {
	t.Helper()
	return testRecordBodyStored(t, content)
}

// RecordOpenStream opens to the bytes RecordOpen opens to at sizes about the chunk's, and refuses as RecordOpen does
// a ciphertext or a tag changed, a body moved to another entry, a salt that does not commit, and a body too short to
// hold its nonce and tag.
func TestRecordOpenStreamIsRecordOpen(t *testing.T) {
	store := testRecordStore(t)
	logId := Id(bytes.Repeat([]byte{0x44}, 16))
	entryId := Id(bytes.Repeat([]byte{0x01}, 16))
	otherId := Id(bytes.Repeat([]byte{0x02}, 16))
	key := bytes.Repeat([]byte{0x4b}, RecordKeyByteCount)
	salt := bytes.Repeat([]byte{0x5a}, RecordSaltByteCount)
	otherSalt := bytes.Repeat([]byte{0x5b}, RecordSaltByteCount)
	nonce := bytes.Repeat([]byte{0x4e}, RecordSealNonceByteCount)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	headerOf := func(id Id, body []byte) *StoredRecordHeader {
		commitment, err := RecordBodyCommitment(salt, body)
		if err != nil {
			t.Fatal(err)
		}
		headerBytes, err := proto.Marshal(&protocol.RecordHeader{
			EntryId: id.Bytes(), LogId: logId.Bytes(), WriterSidecarId: logId.Bytes(), Seq: 1, PrevSha256: make([]byte, 32),
			Kind: uint32(RecordKindNote), TimeMillis: 1, Source: uint32(RecordSourceObserved), BodyCommitment: commitment[:],
		})
		if err != nil {
			t.Fatal(err)
		}
		header, err := ParseStoredRecordHeader(headerBytes)
		if err != nil {
			t.Fatal(err)
		}
		return header
	}
	for _, byteCount := range []int{0, 1, 15, 16, 17, 1000, blobChunkByteCount - 1, blobChunkByteCount, blobChunkByteCount + 1, 3*blobChunkByteCount + 7} {
		body := make([]byte, byteCount)
		for i := range body {
			body[i] = byte(i * 7)
		}
		header := headerOf(entryId, body)
		sealed := append(bytes.Clone(nonce), aead.Seal(nil, nonce, body, recordSealAad(logId[:], entryId[:]))...)
		both := func(label string, header *StoredRecordHeader, sealed []byte, salt []byte) {
			t.Helper()
			whole, wholeErr := RecordOpen(header, sealed, key, salt)
			// a budget smaller than the body, so a large one goes to the store
			streamed, streamErr := RecordOpenStream(header, BlobOf(sealed), key, salt, store, NewBlobBudget(blobChunkByteCount))
			if (wholeErr == nil) != (streamErr == nil) || (wholeErr != nil && !errors.Is(streamErr, ErrRecordBodyInvalid)) {
				t.Fatalf("%d bytes, %s: RecordOpen %v, RecordOpenStream %v", byteCount, label, wholeErr, streamErr)
			}
			if streamErr != nil {
				return
			}
			defer streamed.Close()
			got, err := RecordStreamBytes(streamed)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, whole) {
				t.Fatalf("%d bytes, %s: the streamed open is other bytes", byteCount, label)
			}
		}
		both("as sealed", header, sealed, salt)
		changed := bytes.Clone(sealed)
		changed[len(changed)-1] ^= 1
		both("its tag changed", header, changed, salt)
		if 0 < byteCount {
			changed = bytes.Clone(sealed)
			changed[RecordSealNonceByteCount+byteCount/2] ^= 1
			both("its ciphertext changed", header, changed, salt)
		}
		both("moved to another entry", headerOf(otherId, body), sealed, salt)
		both("under another salt", header, sealed, otherSalt)
		both("cut short", header, sealed[:RecordSealNonceByteCount+chacha20poly1305.Overhead-1], salt)
	}
}

// An AgentSignedBody read from its framing is what proto.Unmarshal reads: fields in any order, one repeated with the
// last standing, a known field in another wire type and an unknown field kept apart; framing that does not parse is
// refused by both.
func TestRecordOpenStreamAgentFramingIsTheMessage(t *testing.T) {
	field := func(b []byte, number protowire.Number, value string) []byte {
		b = protowire.AppendTag(b, number, protowire.BytesType)
		return protowire.AppendString(b, value)
	}
	cases := map[string][]byte{
		"in order":            field(field(field(field(field(nil, 1, "body"), 2, "agent"), 3, "key"), 4, "sig"), 5, "cert"),
		"out of order":        field(field(field(nil, 5, "cert"), 2, "agent"), 1, "body"),
		"repeated":            field(field(field(nil, 1, "first"), 2, "a"), 1, "second"),
		"other wire type":     protowire.AppendVarint(protowire.AppendTag(field(nil, 1, "body"), 2, protowire.VarintType), 7),
		"unknown":             field(field(nil, 9, "later"), 1, "body"),
		"fixed":               protowire.AppendFixed64(protowire.AppendTag(field(nil, 1, "body"), 8, protowire.Fixed64Type), 1),
		"empty":               {},
		"cut short":           field(nil, 1, "body")[:4],
		"group":               protowire.AppendTag(nil, 1, protowire.StartGroupType),
		"field 0":             protowire.AppendTag(nil, 0, protowire.BytesType),
		"length past the end": append(protowire.AppendTag(nil, 1, protowire.BytesType), 0x7f),
	}
	for name, encoded := range cases {
		want := &protocol.AgentSignedBody{}
		wantErr := proto.Unmarshal(encoded, want)
		parsed, err := recordAgentBodyParse(BlobOf(encoded), 1024)
		if (wantErr == nil) != (err == nil) {
			t.Fatalf("%s: proto.Unmarshal %v, the framing %v", name, wantErr, err)
		}
		if err != nil {
			if !errors.Is(err, ErrRecordBodyInvalid) {
				t.Fatalf("%s: %v", name, err)
			}
			continue
		}
		body, err := RecordStreamBytes(parsed.body)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(body, want.GetBody()) || !bytes.Equal(parsed.agentId, want.GetAgentId()) || !bytes.Equal(parsed.keyId, want.GetKeyId()) ||
			!bytes.Equal(parsed.signature, want.GetSignature()) || !bytes.Equal(parsed.agentCert, want.GetAgentCert()) {
			t.Fatalf("%s: the framing read other fields than proto.Unmarshal", name)
		}
	}
	if _, err := recordAgentBodyParse(BlobOf(field(nil, 5, string(make([]byte, 1025)))), 1024); !errors.Is(err, ErrRecordBodyInvalid) {
		t.Fatalf("a certificate past the field bound read: %v", err)
	}
}

// Each version verifies at its own version, through the reader and an Opening, and neither passes as the other: a
// version-3 signature read as 2, and a version-2 one read as 3, are invalid, never attributed, and alarm bad_entry.
// A version-2 body past ReadAgentVersion2ByteCount does not read at all.
func TestRecordOpenStreamVersionsRefuseEachOther(t *testing.T) {
	store := testRecordStore(t)
	world := newTestOpenStreamWorld(store)
	stored := testOpenStreamSessionBlob(t, BlobOf(bytes.Repeat([]byte("piece "), 1000)))
	for _, c := range []struct {
		name            string
		version, signAs uint32
		want            RecordAgentProvenance
	}{
		{name: "version 3", version: recordEntryVersionAgentHash, signAs: recordEntryVersionAgentHash, want: RecordAgentProvenanceVerified},
		{name: "version 2", version: recordEntryVersionAgent, signAs: recordEntryVersionAgent, want: RecordAgentProvenanceVerified},
		{name: "version 3 read as 2", version: recordEntryVersionAgent, signAs: recordEntryVersionAgentHash, want: RecordAgentProvenanceInvalid},
		{name: "version 2 read as 3", version: recordEntryVersionAgentHash, signAs: recordEntryVersionAgent, want: RecordAgentProvenanceInvalid},
	} {
		entry := world.entry(t, RecordKindSessionBlob, c.version, c.signAs, stored)
		alarms := []SidecarRecordAlarm{}
		read, err := world.open(t, world.reader(&alarms), entry)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if read.BodyInvalid || read.AgentProvenance != c.want || read.Body == nil {
			t.Fatalf("%s: the reader read %s, invalid %t", c.name, read.AgentProvenance, read.BodyInvalid)
		}
		if (c.want == RecordAgentProvenanceInvalid) != (len(alarms) == 1 && alarms[0] == SidecarRecordAlarmBadEntry) {
			t.Fatalf("%s: alarms %v", c.name, alarms)
		}
		opened, err := VerifyRecordOpeningSource(entry.signedHeader, read.Salt, read.CommittedSource(), c.version)
		if err != nil {
			t.Fatal(err)
		}
		_, provenance, err := opened.KindBodySource(testIdentityPublicKey(world.identity), DefaultSidecarAgentSubkeySettings(), nil)
		if err != nil || provenance != c.want {
			t.Fatalf("%s: the opening read %s, %v", c.name, provenance, err)
		}
	}
	settings := defaultSidecarRecordSettings()
	settings.ReadAgentVersion2ByteCount = 1024
	entry := world.entry(t, RecordKindSessionBlob, recordEntryVersionAgent, recordEntryVersionAgent, stored)
	reader := world.reader(&[]SidecarRecordAlarm{})
	reader.settings = settings
	read, err := world.open(t, reader, entry)
	if err != nil || !read.BodyInvalid {
		t.Fatalf("a version-2 body past its bound read: invalid %t, %v", read.BodyInvalid, err)
	}
}

// An Opening of a version-3 session body of 6 MiB, its body in a blob on disk, verifies its commitment, its agent's
// signature over its hash and its kind's caps as it streams, the heap growing under 4 MiB.
func TestRecordOpeningStreamsAV3Body(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	store := evsTestDiskStore(t)
	world := newTestOpenStreamWorld(store)
	const byteCount = 6 * 1024 * 1024
	entry := world.entry(t, RecordKindSessionBlob, recordEntryVersionAgentHash, recordEntryVersionAgentHash,
		testOpenStreamSessionBlob(t, testRecordBodyContent(t, store, byteCount)))
	read, err := world.open(t, world.reader(&[]SidecarRecordAlarm{}), entry)
	if err != nil || read.CommittedBlob == nil {
		t.Fatalf("the entry did not read into a blob: %v", err)
	}
	defer read.CommittedBlob.Close()
	identity := testIdentityPublicKey(world.identity)
	var provenance RecordAgentProvenance
	var body BlobSource
	var openErr error
	growth := evsHeapGrowthWhile(t, func() {
		opened, err := VerifyRecordOpeningSource(entry.signedHeader, read.Salt, read.CommittedBlob, entry.version)
		if err != nil {
			openErr = err
			return
		}
		body, provenance, openErr = opened.KindBodySource(identity, DefaultSidecarAgentSubkeySettings(), nil)
	})
	t.Logf("a version-3 opening of %d bytes verified: the heap grew %d bytes", byteCount, growth)
	if openErr != nil || provenance != RecordAgentProvenanceVerified || body.Size() < byteCount {
		t.Fatalf("the opening read %s: %v", provenance, openErr)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the opening grew the heap %d bytes", growth)
	}
	// a body changed by a byte does not open its commitment
	changed, err := RecordStreamBytes(BlobSection(read.CommittedBlob, 0, 1024))
	if err != nil {
		t.Fatal(err)
	}
	changed[len(changed)-1] ^= 1
	if _, err := VerifyRecordOpeningSource(entry.signedHeader, read.Salt, BlobConcat(BlobOf(changed), BlobSection(read.CommittedBlob, 1024, read.CommittedBlob.Size())), entry.version); !errors.Is(err, ErrRecordBodyInvalid) {
		t.Fatalf("a changed body opened: %v", err)
	}
}

// A packet's step 4 verifies a version-3 opening of 6 MiB through the packet's own bytes: the commitment, the
// framing, the signature over the hash and the kind's caps stream through a view of them, so the heap grows under
// 4 MiB past the packet it holds, where the code before copied the body twice (VerifyRecordOpening's clone and the
// AgentSignedBody's unmarshal).
func TestRecordPacketVerifiesAV3BodyStreaming(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	store := evsTestDiskStore(t)
	world := newTestOpenStreamWorld(store)
	const byteCount = 6 * 1024 * 1024
	entry := world.entry(t, RecordKindSessionBlob, recordEntryVersionAgentHash, recordEntryVersionAgentHash,
		testOpenStreamSessionBlob(t, testRecordBodyContent(t, store, byteCount)))
	read, err := world.open(t, world.reader(&[]SidecarRecordAlarm{}), entry)
	if err != nil || read.CommittedBlob == nil {
		t.Fatalf("the entry did not read into a blob: %v", err)
	}
	committed, err := io.ReadAll(read.CommittedBlob.Reader())
	read.CommittedBlob.Close()
	if err != nil {
		t.Fatal(err)
	}
	opening := &protocol.Opening{Header: entry.signedHeader, Salt: read.Salt, Body: committed, Version: entry.version}
	keys := []*protocol.DisclosedKey{{
		SidecarId: world.writerId.Bytes(), Alg: uint32(bridge.SignedKeyAlgSigning), PublicKey: testIdentityPublicKey(world.identity),
	}}
	var verified *recordVerifyBody
	growth := evsHeapGrowthWhile(t, func() {
		verified = recordVerifyOpeningBody(keys, opening, DefaultSidecarAgentSubkeySettings())
	})
	runtime.KeepAlive(opening)
	t.Logf("a packet's version-3 opening of %d bytes verified: the heap grew %d bytes", byteCount, growth)
	if !verified.committed || verified.failure != "" || verified.provenance != RecordAgentProvenanceVerified {
		t.Fatalf("the packet's opening: committed %t, %q, %s", verified.committed, verified.failure, verified.provenance)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the packet's step 4 grew the heap %d bytes", growth)
	}
	// stated at version 2, the same opening's signature is invalid and never attributed
	opening.Version = recordEntryVersionAgent
	settings := defaultSidecarRecordSettings()
	if int64(settings.ReadAgentVersion2ByteCount) < int64(len(committed)) {
		if stated := recordVerifyOpeningBody(keys, opening, DefaultSidecarAgentSubkeySettings()); stated.failure == "" {
			t.Fatal("a version-3 opening stated as 2 read")
		}
	}
}

// An export line with a version-3 blob body of 6 MiB, held in its blob past ReadBodyByteCount, is the canonical line
// the whole body would make, its body streamed into it as base64 as it is written, the heap growing under 4 MiB
// where the line made whole would hold the body and its base64 (owner decision 815's follow-up 17).
func TestRecordExportStreamsABodyPastTheWorkingSet(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	store := evsTestDiskStore(t)
	world := newTestOpenStreamWorld(store)
	const byteCount = 6 * 1024 * 1024
	content := testRecordBodyContent(t, store, byteCount)
	prefix, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.BlobBody{Path: "a/file", Sha256: bytes.Repeat([]byte{0x70}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	prefix = protowire.AppendTag(prefix, 2, protowire.BytesType)
	prefix = protowire.AppendVarint(prefix, uint64(byteCount))
	entry := world.entry(t, RecordKindBlob, recordEntryVersionAgentHash, recordEntryVersionAgentHash, BlobConcat(BlobOf(prefix), content))
	read, err := world.open(t, world.reader(&[]SidecarRecordAlarm{}), entry)
	if err != nil || read.BodyInvalid || read.CommittedBlob == nil {
		t.Fatalf("the entry did not read into a blob: invalid %t, %v", read.BodyInvalid, err)
	}
	defer read.CommittedBlob.Close()
	read.SignedBytes = entry.signedHeader
	export := &RecordExport{}
	args := &RecordExportArgs{LogId: world.logId, Bodies: true, Format: RecordExportFormatJsonl, Confirmed: true}
	lines, err := export.lines(nil, args, []*RecordReadEntry{read}, nil)
	if err != nil || len(lines) != 1 || lines[0].body == nil {
		t.Fatalf("the line does not stream its body: %v", err)
	}
	streamed := sha256.New()
	var writeErr error
	growth := evsHeapGrowthWhile(t, func() {
		writeErr = recordExportWriteLines(streamed, lines)
	})
	t.Logf("an export line with a %d-byte body written: the heap grew %d bytes", byteCount, growth)
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the export line grew the heap %d bytes", growth)
	}
	// the same line made whole
	whole, err := RecordStreamBytes(read.CommittedBlob)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := recordExportLine(read, true, "")
	line["body"] = base64.StdEncoding.EncodeToString(whole)
	encoded, err := recordExportCanonical(line)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(append(encoded, '\n'))
	if !bytes.Equal(streamed.Sum(nil), want[:]) {
		t.Error("the streamed line is not the canonical line of the whole body")
	}
}

// A person's redaction list reads a body past ReadBodyByteCount too: one that holds none of its values streams its
// opening as it does without a list, and one that does leaves with the value's marker and no opening. A single large file
// in the record is no reason to refuse the whole export.
func TestRecordExportChecksABodyPastTheWorkingSetAgainstTheList(t *testing.T) {
	store := evsTestDiskStore(t)
	world := newTestOpenStreamWorld(store)
	const value = "example-operator"
	text := bytes.Repeat([]byte("Every hall of the tour and its seats.\n"), defaultSidecarRecordSettings().ReadBodyByteCount/38+1)
	text = append(text, "Ask "+value+" for the keys.\n"...)
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.BlobBody{Path: "tour/halls.txt", Content: text, Size: uint64(len(text))})
	if err != nil {
		t.Fatal(err)
	}
	entry := world.entry(t, RecordKindBlob, recordEntryVersionAgentHash, recordEntryVersionAgentHash, BlobOf(body))
	read, err := world.open(t, world.reader(&[]SidecarRecordAlarm{}), entry)
	if err != nil || read.BodyInvalid || read.CommittedBlob == nil || read.Body != nil {
		t.Fatalf("the entry did not read into a blob: invalid %t, %v", read.BodyInvalid, err)
	}
	defer read.CommittedBlob.Close()
	read.SignedBytes = entry.signedHeader
	list, err := NewRedactionList(nil)
	if err != nil {
		t.Fatal(err)
	}
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	written := func(redactor *Redactor) []byte {
		t.Helper()
		args := &RecordExportArgs{LogId: world.logId, Bodies: true, Format: RecordExportFormatJsonl, Confirmed: true, Redactor: redactor}
		lines, err := (&RecordExport{}).lines(nil, args, []*RecordReadEntry{read}, nil)
		if err != nil {
			t.Fatalf("export the large body: %v", err)
		}
		var out bytes.Buffer
		if err := recordExportWriteLines(&out, lines); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	plain := written(nil)
	if !bytes.Equal(written(redactor), plain) {
		t.Error("a list with nothing to mask changed the line")
	}
	if _, err := list.Redact([]byte(value)); err != nil {
		t.Fatal(err)
	}
	masked := written(redactor)
	line := map[string]any{}
	if err := json.Unmarshal(masked, &line); err != nil {
		t.Fatal(err)
	}
	if line["body"] != nil || line["salt"] != nil || line["fields"] == nil || line["redacted"] != float64(1) {
		t.Errorf("the masked line keeps an opening, or has no fields: body %t, salt %t, redacted %v", line["body"] != nil, line["salt"] != nil, line["redacted"])
	}
	if bytes.Contains(masked, []byte(hex.EncodeToString([]byte(value)))) || bytes.Contains(masked, []byte(value)) {
		t.Error("the masked line holds the value")
	}
}

// An export whose second line streams a version-3 blob body past ReadBodyByteCount gives that line whole to a caller
// whose answer holds it whole, as the daemon's record.export reply does (WholeLines): the canonical line of the whole
// body, beside the first line as made, and the bytes WriteLines streams. An export of whole lines alone, as a pi
// export's are, writes them too, and a line whose blob has closed fails rather than go missing.
func TestRecordExportedWholeLinesAreTheStreamedLines(t *testing.T) {
	store := evsTestDiskStore(t)
	world := newTestOpenStreamWorld(store)
	const byteCount = 3 * 1024 * 1024 / 2
	blobBody := func(content []byte) []byte {
		stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.BlobBody{Path: "a/file", Sha256: bytes.Repeat([]byte{0x70}, 32), Content: content})
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	prefix := blobBody(nil)
	prefix = protowire.AppendTag(prefix, 2, protowire.BytesType)
	prefix = protowire.AppendVarint(prefix, uint64(byteCount))
	reader := world.reader(&[]SidecarRecordAlarm{})
	smallEntry := world.entry(t, RecordKindBlob, recordEntryVersion, recordEntryVersion, BlobOf(blobBody([]byte("a small file"))))
	small, err := world.open(t, reader, smallEntry)
	if err != nil || small.BodyInvalid || small.Body == nil || small.CommittedBlob != nil {
		t.Fatalf("the small entry did not read whole: invalid %t, %v", small.BodyInvalid, err)
	}
	small.SignedBytes = smallEntry.signedHeader
	largeEntry := world.entry(t, RecordKindBlob, recordEntryVersionAgentHash, recordEntryVersionAgentHash,
		BlobConcat(BlobOf(prefix), testRecordBodyContent(t, store, byteCount)))
	large, err := world.open(t, reader, largeEntry)
	if err != nil || large.BodyInvalid || large.CommittedBlob == nil {
		t.Fatalf("the large entry did not read into a blob: invalid %t, %v", large.BodyInvalid, err)
	}
	defer large.CommittedBlob.Close()
	large.SignedBytes = largeEntry.signedHeader
	args := &RecordExportArgs{LogId: world.logId, Bodies: true, Format: RecordExportFormatJsonl, Confirmed: true}
	outs, err := (&RecordExport{}).lines(nil, args, []*RecordReadEntry{small, large}, nil)
	if err != nil || len(outs) != 2 || outs[0].body != nil || outs[1].body == nil {
		t.Fatalf("the lines: %d, %v", len(outs), err)
	}
	exported := &RecordExported{outs: outs}
	whole, err := exported.WholeLines()
	if err != nil || len(whole) != 2 {
		t.Fatalf("the lines whole: %d, %v", len(whole), err)
	}
	committed, err := RecordStreamBytes(large.CommittedBlob)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := recordExportLine(large, true, "")
	line["body"] = base64.StdEncoding.EncodeToString(committed)
	want, err := recordExportCanonical(line)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(whole[0], outs[0].whole) || !bytes.Equal(whole[1], want) {
		t.Fatal("a line whole is not the canonical line of its entry")
	}
	wantWritten := append(bytes.Join(whole, []byte("\n")), '\n')
	written := &bytes.Buffer{}
	if err := exported.WriteLines(written); err != nil || !bytes.Equal(written.Bytes(), wantWritten) {
		t.Fatalf("WriteLines did not write the lines whole: %v", err)
	}
	// whole lines alone, as a pi export makes them
	pi := &RecordExported{Lines: whole}
	written.Reset()
	if err := pi.WriteLines(written); err != nil || !bytes.Equal(written.Bytes(), wantWritten) {
		t.Fatalf("an export of whole lines alone wrote %d bytes: %v", written.Len(), err)
	}
	if lines, err := pi.WholeLines(); err != nil || len(lines) != 2 || !bytes.Equal(lines[1], want) {
		t.Fatalf("an export of whole lines alone: %d, %v", len(lines), err)
	}
	if lines, err := (&RecordExported{outs: []*recordExportOut{}}).WholeLines(); err != nil || len(lines) != 0 {
		t.Fatalf("an empty export: %d, %v", len(lines), err)
	}
	// a blob closed under the export: an error, never a reply without the line
	large.CommittedBlob.Close()
	if lines, err := exported.WholeLines(); !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("a line whose blob closed: %d lines, %v", len(lines), err)
	}
}
