//go:build !js

// The writer's session bodies past 1 MiB (owner decision 815): record_seal.go's recordSealBody seals what x/crypto's
// seal does and commits as RecordBodyCommitment does, a chunk at a time into its file; a session_blob of 6 MiB from a
// source on disk goes through Append, a push with its body held, and the next push carrying that body, the heap
// growing under the iOS working set (R-EVS-14); and a journaled body and a held one each outlive their writer, read
// back from their files by the record started again on the store. The js leg opens no files and runs no child, so
// these stay off it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// recordSealBody against x/crypto's seal and RecordBodyCommitment: bodies about a chunk's edges, each file the same
// bytes, size and SHA-256, and each commitment the same.
func TestRecordSealBodyIsTheSeal(t *testing.T) {
	store := testRecordStore(t)
	logId := Id(bytes.Repeat([]byte{0x44}, 16))
	entryId := Id(bytes.Repeat([]byte{0x01}, 16))
	key := bytes.Repeat([]byte{0x4b}, RecordKeyByteCount)
	salt := bytes.Repeat([]byte{0x5a}, RecordSaltByteCount)
	nonce := bytes.Repeat([]byte{0x4e}, RecordSealNonceByteCount)
	aad := recordSealAad(logId[:], entryId[:])
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, byteCount := range []int{0, 1, 15, 16, 17, 1000, blobChunkByteCount - 1, blobChunkByteCount, blobChunkByteCount + 1, 3*blobChunkByteCount + 7} {
		body := make([]byte, byteCount)
		for i := range body {
			body[i] = byte(i * 13)
		}
		name := fmt.Sprintf("sealed/%d", byteCount)
		file, commitment, err := recordSealBody(store, name, bytes.NewReader(body), key, salt, nonce, aad)
		if err != nil {
			t.Fatalf("a body of %d bytes: %v", byteCount, err)
		}
		want := aead.Seal(bytes.Clone(nonce), nonce, body, aad)
		reader, err := store.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		wantCommitment, err := RecordBodyCommitment(salt, body)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) || file.name != name || file.byteCount != int64(len(want)) || commitment != wantCommitment {
			t.Errorf("a body of %d bytes sealed to %d bytes, %+v, not x/crypto's %d", byteCount, len(got), file, len(want))
		}
		read, err := recordReadFileBlob(store, nil, file)
		if err != nil {
			t.Fatalf("a body of %d bytes read back: %v", byteCount, err)
		}
		readBytes, err := RecordStreamBytes(read)
		read.Close()
		if err != nil || !bytes.Equal(readBytes, want) {
			t.Errorf("a body of %d bytes read back as other bytes: %v", byteCount, err)
		}
	}
}

// fuzzRecordAuth's one writer as its member's own device, which writes the member's vault, the auth's log, directly.
type testRecordVaultAuth struct {
	*fuzzRecordAuth
	memberId Id
}

func (self *testRecordVaultAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	if _, err := self.fuzzRecordAuth.At(pin); err != nil {
		return nil, err
	}
	return self, nil
}

func (self *testRecordVaultAuth) AtPosition(version uint64) (RecordAuthView, error) {
	if _, err := self.fuzzRecordAuth.AtPosition(version); err != nil {
		return nil, err
	}
	return self, nil
}

func (self *testRecordVaultAuth) Member(sidecarId Id) (Id, bool) {
	return self.memberId, sidecarId == self.writerId
}

func (self *testRecordVaultAuth) Vault(memberId Id) (Id, bool) {
	return self.logId, memberId == self.memberId
}

// A writer's own stream, read through as a binding reads each push to seal it: each entry's header, key and salt kept
// by its counter, each body checked as it streams by under its entry's, and none kept; an Append fails with each of
// fails in turn before any commits, and with each of lost once it committed. A push id that committed answers its commit
// again and changes nothing, as evs does.
type testRecordBodySink struct {
	RecordStreamsUnavailable
	fails    []error
	lost     []error
	openings map[uint64]*testRecordBodyOpening
	pushes   []*testRecordBodyPush
	// the push id of every Append, whatever it answered
	attempts []Id
	// takes each push once it committed, where it is set
	committed chan *testRecordBodyPush
}

// What opens an entry's body: its header and its slot row's key and salt, and the entry's RecordEntry.version.
type testRecordBodyOpening struct {
	header  *StoredRecordHeader
	key     []byte
	salt    []byte
	version uint32
}

// What a push that committed carried: its id, whether it had a slot, its entries' paths, its bodies' in the push's order,
// and each body's size and its check's outcome by path.
type testRecordBodyPush struct {
	pushId    Id
	slotted   bool
	entries   []string
	bodyPaths []string
	bodies    map[string]*testRecordBodyChecked
}

type testRecordBodyChecked struct {
	byteCount int64
	err       error
}

func (self *testRecordBodySink) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return []*RecordStreamHead{}, nil
}

func (self *testRecordBodySink) ReadStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	return []*RecordStreamVersion{}, nil
}

func (self *testRecordBodySink) ReadErasures(ctx context.Context, repoId Id, afterVersion uint64) ([]*RecordStreamErasure, error) {
	return []*RecordStreamErasure{}, nil
}

func (self *testRecordBodySink) Append(ctx context.Context, repoId Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	self.attempts = append(self.attempts, push.PushId)
	for index, sunk := range self.pushes {
		if sunk.pushId == push.PushId {
			return &RecordStreamCommit{Version: uint64(index + 1), TimeMillis: 1762387200000}, nil
		}
	}
	if 0 < len(self.fails) {
		err := self.fails[0]
		self.fails = self.fails[1:]
		return nil, err
	}
	rows := map[uint32][]byte{}
	for _, row := range push.SlotRows {
		rows[row.KeyIndex] = row.Row
	}
	sunk := &testRecordBodyPush{
		pushId: push.PushId, slotted: push.SlotId != (Id{}) || 0 < len(push.SlotRows), bodies: map[string]*testRecordBodyChecked{},
	}
	for _, entry := range push.Entries {
		// an entry whose body is apart, or a small one's whole
		entryBytes, err := RecordStreamBytes(entry.Entry)
		if err != nil {
			return nil, err
		}
		fields := &recordEntryFields{}
		if err := fields.parse(entryBytes); err != nil {
			return nil, err
		}
		header, _, err := recordSignedHeader(fields.signed)
		if err != nil {
			return nil, err
		}
		key, salt, err := RecordSlotRowSplit(rows[fields.keyIndex])
		if err != nil {
			return nil, err
		}
		counter, ok := RecordStreamPathCounter(entry.Path)
		if !ok {
			return nil, fmt.Errorf("an entry at %s", entry.Path)
		}
		self.openings[counter] = &testRecordBodyOpening{header: header, key: key, salt: salt, version: fields.version}
		sunk.entries = append(sunk.entries, entry.Path)
	}
	for _, body := range push.Bodies {
		counter, ok := RecordBodyPathCounter(body.Path)
		opening := self.openings[counter]
		if !ok || opening == nil {
			return nil, fmt.Errorf("a body at %s of no entry", body.Path)
		}
		sunk.bodies[body.Path] = &testRecordBodyChecked{
			byteCount: body.Body.Size(),
			err:       recordOpenCheck(opening.header, body.Body, opening.key, opening.salt),
		}
		sunk.bodyPaths = append(sunk.bodyPaths, body.Path)
	}
	self.pushes = append(self.pushes, sunk)
	if self.committed != nil {
		self.committed <- sunk
	}
	if 0 < len(self.lost) {
		err := self.lost[0]
		self.lost = self.lost[1:]
		return nil, err
	}
	return &RecordStreamCommit{Version: uint64(len(self.pushes)), TimeMillis: 1762387200000}, nil
}

// One writer of its member's vault, its streams a sink.
type testRecordBodyWorld struct {
	writerId Id
	key      ed25519.PrivateKey
	auth     *testRecordVaultAuth
	streams  *testRecordBodySink
}

func newTestRecordBodyWorld() *testRecordBodyWorld {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x12}, bridge.SigningSeedByteCount))
	writerId := Id(bytes.Repeat([]byte{0x11}, 16))
	return &testRecordBodyWorld{
		writerId: writerId,
		key:      key,
		auth: &testRecordVaultAuth{
			fuzzRecordAuth: &fuzzRecordAuth{
				pin:       &bridge.AuthPin{Version: 7, Chain: bytes.Repeat([]byte{0x07}, 32)},
				writerId:  writerId,
				logId:     Id(bytes.Repeat([]byte{0x44}, 16)),
				publicKey: testIdentityPublicKey(key),
			},
			memberId: Id(bytes.Repeat([]byte{0x22}, 16)),
		},
		streams: &testRecordBodySink{openings: map[uint64]*testRecordBodyOpening{}},
	}
}

// The writer's record on store, its vault's stream reconciled, as PrepareDirectWrites does at a start.
func (self *testRecordBodyWorld) record(t *testing.T, store SidecarStore) *SidecarRecord {
	t.Helper()
	return self.recordWith(t, store, nil)
}

// record, its args first changed by change where it is set.
func (self *testRecordBodyWorld) recordWith(t *testing.T, store SidecarStore, change func(args *SidecarRecordArgs)) *SidecarRecord {
	t.Helper()
	args := &SidecarRecordArgs{
		SidecarId:         self.writerId,
		IdentityPublicKey: testIdentityPublicKey(self.key),
		Store:             store,
		Sign:              testRecordSigner(self.writerId, self.key),
		Streams:           self.streams,
		Auth:              func() RecordAuthView { return self.auth },
		Settings:          defaultSidecarRecordSettings(),
	}
	if change != nil {
		change(args)
	}
	record, err := NewSidecarRecord(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := record.PrepareDirectWrites(t.Context()); err != nil {
		t.Fatal(err)
	}
	return record
}

// A session_blob's content of byteCount bytes in a blob of store's, past its budget so on disk.
func testRecordBodyContent(t *testing.T, store SidecarStore, byteCount int) *Blob {
	t.Helper()
	writer := NewBlobWriter(store, nil)
	piece := bytes.Repeat([]byte("a piece of a part "), 4096)
	for written := 0; written < byteCount; {
		part := piece[:min(len(piece), byteCount-written)]
		if _, err := writer.Write(part); err != nil {
			t.Fatal(err)
		}
		written += len(part)
	}
	content, err := writer.Blob()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		content.Close()
	})
	return content
}

// The session_blob draft of content, its body beside it.
func testRecordBodyDraft(content BlobSource) *RecordDraft {
	return &RecordDraft{
		Kind: RecordKindSessionBlob, Source: RecordSourceObserved, Rides: true,
		Body:        &protocol.SessionBlobBody{PartSha256: bytes.Repeat([]byte{0x70}, 32), Index: 0, Count: 1},
		BodyContent: content,
	}
}

// A note that leaves in a push of its own.
func testRecordBodyNote() *RecordDraft {
	return &RecordDraft{Kind: RecordKindNote, Source: RecordSourceObserved, NoSession: true, Body: &protocol.CoordinationBody{Text: "the turn's end"}}
}

// Fails t unless the stream's first entry's body was checked whole and right at the body path of counter 1, its
// commitment over the session_blob proto.Marshal makes of content, read whole here, after the writer is done.
func (self *testRecordBodyWorld) checkBody(t *testing.T, push *testRecordBodyPush, content *Blob) {
	t.Helper()
	path, err := RecordBodyPath(1)
	if err != nil {
		t.Fatal(err)
	}
	checked := push.bodies[path]
	opening := self.streams.openings[1]
	if checked == nil || checked.err != nil || opening == nil {
		t.Fatalf("the session blob's body at %s: %+v", path, checked)
	}
	contentBytes, err := RecordStreamBytes(content)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.SessionBlobBody{
		PartSha256: bytes.Repeat([]byte{0x70}, 32), Index: 0, Count: 1, Content: contentBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	commitment, err := RecordBodyCommitment(opening.salt, stored)
	if err != nil {
		t.Fatal(err)
	}
	sealedByteCount := int64(RecordSealNonceByteCount + len(stored) + chacha20poly1305.Overhead)
	if !bytes.Equal(commitment[:], opening.header.Header.GetBodyCommitment()) || checked.byteCount != sealedByteCount {
		t.Fatalf("the body sealed %d bytes, not %d, or commits to other bytes than the blob's", checked.byteCount, sealedByteCount)
	}
}

// Fails t unless store holds no file under any of directories.
func testRecordBodyFilesGone(t *testing.T, store SidecarStore, directories ...string) {
	t.Helper()
	for _, directory := range directories {
		if files, err := store.List(directory + "/"); err != nil || len(files) != 0 {
			t.Errorf("%d files left under %s: %v", len(files), directory, err)
		}
	}
}

// A session_blob of 6 MiB from a source on disk through the writer: Append seals it a chunk at a time into its
// journal-body file; a push with its body held carries its header alone, and its commit copies the body to its held
// file; the hold lifted, the next push carries it beside a note, read back from that file into a blob of the push's
// and checked as it streams by. The heap grows under the iOS working set, where the code before held the body whole
// several times over: marshaled, cloned, sealed, journaled in base64, and held in a document. Every file goes once the
// body is pushed.
func TestRecordWriterStreamsALargeSessionBodyAndItsHold(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const contentByteCount = 6 * 1024 * 1024
	world := newTestRecordBodyWorld()
	store := evsTestDiskStore(t)
	content := testRecordBodyContent(t, store, contentByteCount)
	record := world.record(t, store)
	var appendErr, heldErr, noteErr, flushErr error
	growth := evsHeapGrowthWhile(t, func() {
		record.SetBodyHold(func(logId Id) bool { return true })
		if _, appendErr = record.Writer().Append(testRecordBodyDraft(content)); appendErr != nil {
			return
		}
		if heldErr = record.Flush(t.Context()); heldErr != nil {
			return
		}
		record.SetBodyHold(nil)
		if _, noteErr = record.Writer().Append(testRecordBodyNote()); noteErr != nil {
			return
		}
		flushErr = record.Flush(t.Context())
	})
	t.Logf("a session_blob of %d bytes appended, pushed with its body held, then its body pushed: the heap grew %d bytes", contentByteCount, growth)
	if appendErr != nil || heldErr != nil || noteErr != nil || flushErr != nil {
		t.Fatalf("append %v, held push %v, note %v, body's push %v", appendErr, heldErr, noteErr, flushErr)
	}
	pushes := world.streams.pushes
	if len(pushes) != 2 || len(pushes[0].entries) != 1 || len(pushes[0].bodies) != 0 || len(pushes[1].entries) != 1 || len(pushes[1].bodies) != 1 {
		t.Fatalf("%d pushes, not the held entry's and the note's with the held body", len(pushes))
	}
	world.checkBody(t, pushes[1], content)
	testRecordBodyFilesGone(t, store, recordJournalBodyDirectory, recordHeldBodyDirectory, recordHeldBodyFileDirectory)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the writer grew the heap %d bytes", growth)
	}
}

// A session_blob journaled in its journal-body file outlives its writer: a push whose answer never came leaves the
// entry's record and file, and the record started again on the store pushes the body read back from that file.
func TestRecordJournaledSessionBodyOutlivesItsWriter(t *testing.T) {
	world := newTestRecordBodyWorld()
	store := evsTestDiskStore(t)
	content := testRecordBodyContent(t, store, 2*1024*1024)
	world.streams.fails = []error{errors.New("no answer came")}
	first := world.record(t, store)
	if _, err := first.Writer().Append(testRecordBodyDraft(content)); err != nil {
		t.Fatal(err)
	}
	if err := first.Flush(t.Context()); err == nil {
		t.Fatal("a push with no answer flushed")
	}
	if files, err := store.List(recordJournalBodyDirectory + "/"); err != nil || len(files) != 1 {
		t.Fatalf("%d journal-body files beside a push with no answer: %v", len(files), err)
	}
	again := world.record(t, store)
	if err := again.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(world.streams.pushes) != 1 {
		t.Fatalf("%d pushes", len(world.streams.pushes))
	}
	world.checkBody(t, world.streams.pushes[0], content)
	testRecordBodyFilesGone(t, store, recordJournalBodyDirectory)
}

// A held session body outlives its writer: the push of its header commits and copies the body to its held file, and
// the record started again on the store, the hold lifted, carries it in its next push.
func TestRecordHeldSessionBodyOutlivesItsWriter(t *testing.T) {
	world := newTestRecordBodyWorld()
	store := evsTestDiskStore(t)
	content := testRecordBodyContent(t, store, 2*1024*1024)
	first := world.record(t, store)
	first.SetBodyHold(func(logId Id) bool { return true })
	if _, err := first.Writer().Append(testRecordBodyDraft(content)); err != nil {
		t.Fatal(err)
	}
	if err := first.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	testRecordBodyFilesGone(t, store, recordJournalBodyDirectory)
	if files, err := store.List(recordHeldBodyFileDirectory + "/"); err != nil || len(files) != 1 {
		t.Fatalf("%d held body files after the header's push: %v", len(files), err)
	}
	again := world.record(t, store)
	if _, err := again.Writer().Append(testRecordBodyNote()); err != nil {
		t.Fatal(err)
	}
	if err := again.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(world.streams.pushes) != 2 || len(world.streams.pushes[1].bodies) != 1 {
		t.Fatalf("%d pushes, the last carrying no held body", len(world.streams.pushes))
	}
	world.checkBody(t, world.streams.pushes[1], content)
	testRecordBodyFilesGone(t, store, recordHeldBodyDirectory, recordHeldBodyFileDirectory)
}
