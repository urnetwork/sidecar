//go:build !js

// Owner decision 815's working set on mail's receive, read and erase side (R-EVS-14; §11's evs working set row: never a
// whole file over 1 MiB in RAM, and at most 4 MiB in the iOS app process). A 40 MiB message, ten times that bound, is
// ingested from the blob its deposit arrives in, read by MailClient.Read and counted by an erasure's index side, each
// blob past its budget on a sealed store on disk, and each grows the heap by less than 4 MiB, sampled exactly in a
// stopped-world child (evsHeapProbeInChild); each result is checked by SHA-256 or by count against the message made
// again. The message is made at any offset and held nowhere, so what a test measures is what mail holds. Mail's stores
// here stand in for evs below the mailStore seam: what evs's sealing, upload and read hold is evs's own tests'.
// NewSidecarOsBackend and the child are no js leg's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

// The message the working-set tests stream: ten times the working set.
const testMailStreamByteCount = 40 * 1024 * 1024

// A message of size bytes made at any offset and held nowhere: header, then line again and again, cut at size.
type testMailStreamMessage struct {
	header []byte
	line   []byte
	size   int64
}

// A text/plain message of size bytes to testMailIngestRecipient, subject "Large".
func newTestMailStreamMessage(size int64) *testMailStreamMessage {
	return &testMailStreamMessage{
		header: []byte("From: Ada <ada@sender.example>\r\nTo: " + testMailIngestRecipient + "\r\nSubject: Large\r\n" +
			"Message-ID: <large@sender.example>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"),
		line: []byte("the quick brown fox jumps over the lazy dog and keeps running\r\n"),
		size: size,
	}
}

func (self *testMailStreamMessage) Size() int64 {
	return self.size
}

func (self *testMailStreamMessage) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || self.size <= off {
		return 0, io.EOF
	}
	short := self.size-off < int64(len(p))
	if short {
		p = p[:self.size-off]
	}
	read := 0
	for read < len(p) {
		at := off + int64(read)
		if at < int64(len(self.header)) {
			read += copy(p[read:], self.header[at:])
		} else {
			read += copy(p[read:], self.line[(at-int64(len(self.header)))%int64(len(self.line)):])
		}
	}
	if short {
		return read, io.EOF
	}
	return read, nil
}

// The message whole in memory, past maxByteCount refused: what the store over evs's Read gives.
func (self *testMailStreamMessage) read(maxByteCount int) ([]byte, uint64, error) {
	if int64(maxByteCount) < self.size {
		return nil, 0, ErrMailStoreTooLarge
	}
	content := make([]byte, self.size)
	if _, err := self.ReadAt(content, 0); err != nil {
		return nil, 0, err
	}
	return content, 1, nil
}

// The message in a blob of its own budget on sealed, past maxByteCount refused: what the store over evs's ReadBlob
// gives once evs has reconstructed it.
func (self *testMailStreamMessage) blob(sealed SidecarStore, maxByteCount int64) (*Blob, uint64, error) {
	content, err := CopyToBlob(sealed, NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount), io.NewSectionReader(self, 0, self.size), max(maxByteCount, 0))
	if errors.Is(err, ErrBlobTooLarge) {
		return nil, 0, ErrMailStoreTooLarge
	}
	if err != nil {
		return nil, 0, err
	}
	return content, 1, nil
}

// SHA-256 of source, read forward.
func testMailStreamSha256(t *testing.T, source BlobSource) [sha256.Size]byte {
	t.Helper()
	reader := NewBlobReader(source)
	defer reader.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, reader); err != nil {
		t.Fatal(err)
	}
	var sum [sha256.Size]byte
	hash.Sum(sum[:0])
	return sum
}

// A sealed store on disk, where a blob goes past its budget, as an app's StateDir holds it.
func testMailStreamSealedStore(t *testing.T) SidecarStore {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	return storeOf(t, instance, testNetworkId, evsComponentName)
}

// One depositor's one deposit, its plaintext in a blob given to visit through a reader of its own, as evs's
// ReadDeposits gives the blob it opened the deposit into.
type testMailStreamDepositRepo struct {
	depositorId Id
	deposit     *EvsDeposit
	plaintext   *Blob
	stateLock   sync.Mutex
	consumed    []Id
}

func (self *testMailStreamDepositRepo) Depositors(ctx context.Context) ([]Id, error) {
	return []Id{self.depositorId}, nil
}

func (self *testMailStreamDepositRepo) ReadDeposits(ctx context.Context, depositorId Id, afterVersion uint64, visit func(deposit *EvsDeposit, body BlobSource) error) error {
	self.stateLock.Lock()
	consumed := 0 < len(self.consumed)
	self.stateLock.Unlock()
	if depositorId != self.depositorId || self.deposit.Version <= afterVersion || consumed {
		return nil
	}
	reader := self.plaintext.Reader()
	defer reader.Close()
	return visit(self.deposit, reader)
}

func (self *testMailStreamDepositRepo) Consume(ctx context.Context, depositorId Id, depositIds []Id, consumedThrough uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.consumed = append(self.consumed, depositIds...)
	return nil
}

func (self *testMailStreamDepositRepo) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	return nil, nil
}

func (self *testMailStreamDepositRepo) Watch(ctx context.Context, wake func()) (func(), error) {
	return nil, errors.New("no watch in this test")
}

// What a write from a Source put, in place of its bytes, which the hashing store never holds.
type testMailStreamSum struct {
	size   int64
	sha256 [sha256.Size]byte
	// its first bytes, past ingest's headers
	head []byte
}

// The first bytes a sum keeps.
const testMailStreamHeadByteCount = 64 * 1024

// A mailbox that keeps a Source's size, SHA-256 and first bytes in place of the bytes, and the rest as mailTestStore
// does: a write from a Source as mail asks it, measured apart from evs's sealing and upload.
type testMailStreamHashingStore struct {
	*mailTestStore
	sumLock sync.Mutex
	sums    map[string]*testMailStreamSum
}

func (self *testMailStreamHashingStore) Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	kept := make([]*mailStoreWrite, len(writes))
	for i, write := range writes {
		kept[i] = write
		if write.Source == nil {
			continue
		}
		sum, err := testMailStreamSumOf(write.Source)
		if err != nil {
			return nil, err
		}
		self.sumLock.Lock()
		self.sums[write.Path] = sum
		self.sumLock.Unlock()
		standIn := *write
		standIn.Source, standIn.Content = nil, sum.sha256[:]
		kept[i] = &standIn
	}
	return self.mailTestStore.Write(ctx, kept)
}

// source's size, SHA-256 and first bytes, read forward once.
func testMailStreamSumOf(source BlobSource) (*testMailStreamSum, error) {
	reader := NewBlobReader(source)
	defer reader.Close()
	sum := &testMailStreamSum{size: source.Size(), head: make([]byte, min(source.Size(), testMailStreamHeadByteCount))}
	hash := sha256.New()
	if _, err := io.ReadFull(io.TeeReader(reader, hash), sum.head); err != nil {
		return nil, err
	}
	if _, err := io.Copy(hash, reader); err != nil {
		return nil, err
	}
	hash.Sum(sum.sha256[:0])
	return sum, nil
}

// The sum of what a write from a Source put at path, nil where none did.
func (self *testMailStreamHashingStore) sum(path string) *testMailStreamSum {
	self.sumLock.Lock()
	defer self.sumLock.Unlock()
	return self.sums[path]
}

// Item 1: a 40 MiB deposit is ingested from the blob it arrives in, hashed and parsed there, and its m/ copy is
// written from a Source of ingest's headers and that blob: m/ is the headers and the message as deposited, the row
// counts the message's bytes, and the heap grows by less than the working set.
func TestMailIngestWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world := newMailIngestTestWorld(t)
	message := newTestMailStreamMessage(testMailStreamByteCount)
	messageSha256 := testMailStreamSha256(t, message)
	trailer := testMailIngestTrailer(world.receiverId, nil)
	trailer.Evidence.MessageSha256 = messageSha256[:]
	trailerBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(trailer)
	if err != nil {
		t.Fatal(err)
	}
	// the deposit as evs opens it: the message, its trailer and the trailer's length, in a blob on disk
	writer := NewBlobWriter(testMailStreamSealedStore(t), NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount))
	if _, err := writer.ReadFrom(io.NewSectionReader(message, 0, message.Size())); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(binary.BigEndian.AppendUint32(trailerBytes, uint32(len(trailerBytes)))); err != nil {
		t.Fatal(err)
	}
	plaintext, err := writer.Blob()
	if err != nil {
		t.Fatal(err)
	}
	defer plaintext.Close()
	messageId := NewId()
	repo := &testMailStreamDepositRepo{
		depositorId: world.receiverId,
		deposit: &EvsDeposit{
			EntryId: EvsToken(messageId), Version: 1, SignerSidecarId: world.receiverId,
			Time: time.UnixMilli(testMailIngestPushMillis).UTC(), SlotId: NewEvsSlotId(), Size: uint64(plaintext.Size()),
		},
		plaintext: plaintext,
	}
	store := &testMailStreamHashingStore{mailTestStore: world.store, sums: map[string]*testMailStreamSum{}}
	ingestor := newMailIngestor(world.repoId, repo, store, &MailIngestArgs{SidecarId: NewId(), Root: testMailIngestRoot, Authority: world.authority})

	var pass *MailIngestPass
	growth := evsHeapGrowthWhile(t, func() {
		pass, err = ingestor.Ingest(context.Background())
	})
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(trailerBytes)
	t.Logf("ingesting a %d MiB deposit grew the heap by %d bytes", testMailStreamByteCount>>20, growth)
	if err != nil || pass.Ingested != 1 || len(repo.consumed) != 1 {
		t.Fatalf("the pass %+v: %v", pass, err)
	}
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	sum := store.sum(MailMessagePath(month, messageId))
	if sum == nil {
		t.Fatal("m/ was not written from a Source")
	}
	headerByteCount := sum.size - message.Size()
	if headerByteCount <= 0 || int64(len(sum.head)) < headerByteCount+int64(len(message.header)) ||
		!bytes.Equal(sum.head[headerByteCount:headerByteCount+int64(len(message.header))], message.header) {
		t.Fatalf("m/ is %d bytes, not ingest's headers above the %d of the message", sum.size, message.Size())
	}
	if want := testMailStreamSha256(t, BlobConcat(bytes.NewReader(sum.head[:headerByteCount]), message)); sum.sha256 != want {
		t.Error("m/ is not ingest's headers and the message as deposited")
	}
	if entries := world.entries(month); len(entries) != 1 || entries[0].GetSize() != uint64(message.Size()) {
		t.Errorf("the row: %v", entries)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("ingesting a %d byte deposit grew the heap by %d bytes", message.Size(), growth)
	}
}

// A mailbox whose message at path is message, made only as it is read: Read makes it whole, as the store over evs
// reads it into memory, and ReadBlob writes it into a blob on sealed, as the store over evs does.
type testMailStreamStore struct {
	mailStore
	path    string
	message *testMailStreamMessage
	sealed  SidecarStore
}

func (self *testMailStreamStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if path != self.path {
		return self.mailStore.Read(ctx, path, maxByteCount)
	}
	return self.message.read(maxByteCount)
}

func (self *testMailStreamStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	if path != self.path {
		return self.mailStore.ReadBlob(ctx, path, maxByteCount)
	}
	return self.message.blob(self.sealed, maxByteCount)
}

// The client world's parts with the mailbox's store replaced.
type testMailStreamClientParts struct {
	*mailClientTestParts
	mailbox mailStore
}

func (self *testMailStreamClientParts) store(repoId Id) mailStore {
	return self.mailbox
}

// Item 2: MailClient.Read of a 40 MiB message reads it into a blob on disk and parses its text and header fields
// from there: the text and the subject as written, and the heap grows by less than the working set.
func TestMailReadWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world := newMailClientTestWorld(t)
	ctx := context.Background()
	mailboxId := world.enable()
	if _, err := world.client.CreateAlias(ctx, &MailAliasCreateArgs{LocalPart: "bo"}); err != nil {
		t.Fatal(err)
	}
	world.ingest.depositMessage(testMailIngestMessage("Small", "body"))
	world.ingestAll(mailboxId)
	page, err := world.client.List(ctx, &MailListArgs{})
	if err != nil || len(page.Entries) != 1 {
		t.Fatalf("the list: %v", err)
	}
	entry := page.Entries[0].Entry
	month := MailYearMonthOf(entry.GetTime())
	message := newTestMailStreamMessage(testMailStreamByteCount)
	mailbox := &testMailStreamStore{
		mailStore: world.ingest.store, path: MailMessagePath(month, mailEntryId(entry)), message: message,
		sealed: testMailStreamSealedStore(t),
	}
	func() {
		world.client.stateLock.Lock()
		defer world.client.stateLock.Unlock()
		world.client.partsOverride = &testMailStreamClientParts{mailClientTestParts: &mailClientTestParts{world: world}, mailbox: mailbox}
	}()

	var read *MailReadResult
	growth := evsHeapGrowthWhile(t, func() {
		read, err = world.client.Read(ctx, &MailReadArgs{Month: month, Id: mailEntryId(entry)})
	})
	runtime.KeepAlive(mailbox)
	t.Logf("reading a %d MiB message grew the heap by %d bytes", testMailStreamByteCount>>20, growth)
	if err != nil {
		t.Fatal(err)
	}
	if len(read.Text) < 1024 || !bytes.HasPrefix(message.line, []byte(read.Text[:len("the quick brown fox")])) {
		t.Errorf("the text: %d bytes", len(read.Text))
	}
	subjects := []string{}
	for _, header := range read.Headers {
		if header.Name == "Subject" {
			subjects = append(subjects, header.Value)
		}
	}
	if len(subjects) != 1 || subjects[0] != "Large" {
		t.Errorf("the headers: %+v", read.Headers)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("reading a %d byte message grew the heap by %d bytes", message.Size(), growth)
	}
}

// An eraser's mailbox whose message at path is message, as testMailStreamStore is a reader's.
type testMailStreamEraseStore struct {
	mailEraseStore
	path    string
	message *testMailStreamMessage
	sealed  SidecarStore
}

func (self *testMailStreamEraseStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if path != self.path {
		return self.mailEraseStore.Read(ctx, path, maxByteCount)
	}
	return self.message.read(maxByteCount)
}

func (self *testMailStreamEraseStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	if path != self.path {
		return self.mailEraseStore.ReadBlob(ctx, path, maxByteCount)
	}
	return self.message.blob(self.sealed, maxByteCount)
}

// The chunk documents the index's extractor makes of message fed to it straight, as the index's writer feeds a
// message: what an erasure's count from a blob comes to.
func testMailStreamChunkCount(t *testing.T, path string, message *testMailStreamMessage, format *IndexFormatSettings) uint32 {
	t.Helper()
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	count := uint32(0)
	stream := indexExtractMailStream(&indexStreamArgs{
		template:   &IndexDocument{Kind: IndexDocMail, Name: []byte(path), Version: 1},
		byteCount:  uint64(message.Size()),
		normalizer: normalizer,
		settings:   format,
		emit: func(document *indexStreamDocument) error {
			count = max(count, document.chunk+1)
			return nil
		},
	})
	if _, err := io.Copy(stream, io.NewSectionReader(message, 0, message.Size())); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	return max(count, 1)
}

// Item 5: an erasure's index side counts a 40 MiB message's chunk documents from a blob on disk, read forward in
// blocks as the index's build reads one: as many as the index's extractor makes of it, and the heap grows by less
// than the working set.
func TestMailEraseIndexWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	index, err := eraser.indexOf(ctx)
	if err != nil {
		t.Fatal(err)
	}
	path := MailMessagePath(world.month, NewId())
	message := newTestMailStreamMessage(testMailStreamByteCount)
	want := testMailStreamChunkCount(t, path, message, index.format)
	eraser.store = &testMailStreamEraseStore{mailEraseStore: eraser.store, path: path, message: message, sealed: testMailStreamSealedStore(t)}

	var version uint64
	var count uint32
	growth := evsHeapGrowthWhile(t, func() {
		version, count, err = eraser.documentOf(ctx, index, path, 1, 0)
	})
	runtime.KeepAlive(eraser)
	t.Logf("counting a %d MiB message's %d chunk documents grew the heap by %d bytes", testMailStreamByteCount>>20, count, growth)
	if err != nil || version != 1 || count != want || count < 2 {
		t.Fatalf("version %d and %d chunks, not %d: %v", version, count, want, err)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("counting a %d byte message's chunks grew the heap by %d bytes", message.Size(), growth)
	}
}
