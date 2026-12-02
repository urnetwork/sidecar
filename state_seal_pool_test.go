// The sealed streams' pooled buffers (state_seal.go): a writer gives its two back zeroed when it finishes or is
// abandoned, a reader at its end, its first failure or its close, and neither touches them after, nor does a store's
// file once closed, so a buffer the pool hands on keeps what its next holder put there.

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
)

// Takes buffers from pool until it hands out want, given back moments ago, putting the others back: the pool keeps
// what this goroutine gave it close at hand, so it mostly comes back first. False where the pool dropped it.
func sealTestTakeBack[T any](pool *sync.Pool, want *T) bool {
	taken := []any{}
	defer func() {
		for _, buffer := range taken {
			pool.Put(buffer)
		}
	}()
	for range 16 {
		got := pool.Get()
		if buffer, ok := got.(*T); ok && buffer == want {
			return true
		}
		taken = append(taken, got)
	}
	return false
}

// Whether every byte of buffer is zero.
func sealTestZero(buffer []byte) bool {
	for _, b := range buffer {
		if b != 0 {
			return false
		}
	}
	return true
}

// Whether every byte of buffer is the sentinel a test filled it with.
func sealTestFilled(buffer []byte) bool {
	for _, b := range buffer {
		if b != 0x5a {
			return false
		}
	}
	return true
}

// A buffer taken back from its pool: zeroed, as it went back; filled with a sentinel while the test holds it, so a
// stream that touched it would show; zeroed and given back at the end.
func sealTestHoldBack[T any](t *testing.T, pool *sync.Pool, buffer *T, bytesOf func(*T) []byte) bool {
	t.Helper()
	if !sealTestTakeBack(pool, buffer) {
		t.Logf("the pool dropped a buffer, as it may: its check is skipped")
		return false
	}
	if !sealTestZero(bytesOf(buffer)) {
		t.Errorf("a buffer went back to its pool with bytes in it")
	}
	for i := range bytesOf(buffer) {
		bytesOf(buffer)[i] = 0x5a
	}
	t.Cleanup(func() {
		clear(bytesOf(buffer))
		pool.Put(buffer)
	})
	return true
}

func sealTestPlaintextBytes(buffer *sealPlaintextBuffer) []byte {
	return buffer[:]
}

func sealTestSealedBytes(buffer *sealSealedBuffer) []byte {
	return buffer[:]
}

// A writer holds a chunk's plaintext and its sealed form until it finishes, then gives both buffers back zeroed and
// drops them: a write or a finish after touches neither, as the pool hands them on.
func TestSealWriterGivesItsBuffersBackZeroed(t *testing.T) {
	sealed := &bytes.Buffer{}
	writer, err := newSealWriter(sealed, sealTestHeader(), "evs/a", sealTestAead(sealTestKey))
	if err != nil {
		t.Fatal(err)
	}
	plaintextBuffer, sealedBuffer := writer.plaintextBuffer, writer.sealedBuffer
	plaintext := sealTestPlaintext(sealChunkByteCount + 100)
	if _, err := writer.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	// the first chunk sealed and written out, the last 100 bytes waiting
	if sealTestZero(plaintextBuffer[:100]) || sealTestZero(sealedBuffer[:]) {
		t.Fatal("the writer holds no plaintext or sealed chunk")
	}
	if err := writer.finish(); err != nil {
		t.Fatal(err)
	}
	if writer.plaintextBuffer != nil || writer.sealedBuffer != nil || writer.plaintext != nil || writer.sealed != nil {
		t.Fatal("a finished writer kept its buffers")
	}
	heldPlaintext := sealTestHoldBack(t, &sealPlaintextPool, plaintextBuffer, sealTestPlaintextBytes)
	heldSealed := sealTestHoldBack(t, &sealSealedPool, sealedBuffer, sealTestSealedBytes)
	if _, err := writer.Write([]byte("late")); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Errorf("a write after finish: %v", err)
	}
	if err := writer.finish(); err != nil {
		t.Errorf("a second finish: %v", err)
	}
	writer.abandon()
	if (heldPlaintext && !sealTestFilled(plaintextBuffer[:])) || (heldSealed && !sealTestFilled(sealedBuffer[:])) {
		t.Error("a finished writer touched a buffer the pool handed on")
	}
	if read, err := openTestFile(sealed.Bytes(), sealTestKey, "evs/a"); err != nil || !bytes.Equal(read, plaintext) {
		t.Errorf("read back %d bytes: %v", len(read), err)
	}

	// abandoned midway, alike
	abandoned, err := newSealWriter(&bytes.Buffer{}, sealTestHeader(), "evs/a", sealTestAead(sealTestKey))
	if err != nil {
		t.Fatal(err)
	}
	plaintextBuffer = abandoned.plaintextBuffer
	if _, err := abandoned.Write(plaintext[:1000]); err != nil {
		t.Fatal(err)
	}
	abandoned.abandon()
	if abandoned.plaintextBuffer != nil || abandoned.sealedBuffer != nil {
		t.Fatal("an abandoned writer kept its buffers")
	}
	held := sealTestHoldBack(t, &sealPlaintextPool, plaintextBuffer, sealTestPlaintextBytes)
	if _, err := abandoned.Write([]byte("late")); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Errorf("a write after abandon: %v", err)
	}
	if held && !sealTestFilled(plaintextBuffer[:]) {
		t.Error("an abandoned writer touched a buffer the pool handed on")
	}
}

// A reader gives its buffers back zeroed at its end, as at its close or its first failure, and reads nothing after
// into them: a read after its close answers errSealClosed.
func TestSealReaderGivesItsBuffersBackZeroed(t *testing.T) {
	plaintext := sealTestPlaintext(2*sealChunkByteCount + 7)
	sealed := sealTestFile(t, sealTestHeader(), sealTestKey, "evs/a", plaintext)

	// read to its end
	in := bytes.NewReader(sealed)
	header, err := readSealHeader(in)
	if err != nil {
		t.Fatal(err)
	}
	ended := newSealReader(in, header, "evs/a", sealTestAead(sealTestKey))
	if read, err := io.ReadAll(ended); err != nil || !bytes.Equal(read, plaintext) {
		t.Fatalf("read %d bytes: %v", len(read), err)
	}
	if ended.plaintextBuffer != nil || ended.sealedBuffer != nil || ended.unread != nil {
		t.Fatal("a reader at its end kept its buffers")
	}

	// closed midway
	in = bytes.NewReader(sealed)
	if header, err = readSealHeader(in); err != nil {
		t.Fatal(err)
	}
	reader := newSealReader(in, header, "evs/a", sealTestAead(sealTestKey))
	piece := make([]byte, 1000)
	if _, err := io.ReadFull(reader, piece); err != nil || !bytes.Equal(piece, plaintext[:1000]) {
		t.Fatalf("a first read: %v", err)
	}
	plaintextBuffer, sealedBuffer := reader.plaintextBuffer, reader.sealedBuffer
	reader.close()
	if reader.plaintextBuffer != nil || reader.sealedBuffer != nil || reader.unread != nil {
		t.Fatal("a closed reader kept its buffers")
	}
	heldPlaintext := sealTestHoldBack(t, &sealPlaintextPool, plaintextBuffer, sealTestPlaintextBytes)
	heldSealed := sealTestHoldBack(t, &sealSealedPool, sealedBuffer, sealTestSealedBytes)
	if n, err := reader.Read(piece); n != 0 || !errors.Is(err, errSealClosed) {
		t.Errorf("a read after close: %d %v", n, err)
	}
	if (heldPlaintext && !sealTestFilled(plaintextBuffer[:])) || (heldSealed && !sealTestFilled(sealedBuffer[:])) {
		t.Error("a closed reader touched a buffer the pool handed on")
	}

	// failed midway: a chunk flipped
	damaged := bytes.Clone(sealed)
	damaged[len(header.encode())+10] ^= 1
	in = bytes.NewReader(damaged)
	if header, err = readSealHeader(in); err != nil {
		t.Fatal(err)
	}
	failed := newSealReader(in, header, "evs/a", sealTestAead(sealTestKey))
	if _, err := io.ReadAll(failed); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("a damaged file: %v", err)
	}
	if failed.plaintextBuffer != nil || failed.sealedBuffer != nil {
		t.Fatal("a failed reader kept its buffers")
	}
}

// A store's file, once closed, touches none of its seal's buffers: a writer's write and commit and a reader's read
// after close fail, whatever the pool did with them meanwhile.
func TestAClosedStoreFileTouchesNoBufferHandedOn(t *testing.T) {
	store := newEvsTestStore(t)
	writeStoreFile(t, store, "kept", sealTestPlaintext(3000))

	created, err := store.Create("dropped")
	if err != nil {
		t.Fatal(err)
	}
	writer := created.(*sealedFileWriter)
	if _, err := writer.Write(sealTestPlaintext(2000)); err != nil {
		t.Fatal(err)
	}
	plaintextBuffer := writer.seal.plaintextBuffer
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	held := sealTestHoldBack(t, &sealPlaintextPool, plaintextBuffer, sealTestPlaintextBytes)
	if _, err := writer.Write([]byte("late")); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Errorf("a write after close: %v", err)
	}
	if err := writer.Commit(); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Errorf("a commit after close: %v", err)
	}
	if held && !sealTestFilled(plaintextBuffer[:]) {
		t.Error("a closed writer touched a buffer the pool handed on")
	}
	if _, err := store.Open("dropped"); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("a closed writer's file: %v", err)
	}

	opened, err := store.Open("kept")
	if err != nil {
		t.Fatal(err)
	}
	reader := opened.(*sealedFileReader)
	if _, err := io.ReadFull(reader, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	plaintextBuffer = reader.reader.plaintextBuffer
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	held = sealTestHoldBack(t, &sealPlaintextPool, plaintextBuffer, sealTestPlaintextBytes)
	if n, err := reader.Read(make([]byte, 100)); n != 0 || !errors.Is(err, errSealClosed) {
		t.Errorf("a read after close: %d %v", n, err)
	}
	if err := reader.Close(); err != nil {
		t.Errorf("a second close: %v", err)
	}
	if held && !sealTestFilled(plaintextBuffer[:]) {
		t.Error("a closed reader touched a buffer the pool handed on")
	}
}
