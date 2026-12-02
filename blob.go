// Blobs (owner decisions 814 and 815; §11's evs working set row: never a whole file, segment or delta base over 1 MiB
// in RAM, and at most 4 MiB in the iOS app process, §18.4): immutable bytes of a known size, readable at any offset, in
// memory while small and past their budget in the sealed local store, in 64 KiB chunks, each a file the store seals
// and authenticates (SidecarStore), so no plaintext reaches the disk. The one buffer the evs client holds plaintext or
// sealed bytes in: a read's ranges and results, a plan's contents and diffs, a push's segments, an export's blobs.
// A chunk is a scratch file (state_store.go's scratchStoreOf), its commit and removal making nothing durable, no fsync
// of the file or its directory, since no restart reads a blob and an instance's start sweeps what a crash left.
//
//	budget   the in-memory bytes the blobs of one operation share (BlobBudget; EvsSettings.DeltaBaseMemoryByteCount,
//	         1 MiB): a blob takes its chunks' capacity from it while it lasts, and from the write it cannot take
//	         moves every byte to the store, giving that capacity back; a blob's close gives back what it holds
//	writer   a blob is written forward (BlobWriter), held to a limit where one is set (SetLimit), and sealed once
//	         (Blob); a stored writer holds one chunk in memory, the one it is filling, and a failed write drops
//	         everything written
//	reader   a blob is read at any offset (ReadAt, safe for concurrent use), or forward and at any offset through a
//	         reader (BlobReader), which keeps the stored chunk it read last, so reading on opens and decrypts each
//	         chunk once; views (BlobSection, BlobConcat) read through a reader's chunk as well
//	buffers  a stored chunk is read into, and a stored writer fills, a pooled buffer, zeroed before it goes back; a
//	         closed reader or writer holds none, so nothing it handed back is touched again
//	names    a stored blob's chunks are spill/<id>-<n> in the scratch twin of the store its writer was given, the
//	         evs component's, one directory for every blob, which no chunk's removal leaves empty behind; a store
//	         with no scratch twin, a forwarding role's, holds them as its own durable files
//
// On every leg. A blob is safe for concurrent ReadAt and readers, and its owner closes it once they are done; a writer
// and a reader are not safe for concurrent use.

package sidecar

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"sync/atomic"
)

// What a consumer takes: bytes of a known size, readable at any offset, whose size and bytes hold still while it is
// read. *Blob, *BlobReader, *bytes.Reader and *io.SectionReader are each one.
type BlobSource interface {
	io.ReaderAt
	Size() int64
}

// The directory a stored blob's chunks are in, in the scratch twin of the store its writer was given (blobStoreOf).
const blobDirectory = "spill/"

// A stored blob's chunk: one AEAD unit of the store's (state_seal.go), read whole for any byte of it.
const blobChunkByteCount = 64 * 1024

// A blob writer past its limit (BlobWriter.SetLimit), which dropped what it wrote.
var ErrBlobTooLarge = errors.New("blob: past its limit")

// A blob or a reader read after its close, or a writer used once its blob is sealed, it is aborted or it failed.
var ErrBlobClosed = errors.New("blob: closed")

var (
	errBlobOffset = errors.New("blob: an offset before the first byte")
	errBlobWhence = errors.New("blob: a seek from no known place")
)

var (
	_ BlobSource        = (*Blob)(nil)
	_ BlobSource        = (*BlobReader)(nil)
	_ io.ReadSeekCloser = (*BlobReader)(nil)
	_ io.ReaderFrom     = (*BlobWriter)(nil)
)

// The in-memory bytes the blobs of one operation share (a read, a plan, a push): a blob keeps its bytes in memory
// while the budget lasts, and from the write it cannot take moves them all to the sealed store. Bytes come back when
// their blob closes, and when its writer moves them to the store or drops them. Safe for concurrent use.
type BlobBudget struct {
	// what it can still give
	left atomic.Int64
}

// A budget of byteCount bytes, none for a negative count.
func NewBlobBudget(byteCount int64) *BlobBudget {
	budget := &BlobBudget{}
	budget.left.Store(max(0, byteCount))
	return budget
}

// Takes byteCount, all of it or none: whether it did.
func (self *BlobBudget) take(byteCount int64) bool {
	for {
		left := self.left.Load()
		if left < byteCount {
			return false
		}
		if self.left.CompareAndSwap(left, left-byteCount) {
			return true
		}
	}
}

// Gives byteCount back.
func (self *BlobBudget) give(byteCount int64) {
	if byteCount != 0 {
		self.left.Add(byteCount)
	}
}

// The chunk buffers stored blobs are read and written through, each zeroed before it goes back (blobGiveChunk).
var blobChunkPool = sync.Pool{New: func() any { return new([blobChunkByteCount]byte) }}

// A chunk buffer from the pool.
func blobTakeChunk() *[blobChunkByteCount]byte {
	return blobChunkPool.Get().(*[blobChunkByteCount]byte)
}

// Zeroes buffer and gives it back to the pool, so no plaintext outlives its use there. The caller drops its every
// reference to it first.
func blobGiveChunk(buffer *[blobChunkByteCount]byte) {
	clear(buffer[:])
	blobChunkPool.Put(buffer)
}

// The file a stored blob's chunk index is in, beside every other blob's.
func blobChunkName(name string, index int) string {
	return fmt.Sprintf("%s-%08d", name, index)
}

// Where blobs written to store keep their chunks: its scratch twin, whose files are made durable nowhere, else store.
func blobStoreOf(store SidecarStore) SidecarStore {
	return scratchStoreOf(store)
}

// Writes a blob forward: in memory while its budget gives the chunks' capacity, the first chunk growing to a whole one
// and each after it whole, else in the sealed store a chunk at a time. A Write or ReadFrom past the limit fails with
// ErrBlobTooLarge, and one the store fails fails with its error; either drops everything written, as Abort does. Not
// safe for concurrent use.
type BlobWriter struct {
	store  SidecarStore
	budget *BlobBudget
	// the most the blob may hold, -1 for no limit
	limit int64
	size  int64
	// in memory: the chunks, each whole but the last, and the capacity they took from the budget
	memory [][]byte
	held   int64
	// in the store: the chunks' name, the whole chunks written, and the one being filled, in a pooled buffer
	stored           bool
	name             string
	chunkCount       int
	partial          *[blobChunkByteCount]byte
	partialByteCount int
	// once the writer is done: ErrBlobClosed after Blob or Abort, else what failed it
	err error
}

// A writer of a blob that goes to store past budget, its chunks scratch files of store's (blobStoreOf). A nil budget
// is a private one of the default size (EvsSettings.DeltaBaseMemoryByteCount).
func NewBlobWriter(store SidecarStore, budget *BlobBudget) *BlobWriter {
	if budget == nil {
		budget = NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount)
	}
	return &BlobWriter{store: blobStoreOf(store), budget: budget, limit: -1}
}

// The most the blob may hold: a Write or ReadFrom past it fails with ErrBlobTooLarge and drops the blob, as this call
// does for a blob past it already. Negative is no limit.
func (self *BlobWriter) SetLimit(byteCount int64) {
	if self.err != nil {
		return
	}
	self.limit = max(-1, byteCount)
	if 0 <= self.limit && self.limit < self.size {
		self.drop(ErrBlobTooLarge)
	}
}

// Appends p: in memory while the budget gives it room, else in the store (see BlobWriter). Nothing of p is kept past
// the call but its copy.
func (self *BlobWriter) Write(p []byte) (int, error) {
	if self.err != nil {
		return 0, self.err
	}
	if 0 <= self.limit && self.limit-self.size < int64(len(p)) {
		self.drop(ErrBlobTooLarge)
		return 0, ErrBlobTooLarge
	}
	if !self.stored && !self.appendMemory(p) {
		if err := self.moveToStore(); err != nil {
			self.drop(err)
			return 0, err
		}
	}
	if self.stored {
		if err := self.appendStore(p); err != nil {
			self.drop(err)
			return 0, err
		}
	}
	self.size += int64(len(p))
	return len(p), nil
}

// The first chunk's capacity where ReadFrom starts a blob in memory, which doubles as it fills.
const blobFirstReadByteCount = 4 * 1024

// Appends what source gives up to its end (io.ReaderFrom, so io.Copy needs no buffer of its own): read straight into
// the blob's own chunks, in memory while the budget gives their capacity (memoryRoom) and past it into the chunk being
// filled in the store, which only a byte past the budget moves it to (readPastBudget), so a blob the budget holds
// exactly stays in memory. source's own error ends it, leaving what was written to the caller, who drops it (Abort);
// the writer's fails it as Write's does.
func (self *BlobWriter) ReadFrom(source io.Reader) (int64, error) {
	read := int64(0)
	for {
		if self.err != nil {
			return read, self.err
		}
		var count int
		var readErr error
		if self.stored {
			count, readErr = self.readStored(source)
		} else if room, ok := self.memoryRoom(); ok {
			count, readErr = self.readMemory(source, room)
		} else {
			count, readErr = self.readPastBudget(source)
		}
		if self.err != nil {
			return read, self.err
		}
		read += int64(count)
		if readErr == io.EOF {
			return read, nil
		}
		if readErr != nil {
			return read, readErr
		}
	}
}

// Room for a read straight into the chunks in memory: the last chunk's spare capacity, else capacity the budget gives,
// the first chunk starting at blobFirstReadByteCount and doubling to a whole one, and each after it whole, as
// appendMemory keeps them. False, with nothing changed, where the budget gives none.
func (self *BlobWriter) memoryRoom() ([]byte, bool) {
	last := len(self.memory) - 1
	if 0 <= last && len(self.memory[last]) < cap(self.memory[last]) {
		chunk := self.memory[last]
		return chunk[len(chunk):cap(chunk)], true
	}
	switch {
	case last < 0:
		if !self.budget.take(blobFirstReadByteCount) {
			return nil, false
		}
		self.held += blobFirstReadByteCount
		self.memory = append(self.memory, make([]byte, 0, blobFirstReadByteCount))
	case cap(self.memory[last]) < blobChunkByteCount:
		// the first chunk, full, doubling
		lastCapacity := cap(self.memory[last])
		grownCapacity := min(blobChunkByteCount, 2*lastCapacity)
		if !self.budget.take(int64(grownCapacity - lastCapacity)) {
			return nil, false
		}
		self.held += int64(grownCapacity - lastCapacity)
		grown := make([]byte, len(self.memory[last]), grownCapacity)
		copy(grown, self.memory[last])
		clear(self.memory[last])
		self.memory[last] = grown
	default:
		if !self.budget.take(blobChunkByteCount) {
			return nil, false
		}
		self.held += blobChunkByteCount
		self.memory = append(self.memory, make([]byte, 0, blobChunkByteCount))
	}
	chunk := self.memory[len(self.memory)-1]
	return chunk[len(chunk):cap(chunk)], true
}

// One read of source straight into room, the last chunk in memory's spare capacity, held to the limit.
func (self *BlobWriter) readMemory(source io.Reader, room []byte) (int, error) {
	count, readErr := source.Read(room)
	if count <= 0 {
		return 0, readErr
	}
	if 0 <= self.limit && self.limit-self.size < int64(count) {
		self.drop(ErrBlobTooLarge)
		return 0, readErr
	}
	last := len(self.memory) - 1
	self.memory[last] = self.memory[last][:len(self.memory[last])+count]
	self.size += int64(count)
	return count, readErr
}

// One read of source where the budget gives the chunks in memory no more room: of one byte, so a source at its end
// leaves the blob in memory, the budget's size at most; a byte it gives, held to the limit, moves the blob to the
// store, the byte after it.
func (self *BlobWriter) readPastBudget(source io.Reader) (int, error) {
	var probe [1]byte
	defer clear(probe[:])
	count, readErr := source.Read(probe[:])
	if count <= 0 {
		return 0, readErr
	}
	if 0 <= self.limit && self.limit-self.size < int64(count) {
		self.drop(ErrBlobTooLarge)
		return 0, readErr
	}
	if err := self.moveToStore(); err != nil {
		self.drop(err)
		return 0, readErr
	}
	if err := self.appendStore(probe[:count]); err != nil {
		self.drop(err)
		return 0, readErr
	}
	self.size += int64(count)
	return count, readErr
}

// One read of source straight into the chunk being filled, held to the limit, the chunk written once whole.
func (self *BlobWriter) readStored(source io.Reader) (int, error) {
	count, readErr := source.Read(self.partial[self.partialByteCount:])
	if count <= 0 {
		return 0, readErr
	}
	if 0 <= self.limit && self.limit-self.size < int64(count) {
		self.drop(ErrBlobTooLarge)
		return 0, readErr
	}
	self.partialByteCount += count
	self.size += int64(count)
	if self.partialByteCount == blobChunkByteCount {
		if err := self.writeChunk(self.partial[:]); err != nil {
			self.drop(err)
			return 0, readErr
		}
		self.partialByteCount = 0
	}
	return count, readErr
}

// Appends p to the chunks in memory, taking the capacity it adds from the budget first: the first chunk grows, doubling
// from the first write's length, to a whole chunk, and each after it is whole. False, with nothing changed, where the
// budget cannot give that, nor the first chunk's exact growth.
func (self *BlobWriter) appendMemory(p []byte) bool {
	if len(p) == 0 {
		return true
	}
	last := len(self.memory) - 1
	lastByteCount, lastCapacity := 0, 0
	if 0 <= last {
		lastByteCount, lastCapacity = len(self.memory[last]), cap(self.memory[last])
	}
	// the bytes for the last chunk and every new one
	need := lastByteCount + len(p)
	grownCapacity, newChunkCount := lastCapacity, 0
	switch {
	case need <= lastCapacity:
	case need <= blobChunkByteCount:
		grownCapacity = min(blobChunkByteCount, max(need, 2*lastCapacity))
	default:
		grownCapacity, newChunkCount = blobChunkByteCount, (need-1)/blobChunkByteCount
	}
	growth := int64(grownCapacity-lastCapacity) + int64(newChunkCount)*blobChunkByteCount
	if !self.budget.take(growth) {
		if newChunkCount != 0 || grownCapacity == need {
			return false
		}
		grownCapacity, growth = need, int64(need-lastCapacity)
		if !self.budget.take(growth) {
			return false
		}
	}
	self.held += growth
	if grownCapacity != lastCapacity {
		grown := make([]byte, lastByteCount, grownCapacity)
		if 0 <= last {
			copy(grown, self.memory[last])
			clear(self.memory[last])
			self.memory[last] = grown
		} else {
			self.memory, last = append(self.memory, grown), 0
		}
	}
	for 0 < len(p) {
		chunk := self.memory[last]
		if len(chunk) == cap(chunk) {
			chunk = make([]byte, 0, blobChunkByteCount)
			self.memory, last = append(self.memory, chunk), last+1
		}
		taken := min(len(p), cap(chunk)-len(chunk))
		self.memory[last] = append(chunk, p[:taken]...)
		p = p[taken:]
	}
	return true
}

// Moves the chunks in memory to the store: each whole one written and its capacity given back as it goes, the last
// into the chunk being filled.
func (self *BlobWriter) moveToStore() error {
	if self.store == nil {
		return fmt.Errorf("%w: a blob past its budget with no store", ErrSidecarStoreFailed)
	}
	self.stored = true
	self.name = blobDirectory + hex.EncodeToString(NewEvsSlotId().Bytes())
	for 0 < len(self.memory) && len(self.memory[0]) == blobChunkByteCount {
		if err := self.writeChunk(self.memory[0]); err != nil {
			return err
		}
		self.dropMemoryChunk()
	}
	self.partial = blobTakeChunk()
	if 0 < len(self.memory) {
		self.partialByteCount = copy(self.partial[:], self.memory[0])
		self.dropMemoryChunk()
	}
	return nil
}

// Zeroes the first chunk in memory, lets it go and gives its capacity back.
func (self *BlobWriter) dropMemoryChunk() {
	chunk := self.memory[0]
	clear(chunk[:cap(chunk)])
	self.memory[0] = nil
	self.memory = self.memory[1:]
	self.held -= int64(cap(chunk))
	self.budget.give(int64(cap(chunk)))
}

// Appends p in the store: into the chunk being filled, each chunk written as it fills, a whole one straight from p
// where none is being filled.
func (self *BlobWriter) appendStore(p []byte) error {
	for 0 < len(p) {
		if self.partialByteCount == 0 && blobChunkByteCount <= len(p) {
			if err := self.writeChunk(p[:blobChunkByteCount]); err != nil {
				return err
			}
			p = p[blobChunkByteCount:]
			continue
		}
		taken := copy(self.partial[self.partialByteCount:], p)
		self.partialByteCount += taken
		p = p[taken:]
		if self.partialByteCount == blobChunkByteCount {
			if err := self.writeChunk(self.partial[:]); err != nil {
				return err
			}
			self.partialByteCount = 0
		}
	}
	return nil
}

// Writes chunk as the next chunk file, committed; one whose commit failed is removed.
func (self *BlobWriter) writeChunk(chunk []byte) error {
	name := blobChunkName(self.name, self.chunkCount)
	writer, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(chunk); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		self.store.Remove(name)
		return err
	}
	self.chunkCount += 1
	return nil
}

// Seals what was written as a blob the caller closes: a stored blob's last chunk, less than a whole one, is written
// here. The writer is done, and an Abort after does nothing.
func (self *BlobWriter) Blob() (*Blob, error) {
	if self.err != nil {
		return nil, self.err
	}
	blob := &Blob{size: self.size, budget: self.budget}
	if self.stored {
		if 0 < self.partialByteCount {
			if err := self.writeChunk(self.partial[:self.partialByteCount]); err != nil {
				self.drop(err)
				return nil, err
			}
		}
		blobGiveChunk(self.partial)
		self.partial, self.partialByteCount = nil, 0
		blob.stored, blob.store, blob.name, blob.chunkCount = true, self.store, self.name, self.chunkCount
	} else {
		blob.memory, blob.held, blob.own = self.memory, self.held, true
	}
	self.memory, self.held = nil, 0
	self.err = ErrBlobClosed
	return blob, nil
}

// Drops what was written: its memory given back and its chunks removed. After Blob, or once failed, it does nothing.
func (self *BlobWriter) Abort() {
	if self.err == nil {
		self.drop(ErrBlobClosed)
	}
}

// Drops what was written, every later call answering err.
func (self *BlobWriter) drop(err error) {
	self.err = err
	for _, chunk := range self.memory {
		clear(chunk[:cap(chunk)])
	}
	self.budget.give(self.held)
	self.memory, self.held = nil, 0
	if self.partial != nil {
		blobGiveChunk(self.partial)
		self.partial, self.partialByteCount = nil, 0
	}
	for index := range self.chunkCount {
		self.store.Remove(blobChunkName(self.name, index))
	}
	self.chunkCount = 0
}

// Immutable bytes of a known size, in memory while small and in the sealed store past its budget (see the file
// header). Safe for concurrent ReadAt and readers. Its owner closes it once its readers are done: Close removes its
// chunks and gives its memory back to its budget, and a read after it fails with ErrBlobClosed.
type Blob struct {
	size int64
	// in memory: its chunks, each whole but the last, the capacity they took from budget, and whether they are its
	// own, zeroed at its close, or a caller's (BlobOf)
	memory [][]byte
	budget *BlobBudget
	held   int64
	own    bool
	// stored: the store, its chunks' name and their count, each whole but the last
	stored     bool
	store      SidecarStore
	name       string
	chunkCount int
	closed     atomic.Bool
}

// A blob of data, in memory, in no store and no budget. It takes data, which its caller writes no more.
func BlobOf(data []byte) *Blob {
	blob := &Blob{size: int64(len(data))}
	for at := 0; at < len(data); at += blobChunkByteCount {
		end := min(len(data), at+blobChunkByteCount)
		blob.memory = append(blob.memory, data[at:end:end])
	}
	return blob
}

// A blob of what source gives up to its end, in store past budget (NewBlobWriter): past limit, unless it is negative,
// ErrBlobTooLarge, source read no further than the byte past it. A failure drops what it wrote.
func CopyToBlob(store SidecarStore, budget *BlobBudget, source io.Reader, limit int64) (*Blob, error) {
	writer := NewBlobWriter(store, budget)
	writer.SetLimit(limit)
	if 0 <= limit && limit < math.MaxInt64 {
		source = io.LimitReader(source, limit+1)
	}
	if _, err := writer.ReadFrom(source); err != nil {
		writer.Abort()
		return nil, err
	}
	return writer.Blob()
}

// A blob of what write writes to its writer, in store past budget: write's error drops what it wrote.
func writeBlob(store SidecarStore, budget *BlobBudget, write func(writer *BlobWriter) error) (*Blob, error) {
	writer := NewBlobWriter(store, budget)
	if err := write(writer); err != nil {
		writer.Abort()
		return nil, err
	}
	return writer.Blob()
}

// The bytes it holds.
func (self *Blob) Size() int64 {
	return self.size
}

// Reads at off, each stored chunk it needs into a buffer of the call's own, so calls may overlap; one reader's reads
// near one another go through a BlobReader instead, which keeps the chunk it read last.
func (self *Blob) ReadAt(p []byte, off int64) (int, error) {
	cache := blobChunkCache{index: -1}
	defer cache.release()
	return self.readAt(p, off, &cache)
}

// A reader of the blob from its first byte (NewBlobReader).
func (self *Blob) Reader() *BlobReader {
	return NewBlobReader(self)
}

// Removes its chunks and gives its memory back to its budget, the first removal that failed its answer. Safe to call
// again.
func (self *Blob) Close() error {
	if !self.closed.CompareAndSwap(false, true) {
		return nil
	}
	if self.own {
		for _, chunk := range self.memory {
			clear(chunk[:cap(chunk)])
		}
	}
	if self.budget != nil {
		self.budget.give(self.held)
	}
	self.memory, self.held = nil, 0
	var first error
	for index := range self.chunkCount {
		if err := self.store.Remove(blobChunkName(self.name, index)); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// ReadAt through cache, which keeps the stored chunk read last.
func (self *Blob) readAt(p []byte, off int64, cache *blobChunkCache) (int, error) {
	if self.closed.Load() {
		return 0, ErrBlobClosed
	}
	if off < 0 {
		return 0, errBlobOffset
	}
	if self.size <= off {
		return 0, io.EOF
	}
	read := 0
	for read < len(p) && off+int64(read) < self.size {
		at := off + int64(read)
		index := int(at / blobChunkByteCount)
		var chunk []byte
		if self.stored {
			var err error
			if chunk, err = cache.read(self, index); err != nil {
				return read, err
			}
		} else {
			chunk = self.memory[index]
		}
		read += copy(p[read:], chunk[at%blobChunkByteCount:])
	}
	if read < len(p) {
		return read, io.EOF
	}
	return read, nil
}

// The stored chunk a reader read last, in a pooled buffer: whose and which, so reading on opens and decrypts each
// chunk once.
type blobChunkCache struct {
	blob   *Blob
	index  int
	buffer *[blobChunkByteCount]byte
}

// Chunk index of blob, read from the store into the buffer unless it holds it already, and authenticated to the end of
// its file, so a cut one fails (SidecarStore.Open); a chunk not of its length is the store's failure.
func (self *blobChunkCache) read(blob *Blob, index int) ([]byte, error) {
	length := int(min(blobChunkByteCount, blob.size-int64(index)*blobChunkByteCount))
	if self.blob == blob && self.index == index {
		return self.buffer[:length], nil
	}
	if self.buffer == nil {
		self.buffer = blobTakeChunk()
	}
	self.blob, self.index = nil, -1
	reader, err := blob.store.Open(blobChunkName(blob.name, index))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	if _, err := io.ReadFull(reader, self.buffer[:length]); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("%w: blob chunk %d cut short", ErrSidecarStoreFailed, index)
	} else if err != nil {
		return nil, err
	}
	past := [1]byte{}
	if _, err := io.ReadFull(reader, past[:]); err == nil {
		return nil, fmt.Errorf("%w: blob chunk %d past %d bytes", ErrSidecarStoreFailed, index, length)
	} else if !errors.Is(err, io.EOF) {
		return nil, err
	}
	self.blob, self.index = blob, index
	return self.buffer[:length], nil
}

// Zeroes the buffer and gives it back to the pool, holding none after.
func (self *blobChunkCache) release() {
	if self.buffer != nil {
		blobGiveChunk(self.buffer)
	}
	self.blob, self.index, self.buffer = nil, -1, nil
}

// source's ReadAt through cache where it reads through one: a *Blob, or a view over sources (BlobSection,
// BlobConcat); any other source's own.
func blobReadAt(source BlobSource, p []byte, off int64, cache *blobChunkCache) (int, error) {
	switch source := source.(type) {
	case *Blob:
		return source.readAt(p, off, cache)
	case *blobSection:
		return source.readAt(p, off, cache)
	case *blobConcat:
		return source.readAt(p, off, cache)
	}
	return source.ReadAt(p, off)
}

// Reads a source forward from any offset (io.ReadSeekCloser) and at any offset (io.ReaderAt), keeping the one stored
// chunk it read last, so reading on opens and decrypts each chunk once: a *Blob's, or one of a view over blobs
// (BlobSection, BlobConcat); any other source it reads through its own ReadAt. A BlobSource itself, as a delta's base
// is (EvsGitDeltaApply). Close gives its buffer back, as reading to the end does; a read after Close fails with
// ErrBlobClosed. Not safe for concurrent use.
type BlobReader struct {
	source BlobSource
	offset int64
	cache  blobChunkCache
	closed bool
}

// A reader of source from its first byte; for a *Blob, the same as its Reader.
func NewBlobReader(source BlobSource) *BlobReader {
	return &BlobReader{source: source, cache: blobChunkCache{index: -1}}
}

// The source's size.
func (self *BlobReader) Size() int64 {
	return self.source.Size()
}

// Reads on from the offset; reaching the end, it gives its buffer back, as Close does, and reads io.EOF after.
func (self *BlobReader) Read(p []byte) (int, error) {
	if self.closed {
		return 0, ErrBlobClosed
	}
	size := self.source.Size()
	if size <= self.offset {
		self.cache.release()
		return 0, io.EOF
	}
	if size-self.offset < int64(len(p)) {
		p = p[:size-self.offset]
	}
	n, err := blobReadAt(self.source, p, self.offset, &self.cache)
	self.offset += int64(n)
	if size <= self.offset {
		self.cache.release()
	}
	return n, err
}

// Sets the offset the next Read starts at, from the start, the offset or the end (io.Seeker). Past the end reads
// io.EOF; before the start is an error.
func (self *BlobReader) Seek(offset int64, whence int) (int64, error) {
	if self.closed {
		return 0, ErrBlobClosed
	}
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += self.offset
	case io.SeekEnd:
		offset += self.source.Size()
	default:
		return 0, errBlobWhence
	}
	if offset < 0 {
		return 0, errBlobOffset
	}
	self.offset = offset
	return offset, nil
}

// Reads at off through the chunk read last (io.ReaderAt), the offset Read goes on from left where it is.
func (self *BlobReader) ReadAt(p []byte, off int64) (int, error) {
	if self.closed {
		return 0, ErrBlobClosed
	}
	return blobReadAt(self.source, p, off, &self.cache)
}

// Gives its buffer back; every read after fails with ErrBlobClosed. Safe to call again.
func (self *BlobReader) Close() error {
	self.closed = true
	self.cache.release()
	return nil
}

// The bytes [offset, offset+length) of a source, held to its size: a view, nothing copied.
type blobSection struct {
	source BlobSource
	offset int64
	size   int64
}

// The bytes of source in [offset, offset+length), held to its size, as a view: nothing is copied, and a reader of it
// reads through one chunk of a blob beneath it at a time.
func BlobSection(source BlobSource, offset int64, length int64) BlobSource {
	size := source.Size()
	offset = min(max(0, offset), size)
	return &blobSection{source: source, offset: offset, size: min(max(0, length), size-offset)}
}

// The section's length.
func (self *blobSection) Size() int64 {
	return self.size
}

// Reads at off within the section, each stored chunk into a buffer of the call's own.
func (self *blobSection) ReadAt(p []byte, off int64) (int, error) {
	cache := blobChunkCache{index: -1}
	defer cache.release()
	return self.readAt(p, off, &cache)
}

// ReadAt through cache. A source shorter than its size reads io.ErrUnexpectedEOF.
func (self *blobSection) readAt(p []byte, off int64, cache *blobChunkCache) (int, error) {
	if off < 0 {
		return 0, errBlobOffset
	}
	if self.size <= off {
		return 0, io.EOF
	}
	want := len(p)
	if self.size-off < int64(len(p)) {
		p = p[:self.size-off]
	}
	n, err := blobReadAt(self.source, p, self.offset+off, cache)
	switch {
	case n == want:
		return n, nil
	case n == len(p):
		return n, io.EOF
	case err == nil, errors.Is(err, io.EOF):
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

// Sources one after another: a view, nothing copied.
type blobConcat struct {
	sources []BlobSource
	// where each source starts, and the size of all
	starts []int64
	size   int64
}

// sources one after another, as a view: nothing is copied, and a reader of it reads through one chunk of a blob
// beneath it at a time.
func BlobConcat(sources ...BlobSource) BlobSource {
	concat := &blobConcat{}
	for _, source := range sources {
		size := source.Size()
		if size <= 0 {
			continue
		}
		concat.sources = append(concat.sources, source)
		concat.starts = append(concat.starts, concat.size)
		concat.size += size
	}
	return concat
}

// The sources' size in all.
func (self *blobConcat) Size() int64 {
	return self.size
}

// Reads at off across the sources, each stored chunk into a buffer of the call's own.
func (self *blobConcat) ReadAt(p []byte, off int64) (int, error) {
	cache := blobChunkCache{index: -1}
	defer cache.release()
	return self.readAt(p, off, &cache)
}

// ReadAt through cache, from the source off falls in on. A source shorter than its size reads io.ErrUnexpectedEOF.
func (self *blobConcat) readAt(p []byte, off int64, cache *blobChunkCache) (int, error) {
	if off < 0 {
		return 0, errBlobOffset
	}
	if self.size <= off {
		return 0, io.EOF
	}
	index, found := slices.BinarySearch(self.starts, off)
	if !found {
		index -= 1
	}
	read := 0
	for ; read < len(p) && index < len(self.sources); index += 1 {
		source := self.sources[index]
		at := off + int64(read) - self.starts[index]
		piece := p[read : read+int(min(int64(len(p)-read), source.Size()-at))]
		n, err := blobReadAt(source, piece, at, cache)
		read += n
		if n < len(piece) {
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return read, err
		}
	}
	if read < len(p) {
		return read, io.EOF
	}
	return read, nil
}
