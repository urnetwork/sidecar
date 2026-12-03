// Blob's tests (blob.go; owner decisions 814 and 815): seeks and reads at every chunk edge, in memory and in the
// store, from every whence; ReadAt at offsets no chunk starts at, and from many readers at once; sections and concats;
// a limit refusing exactly past it; ReadFrom reading straight into a blob's own chunks, and keeping one of its budget's
// size in memory; an abort and a failed write leaving nothing; a close removing its chunks, giving its memory back and
// failing every read after it; a reader giving its buffer back; and blobs on one budget holding no more than it in
// memory together. Their working set is blob_working_set_test.go's.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
	"testing/iotest"
)

// A byte of a test's content: a splitmix64 of its offset and its label's seed, so bytes at other offsets and in other
// blobs differ.
func blobTestByte(seed uint64, at int64) byte {
	x := seed + uint64(at)*0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return byte(x ^ (x >> 31))
}

// label's seed: its FNV-1a.
func blobTestSeed(label string) uint64 {
	seed := uint64(14695981039346656037)
	for i := 0; i < len(label); i += 1 {
		seed = (seed ^ uint64(label[i])) * 1099511628211
	}
	return seed
}

// size bytes of label's content.
func blobTestContent(label string, size int) []byte {
	seed := blobTestSeed(label)
	content := make([]byte, size)
	for i := range content {
		content[i] = blobTestByte(seed, int64(i))
	}
	return content
}

// label's content, size bytes, made as it is read and never held.
type blobTestSource struct {
	seed uint64
	size int64
	at   int64
}

func newBlobTestSource(label string, size int64) *blobTestSource {
	return &blobTestSource{seed: blobTestSeed(label), size: size}
}

func (self *blobTestSource) Read(p []byte) (int, error) {
	if self.size <= self.at {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), self.size-self.at))
	for i := range n {
		p[i] = blobTestByte(self.seed, self.at+int64(i))
	}
	self.at += int64(n)
	return n, nil
}

// A blob of content, written writeByteCount at a time on budget, closed at the test's end.
func blobTestWrite(t *testing.T, store SidecarStore, budget *BlobBudget, content []byte, writeByteCount int) *Blob {
	t.Helper()
	writer := NewBlobWriter(store, budget)
	for at := 0; at < len(content); at += writeByteCount {
		piece := content[at:min(len(content), at+writeByteCount)]
		if n, err := writer.Write(piece); err != nil || n != len(piece) {
			t.Fatalf("wrote %d of %d bytes at %d: %v", n, len(piece), at, err)
		}
	}
	blob, err := writer.Blob()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blob.Close() })
	return blob
}

// The chunk files blobs written to store hold, in its scratch twin's blob directory (blobStoreOf).
func blobTestChunkFiles(t *testing.T, store SidecarStore) int {
	t.Helper()
	entries, err := blobStoreOf(store).List(blobDirectory)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// The two places a blob keeps its bytes: in memory, under a budget that takes them all, and in the sealed store, under
// one that takes none.
var blobTestModes = []struct {
	name   string
	budget int64
	stored bool
}{{name: "in memory", budget: 64 * 1024 * 1024}, {name: "in the store", budget: 0, stored: true}}

// A reader seeks to every chunk edge, and one byte either side, from the start, from where it is and from the end, and
// reads on from there as many bytes as asked, the last read short at the end; past the end it reads io.EOF and before
// the start it refuses to seek. In memory and in the store alike.
func TestBlobSeeksAndReadsAtEveryChunkEdge(t *testing.T) {
	store := newEvsTestStore(t)
	content := blobTestContent("edges", 3*blobChunkByteCount+1234)
	size := int64(len(content))
	edges := []int64{}
	for chunk := int64(0); chunk*blobChunkByteCount <= size; chunk += 1 {
		for _, delta := range []int64{-1, 0, 1} {
			if at := chunk*blobChunkByteCount + delta; 0 <= at && at <= size {
				edges = append(edges, at)
			}
		}
	}
	edges = append(edges, size-1, size)
	for _, mode := range blobTestModes {
		blob := blobTestWrite(t, store, NewBlobBudget(mode.budget), content, 10000)
		if blob.stored != mode.stored || blob.Size() != size {
			t.Fatalf("%s: stored %t, %d bytes", mode.name, blob.stored, blob.Size())
		}
		reader := blob.Reader()
		for _, at := range edges {
			for _, whence := range []int{io.SeekStart, io.SeekCurrent, io.SeekEnd} {
				for _, count := range []int{1, 7, blobChunkByteCount, blobChunkByteCount + 5} {
					label := fmt.Sprintf("%s: %d bytes at %d, whence %d", mode.name, count, at, whence)
					offset := at
					switch whence {
					case io.SeekCurrent:
						current, err := reader.Seek(0, io.SeekCurrent)
						if err != nil {
							t.Fatalf("%s: %v", label, err)
						}
						offset = at - current
					case io.SeekEnd:
						offset = at - size
					}
					if got, err := reader.Seek(offset, whence); err != nil || got != at {
						t.Fatalf("%s: seeked to %d: %v", label, got, err)
					}
					piece := make([]byte, count)
					n, err := io.ReadFull(reader, piece)
					want := content[at:min(size, at+int64(count))]
					if n != len(want) || !bytes.Equal(piece[:n], want) {
						t.Fatalf("%s: read %d bytes, other than its %d", label, n, len(want))
					}
					switch {
					case len(want) == count && err != nil:
						t.Fatalf("%s: %v", label, err)
					case len(want) == 0 && err != io.EOF:
						t.Fatalf("%s: at the end %v", label, err)
					case 0 < len(want) && len(want) < count && err != io.ErrUnexpectedEOF:
						t.Fatalf("%s: short of the end %v", label, err)
					}
				}
			}
		}
		if _, err := reader.Seek(size+10, io.SeekStart); err != nil {
			t.Fatalf("%s: past the end: %v", mode.name, err)
		}
		if n, err := reader.Read(make([]byte, 10)); n != 0 || err != io.EOF {
			t.Fatalf("%s: a read past the end: %d %v", mode.name, n, err)
		}
		if _, err := reader.Seek(-1, io.SeekStart); err == nil {
			t.Fatalf("%s: a seek before the start", mode.name)
		}
		if _, err := reader.Seek(0, 7); err == nil {
			t.Fatalf("%s: a seek from no known place", mode.name)
		}
		if read, err := io.ReadAll(blob.Reader()); err != nil || !bytes.Equal(read, content) {
			t.Fatalf("%s: read back %d bytes: %v", mode.name, len(read), err)
		}
		reader.Close()
	}
}

// ReadAt reads at offsets no chunk starts at, across chunk ends and up to the end, answering io.EOF exactly when it
// reads short; and eight goroutines read one blob at once, half through its own ReadAt and half each through a reader
// of its own.
func TestBlobReadsAtUnalignedOffsetsFromManyReadersAtOnce(t *testing.T) {
	store := newEvsTestStore(t)
	content := blobTestContent("unaligned", 5*blobChunkByteCount+777)
	for _, mode := range blobTestModes {
		blob := blobTestWrite(t, store, NewBlobBudget(mode.budget), content, 3*blobChunkByteCount+11)
		for _, at := range []int{1, 13, blobChunkByteCount - 3, 2*blobChunkByteCount + 4097, len(content) - 5} {
			for _, count := range []int{1, 3000, blobChunkByteCount + 17, 3 * blobChunkByteCount} {
				piece := make([]byte, count)
				n, err := blob.ReadAt(piece, int64(at))
				want := content[at:min(len(content), at+count)]
				if n != len(want) || !bytes.Equal(piece[:n], want) || (n < count) != (err == io.EOF) || (err != nil && err != io.EOF) {
					t.Fatalf("%s: %d bytes at %d: read %d, %v", mode.name, count, at, n, err)
				}
			}
		}
		if n, err := blob.ReadAt(make([]byte, 1), int64(len(content))); n != 0 || err != io.EOF {
			t.Fatalf("%s: a read at the end: %d %v", mode.name, n, err)
		}
		if _, err := blob.ReadAt(make([]byte, 1), -1); err == nil {
			t.Fatalf("%s: a read before the start", mode.name)
		}
		var wait sync.WaitGroup
		failures := make(chan string, 8)
		for worker := range 8 {
			wait.Add(1)
			go func() {
				defer wait.Done()
				var source io.ReaderAt = blob
				if worker%2 == 1 {
					reader := blob.Reader()
					defer reader.Close()
					source = reader
				}
				piece := make([]byte, 5000+worker*1000)
				for step := range 100 {
					at := (step*7919 + worker*104729) % (len(content) - len(piece))
					if n, err := source.ReadAt(piece, int64(at)); n != len(piece) || err != nil || !bytes.Equal(piece, content[at:at+len(piece)]) {
						failures <- fmt.Sprintf("worker %d at %d: %d bytes, %v", worker, at, n, err)
						return
					}
				}
			}()
		}
		wait.Wait()
		close(failures)
		for failure := range failures {
			t.Errorf("%s: %s", mode.name, failure)
		}
	}
}

// A section reads its source's bytes in its range, held to the source's size, a section of a section too; a concat
// reads its sources one after another, across each join, an empty one among them; a reader of either seeks and reads
// through them as through a blob's chunks.
func TestBlobSectionsAndConcatsReadThroughTheirSources(t *testing.T) {
	store := newEvsTestStore(t)
	first, second := blobTestContent("first", 2*blobChunkByteCount+100), blobTestContent("second", blobChunkByteCount+5)
	stored := blobTestWrite(t, store, NewBlobBudget(0), first, 4096)
	inMemory := BlobOf(bytes.Clone(second))
	sections := []struct {
		source         BlobSource
		offset, length int64
		want           []byte
	}{
		{source: stored, offset: blobChunkByteCount - 10, length: 30, want: first[blobChunkByteCount-10 : blobChunkByteCount+20]},
		{source: stored, offset: 5, length: 100, want: first[5:105]},
		{source: stored, offset: int64(len(first)) - 50, length: 1000, want: first[len(first)-50:]},
		{source: stored, offset: int64(len(first)) + 5, length: 10, want: []byte{}},
		{source: stored, offset: -5, length: 10, want: first[:10]},
		{source: inMemory, offset: 3, length: -1, want: []byte{}},
		{
			source: BlobSection(stored, blobChunkByteCount, blobChunkByteCount+50), offset: 7, length: blobChunkByteCount,
			want: first[blobChunkByteCount+7 : 2*blobChunkByteCount+7],
		},
	}
	for i, c := range sections {
		section := BlobSection(c.source, c.offset, c.length)
		if section.Size() != int64(len(c.want)) {
			t.Fatalf("section %d: %d bytes, not %d", i, section.Size(), len(c.want))
		}
		reader := NewBlobReader(section)
		if read, err := io.ReadAll(reader); err != nil || !bytes.Equal(read, c.want) {
			t.Fatalf("section %d: read %d bytes: %v", i, len(read), err)
		}
		if reader.cache.buffer != nil {
			t.Fatalf("section %d: a reader read to its end kept its buffer", i)
		}
		if 1 < len(c.want) {
			piece := make([]byte, len(c.want)-1)
			if n, err := section.ReadAt(piece, 1); n != len(piece) || err != nil || !bytes.Equal(piece, c.want[1:]) {
				t.Fatalf("section %d: ReadAt read %d bytes: %v", i, n, err)
			}
		}
	}
	concat := BlobConcat(stored, BlobOf(nil), inMemory, BlobSection(stored, 0, 10))
	want := append(append(append([]byte{}, first...), second...), first[:10]...)
	if concat.Size() != int64(len(want)) {
		t.Fatalf("a concat of %d bytes, not %d", concat.Size(), len(want))
	}
	if read, err := io.ReadAll(NewBlobReader(concat)); err != nil || !bytes.Equal(read, want) {
		t.Fatalf("a concat read %d bytes: %v", len(read), err)
	}
	for _, at := range []int{0, len(first) - 3, len(first), len(first) + len(second) - 2, len(want) - 1} {
		piece := make([]byte, 7)
		n, err := concat.ReadAt(piece, int64(at))
		end := min(len(want), at+7)
		if n != end-at || !bytes.Equal(piece[:n], want[at:end]) || (n < 7) != (err == io.EOF) {
			t.Fatalf("a concat at %d: %d bytes, %v", at, n, err)
		}
	}
	reader := NewBlobReader(concat)
	defer reader.Close()
	if _, err := reader.Seek(int64(len(first))-2, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	piece := make([]byte, 4)
	if _, err := io.ReadFull(reader, piece); err != nil || !bytes.Equal(piece, want[len(first)-2:len(first)+2]) {
		t.Fatalf("a read across a join: %v", err)
	}
	if empty := BlobConcat(); empty.Size() != 0 {
		t.Fatalf("an empty concat of %d bytes", empty.Size())
	} else if n, err := empty.ReadAt(make([]byte, 1), 0); n != 0 || err != io.EOF {
		t.Fatalf("an empty concat read %d: %v", n, err)
	}
}

// A writer held to a limit takes the limit exactly, and refuses the first byte past it, from Write and from ReadFrom,
// in memory and straight into the store: the blob is dropped, its chunks and its memory with it, and every later call
// answers ErrBlobTooLarge. A limit set under what the blob holds drops it at once.
func TestBlobWriterRefusesExactlyPastItsLimit(t *testing.T) {
	store := newEvsTestStore(t)
	content := blobTestContent("limit", 2*blobChunkByteCount+10)
	limit := int64(len(content))
	for _, mode := range blobTestModes {
		budget := NewBlobBudget(mode.budget)
		writer := NewBlobWriter(store, budget)
		writer.SetLimit(limit)
		if _, err := writer.Write(content); err != nil {
			t.Fatalf("%s: at the limit: %v", mode.name, err)
		}
		blob, err := writer.Blob()
		if err != nil || blob.Size() != limit {
			t.Fatalf("%s: a blob at the limit: %v", mode.name, err)
		}
		blob.Close()

		writer = NewBlobWriter(store, budget)
		writer.SetLimit(limit)
		if _, err := writer.Write(content[:limit-1]); err != nil {
			t.Fatalf("%s: a byte short of the limit: %v", mode.name, err)
		}
		if n, err := writer.Write([]byte{1, 2}); n != 0 || !errors.Is(err, ErrBlobTooLarge) {
			t.Fatalf("%s: a byte past the limit: %d %v", mode.name, n, err)
		}
		if _, err := writer.Write([]byte{1}); !errors.Is(err, ErrBlobTooLarge) {
			t.Fatalf("%s: a write after: %v", mode.name, err)
		}
		if _, err := writer.Blob(); !errors.Is(err, ErrBlobTooLarge) {
			t.Fatalf("%s: a blob after: %v", mode.name, err)
		}
		writer.Abort()
		if left, files := budget.left.Load(), blobTestChunkFiles(t, store); left != mode.budget || files != 0 {
			t.Fatalf("%s: a blob dropped left %d of the budget's %d and %d chunks", mode.name, left, mode.budget, files)
		}

		if blob, err := CopyToBlob(store, budget, bytes.NewReader(content), limit); err != nil || blob.Size() != limit {
			t.Fatalf("%s: a copy at the limit: %v", mode.name, err)
		} else {
			blob.Close()
		}
		if _, err := CopyToBlob(store, budget, io.MultiReader(bytes.NewReader(content), bytes.NewReader([]byte{0})), limit); !errors.Is(err, ErrBlobTooLarge) {
			t.Fatalf("%s: a copy past the limit: %v", mode.name, err)
		}
		if blob, err := CopyToBlob(store, budget, bytes.NewReader(content), -1); err != nil || blob.Size() != limit {
			t.Fatalf("%s: a copy with no limit: %v", mode.name, err)
		} else {
			blob.Close()
		}

		writer = NewBlobWriter(store, budget)
		if _, err := writer.Write(content[:100]); err != nil {
			t.Fatal(err)
		}
		writer.SetLimit(99)
		if _, err := writer.Blob(); !errors.Is(err, ErrBlobTooLarge) {
			t.Fatalf("%s: a limit under the blob: %v", mode.name, err)
		}
		if left, files := budget.left.Load(), blobTestChunkFiles(t, store); left != mode.budget || files != 0 {
			t.Fatalf("%s: copies left %d of the budget's %d and %d chunks", mode.name, left, mode.budget, files)
		}
	}
}

// ReadFrom reads straight into a blob's own chunks, whatever lengths its source's reads come in: in memory the first
// chunk doubling from 4 KiB to a whole one and each after it whole, the budget charged their capacity; where the
// budget runs out, what it held moves to the store, which takes the rest, the budget given back whole.
func TestBlobReadFromReadsStraightIntoItsChunks(t *testing.T) {
	store := newEvsTestStore(t)
	content := blobTestContent("read from", 100*1024+7)
	budget := NewBlobBudget(1024 * 1024)
	writer := NewBlobWriter(store, budget)
	if n, err := writer.ReadFrom(iotest.HalfReader(bytes.NewReader(content))); err != nil || n != int64(len(content)) {
		t.Fatalf("read %d bytes: %v", n, err)
	}
	blob, err := writer.Blob()
	if err != nil {
		t.Fatal(err)
	}
	if blob.stored || blob.held != 2*blobChunkByteCount || budget.left.Load() != 1024*1024-2*blobChunkByteCount {
		t.Fatalf("in memory: stored %t, %d held, %d of the budget left", blob.stored, blob.held, budget.left.Load())
	}
	if read, err := io.ReadAll(blob.Reader()); err != nil || !bytes.Equal(read, content) {
		t.Fatalf("read back %d bytes: %v", len(read), err)
	}
	blob.Close()

	small := NewBlobBudget(8 * 1024)
	writer = NewBlobWriter(store, small)
	if n, err := writer.ReadFrom(iotest.HalfReader(bytes.NewReader(content))); err != nil || n != int64(len(content)) {
		t.Fatalf("past the budget, read %d bytes: %v", n, err)
	}
	blob, err = writer.Blob()
	if err != nil {
		t.Fatal(err)
	}
	if !blob.stored || small.left.Load() != 8*1024 || blobTestChunkFiles(t, store) != 2 {
		t.Fatalf("past the budget: stored %t, %d of the budget left, %d chunks", blob.stored, small.left.Load(), blobTestChunkFiles(t, store))
	}
	if read, err := io.ReadAll(blob.Reader()); err != nil || !bytes.Equal(read, content) {
		t.Fatalf("past the budget, read back %d bytes: %v", len(read), err)
	}
	blob.Close()
}

// A blob its budget holds exactly stays in memory, from a source whose end comes in a read of its own: only a byte past
// the budget moves it to the store, that byte with it, where the next chunk starts.
func TestBlobReadFromKeepsABlobOfItsBudgetsSizeInMemory(t *testing.T) {
	store := newEvsTestStore(t)
	const budgetByteCount = 2 * blobChunkByteCount
	for _, extra := range []int{0, 1} {
		content := blobTestContent("budget's size", budgetByteCount+extra)
		budget := NewBlobBudget(budgetByteCount)
		sources := map[string]io.Reader{
			"a bytes reader":    bytes.NewReader(content),
			"a made source":     newBlobTestSource("budget's size", int64(len(content))),
			"a half reader":     iotest.HalfReader(bytes.NewReader(content)),
			"a one-byte reader": iotest.OneByteReader(bytes.NewReader(content)),
		}
		for name, source := range sources {
			writer := NewBlobWriter(store, budget)
			if n, err := writer.ReadFrom(source); err != nil || n != int64(len(content)) {
				t.Fatalf("%s, %d past the budget: read %d bytes: %v", name, extra, n, err)
			}
			blob, err := writer.Blob()
			if err != nil {
				t.Fatal(err)
			}
			if extra == 0 && (blob.stored || blob.held != budgetByteCount || budget.left.Load() != 0) {
				t.Fatalf("%s, the budget's size: stored %t, %d held, %d of the budget left", name, blob.stored, blob.held, budget.left.Load())
			}
			if extra == 1 && (!blob.stored || blob.chunkCount != 3 || budget.left.Load() != budgetByteCount) {
				t.Fatalf("%s, a byte past: stored %t in %d chunks, %d of the budget left", name, blob.stored, blob.chunkCount, budget.left.Load())
			}
			if read, err := io.ReadAll(blob.Reader()); err != nil || !bytes.Equal(read, content) {
				t.Fatalf("%s, %d past the budget: read back %d bytes: %v", name, extra, len(read), err)
			}
			blob.Close()
			if left, files := budget.left.Load(), blobTestChunkFiles(t, store); left != budgetByteCount || files != 0 {
				t.Fatalf("%s, %d past the budget: closed, %d of the budget left and %d chunks", name, extra, left, files)
			}
		}
	}
}

// The store failing partway.
var errBlobTestStore = errors.New("blob test: the store fails")

// A store whose creates fail once createsLeft are spent.
type blobTestFailingStore struct {
	SidecarStore
	createsLeft int
}

func (self *blobTestFailingStore) Create(name string) (SidecarStoreWriter, error) {
	if self.createsLeft <= 0 {
		return nil, errBlobTestStore
	}
	self.createsLeft -= 1
	return self.SidecarStore.Create(name)
}

// An abort drops what a writer wrote, its chunks removed and its memory given back, every later call answering
// ErrBlobClosed; after Blob it does nothing. A write the store fails partway answers the store's error and leaves no
// chunk either.
func TestBlobAbortAndAFailedWriteLeaveNothing(t *testing.T) {
	store := newEvsTestStore(t)
	content := blobTestContent("abort", 3*blobChunkByteCount+500)
	budget := NewBlobBudget(blobChunkByteCount)
	writer := NewBlobWriter(store, budget)
	if _, err := writer.Write(content[:1000]); err != nil {
		t.Fatal(err)
	}
	if writer.stored || budget.left.Load() != blobChunkByteCount-writer.held {
		t.Fatalf("a kilobyte past the store: stored %t, %d held", writer.stored, writer.held)
	}
	if _, err := writer.Write(content[1000:]); err != nil {
		t.Fatal(err)
	}
	if !writer.stored || budget.left.Load() != blobChunkByteCount || blobTestChunkFiles(t, store) != 3 {
		t.Fatalf("past the budget: stored %t, %d of the budget left, %d chunks", writer.stored, budget.left.Load(), blobTestChunkFiles(t, store))
	}
	writer.Abort()
	if files := blobTestChunkFiles(t, store); files != 0 || budget.left.Load() != blobChunkByteCount {
		t.Fatalf("aborted: %d chunks, %d of the budget left", files, budget.left.Load())
	}
	if _, err := writer.Write([]byte{1}); !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("a write after the abort: %v", err)
	}
	if _, err := writer.ReadFrom(bytes.NewReader([]byte{1})); !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("a copy after the abort: %v", err)
	}
	if _, err := writer.Blob(); !errors.Is(err, ErrBlobClosed) {
		t.Fatalf("a blob after the abort: %v", err)
	}

	writer = NewBlobWriter(store, budget)
	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}
	blob, err := writer.Blob()
	if err != nil {
		t.Fatal(err)
	}
	writer.Abort()
	if read, err := io.ReadAll(blob.Reader()); err != nil || !bytes.Equal(read, content) {
		t.Fatalf("an abort after the blob took %d bytes of it: %v", len(read), err)
	}
	blob.Close()

	// over the scratch twin blobs keep their chunks in, where the listing below looks
	failing := &blobTestFailingStore{SidecarStore: blobStoreOf(store), createsLeft: 2}
	writer = NewBlobWriter(failing, NewBlobBudget(0))
	if _, err := writer.Write(content); !errors.Is(err, errBlobTestStore) {
		t.Fatalf("a store failing at the third chunk: %v", err)
	}
	if files := blobTestChunkFiles(t, store); files != 0 {
		t.Fatalf("a failed write left %d chunks", files)
	}
	if _, err := writer.Write([]byte{1}); !errors.Is(err, errBlobTestStore) {
		t.Fatalf("a write after the failure: %v", err)
	}
	if _, err := CopyToBlob(&blobTestFailingStore{SidecarStore: blobStoreOf(store), createsLeft: 1}, NewBlobBudget(0), bytes.NewReader(content), -1); !errors.Is(err, errBlobTestStore) {
		t.Fatalf("a copy into a store failing at the second chunk: %v", err)
	}
	if files := blobTestChunkFiles(t, store); files != 0 {
		t.Fatalf("a failed copy left %d chunks", files)
	}
	if _, err := NewBlobWriter(nil, NewBlobBudget(10)).Write(content[:11]); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("a blob past its budget with no store: %v", err)
	}
}

// Close removes a stored blob's chunks and gives a blob's memory back to its budget, once, and every read after it, its
// own, a reader's made before and one made after, fails with ErrBlobClosed. A reader gives its buffer back at its
// close, and at its end before that.
func TestBlobCloseRemovesItsChunksAndGivesItsMemoryBack(t *testing.T) {
	store := newEvsTestStore(t)
	const budgetByteCount = 1024 * 1024
	budget := NewBlobBudget(budgetByteCount)
	small, large := blobTestContent("small", 3000), blobTestContent("large", 3*blobChunkByteCount)
	inMemory := blobTestWrite(t, store, budget, small, 1000)
	if inMemory.stored || inMemory.held < int64(len(small)) || budget.left.Load() != budgetByteCount-inMemory.held {
		t.Fatalf("in memory: stored %t, %d held, %d of the budget left", inMemory.stored, inMemory.held, budget.left.Load())
	}
	stored := blobTestWrite(t, store, NewBlobBudget(0), large, 7777)
	if !stored.stored || blobTestChunkFiles(t, store) != 3 {
		t.Fatalf("in the store: stored %t, %d chunks", stored.stored, blobTestChunkFiles(t, store))
	}
	ended := stored.Reader()
	if read, err := io.ReadAll(ended); err != nil || !bytes.Equal(read, large) || ended.cache.buffer != nil {
		t.Fatalf("a reader read to its end: %d bytes, %v, its buffer kept %t", len(read), err, ended.cache.buffer != nil)
	}
	readers := []*BlobReader{inMemory.Reader(), stored.Reader()}
	for _, reader := range readers {
		if _, err := reader.Read(make([]byte, 10)); err != nil {
			t.Fatal(err)
		}
	}
	if readers[1].cache.buffer == nil {
		t.Fatal("a reader of a stored blob holds no chunk")
	}
	if err := inMemory.Close(); err != nil || budget.left.Load() != budgetByteCount {
		t.Fatalf("closed in memory: %v, %d of the budget left", err, budget.left.Load())
	}
	if err := stored.Close(); err != nil || blobTestChunkFiles(t, store) != 0 {
		t.Fatalf("closed in the store: %v, %d chunks left", err, blobTestChunkFiles(t, store))
	}
	for _, blob := range []*Blob{inMemory, stored} {
		if _, err := blob.ReadAt(make([]byte, 1), 0); !errors.Is(err, ErrBlobClosed) {
			t.Fatalf("a read after the close: %v", err)
		}
		if _, err := io.ReadAll(blob.Reader()); !errors.Is(err, ErrBlobClosed) {
			t.Fatalf("a new reader's read after the close: %v", err)
		}
		if err := blob.Close(); err != nil || budget.left.Load() != budgetByteCount {
			t.Fatalf("a second close: %v, %d of the budget left", err, budget.left.Load())
		}
	}
	for _, reader := range readers {
		if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, ErrBlobClosed) {
			t.Fatalf("a reader's read after its blob's close: %v", err)
		}
		reader.Close()
		if reader.cache.buffer != nil {
			t.Fatal("a closed reader kept its buffer")
		}
		if _, err := reader.ReadAt(make([]byte, 1), 0); !errors.Is(err, ErrBlobClosed) {
			t.Fatalf("a closed reader's read: %v", err)
		}
		if _, err := reader.Seek(0, io.SeekStart); !errors.Is(err, ErrBlobClosed) {
			t.Fatalf("a closed reader's seek: %v", err)
		}
	}

	// a blob of a caller's bytes takes no budget and leaves them be
	data := bytes.Clone(small)
	of := BlobOf(data)
	if read, err := io.ReadAll(of.Reader()); err != nil || !bytes.Equal(read, small) {
		t.Fatalf("a blob of bytes read %d: %v", len(read), err)
	}
	of.Close()
	if !bytes.Equal(data, small) {
		t.Fatal("a blob of bytes changed them at its close")
	}
}

// Blobs on one budget hold no more than it in memory together: two written in turns, each past half of it, end one in
// memory and one in the store, the budget never short; two that fit both stay in memory; and each reads back whole.
func TestBlobsOnOneBudgetHoldNoMoreThanItInMemoryTogether(t *testing.T) {
	store := newEvsTestStore(t)
	const budgetByteCount = 1024 * 1024
	budget := NewBlobBudget(budgetByteCount)
	contents := [][]byte{blobTestContent("first", 700*1024), blobTestContent("second", 700*1024)}
	writers := []*BlobWriter{NewBlobWriter(store, budget), NewBlobWriter(store, budget)}
	for at := 0; at < len(contents[0]); at += 10000 {
		for i, writer := range writers {
			if _, err := writer.Write(contents[i][at:min(len(contents[i]), at+10000)]); err != nil {
				t.Fatal(err)
			}
			held := writers[0].held + writers[1].held
			if budgetByteCount < held || budget.left.Load() != budgetByteCount-held {
				t.Fatalf("%d bytes in memory, %d of the budget left, at %d", held, budget.left.Load(), at)
			}
		}
	}
	blobs := []*Blob{}
	for _, writer := range writers {
		blob, err := writer.Blob()
		if err != nil {
			t.Fatal(err)
		}
		blobs = append(blobs, blob)
	}
	if blobs[0].stored == blobs[1].stored {
		t.Fatalf("two blobs past half the budget each: stored %t and %t", blobs[0].stored, blobs[1].stored)
	}
	for i, blob := range blobs {
		if read, err := io.ReadAll(blob.Reader()); err != nil || !bytes.Equal(read, contents[i]) {
			t.Fatalf("blob %d read back %d bytes: %v", i, len(read), err)
		}
		blob.Close()
	}
	if budget.left.Load() != budgetByteCount {
		t.Fatalf("closed, %d of the budget left", budget.left.Load())
	}
	fitting := []*Blob{
		blobTestWrite(t, store, budget, blobTestContent("third", 400*1024), 4096),
		blobTestWrite(t, store, budget, blobTestContent("fourth", 400*1024), 4096),
	}
	if fitting[0].stored || fitting[1].stored || budgetByteCount < fitting[0].held+fitting[1].held {
		t.Fatalf("two that fit: stored %t and %t, %d held", fitting[0].stored, fitting[1].stored, fitting[0].held+fitting[1].held)
	}
}
