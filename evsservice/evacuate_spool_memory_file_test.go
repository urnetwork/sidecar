package evsservice

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
)

// A spool in memory answers every read, write and cut as an open file does.
func TestASpoolInMemoryIsAsAFile(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "spool"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	memory := &spoolMemoryFile{}
	random := rand.New(rand.NewPCG(7, 7))
	const most = 5 * spoolMemoryChunkByteCount
	for step := range 2000 {
		offset, count := random.Int64N(most), random.IntN(2*spoolMemoryChunkByteCount)
		if random.IntN(3) == 0 {
			// at a chunk's edge
			offset = offset / spoolMemoryChunkByteCount * spoolMemoryChunkByteCount
		}
		switch random.IntN(5) {
		case 0:
			if err, want := memory.Truncate(offset), file.Truncate(offset); err != nil || want != nil {
				t.Fatalf("step %d: cut at %d: %v, a file %v", step, offset, err, want)
			}
		case 1, 2:
			written := make([]byte, count)
			for i := range written {
				written[i] = byte(random.Uint32())
			}
			got, err := memory.WriteAt(written, offset)
			want, wantErr := file.WriteAt(written, offset)
			if got != want || err != nil || wantErr != nil {
				t.Fatalf("step %d: wrote %d %v, a file %d %v", step, got, err, want, wantErr)
			}
		default:
			read, wantRead := bytes.Repeat([]byte{0xaa}, count), bytes.Repeat([]byte{0xaa}, count)
			got, err := memory.ReadAt(read, offset)
			want, wantErr := file.ReadAt(wantRead, offset)
			if got != want || !errors.Is(err, wantErr) || !bytes.Equal(read[:got], wantRead[:want]) {
				t.Fatalf("step %d: read %d of %d at %d: %v, a file %d %v", step, got, count, offset, err, want, wantErr)
			}
		}
	}
	info, err := file.Stat()
	if err != nil || info.Size() != memory.byteCount {
		t.Fatalf("%d bytes, a file %d %v", memory.byteCount, info.Size(), err)
	}
	if _, err := memory.ReadAt(make([]byte, 1), -1); err == nil {
		t.Fatal("read before the start")
	}
	if _, err := memory.WriteAt(make([]byte, 1), -1); err == nil {
		t.Fatal("wrote before the start")
	}
	if err := memory.Close(); err != nil || memory.chunks != nil {
		t.Fatalf("closed: %v", err)
	}
	if _, err := memory.ReadAt(make([]byte, 1), 0); !errors.Is(err, fs.ErrClosed) || errors.Is(err, io.EOF) {
		t.Fatalf("read after its end: %v", err)
	}
}
