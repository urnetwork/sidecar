package evsservice

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"testing"
)

// The memory spool a browser's island uses reads, writes and resizes as a file of the system's does, holes included.
func TestMemorySpoolFileIsAFile(t *testing.T) {
	disk, err := openSpoolFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	memory := &memorySpoolFile{}
	random := rand.New(rand.NewPCG(42, 1))
	size := 5*memorySpoolPageByteCount + 77
	for step := range 400 {
		offset, count := int64(random.IntN(size)), random.IntN(2*memorySpoolPageByteCount)
		switch random.IntN(5) {
		case 0:
			if diskErr, memoryErr := disk.Truncate(offset), memory.Truncate(offset); diskErr != nil || memoryErr != nil {
				t.Fatalf("step %d: a truncate: %v, %v", step, diskErr, memoryErr)
			}
		case 1, 2:
			written := make([]byte, count)
			for i := range written {
				written[i] = byte(random.Uint32())
			}
			diskCount, diskErr := disk.WriteAt(written, offset)
			memoryCount, memoryErr := memory.WriteAt(written, offset)
			if diskCount != memoryCount || diskErr != nil || memoryErr != nil {
				t.Fatalf("step %d: a write of %d at %d: %d %v, %d %v", step, count, offset, diskCount, diskErr, memoryCount, memoryErr)
			}
		default:
			want, got := make([]byte, count), bytes.Repeat([]byte{0xff}, count)
			wantCount, wantErr := disk.ReadAt(want, offset)
			gotCount, gotErr := memory.ReadAt(got, offset)
			if wantCount != gotCount || !errors.Is(gotErr, wantErr) || !bytes.Equal(want[:wantCount], got[:gotCount]) {
				t.Fatalf("step %d: a read of %d at %d: %d %v, not %d %v", step, count, offset, gotCount, gotErr, wantCount, wantErr)
			}
		}
	}
	for _, file := range []spoolFile{disk, memory} {
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := file.ReadAt(make([]byte, 1), 0); !errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF) {
			t.Fatalf("a read of a closed spool: %v", err)
		}
	}
}

// Every spool of evs works on it: a run's records, a path map's authenticated part and an epoch copy's index.
func TestEvacuateSpoolRunsInMemory(t *testing.T) {
	spool := &evacuateSpool{file: &memorySpoolFile{}}
	first, second := bytes.Repeat([]byte{1}, memorySpoolPageByteCount-3), bytes.Repeat([]byte{2}, 9)
	for _, record := range [][]byte{first, second} {
		if _, err := spool.append(record); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := spool.read(int64(len(first)), len(second)); err != nil || !bytes.Equal(got, second) {
		t.Fatalf("a record across two pages: %x, %v", got, err)
	}
	if _, err := spool.read(int64(len(first)), len(second)+1); !errors.Is(err, io.EOF) {
		t.Fatalf("a read past the spool: %v", err)
	}
	spool.close()
}
