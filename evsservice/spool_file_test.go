package evsservice

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The memory spool of a store that keeps no scratch files reads, writes and resizes as a file of the system's does, holes included.
func TestMemorySpoolFileIsAFile(t *testing.T) {
	disk, err := openSpoolFile(spoolPlace{directory: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	memory := &memorySpoolFile{}
	// seeded, so a step that differs comes again on the next run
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

// A run's records are appended and read back in memory, one of them across two pages.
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

// The spool a browser's island keeps on its own store's disk reads, writes and grows as a file of the system's does,
// holes included, and leaves nothing in the store once it is closed (DESIGN §11.13.1, §18.8).
func TestStoreSpoolFileIsAFile(t *testing.T) {
	stores := sidecartest.NewFakeFs(nil, nil)
	backend, err := sidecar.OpenStorageBackend(stores, "network", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	disk, err := openSpoolFile(spoolPlace{directory: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	stored, err := openStoreSpoolFile(backend.BlobStore())
	if err != nil {
		t.Fatal(err)
	}
	// seeded, so a step that differs comes again on the next run
	random := rand.New(rand.NewPCG(42, 2))
	size, reach := int64(0), 300*1024
	for step := range 300 {
		offset, count := int64(random.IntN(reach)), 1+random.IntN(80*1024)
		switch random.IntN(5) {
		case 0:
			size = max(size, offset)
			if diskErr, storeErr := disk.Truncate(size), stored.Truncate(size); diskErr != nil || storeErr != nil {
				t.Fatalf("step %d: a truncate: %v, %v", step, diskErr, storeErr)
			}
		case 1, 2:
			written := bytes.Repeat([]byte{byte(step)}, count)
			if diskCount, err := disk.WriteAt(written, offset); err != nil || diskCount != count {
				t.Fatalf("step %d: %d %v", step, diskCount, err)
			}
			if storeCount, err := stored.WriteAt(written, offset); err != nil || storeCount != count {
				t.Fatalf("step %d: %d %v", step, storeCount, err)
			}
			size = max(size, offset+int64(count))
		default:
			want, got := make([]byte, count), make([]byte, count)
			wantCount, wantErr := disk.ReadAt(want, offset)
			gotCount, gotErr := stored.ReadAt(got, offset)
			if wantCount != gotCount || !errors.Is(gotErr, wantErr) || !bytes.Equal(want[:wantCount], got[:gotCount]) {
				t.Fatalf("step %d: a read of %d at %d: %d %v, not %d %v", step, count, offset, gotCount, gotErr, wantCount, wantErr)
			}
		}
	}
	scratchNames := func() []string {
		root, err := stores.OpenStorageRoot("network")
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		directory, err := root.OpenDirectory(".tmp")
		if err != nil {
			t.Fatal(err)
		}
		defer directory.Close()
		names := []string{}
		for {
			entries, err := directory.Next(64)
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name, "scratch-") {
					names = append(names, entry.Name)
				}
			}
			if errors.Is(err, io.EOF) {
				return names
			}
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if names := scratchNames(); len(names) != 1 {
		t.Fatalf("an open spool's files: %q", names)
	}
	if objects, _, err := backend.ListObjects(t.Context(), "", 10); err != nil || len(objects) != 0 {
		t.Fatalf("a spool reads as an object: %v, %v", objects, err)
	}
	if err := stored.Close(); err != nil {
		t.Fatal(err)
	}
	if names := scratchNames(); len(names) != 0 {
		t.Fatalf("a closed spool's files: %q", names)
	}
	if _, err := stored.ReadAt(make([]byte, 1), 0); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("a read of a closed spool: %v", err)
	}
	// a store that keeps no scratch files, a hosted cluster's or a test's, has its spool in memory
	if spool, err := openStoreSpoolFile(nil); err != nil {
		t.Fatal(err)
	} else if _, ok := spool.(*memorySpoolFile); !ok {
		t.Fatalf("a spool without a store: %T", spool)
	}
}

// What a spool file fails with goes to the log of the device that holds the store, and never says where on that device the
// file was: the system's temporary directory may stand in the person's own folder.
func TestSpoolFileErrorsNameNoPath(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice-example")
	if err := os.Mkdir(home, 0700); err != nil {
		t.Fatal(err)
	}
	_, missing := openSpoolFile(spoolPlace{directory: filepath.Join(home, "none")})
	if !errors.Is(missing, os.ErrNotExist) {
		t.Fatalf("a spool in no directory: %v", missing)
	}
	spool, err := openSpoolFile(spoolPlace{directory: home})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spool.ReadAt(make([]byte, 1), 0); err != io.EOF {
		t.Fatalf("a read past the end: %v", err)
	}
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	_, read := spool.ReadAt(make([]byte, 1), 0)
	_, written := spool.WriteAt([]byte{1}, 0)
	for name, err := range map[string]error{
		"open": missing, "read": read, "write": written, "truncate": spool.Truncate(1), "close": spool.Close(),
	} {
		if err == nil || strings.Contains(err.Error(), "alice-example") {
			t.Errorf("%s fails with %v", name, err)
		}
	}
}
