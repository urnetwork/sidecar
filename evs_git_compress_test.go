//go:build !js && !ios_extension

// The compressors behind export's loose objects and a pack's entries (evsGitCompressorPool): a long history's many
// objects do not each take a new one's memory, and what one object left in a compressor is not in the next.

package sidecar

import (
	"bytes"
	"compress/zlib"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// STORE-3, DESIGN 11.15: 512 objects written one after another take less of the heap each than half of a new
// compressor, as an export's loose objects, as a pack's entries and as the bundled git's own, and every loose one reads back as written.
func TestEvsGitObjectsShareTheirCompressors(t *testing.T) {
	const objectCount = 512
	allocated := func(work func()) uint64 {
		before, after := &runtime.MemStats{}, &runtime.MemStats{}
		runtime.ReadMemStats(before)
		work()
		runtime.ReadMemStats(after)
		return after.TotalAlloc - before.TotalAlloc
	}
	compressorByteCount := allocated(func() {
		compressor := zlib.NewWriter(io.Discard)
		if _, err := compressor.Write([]byte("one")); err != nil {
			t.Fatal(err)
		}
	})
	contentOf := func(index int) []byte {
		return fmt.Appendf(nil, "The note of commit %d\n", index)
	}

	writer, err := newEvsGitObjectWriter(filepath.Join(t.TempDir(), "export.git"))
	if err != nil {
		t.Fatal(err)
	}
	oids := make([]EvsGitOid, objectCount)
	loose := allocated(func() {
		for index := range oids {
			if oids[index], err = writer.WriteGitObject(evsGitBlobKind, contentOf(index)); err != nil {
				t.Fatal(err)
			}
		}
	})
	for index, oid := range oids {
		if kind, content, err := writer.ReadGitObject(context.Background(), oid); err != nil || kind != evsGitBlobKind || !bytes.Equal(content, contentOf(index)) {
			t.Fatalf("object %d reads back as a %s of %q: %v", index, kind, content, err)
		}
	}

	spool, err := os.Create(filepath.Join(t.TempDir(), "spool"))
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	pack := NewEvsGitPackWriter(spool)
	packed := allocated(func() {
		for index, oid := range oids {
			content := contentOf(index)
			if added, err := pack.Add(evsGitBlobKind, bytes.NewReader(content), int64(len(content))); err != nil || added != oid {
				t.Fatalf("the pack's object %d is %x, want %x: %v", index, added, oid, err)
			}
		}
	})
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	store := newGitObjectStore(fileSystem, DefaultGitSettings())
	kept := allocated(func() {
		for index, oid := range oids {
			if written, err := store.WriteGitObject(evsGitBlobKind, contentOf(index)); err != nil || written != oid {
				t.Fatalf("the repository's object %d is %x, want %x: %v", index, written, oid, err)
			}
		}
	})
	for name, byteCount := range map[string]uint64{"an export's loose objects": loose, "a pack's entries": packed, "a repository's loose objects": kept} {
		if each := byteCount / objectCount; compressorByteCount/2 < each {
			t.Errorf("%s take %d bytes of the heap each, a new compressor %d", name, each, compressorByteCount)
		}
	}
}
