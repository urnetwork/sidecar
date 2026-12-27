//go:build !ios_extension && !sidecar_http

// The deflaters loose objects are written through, each used again by the next object (git_objects.go; the third pass's
// §52.2): one used before writes the bytes a new zlib writer does, however often it was used; an object it failed on
// is its last; objects written side by side keep their own bytes; and what one object allocates, and what stays in
// memory after it, are bounded.

package sidecar

import (
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"weak"
)

// What a zlib writer made for these bytes alone writes, at a loose object's level: the bytes every loose object has.
func gitTestDeflated(t *testing.T, parts ...[]byte) []byte {
	t.Helper()
	out := &bytes.Buffer{}
	compressor, err := zlib.NewWriterLevel(out, zlib.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range parts {
		if _, err := compressor.Write(part); err != nil {
			t.Fatal(err)
		}
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// byteCount bytes, alike for a seed: text that repeats itself, then as many bytes again that do not deflate.
func gitTestMixedContent(seed int64, byteCount int) []byte {
	random := rand.New(rand.NewSource(seed))
	content := []byte{}
	for len(content) < byteCount/2 {
		content = fmt.Appendf(content, "line %d of a file of seed %d\n", random.Intn(50), seed)
	}
	noise := make([]byte, byteCount-byteCount/2)
	random.Read(noise)
	return append(content[:byteCount/2], noise...)
}

// A loose object's file as it stands.
func gitTestLooseFile(t *testing.T, fileSystem GitFileSystem, oid EvsGitOid) []byte {
	t.Helper()
	file, err := fileSystem.Open(gitObjectName(oid))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// An empty, a small and a large object, each written after each of the others through the deflater the last one left,
// have the bytes a zlib writer of their own gives.
func TestLooseObjectBytesWithADeflaterUsedBefore(t *testing.T) {
	fileSystem := newGitFakeFileSystem(gitFakeHabits{execBit: true, symlinks: true})
	objects := gitTestInit(t, fileSystem).Objects()
	contents := map[string][]byte{"empty": {}, "small": []byte("hello, loose objects\n"), "large": gitTestMixedContent(1, 1024*1024)}
	for _, name := range strings.Fields("large empty small large large small empty empty small small large") {
		content := contents[name]
		oid, err := objects.WriteBlob(bytes.NewReader(content), int64(len(content)))
		if err != nil {
			t.Fatal(err)
		}
		want := gitTestDeflated(t, fmt.Appendf(nil, "blob %d\x00", len(content)), content)
		if got := gitTestLooseFile(t, fileSystem, oid); !bytes.Equal(got, want) {
			t.Errorf("the %s object is %d bytes, not the %d a new zlib writer gives", name, len(got), len(want))
		}
		// so that the next one like it is written again
		if err := fileSystem.Remove(gitObjectName(oid)); err != nil {
			t.Fatal(err)
		}
	}
}

// A deflater used some 66,000 times, as in a clone of a large repository, gives the bytes a new one does. It counts its
// place in 31 bits and each use moves that by 32 KiB at least, so the count passes its end among the objects written
// here after 65,000 bare resets, which move it alike.
func TestDeflaterPastTheEndOfItsCount(t *testing.T) {
	contents, wants := [][]byte{}, [][]byte{}
	for number := range 8 {
		// each much like the others, so a match kept from an earlier object would be found
		content := fmt.Appendf(nil, "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor test <test@ur.invalid> 160000%04d +0000\n"+
			"committer test <test@ur.invalid> 160000%04d +0000\n\nchange number %d of the files in the tree\n", number*37, number*37, number)
		contents = append(contents, content)
		wants = append(wants, gitTestDeflated(t, content))
	}
	deflater := gitDeflateTo(io.Discard)
	out := &bytes.Buffer{}
	for number := range 1_100 {
		if number == 100 {
			for range 65_000 {
				deflater.compressor.Reset(io.Discard)
			}
		}
		out.Reset()
		// as gitDeflateTo and Close do, but always this one
		deflater.buffered.Reset(out)
		deflater.compressor.Reset(deflater.buffered)
		_, writeErr := deflater.Write(contents[number%8])
		if err := errors.Join(writeErr, deflater.compressor.Close(), deflater.buffered.Flush()); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out.Bytes(), wants[number%8]) {
			t.Fatalf("object %d differs from what a new zlib writer gives", number)
		}
	}
}

// A small object allocates 16 KiB at most, where a zlib writer of its own takes some 800 KB. The middle one of many is
// asked, since a collection now and then frees the deflater that waits.
func TestLooseObjectAllocations(t *testing.T) {
	objects := gitTestInit(t, newGitFakeFileSystem(gitFakeHabits{execBit: true, symlinks: true})).Objects()
	allocated := []uint64{}
	for number := range 201 {
		content := fmt.Appendf(nil, "object %d\n", number)
		allocated = append(allocated, evsGitTestAllocated(func() {
			if _, err := objects.WriteGitObject(evsGitBlobKind, content); err != nil {
				t.Error(err)
			}
		}))
	}
	first := allocated[0]
	slices.Sort(allocated)
	middle := allocated[len(allocated)/2]
	t.Logf("%d bytes for an object, %d for the first, %d for a zlib writer of its own", middle, first,
		evsGitTestAllocated(func() { gitTestDeflated(t, []byte("object")) }))
	if 16*1024 < middle {
		t.Errorf("an object allocates %d bytes", middle)
	}
}

var errGitTestNoWrite = errors.New("no more is written")

// Takes left bytes, then refuses.
type gitTestShortWriter struct {
	left int
}

// See io.Writer.
func (self *gitTestShortWriter) Write(p []byte) (int, error) {
	if self.left < len(p) {
		return 0, errGitTestNoWrite
	}
	self.left -= len(p)
	return len(p), nil
}

// A deflater whose object failed, as it was written or as it ended, or was given up, never waits for another object.
func TestDeflaterOfAFailedObjectIsNotUsedAgain(t *testing.T) {
	large := gitTestMixedContent(2, 1024*1024)
	for name, fail := range map[string]func() *gitDeflater{
		"as it is written": func() *gitDeflater {
			deflater := gitDeflateTo(&gitTestShortWriter{left: 100 * 1024})
			if _, err := deflater.Write(large); !errors.Is(err, errGitTestNoWrite) {
				t.Errorf("a write to a full disk: %v", err)
			}
			if err := deflater.Close(); !errors.Is(err, errGitTestNoWrite) {
				t.Errorf("a close after a failed write: %v", err)
			}
			return deflater
		},
		"as it ends": func() *gitDeflater {
			deflater := gitDeflateTo(&gitTestShortWriter{})
			if _, err := deflater.Write([]byte("small")); err != nil {
				t.Errorf("a write that is only gathered: %v", err)
			}
			if err := deflater.Close(); !errors.Is(err, errGitTestNoWrite) {
				t.Errorf("a close onto a full disk: %v", err)
			}
			return deflater
		},
		"given up": func() *gitDeflater {
			deflater := gitDeflateTo(io.Discard)
			if _, err := deflater.Write(large); err != nil {
				t.Error(err)
			}
			return deflater
		},
	} {
		failed := fail()
		taken := []*gitDeflater{}
		for range 16 {
			taken = append(taken, gitDeflateTo(io.Discard))
		}
		if slices.Contains(taken, failed) {
			t.Errorf("the deflater of an object that failed %s is used again", name)
		}
	}
}

// A file system whose files take left bytes each, then refuse.
type gitTestFullFileSystem struct {
	GitFileSystem
	left int
}

// See GitFileSystem.
func (self *gitTestFullFileSystem) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	file, err := self.GitFileSystem.Create(name, perm, exclusive)
	if err != nil {
		return nil, err
	}
	return &gitTestFullFile{GitFile: file, short: &gitTestShortWriter{left: self.left}}, nil
}

// A file of a gitTestFullFileSystem.
type gitTestFullFile struct {
	GitFile
	short *gitTestShortWriter
}

// See GitFile.
func (self *gitTestFullFile) Write(p []byte) (int, error) {
	if count, err := self.short.Write(p); err != nil {
		return count, err
	}
	return self.GitFile.Write(p)
}

// Gives content, then err.
type gitTestEndingReader struct {
	content io.Reader
	err     error
}

// See io.Reader.
func (self *gitTestEndingReader) Read(p []byte) (int, error) {
	count, err := self.content.Read(p)
	if err == io.EOF {
		err = self.err
	}
	return count, err
}

// An object that fails part way, by its source, a cancelled read, a wrong size or a full disk, leaves no file, and the
// objects after it have their own bytes.
func TestObjectsAfterAFailedOne(t *testing.T) {
	fake := newGitFakeFileSystem(gitFakeHabits{execBit: true, symlinks: true})
	full := &gitTestFullFileSystem{GitFileSystem: fake, left: 1 << 30}
	objects := gitTestInit(t, full).Objects()
	large := gitTestMixedContent(3, 512*1024)
	size := int64(len(large))
	sourceErr := errors.New("the source ended")
	for number, c := range []struct {
		name   string
		left   int
		source io.Reader
		size   int64
		want   error
	}{
		{name: "a source's error", left: 1 << 30, source: &gitTestEndingReader{content: bytes.NewReader(large[:300*1024]), err: sourceErr}, size: size, want: sourceErr},
		{name: "a cancelled read", left: 1 << 30, source: &gitTestEndingReader{content: bytes.NewReader(large[:300*1024]), err: context.Canceled}, size: size, want: context.Canceled},
		{name: "a source too short", left: 1 << 30, source: bytes.NewReader(large[:100]), size: size, want: ErrEvsGitObjectInvalid},
		{name: "a source too long", left: 1 << 30, source: bytes.NewReader(large), size: size - 1, want: ErrEvsGitObjectInvalid},
		{name: "a disk full part way", left: 100 * 1024, source: bytes.NewReader(large), size: size, want: errGitTestNoWrite},
		{name: "a disk full at the end", left: 0, source: strings.NewReader("small"), size: 5, want: errGitTestNoWrite},
	} {
		full.left = c.left
		if _, err := objects.WriteGitObjectFrom(evsGitBlobKind, c.source, c.size); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		full.left = 1 << 30
		entries, err := fake.ReadDir(gitObjectsDirectory)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				t.Errorf("%s leaves %s", c.name, entry.Name())
			}
		}
		for next := range 3 {
			content := gitTestMixedContent(int64(100+10*number+next), 1000*(1+next))
			oid, err := objects.WriteGitObject(evsGitBlobKind, content)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gitTestLooseFile(t, fake, oid), gitTestDeflated(t, fmt.Appendf(nil, "blob %d\x00", len(content)), content)) {
				t.Errorf("object %d after %s has other bytes", next, c.name)
			}
		}
	}
}

// Objects of many sizes written side by side, through one store and through several, each have their own bytes.
func TestObjectsWrittenSideBySide(t *testing.T) {
	fileSystem := newGitFakeFileSystem(gitFakeHabits{execBit: true, symlinks: true})
	shared := gitTestInit(t, fileSystem).Objects()
	written := [8]map[EvsGitOid][]byte{}
	var writers sync.WaitGroup
	for writer := range written {
		objects := shared
		if writer%2 == 1 {
			objects = newGitObjectStore(fileSystem, DefaultGitSettings())
		}
		written[writer] = map[EvsGitOid][]byte{}
		writers.Go(func() {
			for number := range 25 {
				content := gitTestMixedContent(int64(1000*writer+number), 1+number*number*200)
				oid, err := objects.WriteGitObject(evsGitBlobKind, content)
				if err != nil {
					t.Error(err)
					return
				}
				written[writer][oid] = content
			}
		})
	}
	writers.Wait()
	for writer, contents := range written {
		if len(contents) != 25 {
			t.Errorf("writer %d wrote %d objects", writer, len(contents))
		}
		for oid, content := range contents {
			if !bytes.Equal(gitTestLooseFile(t, fileSystem, oid), gitTestDeflated(t, fmt.Appendf(nil, "blob %d\x00", len(content)), content)) {
				t.Errorf("an object of %d bytes of writer %d has other bytes", len(content), writer)
			}
		}
	}
}

// A deflater that waits is freed by the collections that follow, so none stays in memory once nothing is written.
func TestWaitingDeflaterIsFreed(t *testing.T) {
	waiting := func() weak.Pointer[gitDeflater] {
		deflater := gitDeflateTo(io.Discard)
		_, writeErr := deflater.Write([]byte("an object"))
		if err := errors.Join(writeErr, deflater.Close()); err != nil {
			t.Fatal(err)
		}
		return weak.Make(deflater)
	}()
	for range 3 {
		runtime.GC()
	}
	if waiting.Value() != nil {
		t.Error("a deflater no object uses outlives three collections")
	}
}
