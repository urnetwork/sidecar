//go:build !ios_extension && !sidecar_http

// The pack writer's compressor, which each entry uses again (evs_git_pack.go; DESIGN-DETAILS 8.2.7's sink): a pack has
// the bytes it has with a new zlib writer an entry, however many entries went before; an entry that failed leaves no
// compressor to the next; an entry's allocations are bounded; and a pack that ended leaves none in memory. That git
// takes such a pack is asked in evs_git_build_test.go.

package sidecar

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"
	"weak"
)

// A pack's spool in memory, which takes left more bytes where that is not negative.
type evsGitTestPackSpool struct {
	content []byte
	left    int
}

// See EvsGitPackSpool.
func (self *evsGitTestPackSpool) WriteAt(p []byte, offset int64) (int, error) {
	if 0 <= self.left {
		if self.left < len(p) {
			return 0, errGitTestNoWrite
		}
		self.left -= len(p)
	}
	end := int(offset) + len(p)
	if len(self.content) < end {
		self.content = append(self.content, make([]byte, end-len(self.content))...)
	}
	return copy(self.content[offset:], p), nil
}

// See EvsGitPackSpool.
func (self *evsGitTestPackSpool) ReadAt(p []byte, offset int64) (int, error) {
	return bytes.NewReader(self.content).ReadAt(p, offset)
}

// See EvsGitPackSpool.
func (self *evsGitTestPackSpool) Truncate(size int64) error {
	self.content = self.content[:size]
	return nil
}

// An object of a pack.
type evsGitTestPackObject struct {
	kind    string
	content []byte
}

// An object's entry as a zlib writer of its own gives it: the bytes every entry has.
func evsGitTestPackEntry(t *testing.T, object evsGitTestPackObject) []byte {
	t.Helper()
	packType, err := evsGitPackType(object.kind)
	if err != nil {
		t.Fatal(err)
	}
	out := bytes.NewBuffer(evsGitPackEntryHeader(packType, int64(len(object.content))))
	compressor := zlib.NewWriter(out)
	_, writeErr := compressor.Write(object.content)
	if err := errors.Join(writeErr, compressor.Close()); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// The whole pack of objects, each entry with a zlib writer of its own.
func evsGitTestPack(t *testing.T, objects []evsGitTestPackObject) []byte {
	t.Helper()
	pack := binary.BigEndian.AppendUint32([]byte("PACK\x00\x00\x00\x02"), uint32(len(objects)))
	for _, object := range objects {
		pack = append(pack, evsGitTestPackEntry(t, object)...)
	}
	sum := sha1.Sum(pack)
	return append(pack, sum[:]...)
}

// Adds an object to writer and holds its oid.
func evsGitTestPackAdd(t *testing.T, writer *EvsGitPackWriter, object evsGitTestPackObject) {
	t.Helper()
	oid, err := writer.Add(object.kind, bytes.NewReader(object.content), int64(len(object.content)))
	if err != nil {
		t.Fatal(err)
	}
	if oid != evsGitObjectOid(object.kind, object.content) {
		t.Fatalf("a %s of %d bytes added as %s", object.kind, len(object.content), oid)
	}
}

// Empty, small and large objects of each kind, each after each other size; an entry taken back out; then the writer's
// next pack: every pack is byte for byte the one of a new zlib writer an entry.
func TestPackBytesWithACompressorUsedBefore(t *testing.T) {
	contents := map[string][]byte{"empty": {}, "small": []byte("hello, packed objects\n"), "large": gitTestMixedContent(4, 1024*1024)}
	kinds := []string{evsGitBlobKind, evsGitTreeKind, evsGitCommitKind, evsGitTagKind}
	writer := NewEvsGitPackWriter(&evsGitTestPackSpool{left: -1})
	for number, sizes := range []string{"large empty small large large small empty empty small small large", "small", "empty large"} {
		objects := []evsGitTestPackObject{}
		for index, size := range strings.Fields(sizes) {
			object := evsGitTestPackObject{kind: kinds[index%len(kinds)], content: contents[size]}
			evsGitTestPackAdd(t, writer, object)
			objects = append(objects, object)
			if index == 3 {
				// one the sink holds already, taken back out
				before := writer.ByteCount()
				evsGitTestPackAdd(t, writer, object)
				if err := writer.dropLast(writer.ByteCount() - before); err != nil {
					t.Fatal(err)
				}
			}
		}
		pack := &bytes.Buffer{}
		if _, err := writer.WriteTo(pack); err != nil {
			t.Fatal(err)
		}
		if want := evsGitTestPack(t, objects); !bytes.Equal(pack.Bytes(), want) {
			t.Errorf("pack %d is %d bytes, not the %d of a new zlib writer an entry", number, pack.Len(), len(want))
		}
		if err := writer.Reset(); err != nil {
			t.Fatal(err)
		}
	}
}

// The entries of a pack of some 66,000 have the bytes a new zlib writer gives each. A compressor counts its place in 31
// bits and each entry moves that by 32 KiB at least, so the count passes its end among the entries added here after
// 65,000 bare resets, which move it alike.
func TestPackPastTheEndOfItsCompressorsCount(t *testing.T) {
	objects, wants := []evsGitTestPackObject{}, [][]byte{}
	for number := range 8 {
		// each much like the others, so a match kept from an earlier entry would be found
		object := evsGitTestPackObject{kind: evsGitCommitKind, content: fmt.Appendf(nil,
			"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor test <test@ur.invalid> 160000%04d +0000\n"+
				"committer test <test@ur.invalid> 160000%04d +0000\n\nchange number %d of the files in the tree\n", number*37, number*37, number)}
		objects = append(objects, object)
		wants = append(wants, evsGitTestPackEntry(t, object))
	}
	spool := &evsGitTestPackSpool{left: -1}
	writer := NewEvsGitPackWriter(spool)
	for number := range 1_100 {
		if number == 100 {
			for range 65_000 {
				writer.compressor.Reset(io.Discard)
			}
		}
		before := writer.ByteCount()
		evsGitTestPackAdd(t, writer, objects[number%8])
		if !bytes.Equal(spool.content[before:], wants[number%8]) {
			t.Fatalf("entry %d differs from what a new zlib writer gives", number)
		}
	}
}

// A small entry past a pack's first allocates 16 KiB at most, where a zlib writer of its own takes some 1 MB. The middle
// one of many is asked, since what else runs in the process counts too.
func TestPackEntryAllocations(t *testing.T) {
	// room beforehand, so that the spool's growth is not counted
	writer := NewEvsGitPackWriter(&evsGitTestPackSpool{content: make([]byte, 0, 1024*1024), left: -1})
	allocated := []uint64{}
	for number := range 201 {
		content := bytes.NewReader(fmt.Appendf(nil, "object %d\n", number))
		allocated = append(allocated, evsGitTestAllocated(func() {
			if _, err := writer.Add(evsGitBlobKind, content, content.Size()); err != nil {
				t.Error(err)
			}
		}))
	}
	first := allocated[0]
	slices.Sort(allocated)
	middle := allocated[len(allocated)/2]
	t.Logf("%d bytes for a pack's first entry, %d for one after it", first, middle)
	if 16*1024 < middle {
		t.Errorf("an entry allocates %d bytes", middle)
	}
}

// An entry that fails, by its source, a cancelled read, a wrong size or a full spool, leaves no compressor to the next
// and nothing in the pack, whose other entries have their own bytes.
func TestPackAfterAFailedEntry(t *testing.T) {
	spool := &evsGitTestPackSpool{left: -1}
	writer := NewEvsGitPackWriter(spool)
	large := gitTestMixedContent(5, 512*1024)
	size := int64(len(large))
	sourceErr := errors.New("the source ended")
	objects := []evsGitTestPackObject{}
	add := func(content []byte) {
		t.Helper()
		object := evsGitTestPackObject{kind: evsGitBlobKind, content: content}
		evsGitTestPackAdd(t, writer, object)
		objects = append(objects, object)
	}
	add([]byte("before any failure\n"))
	for number, c := range []struct {
		name   string
		left   int
		source io.Reader
		size   int64
		want   error
	}{
		{name: "a source's error", left: -1, source: &gitTestEndingReader{content: bytes.NewReader(large[:300*1024]), err: sourceErr}, size: size, want: sourceErr},
		{name: "a cancelled read", left: -1, source: &gitTestEndingReader{content: bytes.NewReader(large[:300*1024]), err: context.Canceled}, size: size, want: context.Canceled},
		{name: "a source too short", left: -1, source: bytes.NewReader(large[:100]), size: size, want: ErrEvsGitObjectInvalid},
		{name: "a source too long", left: -1, source: bytes.NewReader(large), size: size - 1, want: ErrEvsGitObjectInvalid},
		{name: "a spool full at once", left: 0, source: bytes.NewReader(large), size: size, want: errGitTestNoWrite},
		{name: "a spool full part way", left: 100 * 1024, source: bytes.NewReader(large), size: size, want: errGitTestNoWrite},
		{name: "a spool full at the end", left: 10, source: strings.NewReader("a small object that does not fit"), size: 32, want: errGitTestNoWrite},
	} {
		count, byteCount := writer.Count(), writer.ByteCount()
		if writer.compressor == nil {
			t.Fatalf("no compressor waits before %s", c.name)
		}
		spool.left = c.left
		if _, err := writer.Add(evsGitBlobKind, c.source, c.size); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		spool.left = -1
		if writer.compressor != nil {
			t.Errorf("%s leaves its compressor to the next entry", c.name)
		}
		if writer.Count() != count || writer.ByteCount() != byteCount || int64(len(spool.content)) != byteCount {
			t.Errorf("%s leaves %d entries of %d bytes in %d", c.name, writer.Count(), writer.ByteCount(), len(spool.content))
		}
		add(gitTestMixedContent(int64(200+number), 1000*(1+number)))
		add(fmt.Appendf(nil, "after %s\n", c.name))
	}
	pack := &bytes.Buffer{}
	if _, err := writer.WriteTo(pack); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pack.Bytes(), evsGitTestPack(t, objects)) {
		t.Error("the pack is not the one of a new zlib writer an entry")
	}
}

// A sink whose pack was flushed holds no compressor, and the one it had is freed; a flush that failed keeps the pack,
// which the next flush gives whole.
func TestPackThatEndedKeepsNoCompressor(t *testing.T) {
	var refused error
	var pack []byte
	sink := NewEvsGitPackSink(&evsGitTestPackSpool{left: -1}, func(ctx context.Context, content io.Reader) error {
		read, err := io.ReadAll(content)
		pack = read
		return errors.Join(err, refused)
	}, nil, 1024*1024)
	objects := []evsGitTestPackObject{}
	write := func(text string) {
		t.Helper()
		if _, err := sink.WriteGitObject(evsGitBlobKind, []byte(text)); err != nil {
			t.Fatal(err)
		}
		objects = append(objects, evsGitTestPackObject{kind: evsGitBlobKind, content: []byte(text)})
	}
	write("one\n")
	refused = errors.New("refused")
	if err := sink.Flush(t.Context()); !errors.Is(err, refused) {
		t.Fatalf("a refused flush: %v", err)
	}
	write("two\n")
	waiting := weak.Make(sink.writer.compressor)
	refused = nil
	if err := sink.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pack, evsGitTestPack(t, objects)) {
		t.Error("the pack flushed after a refused flush is not whole")
	}
	for range 3 {
		runtime.GC()
	}
	if sink.writer.compressor != nil || waiting.Value() != nil {
		t.Error("a sink whose pack was flushed keeps its compressor")
	}
	runtime.KeepAlive(sink)
}
