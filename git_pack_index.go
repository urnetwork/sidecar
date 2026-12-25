//go:build !ios_extension && !sidecar_http

// Indexing a pack that came from outside (DESIGN-THIRD-PASS.md entry 6, §57; CO-191; gitformat-pack): the oid of every
// object in it, worked out here and never taken from the sender, whose every byte is untrusted.
//
//	first    the pack is read once from end to end: each entry's header, its data inflated to exactly its size with
//	         nothing after it, the next entry right behind, the trailer the SHA-1 of the rest. An object that stands
//	         whole gets its oid as it passes
//	then     the deltas, each on its base and once: from every whole object down its tree of deltas. A base's content
//	         stays while deltas on it are left, the longest unused let go past the cache and made again when needed
//	alone    a pack stands by itself: a delta whose base is not in it is refused, since none was asked for
//	bounded  the count of objects, each object by its kind, a chain's length, and all bytes inflated and resolved
//	         together (gitPackIndexLimits), so a small pack can't cost more than a set amount of work or memory
//
// Not safe for concurrent use: one fetch's.

package sidecar

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
)

// A pack past what this device takes: its objects, their sizes, or the work to read them.
var ErrGitPackTooBig = errors.New("git: a pack past what this device reads")

// What indexing a pack may cost.
type gitPackIndexLimits struct {
	objectCount int
	// The largest object of a kind.
	kindLimit func(kind string) int64
	// The longest chain of deltas.
	chainCount int
	// Every byte inflated or resolved, in all.
	workByteCount int64
	// The bytes of bases kept for the deltas left on them.
	cacheByteCount int64
}

// One entry of the pack as the first reading left it.
type gitPackIndexEntry struct {
	offset     int64
	dataOffset int64
	size       int64
	crc        uint32
	packType   byte
	// known once oid stands
	resolved bool
	oid      EvsGitOid
	// the entry its delta builds on, -1 for none
	base int32
	// the first delta on it and, among its base's deltas, the next; -1 for none
	child int32
	next  int32
}

// The indexing of one pack.
type gitPackIndexer struct {
	pack    *gitPack
	limits  gitPackIndexLimits
	entries []gitPackIndexEntry
	// bytes inflated and resolved so far
	workByteCount int64
	// what is told of every commit, tree and tag; nil for nothing
	each func(oid EvsGitOid, kind string, content []byte) error
	// deltas whose base is named by its oid, until that oid is known
	waiting map[EvsGitOid][]int32
	// contents kept for deltas left, and which was used last
	contents      map[int32][]byte
	recent        []int32
	keptByteCount int64
}

// The index rows of the pack in file, of byteCount bytes, and its trailer. each is told every commit, tree and tag with
// its content, which it must not keep; an error of its own ends the reading.
func gitIndexPack(ctx context.Context, file gitPackFile, limits gitPackIndexLimits, each func(oid EvsGitOid, kind string, content []byte) error) ([]gitPackIndexRow, [sha1.Size]byte, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, [sha1.Size]byte{}, err
	}
	self := &gitPackIndexer{
		pack: &gitPack{name: "a fetched pack", pack: file, packByteCount: info.Size()}, limits: limits, each: each,
		waiting: map[EvsGitOid][]int32{}, contents: map[int32][]byte{},
	}
	sum, err := self.read(ctx)
	if err != nil {
		return nil, sum, err
	}
	if err := self.resolve(ctx); err != nil {
		return nil, sum, err
	}
	rows := make([]gitPackIndexRow, 0, len(self.entries))
	known := make(map[EvsGitOid]struct{}, len(self.entries))
	for _, entry := range self.entries {
		if !entry.resolved {
			return nil, sum, self.corrupt("a delta whose base is not in the pack")
		}
		if _, twice := known[entry.oid]; twice {
			return nil, sum, self.corrupt("an object that stands twice")
		}
		known[entry.oid] = struct{}{}
		rows = append(rows, gitPackIndexRow{oid: entry.oid, offset: entry.offset, crc: entry.crc})
	}
	return rows, sum, nil
}

// An ErrGitPackCorrupt error that names the pack and what is wrong.
func (self *gitPackIndexer) corrupt(what string) error {
	return fmt.Errorf("%w: %s: %s", ErrGitPackCorrupt, self.pack.name, what)
}

// Counts bytes about to be inflated or resolved.
func (self *gitPackIndexer) work(byteCount int64) error {
	if self.workByteCount += byteCount; self.limits.workByteCount < self.workByteCount {
		return ErrGitPackTooBig
	}
	return nil
}

// Whether an object of size bytes and a kind may be read, "" for a delta, whose kind isn't known yet.
func (self *gitPackIndexer) sizeHolds(kind string, size int64) error {
	limit := max(self.limits.kindLimit(evsGitBlobKind), self.limits.kindLimit(evsGitTreeKind))
	if kind != "" {
		limit = self.limits.kindLimit(kind)
	}
	if limit < size {
		return fmt.Errorf("%w: an object of %d bytes", ErrGitPackTooBig, size)
	}
	return nil
}

// The first reading: see the file header.
func (self *gitPackIndexer) read(ctx context.Context) (sum [sha1.Size]byte, err error) {
	header := make([]byte, gitPackHeaderByteCount)
	if self.pack.packByteCount < gitPackHeaderByteCount+sha1.Size {
		return sum, self.corrupt("shorter than a pack")
	}
	if _, err := self.pack.pack.ReadAt(header, 0); err != nil {
		return sum, gitPathlessError(err)
	}
	if version := binary.BigEndian.Uint32(header[4:]); string(header[:4]) != "PACK" || version != 2 && version != 3 {
		return sum, self.corrupt("not a pack")
	}
	count := int64(binary.BigEndian.Uint32(header[8:]))
	// an entry is a byte of header and eight of deflated data at the least
	if (self.pack.packByteCount-gitPackHeaderByteCount-sha1.Size)/9 < count {
		return sum, self.corrupt("more objects than fit in it")
	}
	if int64(self.limits.objectCount) < count {
		return sum, fmt.Errorf("%w: %d objects", ErrGitPackTooBig, count)
	}
	digest := sha1.New()
	if _, err := io.Copy(digest, io.NewSectionReader(self.pack.pack, 0, self.pack.packByteCount-sha1.Size)); err != nil {
		return sum, gitPathlessError(err)
	}
	if _, err := self.pack.pack.ReadAt(sum[:], self.pack.packByteCount-sha1.Size); err != nil {
		return sum, gitPathlessError(err)
	}
	if !bytes.Equal(sum[:], digest.Sum(nil)) {
		return sum, self.corrupt("its trailer is another's")
	}
	self.entries = make([]gitPackIndexEntry, 0, count)
	offsets := make(map[int64]int32, count)
	source := bufio.NewReaderSize(nil, 64*1024)
	source.Reset(io.NewSectionReader(self.pack.pack, gitPackHeaderByteCount, self.pack.packByteCount-gitPackHeaderByteCount-sha1.Size))
	offset := int64(gitPackHeaderByteCount)
	for at := range int32(count) {
		if err := ctx.Err(); err != nil {
			return sum, err
		}
		read, next, err := self.readEntry(source, offset)
		if err != nil {
			return sum, err
		}
		entry := gitPackIndexEntry{offset: offset, base: -1, child: -1, next: -1}
		entry.dataOffset, entry.size, entry.packType, entry.crc = read.dataOffset, read.size, read.packType, read.crc
		if gitPackKind(entry.packType) != "" {
			entry.oid, entry.resolved = read.oid, true
		} else if entry.packType == gitPackOfsDelta {
			base, found := offsets[read.baseOffset]
			if !found {
				return sum, self.corrupt("a delta on no entry")
			}
			entry.base = base
		}
		self.entries = append(self.entries, entry)
		offsets[offset] = at
		if entry.base != -1 {
			self.link(entry.base, at)
		} else if entry.packType == gitPackRefDelta {
			self.waiting[read.baseOid] = append(self.waiting[read.baseOid], at)
		}
		offset = next
	}
	if offset != self.pack.packByteCount-sha1.Size {
		return sum, self.corrupt("bytes behind its last object")
	}
	return sum, nil
}

// Puts the entry at among its base's deltas.
func (self *gitPackIndexer) link(base int32, at int32) {
	self.entries[at].base = base
	self.entries[at].next, self.entries[base].child = self.entries[base].child, at
}

// What the first reading found in one entry.
type gitPackIndexRead struct {
	gitPackEntry
	crc uint32
	oid EvsGitOid
}

// Reads the entry at offset, where source stands, to its end: what it is, its oid where it stands whole, and where the
// next begins.
func (self *gitPackIndexer) readEntry(source *bufio.Reader, offset int64) (*gitPackIndexRead, int64, error) {
	entry, err := self.pack.entry(offset)
	if err != nil {
		return nil, 0, err
	}
	kind := gitPackKind(entry.packType)
	if err := self.sizeHolds(kind, entry.size); err != nil {
		return nil, 0, err
	}
	if err := self.work(entry.size); err != nil {
		return nil, 0, err
	}
	counted := &gitPackCountedReader{reader: source, crc: crc32.NewIEEE()}
	if _, err := io.CopyN(io.Discard, counted, entry.dataOffset-offset); err != nil {
		return nil, 0, self.corrupt("an entry cut short")
	}
	inflater, err := zlib.NewReader(counted)
	if err != nil {
		return nil, 0, self.corrupt("an entry that does not inflate")
	}
	defer inflater.Close()
	out, objectHash, content := io.Discard, hash.Hash(nil), &bytes.Buffer{}
	if kind != "" {
		objectHash = newEvsGitObjectHash(kind, entry.size)
		if out = objectHash; kind != evsGitBlobKind && self.each != nil {
			out = io.MultiWriter(objectHash, content)
		}
	}
	// one byte more, so an entry longer than it says is seen, and its checksum is read
	if inflated, err := io.Copy(out, io.LimitReader(inflater, entry.size+1)); err != nil || inflated != entry.size {
		return nil, 0, self.corrupt("an entry that is not its size")
	}
	read := &gitPackIndexRead{gitPackEntry: *entry, crc: counted.crc.Sum32()}
	if kind != "" {
		read.oid = EvsGitOid(objectHash.Sum(nil))
		if kind != evsGitBlobKind && self.each != nil {
			if err := self.each(read.oid, kind, content.Bytes()); err != nil {
				return nil, 0, err
			}
		}
	}
	return read, offset + counted.byteCount, nil
}

// An entry's bytes as they are read, counted and summed: compress/flate reads no byte past a stream's end from an
// io.ByteReader.
type gitPackCountedReader struct {
	reader    *bufio.Reader
	crc       hash.Hash32
	byteCount int64
	one       [1]byte
}

// See gitPackCountedReader.
func (self *gitPackCountedReader) Read(p []byte) (int, error) {
	n, err := self.reader.Read(p)
	self.crc.Write(p[:n])
	self.byteCount += int64(n)
	return n, err
}

// See gitPackCountedReader.
func (self *gitPackCountedReader) ReadByte() (byte, error) {
	c, err := self.reader.ReadByte()
	if err == nil {
		self.one[0] = c
		self.crc.Write(self.one[:])
		self.byteCount += 1
	}
	return c, err
}

// The deltas: see the file header. Walks each whole object's tree of deltas with no recursion.
func (self *gitPackIndexer) resolve(ctx context.Context) error {
	// a whole object may be the base of deltas that name it by its oid
	for at := range self.entries {
		if self.entries[at].resolved {
			self.claim(int32(at))
		}
	}
	for root := range self.entries {
		if self.entries[root].base != -1 || !self.entries[root].resolved {
			continue
		}
		kind := gitPackKind(self.entries[root].packType)
		for path := []int32{int32(root)}; 0 < len(path); {
			if err := ctx.Err(); err != nil {
				return err
			}
			base := path[len(path)-1]
			at := self.entries[base].child
			if at == -1 {
				self.drop(base)
				path = path[:len(path)-1]
				continue
			}
			self.entries[base].child = self.entries[at].next
			if self.limits.chainCount < len(path) {
				return self.corrupt("a chain of deltas past what is read")
			}
			content, err := self.apply(ctx, path, at, kind)
			if err != nil {
				return err
			}
			self.entries[at].oid, self.entries[at].resolved = evsGitObjectOid(kind, content), true
			if kind != evsGitBlobKind && self.each != nil {
				if err := self.each(self.entries[at].oid, kind, content); err != nil {
					return err
				}
			}
			self.claim(at)
			if self.entries[at].child != -1 {
				self.keep(at, content)
				path = append(path, at)
			}
		}
	}
	return nil
}

// Gives the entry at, whose oid is known now, the deltas that named it.
func (self *gitPackIndexer) claim(at int32) {
	for _, child := range self.waiting[self.entries[at].oid] {
		self.link(at, child)
	}
	delete(self.waiting, self.entries[at].oid)
}

// The content of the delta at on the last of path, which leads there from a whole object.
func (self *gitPackIndexer) apply(ctx context.Context, path []int32, at int32, kind string) ([]byte, error) {
	base, err := self.content(ctx, path, kind)
	if err != nil {
		return nil, err
	}
	return self.applyTo(base, at, kind)
}

// The delta at applied to its base's content.
func (self *gitPackIndexer) applyTo(base []byte, at int32, kind string) ([]byte, error) {
	entry := &self.entries[at]
	delta, err := self.pack.inflate(entry.dataOffset, entry.size)
	if err != nil {
		return nil, err
	}
	limit := min(self.limits.kindLimit(kind), self.limits.workByteCount-self.workByteCount)
	result := &bytes.Buffer{}
	if _, err := EvsGitDeltaApply(bytes.NewReader(base), bytes.NewReader(delta), limit, result, DefaultEvsGitDeltaSettings()); err != nil {
		if errors.Is(err, ErrEvsGitDeltaTooLarge) {
			return nil, fmt.Errorf("%w: a delta's result", ErrGitPackTooBig)
		}
		return nil, self.corrupt("a delta that does not apply")
	}
	if err := self.work(int64(len(delta) + result.Len())); err != nil {
		return nil, err
	}
	return result.Bytes(), nil
}

// The content of the last entry of path: kept, or made again from the nearest one kept.
func (self *gitPackIndexer) content(ctx context.Context, path []int32, kind string) ([]byte, error) {
	from := len(path) - 1
	for ; 0 < from; from -= 1 {
		if _, kept := self.contents[path[from]]; kept {
			break
		}
	}
	content, kept := self.contents[path[from]]
	if !kept {
		entry := &self.entries[path[0]]
		if err := self.work(entry.size); err != nil {
			return nil, err
		}
		whole, err := self.pack.inflate(entry.dataOffset, entry.size)
		if err != nil {
			return nil, err
		}
		content = whole
		self.keep(path[0], content)
	}
	for _, at := range path[from+1:] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		made, err := self.applyTo(content, at, kind)
		if err != nil {
			return nil, err
		}
		content = made
		self.keep(at, content)
	}
	return content, nil
}

// Keeps an entry's content, which may be empty, for the deltas on it, letting go of the others from the one kept
// longest. One that is kept already stays where it is: recent names each once.
func (self *gitPackIndexer) keep(at int32, content []byte) {
	if _, kept := self.contents[at]; kept || self.limits.cacheByteCount < int64(len(content)) {
		return
	}
	for self.limits.cacheByteCount < self.keptByteCount+int64(len(content)) && 0 < len(self.recent) {
		self.drop(self.recent[0])
	}
	self.contents[at] = content
	self.recent = append(self.recent, at)
	self.keptByteCount += int64(len(content))
}

// Lets go of an entry's content.
func (self *gitPackIndexer) drop(at int32) {
	content, kept := self.contents[at]
	if !kept {
		return
	}
	delete(self.contents, at)
	self.keptByteCount -= int64(len(content))
	for i, held := range self.recent {
		if held == at {
			self.recent = append(self.recent[:i], self.recent[i+1:]...)
			break
		}
	}
}
