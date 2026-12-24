//go:build !ios_extension && !sidecar_http

// Reading git's packs (DESIGN-COMPUTE §13.4, §52.2; gitformat-pack): version 2 indexes and version 2 and 3 packs, for
// the device's store (git_store.go) and the scan of a person's repository (thread_git_fs.go).
//
//	find     an oid's place by the index's fanout and a binary search. A set's indexes share PackIndexCacheByteCount:
//	         those it has room for, in the packs' order, are each read whole at their first search and keep that room
//	         while their pack is in the set, and the others are searched where they lie
//	index    as long as its objects make it: their rows, a 64-bit offset for all but the first at most, two checksums
//	resolve  an object inflated to exactly its size, or its base resolved and its deltas applied (EvsGitDeltaApply), the
//	         chain held to PackChainCount and every size to its limit before a byte of it is allocated. The chain is
//	         followed by its entries' headers and each delta inflated when its turn comes, so one base, one delta and
//	         one result are in memory at a time
//	bases    a ref delta's base may stand in another pack or loose: the owner's base function reads it
//	check    nothing here hashes an object against its oid: the object stores do, on every read
//
// A gitPackSet is safe for concurrent use.

package sidecar

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sync"
)

// A pack or an index that does not read.
var ErrGitPackCorrupt = errors.New("git: a pack or its index that does not read")

// gitformat-pack's delta types and layouts, beside evs_git_pack.go's object types.
const (
	gitPackOfsDelta             = 6
	gitPackRefDelta             = 7
	gitPackHeaderByteCount      = 12
	gitPackIndexHeaderByteCount = 8 + 256*4
	// an index's row across its tables: an oid, a CRC-32 and a 31-bit offset
	gitPackIndexRowByteCount = 20 + 4 + 4
)

// An index's magic and version.
var gitPackIndexMagic = []byte{0xff, 't', 'O', 'c', 0, 0, 0, 2}

// A file of a pack, read at any offset: an *os.File, or an os.Root's.
type gitPackFile interface {
	io.ReaderAt
	io.Closer
	Stat() (fs.FileInfo, error)
}

// One object read whole.
type gitPackedObject struct {
	kind    string
	content []byte
}

// One pack and its index, open.
type gitPack struct {
	// The pack's file name with no extension: pack-<hex>.
	name string
	// Its mark that nothing rewrites it (a .keep file beside it).
	kept          bool
	index         gitPackFile
	pack          gitPackFile
	packByteCount int64
	count         uint32
	fanout        [256]uint32

	stateLock sync.Mutex
	// the index whole once a search read it, nil while it is searched on disk
	indexBytes     []byte
	indexByteCount int64
}

// Opens a pack over its two files, which it closes itself where it refuses them.
func newGitPack(name string, index gitPackFile, pack gitPackFile) (*gitPack, error) {
	refused := func(what string) (*gitPack, error) {
		index.Close()
		pack.Close()
		return nil, fmt.Errorf("%w: %s: %s", ErrGitPackCorrupt, name, what)
	}
	header := make([]byte, gitPackIndexHeaderByteCount)
	if _, err := index.ReadAt(header, 0); err != nil {
		return refused("an index with no header")
	}
	if !bytes.Equal(header[:len(gitPackIndexMagic)], gitPackIndexMagic) {
		return refused("not a version 2 index")
	}
	opened := &gitPack{name: name, index: index, pack: pack}
	previous := uint32(0)
	for at := range opened.fanout {
		value := binary.BigEndian.Uint32(header[len(gitPackIndexMagic)+at*4:])
		if value < previous {
			return refused("a fanout that falls")
		}
		opened.fanout[at], previous = value, value
	}
	opened.count = previous
	indexInfo, err := index.Stat()
	if err != nil {
		return refused("an index with no size")
	}
	opened.indexByteCount = indexInfo.Size()
	bigOffsets := opened.indexByteCount - opened.bigOffset() - 2*20
	if bigOffsets < 0 {
		return refused("an index shorter than its object count")
	}
	// the first object of a pack stands at its head, so its offset never needs the wide table
	if bigOffsets%8 != 0 || 8*max(int64(opened.count)-1, 0) < bigOffsets {
		return refused("an index longer than its object count")
	}
	packInfo, err := pack.Stat()
	if err != nil {
		return refused("a pack with no size")
	}
	opened.packByteCount = packInfo.Size()
	packHeader := make([]byte, gitPackHeaderByteCount)
	if _, err := pack.ReadAt(packHeader, 0); err != nil || string(packHeader[:4]) != "PACK" {
		return refused("a pack with no header")
	}
	if version := binary.BigEndian.Uint32(packHeader[4:8]); version != 2 && version != 3 {
		return refused("a pack of an unknown version")
	}
	if binary.BigEndian.Uint32(packHeader[8:12]) != opened.count {
		return refused("an index of another count than its pack's")
	}
	return opened, nil
}

// Lets the index in memory go; a read that holds it still reads it.
func (self *gitPack) dropIndex() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.indexBytes = nil
}

// Closes both files.
func (self *gitPack) Close() error {
	return errors.Join(self.index.Close(), self.pack.Close())
}

// Where the index's table of 64-bit offsets starts.
func (self *gitPack) bigOffset() int64 {
	return gitPackIndexHeaderByteCount + int64(self.count)*gitPackIndexRowByteCount
}

// The index to search: whole in memory where it is up to limit bytes, read once.
func (self *gitPack) indexReader(limit int64) io.ReaderAt {
	if limit < self.indexByteCount {
		return self.index
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.indexBytes == nil {
		content := make([]byte, self.indexByteCount)
		if n, err := self.index.ReadAt(content, 0); int64(n) != self.indexByteCount || (err != nil && err != io.EOF) {
			return self.index
		}
		self.indexBytes = content
	}
	return bytes.NewReader(self.indexBytes)
}

// The row of the index holding oid, or the row it would stand at and false.
func (self *gitPack) search(index io.ReaderAt, oid []byte) (uint32, bool, error) {
	low := uint32(0)
	if oid[0] != 0 {
		low = self.fanout[oid[0]-1]
	}
	high := self.fanout[oid[0]]
	entry := make([]byte, len(EvsGitOid{}))
	for low < high {
		middle := low + (high-low)/2
		if _, err := index.ReadAt(entry, gitPackIndexHeaderByteCount+int64(middle)*int64(len(entry))); err != nil {
			return 0, false, fmt.Errorf("%w: %s: %v", ErrGitPackCorrupt, self.name, err)
		}
		switch compared := bytes.Compare(entry, oid); {
		case compared == 0:
			return middle, true, nil
		case compared < 0:
			low = middle + 1
		default:
			high = middle
		}
	}
	return low, false, nil
}

// The oid of the index's at'th row.
func (self *gitPack) oidAt(index io.ReaderAt, at uint32) (EvsGitOid, error) {
	oid := EvsGitOid{}
	if _, err := index.ReadAt(oid[:], gitPackIndexHeaderByteCount+int64(at)*int64(len(oid))); err != nil {
		return EvsGitOid{}, fmt.Errorf("%w: %s: %v", ErrGitPackCorrupt, self.name, err)
	}
	return oid, nil
}

// The pack offset the index's at'th row gives, inside the pack.
func (self *gitPack) offsetAt(index io.ReaderAt, at uint32) (int64, error) {
	value := make([]byte, 8)
	if _, err := index.ReadAt(value[:4], gitPackIndexHeaderByteCount+int64(self.count)*(20+4)+int64(at)*4); err != nil {
		return 0, fmt.Errorf("%w: %s: %v", ErrGitPackCorrupt, self.name, err)
	}
	offset := int64(binary.BigEndian.Uint32(value[:4]))
	if offset&0x80000000 != 0 {
		if _, err := index.ReadAt(value, self.bigOffset()+(offset&0x7fffffff)*8); err != nil {
			return 0, fmt.Errorf("%w: %s: %v", ErrGitPackCorrupt, self.name, err)
		}
		big := binary.BigEndian.Uint64(value)
		if uint64(self.packByteCount) < big {
			return 0, fmt.Errorf("%w: %s: an offset past the pack", ErrGitPackCorrupt, self.name)
		}
		offset = int64(big)
	}
	if offset < gitPackHeaderByteCount || self.packByteCount-20 <= offset {
		return 0, fmt.Errorf("%w: %s: an offset outside the pack", ErrGitPackCorrupt, self.name)
	}
	return offset, nil
}

// One entry's header: its type, the size its data inflates to, and where the data starts; for a delta, its base's
// offset in this pack, or its base's oid.
type gitPackEntry struct {
	packType   byte
	size       int64
	dataOffset int64
	baseOffset int64
	baseOid    EvsGitOid
}

// The entry's header at offset.
func (self *gitPack) entry(offset int64) (*gitPackEntry, error) {
	refused := func(what string) (*gitPackEntry, error) {
		return nil, fmt.Errorf("%w: %s: %s", ErrGitPackCorrupt, self.name, what)
	}
	if offset < gitPackHeaderByteCount || self.packByteCount-20 <= offset {
		return refused("an offset outside the pack")
	}
	// a header of at most 10 bytes, then an offset delta's distance of at most 10 or a ref delta's 20-byte oid
	buffer := make([]byte, 32)
	read, err := self.pack.ReadAt(buffer, offset)
	if read == 0 && err != nil {
		return refused("an entry that cannot be read")
	}
	buffer = buffer[:min(int64(read), self.packByteCount-20-offset)]
	c := buffer[0]
	entry := &gitPackEntry{packType: c >> 4 & 7, size: int64(c & 15)}
	at := 1
	for shift := 4; c&0x80 != 0; shift += 7 {
		if len(buffer) <= at || 56 < shift {
			return refused("an entry header cut short")
		}
		c = buffer[at]
		at += 1
		entry.size |= int64(c&0x7f) << shift
	}
	if entry.size < 0 {
		return refused("an entry of no size")
	}
	switch entry.packType {
	case evsGitPackCommit, evsGitPackTree, evsGitPackBlob, evsGitPackTag:
	case gitPackOfsDelta:
		if len(buffer) <= at {
			return refused("a delta offset cut short")
		}
		c = buffer[at]
		at += 1
		distance := int64(c & 0x7f)
		for c&0x80 != 0 {
			if len(buffer) <= at || 1<<55 < distance {
				return refused("a delta offset cut short")
			}
			c = buffer[at]
			at += 1
			distance = (distance+1)<<7 | int64(c&0x7f)
		}
		entry.baseOffset = offset - distance
		if distance <= 0 || entry.baseOffset < gitPackHeaderByteCount {
			return refused("a delta before its pack")
		}
	case gitPackRefDelta:
		if len(buffer) < at+len(entry.baseOid) {
			return refused("a delta's base cut short")
		}
		copy(entry.baseOid[:], buffer[at:])
		at += len(entry.baseOid)
	default:
		return refused("an entry of no type git has")
	}
	entry.dataOffset = offset + int64(at)
	return entry, nil
}

// The data at offset, inflating: what a reader checks to the end closes with no error.
func (self *gitPack) inflater(offset int64) (io.ReadCloser, error) {
	inflater, err := zlib.NewReader(io.NewSectionReader(self.pack, offset, self.packByteCount-20-offset))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: an entry that does not inflate", ErrGitPackCorrupt, self.name)
	}
	return inflater, nil
}

// Exactly size bytes inflated from offset, with nothing after them.
func (self *gitPack) inflate(offset int64, size int64) ([]byte, error) {
	inflater, err := self.inflater(offset)
	if err != nil {
		return nil, err
	}
	defer inflater.Close()
	content := make([]byte, size)
	if _, err := io.ReadFull(inflater, content); err != nil {
		return nil, fmt.Errorf("%w: %s: an entry shorter than its size", ErrGitPackCorrupt, self.name)
	}
	if n, err := inflater.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		return nil, fmt.Errorf("%w: %s: an entry longer than its size", ErrGitPackCorrupt, self.name)
	}
	return content, nil
}

// The kind an undeltified entry's type names.
func gitPackKind(packType byte) string {
	switch packType {
	case evsGitPackCommit:
		return evsGitCommitKind
	case evsGitPackTree:
		return evsGitTreeKind
	case evsGitPackBlob:
		return evsGitBlobKind
	case evsGitPackTag:
		return evsGitTagKind
	}
	return ""
}

// One object's place in a set.
type gitPackPlace struct {
	pack   *gitPack
	offset int64
}

// The limits a set reads within.
type gitPackLimits struct {
	// The longest delta chain followed.
	chainCount int
	// The most bytes of resolved objects kept for the deltas that follow; non-positive keeps none.
	cacheByteCount int64
	// The most bytes of indexes read whole, a set's together.
	indexCacheByteCount int64
	// The largest object read into memory, of any kind.
	objectByteCount int64
}

// Packs read as one source: see the file header. The first pack holding an oid answers for it.
type gitPackSet struct {
	limits gitPackLimits
	// Reads a ref delta's base no pack of the set holds; nil refuses one. depth counts the deltas that led to it.
	base func(ctx context.Context, oid EvsGitOid, depth int) (*gitPackedObject, error)

	stateLock sync.Mutex
	packs     []*gitPack
	// the packs whose indexes may be whole in memory, together within indexCacheByteCount
	indexed        map[*gitPack]bool
	places         map[gitPackPlace]*gitPackedObject
	placeOrder     []gitPackPlace
	cacheByteCount int64
}

// An empty set within limits.
func newGitPackSet(limits gitPackLimits) *gitPackSet {
	return &gitPackSet{limits: limits, places: map[gitPackPlace]*gitPackedObject{}}
}

// The set's packs now.
func (self *gitPackSet) list() []*gitPack {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.packs
}

// Takes packs as the set's, and shares the room for whole indexes out anew: a pack that had some keeps it, and what is
// left goes to the others in their order. A pack no longer in it is not closed, since a read may still hold it: answers
// those.
func (self *gitPackSet) replace(packs []*gitPack) []*gitPack {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := map[*gitPack]bool{}
	for _, pack := range packs {
		kept[pack] = true
	}
	dropped := []*gitPack{}
	for _, pack := range self.packs {
		if !kept[pack] {
			dropped = append(dropped, pack)
			pack.dropIndex()
		}
	}
	indexed, byteCount := map[*gitPack]bool{}, int64(0)
	for _, before := range []bool{true, false} {
		for _, pack := range packs {
			if self.indexed[pack] == before && !indexed[pack] && byteCount+pack.indexByteCount <= self.limits.indexCacheByteCount {
				indexed[pack] = true
				byteCount += pack.indexByteCount
			}
		}
	}
	self.packs, self.indexed = packs, indexed
	return dropped
}

// pack's index to search: whole in memory where the set has room for it, and where it lies otherwise.
func (self *gitPackSet) indexReader(pack *gitPack) io.ReaderAt {
	self.stateLock.Lock()
	indexed := self.indexed[pack]
	self.stateLock.Unlock()
	if !indexed {
		return pack.index
	}
	return pack.indexReader(self.limits.indexCacheByteCount)
}

// Closes every pack.
func (self *gitPackSet) Close() error {
	errs := []error{}
	for _, pack := range self.replace(nil) {
		errs = append(errs, pack.Close())
	}
	return errors.Join(errs...)
}

// Where the set holds oid.
func (self *gitPackSet) find(oid EvsGitOid) (gitPackPlace, bool, error) {
	return self.findIn(self.list(), oid)
}

// Where one of packs, the set's, holds oid.
func (self *gitPackSet) findIn(packs []*gitPack, oid EvsGitOid) (gitPackPlace, bool, error) {
	for _, pack := range packs {
		index := self.indexReader(pack)
		at, found, err := pack.search(index, oid[:])
		if err != nil {
			return gitPackPlace{}, false, err
		}
		if !found {
			continue
		}
		offset, err := pack.offsetAt(index, at)
		if err != nil {
			return gitPackPlace{}, false, err
		}
		return gitPackPlace{pack: pack, offset: offset}, true, nil
	}
	return gitPackPlace{}, false, nil
}

// Every oid of the set that begins with prefix's first digitCount hexadecimal digits, up to limit of them.
func (self *gitPackSet) prefixed(prefix EvsGitOid, digitCount int, limit int) ([]EvsGitOid, error) {
	oids := []EvsGitOid{}
	for _, pack := range self.list() {
		index := self.indexReader(pack)
		at, _, err := pack.search(index, prefix[:])
		if err != nil {
			return nil, err
		}
		for ; at < pack.count && len(oids) < limit; at += 1 {
			oid, err := pack.oidAt(index, at)
			if err != nil {
				return nil, err
			}
			if !gitOidHasPrefix(oid, prefix, digitCount) {
				break
			}
			oids = append(oids, oid)
		}
	}
	return oids, nil
}

// Whether oid begins with prefix's first digitCount hexadecimal digits.
func gitOidHasPrefix(oid EvsGitOid, prefix EvsGitOid, digitCount int) bool {
	whole := digitCount / 2
	if !bytes.Equal(oid[:whole], prefix[:whole]) {
		return false
	}
	return digitCount%2 == 0 || oid[whole]>>4 == prefix[whole]>>4
}

// The kind and size of the object at place, its content not read: a delta's kind is its last base's, its size its
// result's.
func (self *gitPackSet) info(ctx context.Context, place gitPackPlace) (string, int64, error) {
	size := int64(-1)
	for depth := 0; ; depth += 1 {
		if self.limits.chainCount < depth {
			return "", 0, fmt.Errorf("%w: a delta chain past %d", ErrGitPackCorrupt, self.limits.chainCount)
		}
		entry, err := place.pack.entry(place.offset)
		if err != nil {
			return "", 0, err
		}
		if kind := gitPackKind(entry.packType); kind != "" {
			if size < 0 {
				size = entry.size
			}
			return kind, size, nil
		}
		if size < 0 {
			if size, err = place.pack.deltaResultSize(entry); err != nil {
				return "", 0, err
			}
		}
		if entry.packType == gitPackOfsDelta {
			place.offset = entry.baseOffset
			continue
		}
		base, held, err := self.find(entry.baseOid)
		if err != nil {
			return "", 0, err
		}
		if !held {
			object, err := self.outside(ctx, entry.baseOid, depth+1)
			if err != nil {
				return "", 0, err
			}
			return object.kind, size, nil
		}
		place = base
	}
}

// The size a delta entry's result has, by its own header.
func (self *gitPack) deltaResultSize(entry *gitPackEntry) (int64, error) {
	inflater, err := self.inflater(entry.dataOffset)
	if err != nil {
		return 0, err
	}
	defer inflater.Close()
	// a delta's two sizes take at most 9 bytes each
	head := make([]byte, 2*evsGitDeltaMaxSizeByteCount)
	n, err := io.ReadFull(inflater, head)
	if err != nil && err != io.ErrUnexpectedEOF {
		return 0, fmt.Errorf("%w: %s: a delta that does not inflate", ErrGitPackCorrupt, self.name)
	}
	reader := bytes.NewReader(head[:n])
	if _, err := evsGitDeltaReadSize(reader); err != nil {
		return 0, fmt.Errorf("%w: %s: %v", ErrGitPackCorrupt, self.name, err)
	}
	size, err := evsGitDeltaReadSize(reader)
	if err != nil {
		return 0, fmt.Errorf("%w: %s: %v", ErrGitPackCorrupt, self.name, err)
	}
	return size, nil
}

// A ref delta's base that no pack of the set holds.
func (self *gitPackSet) outside(ctx context.Context, oid EvsGitOid, depth int) (*gitPackedObject, error) {
	if self.base != nil && depth <= self.limits.chainCount {
		object, err := self.base(ctx, oid, depth)
		if err != nil || object != nil {
			return object, err
		}
	}
	return nil, fmt.Errorf("%w: a delta whose base is not held", ErrGitPackCorrupt)
}

// The object at place, read whole and its deltas applied. The content is shared with the set's cache: never written.
func (self *gitPackSet) object(ctx context.Context, place gitPackPlace, depth int) (*gitPackedObject, error) {
	return self.objectWithin(ctx, place, depth, self.limits.objectByteCount)
}

// As object, of at most byteCount bytes, each delta and base on the way too.
func (self *gitPackSet) objectWithin(ctx context.Context, place gitPackPlace, depth int, byteCount int64) (*gitPackedObject, error) {
	// a delta by where it lies and its size, inflated when it is applied
	type link struct {
		place gitPackPlace
		entry *gitPackEntry
	}
	chain := []link{}
	var base *gitPackedObject
	for base == nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if base = self.cached(place); base != nil {
			break
		}
		if self.limits.chainCount < depth+len(chain) {
			return nil, fmt.Errorf("%w: a delta chain past %d", ErrGitPackCorrupt, self.limits.chainCount)
		}
		entry, err := place.pack.entry(place.offset)
		if err != nil {
			return nil, err
		}
		if byteCount < entry.size {
			return nil, fmt.Errorf("%w: a packed object of %d bytes, past %d", ErrGitFileTooLarge, entry.size, byteCount)
		}
		if kind := gitPackKind(entry.packType); kind != "" {
			content, err := place.pack.inflate(entry.dataOffset, entry.size)
			if err != nil {
				return nil, err
			}
			base = &gitPackedObject{kind: kind, content: content}
			self.remember(place, base)
			break
		}
		chain = append(chain, link{place: place, entry: entry})
		if entry.packType == gitPackOfsDelta {
			place.offset = entry.baseOffset
			continue
		}
		held, found, err := self.find(entry.baseOid)
		if err != nil {
			return nil, err
		}
		if found {
			place = held
			continue
		}
		if base, err = self.outside(ctx, entry.baseOid, depth+len(chain)); err != nil {
			return nil, err
		}
	}
	for at := len(chain) - 1; 0 <= at; at -= 1 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pack, entry := chain[at].place.pack, chain[at].entry
		delta, err := pack.inflate(entry.dataOffset, entry.size)
		if err != nil {
			return nil, err
		}
		result := &bytes.Buffer{}
		if _, err := EvsGitDeltaApply(bytes.NewReader(base.content), bytes.NewReader(delta), byteCount, result, DefaultEvsGitDeltaSettings()); err != nil {
			if errors.Is(err, ErrEvsGitDeltaTooLarge) {
				return nil, fmt.Errorf("%w: a packed object past %d bytes", ErrGitFileTooLarge, byteCount)
			}
			return nil, fmt.Errorf("%w: %s: %v", ErrGitPackCorrupt, pack.name, err)
		}
		base = &gitPackedObject{kind: base.kind, content: result.Bytes()}
		self.remember(chain[at].place, base)
	}
	return base, nil
}

// A resolved object the cache holds, nil for none.
func (self *gitPackSet) cached(place gitPackPlace) *gitPackedObject {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.places[place]
}

// Keeps a resolved object for the deltas that follow, the oldest dropped first.
func (self *gitPackSet) remember(place gitPackPlace, object *gitPackedObject) {
	size := int64(len(object.content))
	if self.limits.cacheByteCount < size {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.places[place] != nil {
		return
	}
	for self.limits.cacheByteCount < self.cacheByteCount+size && 0 < len(self.placeOrder) {
		oldest := self.placeOrder[0]
		self.placeOrder = self.placeOrder[1:]
		self.cacheByteCount -= int64(len(self.places[oldest].content))
		delete(self.places, oldest)
	}
	self.places[place] = object
	self.placeOrder = append(self.placeOrder, place)
	self.cacheByteCount += size
}
