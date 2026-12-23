//go:build !ios_extension && !sidecar_http

// Writing git's packs with no git (DESIGN-COMPUTE §52.2's packing row; gitformat-pack): a version 2 pack and its
// version 2 index, its objects deltified by evs_git_delta.go's encoder as git's pack-objects picks them.
//
//	order    by kind, then by the hash of the name a tree gives the object, then the largest first, so versions of one
//	         file stand together and a delta mostly deletes
//	try      each object against the PackTryCount before it in that order, the shortest delta kept where it is under
//	         half the object, the chain held to PackChainCount; git's rules (builtin/pack-objects.c)
//	reuse    an object that already stands as a delta on another object being packed is copied as it stands, its bytes
//	         held to its index's CRC-32, so packing again costs what is new
//	memory   the objects are read as they are packed: the window's PackTryCount objects, at most PackWindowByteCount,
//	         are all the content held. An object past PackDeltaObjectByteCount is written whole, streamed. A row of
//	         some 80 bytes stands for each object
//	check    gitCheckPack reads a written pack back through the reader every command uses, resolving each object and
//	         hashing it against its oid, before anything it replaces goes
//
// A builder is one pack's: not safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
)

// One object of an index: its oid, its entry's offset in the pack and its entry's CRC-32.
type gitPackIndexRow struct {
	oid    EvsGitOid
	offset int64
	crc    uint32
}

// Writes the version 2 index of the pack whose trailer is packSum; sorts rows.
func gitWritePackIndex(out io.Writer, rows []gitPackIndexRow, packSum [sha1.Size]byte) error {
	slices.SortFunc(rows, func(a gitPackIndexRow, b gitPackIndexRow) int { return bytes.Compare(a.oid[:], b.oid[:]) })
	digest := sha1.New()
	buffered := bufio.NewWriterSize(io.MultiWriter(out, digest), 64*1024)
	buffered.Write(gitPackIndexMagic)
	fanout := [256]uint32{}
	for _, row := range rows {
		fanout[row.oid[0]] += 1
	}
	total := uint32(0)
	word := [8]byte{}
	for _, count := range fanout {
		total += count
		binary.BigEndian.PutUint32(word[:4], total)
		buffered.Write(word[:4])
	}
	for _, row := range rows {
		buffered.Write(row.oid[:])
	}
	for _, row := range rows {
		binary.BigEndian.PutUint32(word[:4], row.crc)
		buffered.Write(word[:4])
	}
	big := []int64{}
	for _, row := range rows {
		offset := uint32(row.offset)
		if 0x7fffffff < row.offset {
			offset = 0x80000000 | uint32(len(big))
			big = append(big, row.offset)
		}
		binary.BigEndian.PutUint32(word[:4], offset)
		buffered.Write(word[:4])
	}
	for _, offset := range big {
		binary.BigEndian.PutUint64(word[:], uint64(offset))
		buffered.Write(word[:])
	}
	buffered.Write(packSum[:])
	if err := buffered.Flush(); err != nil {
		return err
	}
	_, err := out.Write(digest.Sum(nil))
	return err
}

// git's name hash (pack-objects.h's pack_name_hash): the last 16 characters weigh, the last most, so files of one
// name or extension sort together.
func gitPackNameHash(name []byte) uint32 {
	hashed := uint32(0)
	for _, c := range name {
		if c == ' ' || '\t' <= c && c <= '\r' {
			continue
		}
		hashed = hashed>>2 + uint32(c)<<24
	}
	return hashed
}

// One object to pack.
type gitPackInput struct {
	oid      EvsGitOid
	packType byte
	size     int64
	nameHash uint32
	// Where it stands as a delta already, its base among the objects packed: copied as it is. The pack is nil for none.
	standing gitPackPlace
	base     *gitPackInput

	// where it was written, 0 for not yet, and the deltas from there to a whole object
	offset int64
	depth  int
	// the longest chain of standing deltas on it
	reusedDepth int
}

// One object of the window: its content, and the index of its blocks once an object was tried against it.
type gitPackCandidate struct {
	input   *gitPackInput
	content []byte
	index   *evsGitDeltaIndex
}

// An object's content as a stream, with what closes it, nil for nothing.
type gitPackStream struct {
	io.Reader
	io.Closer
}

// Writes one pack: see the file header.
type gitPackBuilder struct {
	settings *GitSettings
	// Reads an object whole.
	read func(ctx context.Context, oid EvsGitOid) (*gitPackedObject, error)
	// Reads an object as a stream of its size.
	open func(ctx context.Context, oid EvsGitOid) (*gitPackStream, error)

	out        *evsCountingWriter
	rows       []gitPackIndexRow
	window     []*gitPackCandidate
	windowSize int64
	compressor *zlib.Writer
	compressed bytes.Buffer
}

// Packs inputs, no oid twice, into out: the pack's index rows and its trailer.
func (self *gitPackBuilder) build(ctx context.Context, inputs []*gitPackInput, out io.Writer) ([]gitPackIndexRow, [sha1.Size]byte, error) {
	sum := [sha1.Size]byte{}
	digest := sha1.New()
	buffered := bufio.NewWriterSize(io.MultiWriter(out, digest), 256*1024)
	self.out = &evsCountingWriter{writer: buffered}
	self.rows = make([]gitPackIndexRow, 0, len(inputs))
	self.window, self.windowSize = nil, 0
	header := append([]byte("PACK"), 0, 0, 0, 2)
	header = binary.BigEndian.AppendUint32(header, uint32(len(inputs)))
	if _, err := self.out.Write(header); err != nil {
		return nil, sum, err
	}
	fresh, reused := []*gitPackInput{}, []*gitPackInput{}
	for _, input := range inputs {
		if input.standing.pack != nil && input.base != nil {
			reused = append(reused, input)
			// a chain that loops, as two packs' deltas may together, is cut here: this one is packed again
			depth := 0
			for base := input.base; base != nil; base = base.base {
				depth += 1
				if base == input || self.settings.PackChainCount < depth {
					input.standing, input.base = gitPackPlace{}, nil
					reused, fresh = reused[:len(reused)-1], append(fresh, input)
					break
				}
				base.reusedDepth = max(base.reusedDepth, depth)
			}
			continue
		}
		fresh = append(fresh, input)
	}
	slices.SortFunc(fresh, func(a *gitPackInput, b *gitPackInput) int {
		return cmp.Or(cmp.Compare(a.packType, b.packType), cmp.Compare(a.nameHash, b.nameHash), cmp.Compare(b.size, a.size),
			bytes.Compare(a.oid[:], b.oid[:]))
	})
	for _, input := range fresh {
		if err := ctx.Err(); err != nil {
			return nil, sum, err
		}
		if err := self.add(ctx, input); err != nil {
			return nil, sum, err
		}
	}
	self.window = nil
	for _, input := range reused {
		// a base goes before what stands on it
		chain := []*gitPackInput{}
		for at := input; at != nil && at.offset == 0; at = at.base {
			chain = append(chain, at)
		}
		for at := len(chain) - 1; 0 <= at; at -= 1 {
			if err := ctx.Err(); err != nil {
				return nil, sum, err
			}
			if err := self.copyStanding(chain[at]); err != nil {
				return nil, sum, err
			}
		}
	}
	if err := buffered.Flush(); err != nil {
		return nil, sum, err
	}
	copy(sum[:], digest.Sum(nil))
	if _, err := out.Write(sum[:]); err != nil {
		return nil, sum, err
	}
	return self.rows, sum, nil
}

// Writes one object, as a delta on the window's best or whole, and moves the window along.
func (self *gitPackBuilder) add(ctx context.Context, input *gitPackInput) error {
	// git tries no object under 50 bytes
	if input.size < gitPackDeltaMinByteCount || self.settings.PackDeltaObjectByteCount < input.size || self.settings.PackTryCount <= 0 {
		return self.addWhole(ctx, input)
	}
	object, err := self.read(ctx, input.oid)
	if err != nil {
		return err
	}
	if int64(len(object.content)) != input.size {
		return fmt.Errorf("%w: an object of another size than its header's", ErrGitObjectCorrupt)
	}
	for 0 < len(self.window) && self.window[0].input.packType != input.packType {
		self.dropOldest()
	}
	best, bestDelta := (*gitPackCandidate)(nil), []byte(nil)
	for at := len(self.window) - 1; 0 <= at; at -= 1 {
		candidate := self.window[at]
		delta, err := self.try(candidate, input, object.content, best, len(bestDelta))
		if err != nil {
			return err
		}
		if delta != nil {
			best, bestDelta = candidate, delta
		}
	}
	if best == nil {
		if err := self.writeEntry(input, evsGitPackEntryHeader(input.packType, input.size), bytes.NewReader(object.content)); err != nil {
			return err
		}
	} else {
		input.depth = best.input.depth + 1
		// the best base stays longest in the window, as git keeps it
		at := slices.Index(self.window, best)
		self.window = append(slices.Delete(self.window, at, at+1), best)
		header := evsGitPackEntryHeader(gitPackOfsDelta, int64(len(bestDelta)))
		header = gitPackAppendDistance(header, self.out.count-best.input.offset)
		if err := self.writeEntry(input, header, bytes.NewReader(bestDelta)); err != nil {
			return err
		}
	}
	if self.settings.PackChainCount <= input.depth {
		// nothing may stand on it
		return nil
	}
	self.window = append(self.window, &gitPackCandidate{input: input, content: object.content})
	self.windowSize += input.size
	for self.settings.PackTryCount < len(self.window) || self.settings.PackWindowByteCount < self.windowSize && 1 < len(self.window) {
		self.dropOldest()
	}
	return nil
}

// The least object a delta is tried for, git's.
const gitPackDeltaMinByteCount = 50

// Drops the window's oldest object.
func (self *gitPackBuilder) dropOldest() {
	self.windowSize -= self.window[0].input.size
	self.window[0] = nil
	self.window = self.window[1:]
}

// The delta of content on candidate where git's rules would keep it over the best so far, nil for none (try_delta).
func (self *gitPackBuilder) try(candidate *gitPackCandidate, input *gitPackInput, content []byte, best *gitPackCandidate, bestSize int) ([]byte, error) {
	depth := candidate.input.depth
	limit := self.settings.PackChainCount - input.reusedDepth
	if limit <= depth {
		return nil, nil
	}
	maxSize, bestDepth := len(content)/2-20, 1
	if best != nil {
		maxSize, bestDepth = bestSize, best.input.depth+1
	}
	maxSize = int(int64(maxSize) * int64(limit-depth) / int64(limit-bestDepth+1))
	if maxSize <= 0 {
		return nil, nil
	}
	if grown := len(content) - len(candidate.content); maxSize <= grown {
		return nil, nil
	}
	if len(content) < len(candidate.content)/32 {
		return nil, nil
	}
	if candidate.index == nil {
		index, err := newEvsGitDeltaIndex(gitMemoryDeltaCache(candidate.content), int64(len(candidate.content)), DefaultEvsGitDeltaSettings())
		if err != nil {
			return nil, err
		}
		candidate.index = index
	}
	delta, err := gitMemoryDelta(candidate.content, candidate.index, content, maxSize)
	if errors.Is(err, errGitPackDeltaLong) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if best != nil && len(delta) == bestSize && best.input.depth <= depth {
		return nil, nil
	}
	return delta, nil
}

// A delta past the size worth keeping.
var errGitPackDeltaLong = errors.New("git: a delta past its bound")

// A delta held to a bound as it is written.
type gitBoundedDelta struct {
	content []byte
	limit   int
}

// Takes p, or refuses past the bound.
func (self *gitBoundedDelta) Write(p []byte) (int, error) {
	if self.limit < len(self.content)+len(p) {
		return 0, errGitPackDeltaLong
	}
	self.content = append(self.content, p...)
	return len(p), nil
}

// A base whole in memory as the encoder reads one: a single chunk, loaded.
func gitMemoryDeltaCache(content []byte) *evsGitDeltaChunkCache {
	return &evsGitDeltaChunkCache{source: bytes.NewReader(content), chunk: content, loadedSize: len(content)}
}

// The delta from base, indexed, to target, both non-empty and whole in memory, or errGitPackDeltaLong past limit
// bytes: EvsGitDeltaEncode's bytes, with the base's index and both contents used where they lie.
func gitMemoryDelta(base []byte, index *evsGitDeltaIndex, target []byte, limit int) ([]byte, error) {
	settings := DefaultEvsGitDeltaSettings()
	delta := &gitBoundedDelta{limit: limit}
	encoder := &evsGitDeltaEncoder{
		settings: settings, base: gitMemoryDeltaCache(base), baseReach: int64(len(base)), index: index,
		target: bytes.NewReader(target), window: target, loadedSize: len(target), output: bufio.NewWriterSize(delta, 512),
	}
	header := evsGitDeltaAppendSize(nil, int64(len(base)))
	header = evsGitDeltaAppendSize(header, int64(len(target)))
	if _, err := encoder.output.Write(header); err != nil {
		return nil, err
	}
	if err := encoder.run(); err != nil {
		return nil, err
	}
	return delta.content, nil
}

// An offset delta's distance back to its base, appended.
func gitPackAppendDistance(header []byte, distance int64) []byte {
	encoded := []byte{byte(distance & 0x7f)}
	for distance >>= 7; 0 < distance; distance >>= 7 {
		distance -= 1
		encoded = append(encoded, 0x80|byte(distance&0x7f))
	}
	slices.Reverse(encoded)
	return append(header, encoded...)
}

// Writes an object whole, streamed.
func (self *gitPackBuilder) addWhole(ctx context.Context, input *gitPackInput) error {
	content, err := self.open(ctx, input.oid)
	if err != nil {
		return err
	}
	if content.Closer != nil {
		defer content.Close()
	}
	held := &evsCountingWriter{writer: io.Discard}
	if err := self.writeEntry(input, evsGitPackEntryHeader(input.packType, input.size), io.TeeReader(content, held)); err != nil {
		return err
	}
	if held.count != input.size {
		return fmt.Errorf("%w: an object of another size than its header's", ErrGitObjectCorrupt)
	}
	return nil
}

// Writes one entry: its header, then content deflated.
func (self *gitPackBuilder) writeEntry(input *gitPackInput, header []byte, content io.Reader) error {
	crc := crc32.NewIEEE()
	out := io.MultiWriter(self.out, crc)
	offset := self.out.count
	if _, err := out.Write(header); err != nil {
		return err
	}
	if self.compressor == nil {
		compressor, err := zlib.NewWriterLevel(out, self.settings.PackCompressionLevel)
		if err != nil {
			return err
		}
		self.compressor = compressor
	} else {
		self.compressor.Reset(out)
	}
	if _, err := io.Copy(self.compressor, content); err != nil {
		return err
	}
	if err := self.compressor.Close(); err != nil {
		return err
	}
	input.offset = offset
	self.rows = append(self.rows, gitPackIndexRow{oid: input.oid, offset: offset, crc: crc.Sum32()})
	return nil
}

// Copies a standing delta's deflated bytes under a header naming its base's new offset, inflating them as they pass so
// an entry that does not read is refused here.
func (self *gitPackBuilder) copyStanding(input *gitPackInput) error {
	entry, err := input.standing.pack.entry(input.standing.offset)
	if err != nil {
		return err
	}
	source := &gitPackEntryReader{
		reader: bufio.NewReaderSize(io.NewSectionReader(input.standing.pack.pack, entry.dataOffset, input.standing.pack.packByteCount-20-entry.dataOffset), 4096),
		copied: &self.compressed,
	}
	self.compressed.Reset()
	inflater, err := zlib.NewReader(source)
	if err != nil {
		return fmt.Errorf("%w: %s: an entry that does not inflate", ErrGitPackCorrupt, input.standing.pack.name)
	}
	inflated, err := io.Copy(io.Discard, inflater)
	inflater.Close()
	if err != nil || inflated != entry.size {
		return fmt.Errorf("%w: %s: an entry that does not inflate to its size", ErrGitPackCorrupt, input.standing.pack.name)
	}
	header := evsGitPackEntryHeader(gitPackOfsDelta, entry.size)
	header = gitPackAppendDistance(header, self.out.count-input.base.offset)
	crc := crc32.NewIEEE()
	out := io.MultiWriter(self.out, crc)
	input.offset, input.depth = self.out.count, input.base.depth+1
	if _, err := out.Write(header); err != nil {
		return err
	}
	if _, err := out.Write(self.compressed.Bytes()); err != nil {
		return err
	}
	self.rows = append(self.rows, gitPackIndexRow{oid: input.oid, offset: input.offset, crc: crc.Sum32()})
	return nil
}

// The deflated bytes of one entry as an inflater takes them, a byte at a time past its last, each kept: compress/flate
// reads no byte past a stream's end from an io.ByteReader.
type gitPackEntryReader struct {
	reader *bufio.Reader
	copied *bytes.Buffer
}

// See gitPackEntryReader.
func (self *gitPackEntryReader) Read(p []byte) (int, error) {
	n, err := self.reader.Read(p)
	self.copied.Write(p[:n])
	return n, err
}

// See gitPackEntryReader.
func (self *gitPackEntryReader) ReadByte() (byte, error) {
	c, err := self.reader.ReadByte()
	if err == nil {
		self.copied.WriteByte(c)
	}
	return c, err
}

// Reads a written pack back: its trailer the SHA-1 of its bytes, its index's rows count of them, and every object
// resolving inside the pack alone to the bytes its oid names.
func gitCheckPack(ctx context.Context, pack *gitPack, count int, limits gitPackLimits) error {
	digest := sha1.New()
	if _, err := io.Copy(digest, io.NewSectionReader(pack.pack, 0, pack.packByteCount-sha1.Size)); err != nil {
		return err
	}
	trailer := make([]byte, sha1.Size)
	if _, err := pack.pack.ReadAt(trailer, pack.packByteCount-sha1.Size); err != nil || !bytes.Equal(trailer, digest.Sum(nil)) {
		return fmt.Errorf("%w: %s: a pack that is not its trailer's", ErrGitPackCorrupt, pack.name)
	}
	if int(pack.count) != count {
		return fmt.Errorf("%w: %s: %d objects where %d were packed", ErrGitPackCorrupt, pack.name, pack.count, count)
	}
	set := newGitPackSet(limits)
	set.replace([]*gitPack{pack})
	index := pack.indexReader(limits.indexCacheByteCount)
	places := make([]gitPackIndexRow, 0, count)
	for at := range pack.count {
		oid, err := pack.oidAt(index, at)
		if err != nil {
			return err
		}
		offset, err := pack.offsetAt(index, at)
		if err != nil {
			return err
		}
		places = append(places, gitPackIndexRow{oid: oid, offset: offset})
	}
	// in the pack's order, so a chain's bases are still in the cache
	slices.SortFunc(places, func(a gitPackIndexRow, b gitPackIndexRow) int { return cmp.Compare(a.offset, b.offset) })
	for _, place := range places {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry, err := pack.entry(place.offset)
		if err != nil {
			return err
		}
		if kind := gitPackKind(entry.packType); kind != "" && limits.cacheByteCount/4 < entry.size {
			// a large object that stands whole is hashed as it inflates, never whole in memory
			inflater, err := pack.inflater(entry.dataOffset)
			if err != nil {
				return err
			}
			hashed := newEvsGitObjectHash(kind, entry.size)
			inflated, err := io.Copy(hashed, inflater)
			inflater.Close()
			if err != nil || inflated != entry.size || EvsGitOid(hashed.Sum(nil)) != place.oid {
				return fmt.Errorf("%w: %s: an object that is not its oid", ErrGitPackCorrupt, pack.name)
			}
			continue
		}
		object, err := set.object(ctx, gitPackPlace{pack: pack, offset: place.offset}, 0)
		if err != nil {
			return err
		}
		if evsGitObjectOid(object.kind, object.content) != place.oid {
			return fmt.Errorf("%w: %s: an object that is not its oid", ErrGitPackCorrupt, pack.name)
		}
	}
	return nil
}
