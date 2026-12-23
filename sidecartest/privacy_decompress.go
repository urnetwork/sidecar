// The views a body opens (§22.7's "decompressed"): gzip, zlib, deflate, brotli and zstd, and
// quoted-printable and percent escapes decoded, each scanned in turn and opened again, to a fixed depth
// and size, so a canary inside the gzip of a quoted-printable part is found. A view is kept only when
// it decodes cleanly, or, for a format whose header says what it is, when it decoded something before
// it stopped; a headerless format that fails says nothing, since deflate and brotli read random bytes
// as some output before they fail. Bounds hold a decompression bomb to them.
//
// Where a stream may start: gzip and zstd wherever their magic appears, and zlib wherever one of the
// four headers a 32 KiB window gives appears; any zlib header, deflate and brotli, which carry no magic,
// at the body's start and after each NUL, the separator the fakes put between an item's fields (a
// Redis key and its value, a task's key and arguments). A deflate or brotli stream inside text, a log
// line's or a JSON document's, is not opened: §22.7's self-test leaks those forms only through paths
// that hand a value over whole (leak_enabled.go's Embeds).

package sidecartest

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"io"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

type privacyDecodeSettings struct {
	// Views within views: a gzip of a quoted-printable part is depth 2.
	MaxDepth int
	// The largest body a view opens and the largest view it keeps: a body past it is scanned as it is,
	// and a view past it is cut there.
	MaxViewByteCount int
}

func defaultPrivacyDecodeSettings() *privacyDecodeSettings {
	return &privacyDecodeSettings{
		MaxDepth:         3,
		MaxViewByteCount: 64 * 1024 * 1024,
	}
}

type privacyView struct {
	name string
	body []byte
	// For a view that is the body it was opened from but for its escapes: where each stood. What stands at none of them
	// stands in that body too. nil for any other view, and for one with so many that all of it is read.
	changes []int
}

var (
	zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}
	// gzip's two magic bytes and its one compression method, deflate
	gzipMagic = []byte{0x1f, 0x8b, 0x08}
	// zlib's headers for a 32 KiB window, at each of its four levels
	zlibMagics = [][]byte{{0x78, 0x01}, {0x78, 0x5e}, {0x78, 0x9c}, {0x78, 0xda}}
)

// The decoders of the two headerless formats, which every item is tried with at each start: a new one takes tens of KiB,
// and a store's scan has tens of thousands of items. Reset gives one its first state back.
var (
	privacyDeflateReaders = sync.Pool{New: func() any { return flate.NewReader(bytes.NewReader(nil)) }}
	privacyBrotliReaders  = sync.Pool{New: func() any { return brotli.NewReader(bytes.NewReader(nil)) }}
)

// The view that a headerless format opens field as.
func readHeaderlessPrivacyView(readers *sync.Pool, field []byte, settings *privacyDecodeSettings) ([]byte, bool) {
	reader := readers.Get().(io.Reader)
	defer readers.Put(reader)
	reset := func(source io.Reader) error {
		if resetter, ok := reader.(flate.Resetter); ok {
			return resetter.Reset(source, nil)
		}
		return reader.(*brotli.Reader).Reset(source)
	}
	// field is not held past this
	defer reset(bytes.NewReader(nil))
	if err := reset(bytes.NewReader(field)); err != nil {
		return nil, false
	}
	return readPrivacyView(reader, settings, false)
}

// Whether field, read as a brotli stream, starts with an uncompressed block longer than the field, so that it's none:
// every fifth body or so of random bytes reads as one of up to 16 MiB, for which a decoder takes a buffer of that size
// before it misses the bytes. RFC 7932's stream header and meta-block header (9.1, 9.2), at most 35 bits from the lowest.
func brotliBlockPastEnd(field []byte) bool {
	var head [8]byte
	copy(head[:], field)
	bits, bitCount := binary.LittleEndian.Uint64(head[:]), 0
	take := func(count int) uint64 {
		value := bits & (1<<count - 1)
		bits >>= count
		bitCount += count
		return value
	}
	// WBITS, whose value matters to a decoder alone
	if take(1) == 1 && take(3) == 0 {
		take(3)
	}
	last := take(1) == 1
	nibbleCount := 4 + int(take(2))
	if last || nibbleCount == 7 {
		// no last block is uncompressed, and three is a block of metadata
		return false
	}
	blockByteCount := int(take(4*nibbleCount)) + 1
	uncompressed := take(1) == 1
	return uncompressed && len(field)-(bitCount+7)/8 < blockByteCount
}

// Reads what reader decodes, to the bound. ok when it decoded cleanly, or, if partial is allowed, when
// it decoded something at all.
func readPrivacyView(reader io.Reader, settings *privacyDecodeSettings, partial bool) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(reader, int64(settings.MaxViewByteCount)))
	if len(body) == 0 {
		return nil, false
	}
	if err != nil && !partial {
		return nil, false
	}
	return body, true
}

// How many starts of one format a body's views are opened at, so a body full of a magic's bytes costs a
// bounded number of decodes.
const privacyViewStartCount = 16

// Where a stream of a format may start in body: every index of magic, or, with no magic, the start and
// each byte after a NUL.
func privacyViewStarts(body []byte, magic []byte) []int {
	starts := []int{}
	if magic != nil {
		for offset := 0; len(starts) < privacyViewStartCount; {
			index := bytes.Index(body[offset:], magic)
			if index < 0 {
				break
			}
			starts = append(starts, offset+index)
			offset += index + 1
		}
		return starts
	}
	starts = append(starts, 0)
	for offset := 0; len(starts) < privacyViewStartCount; {
		index := bytes.IndexByte(body[offset:], 0)
		if index < 0 || len(body) <= offset+index+1 {
			break
		}
		starts = append(starts, offset+index+1)
		offset += index + 1
	}
	return starts
}

// Hands opened the views body opens, one level down, each as it is opened: held together, the views of one large body
// are many times its size.
func openPrivacyViews(body []byte, settings *privacyDecodeSettings, opened func(view *privacyView)) {
	if len(body) < 2 || settings.MaxViewByteCount < len(body) {
		return
	}
	add := func(name string, view []byte, ok bool) {
		if ok && !bytes.Equal(view, body) {
			opened(&privacyView{name: name, body: view})
		}
	}
	addEscapes := func(name string, view []byte, changes []int, ok bool) {
		if ok && !bytes.Equal(view, body) {
			opened(&privacyView{name: name, body: view, changes: changes})
		}
	}
	for _, start := range privacyViewStarts(body, gzipMagic) {
		if reader, err := gzip.NewReader(bytes.NewReader(body[start:])); err == nil {
			// one member: a second gzip after it is its own start
			reader.Multistream(false)
			view, ok := readPrivacyView(reader, settings, true)
			add("gzip", view, ok)
		}
	}
	zlibStarts := map[int]bool{}
	for _, magic := range zlibMagics {
		for _, start := range privacyViewStarts(body, magic) {
			zlibStarts[start] = true
		}
	}
	for _, start := range privacyViewStarts(body, nil) {
		field := body[start:]
		// zlib's header: deflate with a window, and a check over its two bytes
		if 2 <= len(field) && field[0]&0x0f == 8 && (uint16(field[0])<<8|uint16(field[1]))%31 == 0 {
			zlibStarts[start] = true
		}
	}
	for start := range zlibStarts {
		if reader, err := zlib.NewReader(bytes.NewReader(body[start:])); err == nil {
			view, ok := readPrivacyView(reader, settings, true)
			add("zlib", view, ok)
		}
	}
	for _, start := range privacyViewStarts(body, zstdMagic) {
		if decoder, err := zstd.NewReader(bytes.NewReader(body[start:]), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(uint64(settings.MaxViewByteCount))); err == nil {
			view, ok := readPrivacyView(decoder, settings, true)
			add("zstd", view, ok)
			decoder.Close()
		}
	}
	for _, start := range privacyViewStarts(body, nil) {
		field := body[start:]
		view, ok := readHeaderlessPrivacyView(&privacyDeflateReaders, field, settings)
		add("deflate", view, ok)
		if !brotliBlockPastEnd(field) {
			view, ok = readHeaderlessPrivacyView(&privacyBrotliReaders, field, settings)
			add("brotli", view, ok)
		}
	}
	view, changes, ok := decodeQuotedPrintable(body)
	addEscapes("quoted-printable", view, changes, ok)
	view, changes, ok = decodePercent(body)
	addEscapes("percent", view, changes, ok)
}

// body with quoted-printable's soft breaks taken out and its =XX escapes decoded, leniently: what is
// no escape stays as it is, so a value is found whatever its writer escaped and wherever a soft break
// fell inside it. As decodeEscapes.
func decodeQuotedPrintable(body []byte) (decoded []byte, changes []int, ok bool) {
	return decodeEscapes(body, '=', func(rest []byte) (int, []byte) {
		switch {
		case bytes.HasPrefix(rest, []byte("\r\n")):
			return 2, nil
		case bytes.HasPrefix(rest, []byte("\n")):
			return 1, nil
		}
		return decodeHexEscape(rest)
	})
}

// body with its %XX escapes decoded, leniently, and nothing else changed. As decodeEscapes.
func decodePercent(body []byte) (decoded []byte, changes []int, ok bool) {
	return decodeEscapes(body, '%', decodeHexEscape)
}

// body with each escape decoded: escape is given what follows a mark, and answers how much of it the escape takes, 0
// for none, and what it stands for. changes is where in decoded each stood, nil where one stands in every
// privacyEscapeSparseByteCount bytes or more often. ok only when something was decoded: a body that escapes nothing, as
// most that hold a mark, is not copied.
func decodeEscapes(body []byte, mark byte, escape func(rest []byte) (byteCount int, value []byte)) (decoded []byte, changes []int, ok bool) {
	copied := 0
	for offset := 0; ; {
		index := bytes.IndexByte(body[offset:], mark)
		if index < 0 {
			break
		}
		at := offset + index
		offset = at + 1
		byteCount, value := escape(body[offset:])
		if byteCount == 0 {
			continue
		}
		if !ok {
			decoded, ok = make([]byte, 0, len(body)), true
		}
		decoded = append(decoded, body[copied:at]...)
		changes = append(changes, len(decoded))
		decoded = append(decoded, value...)
		offset += byteCount
		copied = offset
	}
	if !ok {
		return nil, nil, false
	}
	if len(body)/privacyEscapeSparseByteCount < len(changes) {
		changes = nil
	}
	return append(decoded, body[copied:]...), changes, true
}

// How far apart a body's escapes stand on average, at least, where only what is around them is read again.
const privacyEscapeSparseByteCount = 512

func decodeHexEscape(rest []byte) (int, []byte) {
	if len(rest) < 2 || !isHexDigit(rest[0]) || !isHexDigit(rest[1]) {
		return 0, nil
	}
	value := make([]byte, 1)
	hex.Decode(value, rest[:2])
	return 2, value
}

func isHexDigit(b byte) bool {
	return ('0' <= b && b <= '9') || ('a' <= b && b <= 'f') || ('A' <= b && b <= 'F')
}
