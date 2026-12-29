package bash

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"
)

// A zip archive as Info-ZIP's zip 3.0 writes it on a Linux machine, with the fields that its unzip and file tell of.

const (
	zipMadeBy      = 3<<8 | 30
	zipStored      = 0
	zipDeflated    = 8
	zipTimeField   = 0x5455
	zipOwnerField  = 0x7875
	zipFolderBit   = 0x10
	zipLinkMode    = 0o120000
	zipFileMode    = 0o100000
	zipFolderMode  = 0o040000
	zipKindMask    = 0o170000
	zipCommentMost = 0xffff
	// The end of an archive that has no comment.
	zipEndByteCount = 22
)

type zipEntry struct {
	name    string
	madeBy  uint16
	needs   uint16
	flags   uint16
	method  uint16
	day     uint16
	clock   uint16
	sum     uint32
	plain   uint64
	extra   []byte
	central []byte
	comment string
	// Bit 0 is set for a text.
	inner uint16
	outer uint32
	// As it stands in the archive.
	packed  []byte
	changed time.Time
}

func (self *zipEntry) isFolder() bool { return strings.HasSuffix(self.name, "/") }
func (self *zipEntry) isLink() bool   { return self.outer>>16&zipKindMask == zipLinkMode }

func (self *zipEntry) mode() fs.FileMode {
	number := self.outer >> 16
	if number == 0 || self.madeBy>>8 != 3 {
		number = zipFileMode | 0o644
		if self.isFolder() {
			number = zipFolderMode | 0o755
		}
	}
	mode := numberedMode(number & 0o7777)
	switch number & zipKindMask {
	case zipFolderMode:
		mode |= fs.ModeDir
	case zipLinkMode:
		mode |= fs.ModeSymlink
	}
	return mode
}

type zipArchive struct {
	entries []*zipEntry
	comment string
	size    int64
	// Bytes in front of the archive, such as those of a program that unpacks itself.
	before int64
}

var errNoZip = errors.New("no zip archive")

func readZip(content []byte) (*zipArchive, error) {
	reader, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return nil, errNoZip
	}
	archive := &zipArchive{comment: reader.Comment, size: int64(len(content))}
	inner, before := innerZipFields(content)
	archive.before = before
	for i, file := range reader.File {
		// a part of the content and no copy of it, since entries may lie over each other
		at, err := file.DataOffset()
		end := at + int64(file.CompressedSize64)
		if err != nil || end < at || int64(len(content)) < end {
			return nil, errNoZip
		}
		packed := content[at:end:end]
		entry := &zipEntry{name: file.Name, madeBy: file.CreatorVersion, needs: file.ReaderVersion, flags: file.Flags, method: file.Method, day: file.ModifiedDate, clock: file.ModifiedTime, sum: file.CRC32,
			plain: file.UncompressedSize64, extra: file.Extra, central: file.Extra, comment: file.Comment, outer: file.ExternalAttrs, packed: packed, changed: file.Modified}
		if len(inner) == len(reader.File) {
			entry.inner = inner[i]
		}
		archive.entries = append(archive.entries, entry)
	}
	return archive, nil
}

// The field of each entry that says whether it is a text, which Go's reader leaves out, and how many bytes stand before
// the archive.
func innerZipFields(content []byte) (fields []uint16, before int64) {
	end := bytes.LastIndex(content, []byte("PK\x05\x06"))
	if end < 0 || len(content) < end+zipEndByteCount {
		return nil, 0
	}
	size, at := int64(binary.LittleEndian.Uint32(content[end+12:])), int64(binary.LittleEndian.Uint32(content[end+16:]))
	before = max(0, int64(end)-size-at)
	at += before
	for at+46 <= int64(len(content)) && string(content[at:at+4]) == "PK\x01\x02" {
		head := content[at:]
		fields = append(fields, binary.LittleEndian.Uint16(head[36:]))
		at += 46 + int64(binary.LittleEndian.Uint16(head[28:])) + int64(binary.LittleEndian.Uint16(head[30:])) + int64(binary.LittleEndian.Uint16(head[32:]))
	}
	return fields, before
}

// Makes an entry of a content. zone is the one its old kind of time is in.
func newZipEntry(ctx context.Context, name string, info fs.FileInfo, content []byte, level int, zone *time.Location) (*zipEntry, error) {
	entry := &zipEntry{name: name, madeBy: zipMadeBy, needs: 10, method: zipStored, sum: crc32.ChecksumIEEE(content), plain: uint64(len(content)), packed: content, changed: info.ModTime()}
	kind := uint32(zipFileMode)
	switch {
	case info.IsDir():
		kind = zipFolderMode
	case info.Mode()&fs.ModeSymlink != 0:
		kind = zipLinkMode
	}
	entry.outer = (kind | modeNumber(info.Mode())) << 16
	if info.IsDir() {
		entry.outer |= zipFolderBit
	}
	if kind == zipFileMode && level != 0 && !isPackedName(name) {
		out := &bytes.Buffer{}
		packed, err := pack(ctx, out, bytes.NewReader(content), level, true)
		if err != nil {
			return nil, err
		}
		if !packed.isStored {
			entry.method, entry.needs, entry.packed = zipDeflated, 20, out.Bytes()
			switch level {
			case 1:
				entry.flags = 6
			case 2:
				entry.flags = 4
			case 8, 9:
				entry.flags = 2
			}
		}
		if packed.isText {
			entry.inner = 1
		}
	}
	// a whole even second, the one after where it isn't
	seconds := (info.ModTime().Unix() + 1) &^ 1
	at := time.Unix(seconds, 0).In(zone)
	if at.Year() < 1980 {
		at = time.Date(1980, 1, 1, 0, 0, 0, 0, zone)
	}
	entry.day = uint16((at.Year()-1980)<<9 | int(at.Month())<<5 | at.Day())
	entry.clock = uint16(at.Hour()<<11 | at.Minute()<<5 | at.Second()/2)
	changed := binary.LittleEndian.AppendUint32(nil, uint32(info.ModTime().Unix()))
	owner := binary.LittleEndian.AppendUint16(nil, zipOwnerField)
	owner = append(owner, 11, 0, 1, 4, 0xe8, 3, 0, 0, 4, 0xe8, 3, 0, 0)
	head := binary.LittleEndian.AppendUint16(nil, zipTimeField)
	entry.extra = append(append(append(append(append([]byte{}, head...), 9, 0, 3), changed...), changed...), owner...)
	entry.central = append(append(append(append([]byte{}, head...), 5, 0, 3), changed...), owner...)
	return entry, nil
}

// Files that are packed already, which zip leaves as they are.
func isPackedName(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".z", ".zip", ".zoo", ".arc", ".lzh", ".arj":
		return true
	}
	return false
}

func (self *zipArchive) write() []byte {
	out, order := []byte{}, binary.LittleEndian
	offsets := []uint32{}
	fields := func(entry *zipEntry) {
		out = order.AppendUint16(out, entry.needs)
		// the sizes stand before the content, whatever they did where it came from
		out = order.AppendUint16(out, entry.flags&^8)
		out = order.AppendUint16(out, entry.method)
		out = order.AppendUint16(out, entry.clock)
		out = order.AppendUint16(out, entry.day)
		out = order.AppendUint32(out, entry.sum)
		out = order.AppendUint32(out, uint32(len(entry.packed)))
		out = order.AppendUint32(out, uint32(entry.plain))
		out = order.AppendUint16(out, uint16(len(entry.name)))
	}
	for _, entry := range self.entries {
		offsets = append(offsets, uint32(len(out)))
		out = append(out, "PK\x03\x04"...)
		fields(entry)
		out = order.AppendUint16(out, uint16(len(entry.extra)))
		out = append(append(append(out, entry.name...), entry.extra...), entry.packed...)
	}
	start := len(out)
	for i, entry := range self.entries {
		out = append(out, "PK\x01\x02"...)
		out = order.AppendUint16(out, entry.madeBy)
		fields(entry)
		out = order.AppendUint16(out, uint16(len(entry.central)))
		out = order.AppendUint16(out, uint16(len(entry.comment)))
		out = order.AppendUint16(out, 0)
		out = order.AppendUint16(out, entry.inner)
		out = order.AppendUint32(out, entry.outer)
		out = order.AppendUint32(out, offsets[i])
		out = append(append(append(out, entry.name...), entry.central...), entry.comment...)
	}
	size := len(out) - start
	out = append(out, "PK\x05\x06\x00\x00\x00\x00"...)
	out = order.AppendUint16(out, uint16(len(self.entries)))
	out = order.AppendUint16(out, uint16(len(self.entries)))
	out = order.AppendUint32(out, uint32(size))
	out = order.AppendUint32(out, uint32(start))
	comment := self.comment[:min(len(self.comment), zipCommentMost)]
	out = order.AppendUint16(out, uint16(len(comment)))
	return append(out, comment...)
}

var (
	errZipMethod = errors.New("unsupported compression method")
	errZipLocked = errors.New("unable to get password")
)

// An entry's content, up to the bytes that are left for all. It answers how many there were.
func (self *zipEntry) unpack(ctx context.Context, writer io.Writer, left int64) (sum uint32, byteCount int64, err error) {
	if self.flags&1 != 0 {
		return 0, 0, errZipLocked
	}
	reader := io.Reader(bytes.NewReader(self.packed))
	switch self.method {
	case zipStored:
	case zipDeflated:
		reader = flate.NewReader(reader)
	default:
		return 0, 0, errZipMethod
	}
	checked := crc32.NewIEEE()
	byteCount, err = io.Copy(io.MultiWriter(writer, checked), &endingReader{ctx: ctx, reader: &unpackLimit{reader: reader, left: left}})
	return checked.Sum32(), byteCount, err
}

// Ends a long read with the script.
type endingReader struct {
	ctx    context.Context
	reader io.Reader
}

func (self *endingReader) Read(data []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	return self.reader.Read(data)
}

// How much smaller one size is than another, in whole percents, as Info-ZIP rounds it.
func savedPercent(plain int64, packed int64) int64 {
	if plain <= packed || plain == 0 {
		return 0
	}
	return (200*(plain-packed)/plain + 1) / 2
}
