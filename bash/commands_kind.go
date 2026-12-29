package bash

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// file, which tells what a file is by its first bytes, in the words of file 5.46.

const fileUsage = `Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]
            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]
            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]
            <file> ...
       file -C [-m <magicfiles>]
       file [--help]
`

const (
	binaryCharset = "binary"
	// A line of a text that is longer than this is worth a word.
	longLineByteCount = 300
	// Where a page's first tag is looked for.
	nearByteCount = 4096
	// How many lines of a table are looked at.
	tableLineCount = 10
)

type fileKind struct {
	text string
	mime string
	// "binary", or what the bytes of a text are.
	charset string
	// What is said after these of a packed file that was looked into.
	packed string
}

func fileKinds(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bcCdEhikLlNnprsSvzZ0e:F:f:m:P:", order: "help version brief checking-printout debug exclude exclude-quiet files-from separator mime apple extension mime-type mime-encoding keep-going list dereference no-dereference magic-file no-buffer no-pad print0 preserve-date parameter raw special-files uncompress uncompress-noreport",
		long: map[string]string{"brief": "b", "mime": "i", "mime-type": "type", "mime-encoding": "encoding", "dereference": "L", "no-dereference": "h", "version": "v", "exclude=": "e", "exclude-quiet=": "e",
			"files-from=": "f", "separator=": "F", "extension": "extension", "keep-going": "k", "magic-file=": "m", "no-buffer": "n", "no-pad": "N", "print0": "0", "preserve-date": "p", "parameter=": "P",
			"raw": "r", "special-files": "s", "uncompress": "z", "uncompress-noreport": "Z", "checking-printout": "", "debug": "", "list": "", "apple": ""}})
	if parsed == nil || parsed.has("c", "C", "d", "l") {
		fmt.Fprint(call.Stderr, fileUsage)
		return max(1, status)
	}
	if parsed.has("v") {
		return call.print("file-5.46\nmagic file from /etc/magic:/usr/share/misc/magic\n")
	}
	if parsed.has("m") {
		if _, err := call.look(ctx, parsed.value("m", ""), true); err != nil {
			return call.Fail("could not find any valid magic files! (%s)", errorText(err))
		}
	}
	names := []string{}
	if parsed.has("f") {
		content, err := call.scriptFile(ctx, parsed.value("f", ""))
		if err != nil {
			return call.Fail("Cannot open `%s' (%s)", parsed.value("f", ""), errorText(err))
		}
		for line := range strings.Lines(content) {
			names = append(names, strings.TrimSuffix(line, "\n"))
		}
	}
	if names = append(names, parsed.operands...); len(names) == 0 {
		if parsed.has("f") {
			return 0
		}
		fmt.Fprint(call.Stderr, fileUsage)
		return 1
	}
	kinds := &fileKinder{call: call, parsed: parsed}
	seen := func(name string) string {
		if name == "-" {
			return "/dev/stdin"
		}
		// what can't be seen, as its number
		out := strings.Builder{}
		eachLetter(name, call.isByteLocale(), func(letter string, printable bool) {
			if printable {
				out.WriteString(letter)
				return
			}
			for _, c := range []byte(letter) {
				fmt.Fprintf(&out, `\%03o`, c)
			}
		})
		return out.String()
	}
	width := 0
	for _, name := range names {
		width = max(width, len(seen(name)))
	}
	separator := parsed.value("F", ":")
	for _, name := range names {
		if ctx.Err() != nil {
			return 1
		}
		kind := kinds.of(ctx, name)
		text := kind.text
		if kind.mime != "" {
			switch {
			case parsed.has("extension"):
				text = kind.extension()
			case parsed.has("encoding") && !parsed.has("type", "i"):
				text = kind.charset
			case parsed.has("type") && !parsed.has("encoding", "i"):
				text = kind.mime
			case parsed.has("i", "type", "encoding"):
				text = kind.mime + "; charset=" + kind.charset + kind.packed
			}
		}
		if name != "" && !parsed.has("b") {
			shown, fill := seen(name), 0
			if !parsed.has("N") {
				fill = width - len(shown)
			}
			if parsed.has("r") && name != "-" {
				shown = name
			}
			if parsed.has("0") {
				shown += "\x00"
			}
			call.print("%s%s%s ", shown, separator, strings.Repeat(" ", fill))
		}
		call.print("%s\n", text)
		if kinds.failed && parsed.has("E") {
			return 1
		}
	}
	return 0
}

// The ends that the names of such files have, as --extension says them.
func (self *fileKind) extension() string {
	for _, one := range []struct{ start, ends string }{{"PNG image data", "png"}, {"JPEG image data", "jpeg/jpg/jpe/jfif"}, {"GIF image data", "gif"}, {"PDF document", "pdf"}, {"gzip compressed data", "gz/tgz/tpz/zabw/svgz/adz/kmy/xcfgz"},
		{"Zip archive data", "zip/cbz"}, {"XZ compressed data", "xz"}, {"bzip2 compressed data", "bz2"}, {"POSIX tar archive", "tar"}, {"Zstandard compressed data", "zst"}} {
		if strings.HasPrefix(self.text, one.start) {
			return one.ends
		}
	}
	return "???"
}

type fileKinder struct {
	call   *Call
	parsed *options
	// A name that couldn't be looked at was among them.
	failed bool
}

func (self *fileKinder) of(ctx context.Context, name string) *fileKind {
	call := self.call
	if name == "-" {
		return self.ofContent(ctx, call.Stdin, 0)
	}
	info, err := call.look(ctx, name, self.parsed.has("L"))
	if err != nil {
		self.failed = true
		if self.parsed.has("E") {
			return &fileKind{text: fmt.Sprintf("ERROR: cannot stat `%s' (%s)", name, errorText(err))}
		}
		return &fileKind{text: fmt.Sprintf("cannot open `%s' (%s)", name, errorText(err))}
	}
	mode := info.Mode()
	switch {
	case mode.IsDir():
		words := []string{}
		for _, one := range []struct {
			bit  fs.FileMode
			word string
		}{{fs.ModeSetuid, "setuid"}, {fs.ModeSetgid, "setgid"}, {fs.ModeSticky, "sticky"}} {
			if mode&one.bit != 0 {
				words = append(words, one.word)
			}
		}
		text := strings.Join(words, ", ")
		if text != "" {
			text += ", "
		}
		if text == "" {
			return &fileKind{text: "directory", mime: "inode/directory", charset: binaryCharset}
		}
		return &fileKind{text: strings.TrimSuffix(text, ", ") + " directory", mime: "inode/directory", charset: binaryCharset}
	case mode&fs.ModeSymlink != 0:
		target, err := call.Files.Readlink(ctx, call.Path(name))
		if err != nil {
			return &fileKind{text: fmt.Sprintf("unreadable symlink `%s' (%s)", name, errorText(err)), mime: "inode/symlink", charset: binaryCharset}
		}
		if _, err := call.look(ctx, name, true); err != nil {
			return &fileKind{text: "broken symbolic link to " + target, mime: "inode/symlink", charset: binaryCharset}
		}
		return &fileKind{text: "symbolic link to " + target, mime: "inode/symlink", charset: binaryCharset}
	case mode&fs.ModeNamedPipe != 0:
		return &fileKind{text: "fifo (named pipe)", mime: "inode/fifo", charset: binaryCharset}
	case mode&fs.ModeCharDevice != 0 && !self.parsed.has("s"):
		// the numbers Linux has for them
		number := map[string]string{"null": "3", "zero": "5", "random": "8", "urandom": "9"}[info.Name()]
		return &fileKind{text: "character special (1/" + number + ")", mime: "inode/chardevice", charset: binaryCharset}
	case mode.IsRegular() && info.Size() == 0:
		return &fileKind{text: "empty", mime: "inode/x-empty", charset: binaryCharset}
	}
	reader, err := call.openStream(ctx, name, readOnly)
	if err != nil {
		words := "regular file, no read permission"
		if mode&0o111 != 0 {
			words = "executable, " + words
		}
		return &fileKind{text: words, mime: "application/octet-stream", charset: binaryCharset}
	}
	defer reader.Close()
	return self.ofContent(ctx, reader, info.Size())
}

// What a content is. size is that of its file, 0 for a stream.
func (self *fileKinder) ofContent(ctx context.Context, reader io.Reader, size int64) *fileKind {
	call := self.call
	head := make([]byte, max(call.Settings.CopyByteCount, 1024))
	count, err := io.ReadFull(reader, head)
	head = head[:count]
	isWhole := err != nil
	if count == 0 {
		return &fileKind{text: "empty", mime: "inode/x-empty", charset: binaryCharset}
	}
	if count == 1 {
		// nothing can be told of one byte
		return &fileKind{text: "very short file (no magic)", mime: "application/octet-stream", charset: charsetOf(head).name}
	}
	if self.parsed.has("z", "Z") && bytes.HasPrefix(head, []byte("\x1f\x8b")) {
		out := &limitedBuffer{left: len(head)}
		_, err := call.gunzip(ctx, bufio.NewReader(io.MultiReader(bytes.NewReader(head), reader)), out, false)
		if 0 < out.Len() || err == nil {
			inner := self.ofContent(ctx, bytes.NewReader(out.Bytes()), 0)
			if self.parsed.has("z") {
				// how long it was isn't told of one that is looked into
				outer := self.binaryKind(head, 0, isWhole)
				inner.text += " (" + outer.text + ")"
				inner.packed = " compressed-encoding=" + outer.mime + "; charset=" + outer.charset
			}
			return inner
		}
	}
	if kind := self.binaryKind(head, size, isWhole); kind != nil {
		return kind
	}
	return textKind(head, isWhole)
}

// Holds the beginning of what is written to it.
type limitedBuffer struct {
	bytes.Buffer
	left int
}

func (self *limitedBuffer) Write(data []byte) (int, error) {
	taken := min(self.left, len(data))
	self.left -= taken
	self.Buffer.Write(data[:taken])
	if taken < len(data) {
		return taken, io.ErrShortWrite
	}
	return taken, nil
}

// Files known by the bytes they begin with.
var fileMarks = []struct{ mark, text, mime string }{
	{"\x28\xb5\x2f\xfd", "Zstandard compressed data (v0.8+), Dictionary ID: None", "application/zstd"},
	{"7z\xbc\xaf\x27\x1c\x00\x04", "7-zip archive data, version 0.4", "application/x-7z-compressed"},
	{"Rar!\x1a\x07\x01\x00", "RAR archive data, v5", "application/vnd.rar"},
	{"\x1f\x9d\x90", "compress'd data 16 bits", "application/x-compress"},
	{"!<arch>\ndebian-binary", "Debian binary package", "application/vnd.debian.binary-package"},
	{"!<arch>\n", "current ar archive", "application/x-archive"},
	{"\x89HDF\r\n\x1a\n", "Hierarchical Data Format (version 5) data", "application/x-hdf5"},
	{"PAR1", "Apache Parquet", "application/octet-stream"},
	{"OTTO", "OpenType font data", "application/vnd.ms-opentype"},
	{"wOF2\x00\x01\x00\x00", "Web Open Font Format (Version 2), TrueType", "font/woff2"},
	{"wOFF\x00\x01\x00\x00", "Web Open Font Format, TrueType", "font/woff"},
	{"wOF2OTTO", "Web Open Font Format (Version 2), CFF", "font/woff2"},
	{"wOFFOTTO", "Web Open Font Format, CFF", "font/woff"},
}

func (self *fileKinder) binaryKind(head []byte, size int64, isWhole bool) *fileKind {
	kind := func(mime string, format string, values ...any) *fileKind {
		return &fileKind{text: fmt.Sprintf(format, values...), mime: mime, charset: binaryCharset}
	}
	big, little := binary.BigEndian, binary.LittleEndian
	starts := func(mark string) bool { return bytes.HasPrefix(head, []byte(mark)) }
	for _, one := range fileMarks {
		if starts(one.mark) {
			return kind(one.mime, "%s", one.text)
		}
	}
	switch {
	case starts("\x89PNG\r\n\x1a\n") && 29 <= len(head):
		colors := map[byte]string{0: " grayscale", 2: "/color RGB", 3: " colormap", 4: " gray+alpha", 6: "/color RGBA"}[head[25]]
		text := fmt.Sprintf("PNG image data, %d x %d, %d-bit%s", big.Uint32(head[16:]), big.Uint32(head[20:]), head[24], colors)
		if colors != "" {
			text += ","
		}
		if len(head) == 29 && head[28] == 0 || head[28] == 0 {
			return kind("image/png", "%s non-interlaced", text)
		}
		return kind("image/png", "%s interlaced", text)
	case starts("\x89PNG\r\n\x1a\n"):
		return kind("image/png", "PNG image data")
	case starts("\xff\xd8\xff"):
		return self.jpegKind(head)
	case starts("GIF8") && 10 <= len(head):
		return kind("image/gif", "GIF image data, version %s, %d x %d", head[3:6], little.Uint16(head[6:]), little.Uint16(head[8:]))
	case starts("%PDF-"):
		text := "PDF document, version " + string(head[5:min(8, len(head))])
		if pages := regexpPages().FindSubmatch(head); pages != nil {
			text += ", " + string(pages[1]) + " page(s)"
		}
		return kind("application/pdf", "%s", text)
	case starts("PK\x03\x04") && 30 <= len(head):
		return self.zipKind(head)
	case starts("PK\x05\x06"):
		return kind("application/zip", "Zip archive data (empty)")
	case starts("\x1f\x8b") && gzipHeadByteCount <= len(head):
		return self.gzipKind(head, size, isWhole)
	case starts("\x1f\x8b"):
		return kind("application/gzip", "gzip compressed data")
	case starts("BZh") && 4 <= len(head) && '1' <= head[3] && head[3] <= '9':
		return kind("application/x-bzip2", "bzip2 compressed data, block size = %c00k", head[3])
	case starts("\xfd7zXZ\x00") && 8 <= len(head):
		check := map[byte]string{0: "NONE", 1: "CRC32", 4: "CRC64", 10: "SHA-256"}[head[7]&15]
		return kind("application/x-xz", "XZ compressed data, checksum %s", check)
	case starts("\x00asm") && 8 <= len(head):
		text := fmt.Sprintf("WebAssembly (wasm) binary module version %#x", little.Uint32(head[4:]))
		if little.Uint32(head[4:]) == 1 {
			text += " (MVP)"
		}
		return kind("application/wasm", "%s", text)
	case starts("\x7fELF") && 24 <= len(head):
		return elfKind(head)
	case starts("SQLite format 3\x00"):
		return kind("application/vnd.sqlite3", "%s", sqliteText(head))
	case starts("\xcf\xfa\xed\xfe") && 16 <= len(head):
		cpu := map[uint32]string{0x0100000c: "arm64", 0x01000007: "x86_64"}[little.Uint32(head[4:])]
		form := map[uint32]string{1: "object", 2: "executable", 6: "dynamically linked shared library", 8: "bundle"}[little.Uint32(head[12:])]
		return kind("application/x-mach-binary", "Mach-O 64-bit %s %s", cpu, form)
	case starts("\xca\xfe\xba\xbe") && 8 <= len(head):
		if major := big.Uint16(head[6:]); 45 <= major {
			return kind("application/x-java-applet", "compiled Java class data, version %d.%d (Java %s)", major, big.Uint16(head[4:]), javaVersion(int(major)))
		}
		return kind("application/x-mach-binary", "Mach-O universal binary with %d architectures", big.Uint32(head[4:]))
	case starts("RIFF") && 12 <= len(head):
		return riffKind(head)
	case starts("ID3") && 10 <= len(head):
		text := fmt.Sprintf("Audio file with ID3 version 2.%d.%d", head[3], head[4])
		// seven bits of each byte tell how long it is
		at := gzipHeadByteCount
		for i, c := range head[6:10] {
			at += int(c&0x7f) << (7 * (3 - i))
		}
		if at < len(head) {
			if audio := mpegText(head[at:]); audio != "" {
				text += ", contains: " + audio
			}
		}
		return kind("audio/mpeg", "%s", text)
	case mpegText(head) != "":
		return kind("audio/mpeg", "%s", mpegText(head))
	case starts("fLaC") && 26 <= len(head):
		// 20 bits of the rate, 3 of the sides, 5 of the depth and 36 of the length
		packed := big.Uint64(head[18:])
		rate := strings.TrimSuffix(strconv.FormatFloat(float64(packed>>44)/1000, 'f', -1, 64), ".0")
		sides := map[uint64]string{0: "mono", 1: "stereo"}[packed>>41&7]
		if sides == "" {
			sides = fmt.Sprintf("%d channels", packed>>41&7+1)
		}
		length := "length unknown"
		if samples := packed & (1<<36 - 1); samples != 0 {
			length = fmt.Sprintf("%d samples", samples)
		}
		return kind("audio/flac", "FLAC audio bitstream data, %d bit, %s, %s kHz, %s", packed>>36&31+1, sides, rate, length)
	case starts("fLaC"):
		return kind("audio/flac", "FLAC audio bitstream data")
	case starts("OggS"):
		if bytes.Contains(head[:min(64, len(head))], []byte("OpusHead")) {
			return kind("audio/ogg", "Ogg data, Opus audio")
		}
		return kind("audio/ogg", "Ogg data")
	case 12 <= len(head) && string(head[4:8]) == "ftyp":
		brands := map[string][2]string{"isom": {"MP4 Base Media v1 [ISO 14496-12:2003]", "video/mp4"}, "mp42": {"MP4 v2 [ISO 14496-14]", "video/mp4"}, "mp41": {"MP4 v1 [ISO 14496-1:ch13]", "video/mp4"},
			"qt  ": {"Apple QuickTime movie, Apple QuickTime (.MOV/QT)", "video/quicktime"}, "avif": {"AVIF Image", "image/avif"}, "heic": {"HEIF Image HEVC Main or Main Still Picture Profile", "image/heic"},
			"M4A ": {"Apple iTunes ALAC/AAC-LC (.M4A) Audio", "audio/x-m4a"}, "M4V ": {"Apple iTunes Video (.M4V) Video", "video/x-m4v"}, "iso2": {"MP4 Base Media v2 [ISO 14496-12:2005]", "video/mp4"}}
		if brand, ok := brands[string(head[8:12])]; ok {
			return kind(brand[1], "ISO Media, %s", brand[0])
		}
		return kind("video/mp4", "ISO Media")
	case starts("BM") && 30 <= len(head) && little.Uint32(head[14:]) == 40:
		return kind("image/bmp", "PC bitmap, Windows 3.x format, %d x %d x %d, cbSize %d, bits offset %d", int32(little.Uint32(head[18:])), int32(little.Uint32(head[22:])), little.Uint16(head[28:]), little.Uint32(head[2:]), little.Uint32(head[10:]))
	case starts("II*\x00") && 8 <= len(head):
		return kind("image/tiff", "TIFF image data, little-endian%s", tiffText(head, little))
	case starts("MM\x00*") && 8 <= len(head):
		return kind("image/tiff", "TIFF image data, big-endian%s", tiffText(head, big))
	case starts("PACK") && 12 <= len(head):
		return kind("application/x-git", "Git pack, version %d, %d objects", big.Uint32(head[4:]), big.Uint32(head[8:]))
	case starts("DIRC") && 12 <= len(head):
		return kind("application/octet-stream", "Git index, version %d, %d entries", big.Uint32(head[4:]), big.Uint32(head[8:]))
	case starts("MZ") && 0x40 <= len(head):
		return peKind(head)
	case 262 < len(head) && string(head[257:262]) == "ustar":
		if string(head[257:264]) == "ustar  " {
			return kind("application/x-tar", "POSIX tar archive (GNU)")
		}
		return kind("application/x-tar", "POSIX tar archive")
	case isWhole && zipEndByteCount < len(head) && string(head[len(head)-zipEndByteCount:][:4]) == "PK\x05\x06":
		return kind("application/zip", "Zip archive, with extra data prepended")
	}
	return nil
}

func sqliteText(head []byte) string {
	text := "SQLite 3.x database"
	if len(head) < 100 {
		return text
	}
	number := func(at int) uint32 { return binary.BigEndian.Uint32(head[at:]) }
	for _, one := range []struct {
		at     int
		format string
		// Said though it is 0.
		always bool
	}{{60, ", user version %[1]d (%#[1]x)", false}, {96, ", last written using SQLite version %d", false}, {24, ", file counter %d", true}, {28, ", database pages %d", true}, {32, ", 1st free page %d", false}, {36, ", free pages %d", false},
		{40, ", cookie %#x", true}, {44, ", schema %d", true}, {48, ", cache page size %d", false}, {52, ", largest root page %d", false}} {
		if value := number(one.at); value != 0 || one.always {
			text += fmt.Sprintf(one.format, value)
		}
	}
	if letters := map[uint32]string{1: "UTF-8", 2: "UTF-16 little endian", 3: "UTF-16 big endian"}[number(56)]; letters != "" {
		text += ", " + letters
	}
	if number(64) != 0 {
		text += fmt.Sprintf(", vacuum mode %d", number(64))
	}
	return text + fmt.Sprintf(", version-valid-for %d", number(92))
}

// What a frame of an mp3 is, "" for anything else.
func mpegText(head []byte) string {
	if len(head) < 4 || head[0] != 0xff || head[1]&0xf6 != 0xf2 {
		return ""
	}
	rates, version, hertz := []int{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320}, "v1", []string{"44.1", "48", "32"}
	if head[1]&8 == 0 {
		rates, version, hertz = []int{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160}, "v2", []string{"22.05", "24", "16"}
	}
	rate, frequency := int(head[2]>>4), int(head[2]>>2&3)
	if rate == 0 || rate == 15 || frequency == 3 {
		return ""
	}
	width := 1
	if version == "v2" {
		width = 3
	}
	return fmt.Sprintf("MPEG ADTS, layer III, %s, %*d kbps, %s kHz, %s", version, width, rates[rate], hertz[frequency], []string{"Stereo", "JntStereo", "2x Monaural", "Monaural"}[head[3]>>6])
}

// The size that a TIFF's first list of fields tells.
func tiffText(head []byte, order binary.ByteOrder) string {
	at := int64(order.Uint32(head[4:]))
	if int64(len(head)) < at+2 {
		return ""
	}
	count := int(order.Uint16(head[at:]))
	text := fmt.Sprintf(", direntries=%d", count)
	for i := range count {
		field := at + 2 + int64(i)*12
		if int64(len(head)) < field+12 {
			break
		}
		name := map[uint16]string{0x100: "width", 0x101: "height"}[order.Uint16(head[field:])]
		if name == "" {
			continue
		}
		value := uint32(order.Uint16(head[field+8:]))
		if order.Uint16(head[field+2:]) == 4 {
			value = order.Uint32(head[field+8:])
		}
		text += fmt.Sprintf(", %s=%d", name, value)
	}
	return text
}

func javaVersion(major int) string {
	if major < 49 {
		return "1." + strconv.Itoa(major-44)
	}
	if major < 53 {
		return "1." + strconv.Itoa(major-44)
	}
	return "SE " + strconv.Itoa(major-44)
}

func (self *fileKinder) jpegKind(head []byte) *fileKind {
	text, big := "JPEG image data", binary.BigEndian
	if 20 <= len(head) && string(head[6:10]) == "JFIF" {
		text += fmt.Sprintf(", JFIF standard %d.%02d", head[11], head[12])
		text += ", " + map[byte]string{0: "aspect ratio", 1: "resolution (DPI)", 2: "resolution (DPCM)"}[head[13]]
		text += fmt.Sprintf(", density %dx%d, segment length %d", big.Uint16(head[14:]), big.Uint16(head[16:]), big.Uint16(head[4:]))
	}
	// the frame says how large it is
	for at := 2; at+9 < len(head) && head[at] == 0xff; {
		if mark := head[at+1]; 0xc0 <= mark && mark <= 0xc2 {
			text += fmt.Sprintf(", %s, precision %d, %dx%d, components %d", map[byte]string{0xc0: "baseline", 0xc1: "extended sequential", 0xc2: "progressive"}[mark], head[at+4], big.Uint16(head[at+7:]), big.Uint16(head[at+5:]), head[at+9])
			break
		}
		at += 2 + int(big.Uint16(head[at+2:]))
	}
	return &fileKind{text: text, mime: "image/jpeg", charset: binaryCharset}
}

func (self *fileKinder) zipKind(head []byte) *fileKind {
	little := binary.LittleEndian
	nameEnd := min(len(head), 30+int(little.Uint16(head[26:])))
	first := string(head[30:nameEnd])
	kind := func(mime string, text string) *fileKind {
		return &fileKind{text: text, mime: mime, charset: binaryCharset}
	}
	if first == "mimetype" {
		dataAt := nameEnd + int(little.Uint16(head[28:]))
		for mark, one := range map[string][2]string{"application/epub+zip": {"EPUB document", "application/epub+zip"}, "application/vnd.oasis.opendocument.text": {"OpenDocument Text", "application/vnd.oasis.opendocument.text"},
			"application/vnd.oasis.opendocument.spreadsheet":  {"OpenDocument Spreadsheet", "application/vnd.oasis.opendocument.spreadsheet"},
			"application/vnd.oasis.opendocument.presentation": {"OpenDocument Presentation", "application/vnd.oasis.opendocument.presentation"}} {
			if dataAt < len(head) && bytes.HasPrefix(head[dataAt:], []byte(mark)) {
				return kind(one[1], one[0])
			}
		}
	}
	if first == "[Content_Types].xml" || first == "_rels/.rels" || first == "docProps/app.xml" {
		for mark, one := range map[string][2]string{"word/": {"Microsoft Word 2007+", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
			"xl/":  {"Microsoft Excel 2007+", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
			"ppt/": {"Microsoft PowerPoint 2007+", "application/vnd.openxmlformats-officedocument.presentationml.presentation"}} {
			if bytes.Contains(head, []byte(mark)) {
				return kind(one[1], one[0])
			}
		}
	}
	if strings.HasPrefix(first, "META-INF/") {
		return kind("application/java-archive", "Java archive data (JAR)")
	}
	// more is told where the list at the end was read too
	text, madeBy, needs := "Zip archive data", "", little.Uint16(head[4:])
	if at := bytes.Index(head, []byte("PK\x01\x02")); 0 <= at && at+8 <= len(head) {
		version := head[at+4]
		system := map[byte]string{0: "MS-DOS", 3: "UNIX", 19: "OS X"}[head[at+5]]
		madeBy = fmt.Sprintf(", made by v%d.%d %s", version/10, version%10, system)
		needs = little.Uint16(head[at+6:])
	}
	day, clock := little.Uint16(head[12:]), little.Uint16(head[10:])
	at := time.Date(int(day>>9)+1980, time.Month(day>>5&15), int(day&31), int(clock>>11), int(clock>>5&63), int(clock&31)*2, 0, time.UTC)
	method := map[uint16]string{0: "store", 8: "deflate", 9: "deflate64", 12: "bzip2", 14: "lzma", 93: "zstd", 95: "xz"}[little.Uint16(head[8:])]
	text += madeBy + fmt.Sprintf(", extract using at least v%d.%d, last modified %s, uncompressed size %d, method=%s", needs/10, needs%10, at.Format("Jan 02 2006 15:04:05"), little.Uint32(head[22:]), method)
	return kind("application/zip", text)
}

func (self *fileKinder) gzipKind(head []byte, size int64, isWhole bool) *fileKind {
	text := "gzip compressed data"
	if at := gzipHeadByteCount; head[3]&8 != 0 && head[3]&4 == 0 {
		if end := bytes.IndexByte(head[at:], 0); 0 <= end {
			text += fmt.Sprintf(", was \"%s\"", head[at:at+end])
		}
	}
	if changed := binary.LittleEndian.Uint32(head[4:]); changed != 0 {
		text += ", last modified: " + time.Unix(int64(changed), 0).In(self.call.zone()).Format("Mon Jan _2 15:04:05 2006")
	}
	text += map[byte]string{2: ", max compression", 4: ", max speed"}[head[8]]
	text += map[byte]string{0: ", from FAT filesystem (MS-DOS, OS/2, NT)", 3: ", from Unix", 7: ", from MacOS", 11: ", from NTFS filesystem (NT)"}[head[9]]
	if 0 < size && isWhole && int64(len(head)) == size && 4 <= len(head) {
		text += fmt.Sprintf(", original size modulo 2^32 %d", binary.LittleEndian.Uint32(head[len(head)-4:]))
	}
	return &fileKind{text: text, mime: "application/gzip", charset: binaryCharset}
}

func elfKind(head []byte) *fileKind {
	order, bits, end := binary.ByteOrder(binary.LittleEndian), "64-bit", "LSB"
	if head[4] == 1 {
		bits = "32-bit"
	}
	if head[5] == 2 {
		order, end = binary.BigEndian, "MSB"
	}
	form := map[uint16][2]string{1: {"relocatable", "application/x-object"}, 2: {"executable", "application/x-executable"}, 3: {"shared object", "application/x-sharedlib"}, 4: {"core file", "application/x-coredump"}}[order.Uint16(head[16:])]
	machine := map[uint16]string{3: "Intel i386", 40: "ARM", 62: "x86-64", 183: "ARM aarch64", 243: "UCB RISC-V", 21: "64-bit PowerPC or cisco 7500", 8: "MIPS"}[order.Uint16(head[18:])]
	system := map[byte]string{0: "SYSV", 3: "GNU/Linux", 9: "FreeBSD"}[head[7]]
	mime := form[1]
	if mime == "" {
		mime = "application/octet-stream"
	}
	return &fileKind{text: fmt.Sprintf("ELF %s %s %s, %s, version %d (%s)", bits, end, form[0], machine, order.Uint32(head[20:]), system), mime: mime, charset: binaryCharset}
}

func riffKind(head []byte) *fileKind {
	little, text := binary.LittleEndian, "RIFF (little-endian) data"
	switch string(head[8:12]) {
	case "WAVE":
		text += ", WAVE audio"
		if 36 <= len(head) && string(head[12:16]) == "fmt " {
			format := map[uint16]string{1: "Microsoft PCM", 3: "IEEE Float", 6: "ITU G.711 A-law", 7: "ITU G.711 mu-law"}[little.Uint16(head[20:])]
			sides := map[uint16]string{1: "mono", 2: "stereo"}[little.Uint16(head[22:])]
			text += fmt.Sprintf(", %s, %d bit, %s %d Hz", format, little.Uint16(head[34:]), sides, little.Uint32(head[24:]))
		}
		return &fileKind{text: text, mime: "audio/x-wav", charset: binaryCharset}
	case "WEBP":
		return &fileKind{text: text + ", Web/P image", mime: "image/webp", charset: binaryCharset}
	case "AVI ":
		return &fileKind{text: text + ", AVI", mime: "video/x-msvideo", charset: binaryCharset}
	}
	return &fileKind{text: text, mime: "application/octet-stream", charset: binaryCharset}
}

func peKind(head []byte) *fileKind {
	little, at := binary.LittleEndian, int(binary.LittleEndian.Uint32(head[0x3c:]))
	if at < 0 || len(head) < at+0x60 || string(head[at:at+4]) != "PE\x00\x00" {
		return &fileKind{text: "MS-DOS executable", mime: "application/x-dosexec", charset: binaryCharset}
	}
	form, machine := "PE32", map[uint16]string{0x14c: "Intel i386", 0x8664: "x86-64", 0xaa64: "Aarch64"}[little.Uint16(head[at+4:])]
	if little.Uint16(head[at+24:]) == 0x20b {
		form = "PE32+"
	}
	screen := map[uint16]string{2: "GUI", 3: "console", 1: "native"}[little.Uint16(head[at+24+68:])]
	if little.Uint16(head[at+22:])&0x2000 != 0 {
		screen = "DLL"
	}
	return &fileKind{text: fmt.Sprintf("%s executable for MS Windows %d.%02d (%s), %s, %d sections", form, little.Uint16(head[at+24+48:]), little.Uint16(head[at+24+50:]), screen, machine, little.Uint16(head[at+6:])), mime: "application/vnd.microsoft.portable-executable", charset: binaryCharset}
}

// What the bytes of a text are: the name a mail gives them, and the words of file.
type fileCharset struct{ name, words string }

func charsetOf(data []byte) *fileCharset {
	switch {
	case bytes.HasPrefix(data, []byte("\xff\xfe")) && len(data)%2 == 0:
		return &fileCharset{name: "utf-16le", words: "Unicode text, UTF-16, little-endian"}
	case bytes.HasPrefix(data, []byte("\xfe\xff")) && len(data)%2 == 0:
		return &fileCharset{name: "utf-16be", words: "Unicode text, UTF-16, big-endian"}
	}
	// the bytes that no text has, those above ASCII, and those that ISO 8859 has no letters for
	hasOdd, hasHigh, hasControl := false, false, false
	for _, c := range data {
		switch {
		case c < 7 || 13 < c && c < 32 && c != 27 || c == 127:
			hasOdd = true
		case 0x80 <= c && c < 0xa0 && c != 0x85:
			hasHigh, hasControl = true, true
		case 0xa0 <= c:
			hasHigh = true
		}
	}
	switch {
	case hasOdd:
		return &fileCharset{name: binaryCharset}
	case !hasHigh && bytes.IndexByte(data, 0x85) < 0:
		return &fileCharset{name: "us-ascii", words: "ASCII"}
	case hasHigh && validUtf8(data) && hasWholeLetter(data):
		if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
			return &fileCharset{name: "utf-8", words: "Unicode text, UTF-8 (with BOM)"}
		}
		return &fileCharset{name: "utf-8", words: "Unicode text, UTF-8"}
	case !hasControl && hasHigh:
		return &fileCharset{name: "iso-8859-1", words: "ISO-8859"}
	case !hasControl:
		return &fileCharset{name: "us-ascii", words: "ASCII"}
	}
	return &fileCharset{name: "unknown-8bit", words: "Non-ISO extended-ASCII"}
}

// Whether a letter beyond ASCII is there from end to end, and not only the beginning of one that was cut.
func hasWholeLetter(data []byte) bool {
	at := bytes.IndexFunc(data, func(c rune) bool { return utf8.RuneSelf <= c })
	return 0 <= at && utf8.FullRune(data[at:])
}

// What a text is written in, by what stands in it. The first that fits is meant.
type textMark struct {
	pattern string
	text    string
	mime    string
	// The words end with "executable", or are all there is to say.
	runs, alone bool
	// It is only looked for near the beginning.
	near bool
}

var textMarks = []textMark{
	{pattern: `(?i)^\s*<\?xml[^>]*>\s*(<!--.*?-->\s*|<!DOCTYPE[^>]*>\s*)*<svg`, text: "SVG Scalable Vector Graphics image", mime: "image/svg+xml"},
	{pattern: `(?i)^\s*<svg[\s>]`, text: "SVG Scalable Vector Graphics image", mime: "image/svg+xml"},
	{pattern: `^-----BEGIN CERTIFICATE-----`, text: "PEM certificate", mime: "application/x-pem-file", alone: true},
	{pattern: `^-----BEGIN CERTIFICATE REQ`, text: "PEM certificate request", mime: "application/x-pem-file", alone: true},
	{pattern: `^-----BEGIN RSA PRIVATE`, text: "PEM RSA private key", mime: "application/x-pem-file", alone: true},
	{pattern: `^-----BEGIN DSA PRIVATE`, text: "PEM DSA private key", mime: "application/x-pem-file", alone: true},
	{pattern: `^-----BEGIN EC PRIVATE`, text: "PEM EC private key", mime: "application/x-pem-file", alone: true},
	{pattern: `^-----BEGIN PRIVATE KEY-----`, text: "OpenSSH private key (no password)", mime: "text/x-ssh-private-key", alone: true},
	{pattern: `^-----BEGIN OPENSSH PRIVATE KEY-----`, text: "OpenSSH private key", mime: "application/x-pem-file", alone: true},
	{pattern: `^ssh-ed25519 `, text: "OpenSSH ED25519 public key", mime: "text/x-ssh-public-key", alone: true},
	{pattern: `^ssh-rsa `, text: "OpenSSH RSA public key", mime: "text/x-ssh-public-key", alone: true},
	{pattern: `^\{\\rtf1`, text: "Rich Text Format data, version 1", mime: "text/rtf", alone: true},
	{pattern: `^--- \S.*\n\+\+\+ `, text: "unified diff output", mime: "text/x-diff"},
	{pattern: `^\*\*\* \S`, text: "context diff output", mime: "text/x-diff"},
	{pattern: `^Index:`, text: "RCS/CVS diff output", mime: "text/x-diff"},
	{pattern: `(?i)^(\s*<!--[\s\S]*?-->)?\s*<(!doctype html|html|head|title|body)[\s>]`, text: "HTML document", mime: "text/html"},
	{pattern: `^<\?php`, text: "PHP script", mime: "text/x-php"},
	{pattern: `^@echo off`, text: "DOS batch file", mime: "text/x-msdos-batch"},
	{pattern: `^Received:`, text: "RFC 822 mail", mime: "message/rfc822"},
	{pattern: `^Return-Path:`, text: "SMTP mail", mime: "message/rfc822"},
	{pattern: `^Delivered-To:`, text: "SMTP mail", mime: "message/rfc822"},
	{pattern: `^MIME-Version:`, text: "MIME entity", mime: "text/plain"},
	{pattern: `^(From|Subject|Date|To|Cc):`, text: "news or mail", mime: "message/rfc822"},
	{pattern: `^(Path|Xref):`, text: "news", mime: "message/news"},
	{pattern: `^\.(TH|SH|Dd|\\") `, text: "troff or preprocessor input", mime: "text/troff"},
	{pattern: `(?m)^(export (default|class|const|function|let)\s|module\.exports|import .* from ["'])`, text: "JavaScript source", mime: "application/javascript"},
	{pattern: `(?m)^(const|var|let) .*= require\(`, text: "JavaScript source", mime: "application/javascript"},
	{pattern: `(?m)^namespace\s+[A-Za-z_]\w*\s*\{`, text: "C++ source", mime: "text/x-c++"},
	{pattern: `(?m)^\s*(template\s*<|virtual\s|public:|private:|protected:)`, text: "C++ source", mime: "text/x-c++"},
	{pattern: `(?m)^using namespace\s`, text: "C++ source", mime: "text/x-c++"},
	{pattern: `(?m)^\s*(class|module)\s+[A-Z]\w*[^:{]*$[\s\S]*^\s*end\s*$`, text: "Ruby script", mime: "text/x-ruby"},
	{pattern: `(?m)^package\s+[\w:]+;`, text: "Perl5 module source", mime: "text/plain"},
	{pattern: `(?i)<(html|head|title|body|script|style|table|a href=)`, text: "HTML document", mime: "text/html", near: true},
	{pattern: `(?m)^["']use strict["'];`, text: "JavaScript source", mime: "application/javascript"},
	{pattern: `(?m)^#include`, text: "C source", mime: "text/x-c"},
	{pattern: `(?m)^\s*\\documentclass`, text: "LaTeX 2e document", mime: "text/x-tex"},
	{pattern: `(?m)^\s*\\(section|chapter|input|begin)\{`, text: "LaTeX document", mime: "text/x-tex"},
	{pattern: `(?m)^(\.PHONY|\.SUFFIXES|all:)`, text: "makefile script", mime: "text/x-makefile"},
	{pattern: `(?m)^\s*public\s+class\s[\s\S]*public static void main`, text: "Java source", mime: "text/x-java"},
	{pattern: `(?m)^\s*class\s+[\w:]+\s*\{[\s\S]*\};?\n`, text: "C++ source", mime: "text/x-c++"},
	{pattern: `(?m)^import.*;$`, text: "Java source", mime: "text/x-java"},
	{pattern: `(?m)^#[ \t]*pragma`, text: "C source", mime: "text/x-c"},
	{pattern: `(?m)^#[ \t]*ifn?def[\s\S]*^#[ \t]*(define|endif)`, text: "C source", mime: "text/x-c"},
	{pattern: `(?m)^\s*(char|double|float)( \*|\*).+;\s*$`, text: "C source", mime: "text/x-c"},
	{pattern: `(?m)^\s*extern\s+`, text: "C source", mime: "text/x-c"},
	{pattern: `(?m)^struct\s+\w+`, text: "C source", mime: "text/x-c"},
	{pattern: `(?m)^union\s+\w+`, text: "C source", mime: "text/x-c"},
	{pattern: `main\([\s\S]*?\)\s*\{`, text: "C source", mime: "text/x-c"},
	{pattern: `(?m)^from\s+(\w|\.)+\s+import\s`, text: "Python script", mime: "text/x-script.python", runs: true},
	{pattern: `^"""`, text: "Python script", mime: "text/x-script.python", runs: true},
	{pattern: `(?m)^if __name__ == ["']__main__["']:`, text: "Python script", mime: "text/x-script.python", runs: true},
	{pattern: `(?m)^try:[\s\S]*^\s*(except.*|finally):$`, text: "Python script", mime: "text/x-script.python", runs: true},
	{pattern: `(?m)^class [_A-Za-z]\w*(\(.*\))? *:([ \t]+pass)?$`, text: "Python script", mime: "text/x-script.python", runs: true},
	{pattern: `(?m)^\s{0,50}def {1,50}[_a-zA-Z]{1,100}\([A-Za-z*_, ]{0,255}\):$`, text: "Python script", mime: "text/x-script.python", runs: true},
	{pattern: `(?m)^\s*def\s+[a-z]\w*[^:{]*$[\s\S]*^\s*end\s*$`, text: "Ruby script", mime: "text/x-ruby"},
	{pattern: `^\s*<!--`, text: "exported SGML document", mime: "text/html"},
}

var compiledTextMarks = sync.OnceValue(func() []*regexp.Regexp {
	compiled := []*regexp.Regexp{}
	for _, mark := range textMarks {
		compiled = append(compiled, regexp.MustCompile(mark.pattern))
	}
	return compiled
})

// The programs that scripts name in their first line, by the end of its path.
var scriptMarks = map[string]textMark{
	"bash": {text: "Bourne-Again shell script", mime: "text/x-shellscript"}, "zsh": {text: "Paul Falstad's zsh script", mime: "text/x-shellscript"}, "fish": {text: "fish shell script", mime: "text/x-shellscript"},
	"python": {text: "Python script", mime: "text/x-script.python"}, "ruby": {text: "Ruby script", mime: "text/x-ruby"}, "lua": {text: "Lua script", mime: "text/x-lua"},
}

var pathScriptMarks = map[string]textMark{
	"/bin/sh": {text: "POSIX shell script", mime: "text/x-shellscript"}, "/usr/bin/dash": {text: "Dash shell script", mime: "text/x-shellscript"}, "/bin/dash": {text: "Dash shell script", mime: "text/x-shellscript"},
	"/bin/csh": {text: "C shell script", mime: "text/x-shellscript"}, "/bin/ksh": {text: "Korn shell script", mime: "text/x-shellscript"}, "/usr/bin/ash": {text: "Neil Brown's ash script", mime: "text/x-shellscript"},
	"/usr/bin/tcsh": {text: "Tenex C shell script", mime: "text/x-shellscript"}, "/bin/tcsh": {text: "Tenex C shell script", mime: "text/x-shellscript"},
	"/usr/bin/awk": {text: "awk script", mime: "text/x-awk"}, "/usr/bin/gawk": {text: "GNU awk script", mime: "text/x-gawk"}, "/usr/bin/php": {text: "PHP script", mime: "text/x-php"}, "/usr/bin/tclsh": {text: "Tcl/Tk script", mime: "text/x-tcl"},
	"env tclsh": {text: "Tcl script", mime: "text/x-tcl"},
}

// What a script is by its first line, after the #!.
func scriptKind(first string, words string) (text string, mime string) {
	fields := strings.Fields(first)
	program, byEnv := "", false
	if 0 < len(fields) {
		program = fields[0]
		if (program == "/usr/bin/env" || program == "/bin/env") && 1 < len(fields) {
			program, byEnv = fields[1], true
		}
	}
	name := baseName(program)
	if strings.HasPrefix(name, "python") {
		name = "python"
	}
	switch name {
	case "perl":
		return "Perl script text executable", "text/x-perl"
	case "node", "nodejs":
		return "Node.js script executable, " + words, "application/javascript"
	}
	mark, ok := scriptMarks[name]
	if !ok {
		key := program
		if byEnv {
			key = "env " + name
		}
		if mark, ok = pathScriptMarks[key]; !ok {
			mark = textMark{text: "a " + program + " script", mime: "text/plain"}
		}
	}
	return mark.text + ", " + words + " executable", mark.mime
}

func textKind(head []byte, isWhole bool) *fileKind {
	charset := charsetOf(head)
	if charset.words == "" {
		return &fileKind{text: "data", mime: "application/octet-stream", charset: binaryCharset}
	}
	text, lines := string(head), head
	if strings.HasPrefix(charset.name, "utf-16") {
		order := binary.ByteOrder(binary.LittleEndian)
		if charset.name == "utf-16be" {
			order = binary.BigEndian
		}
		letters := []rune{}
		for at := 2; at+1 < len(head); at += 2 {
			letters = append(letters, rune(order.Uint16(head[at:])))
		}
		text = string(letters)
		lines = []byte(text)
	}
	words := charset.words + " text"
	ends := lineEnds(lines, charset.name != "utf-8")
	kind := &fileKind{text: words + ends, mime: "text/plain", charset: charset.name}
	if first, ok := strings.CutPrefix(text, "#!"); ok {
		first, _, _ = strings.Cut(first, "\n")
		said, mime := scriptKind(first, words)
		kind.mime = mime
		if kind.text = said + ends; strings.HasSuffix(said, "text executable") && !strings.Contains(said, ",") {
			kind.text = said
		}
		return kind
	}
	if diff := regexpDiff().FindStringSubmatch(text); diff != nil {
		return &fileKind{text: fmt.Sprintf("unified diff output text, 1st line \"%s\", 2nd line \"%s\", 3rd line \"%s\", %s%s", diff[1], diff[2], diff[3], words, ends), mime: "text/x-diff", charset: charset.name}
	}
	if isWhole || len(head) < cap(head) {
		switch jsonKind(head) {
		case 1:
			return &fileKind{text: "JSON text data", mime: "application/json", charset: charset.name}
		case 2:
			return &fileKind{text: "New Line Delimited JSON text data", mime: "application/x-ndjson", charset: charset.name}
		}
	}
	if version := regexpXml().FindStringSubmatch(text); version != nil && strings.Contains(text, "<html xmlns=") {
		return &fileKind{text: "XHTML document text (version " + version[1] + "), " + words + ends, mime: "text/html", charset: charset.name}
	} else if version != nil && !strings.Contains(strings.ToLower(text), "<svg") {
		return &fileKind{text: "XML " + version[1] + " document, " + words + ends, mime: "text/xml", charset: charset.name}
	}
	if strings.HasPrefix(text, "%!PS-Adobe-") {
		first, _, _ := strings.Cut(text[len("%!PS-Adobe-"):], "\n")
		return &fileKind{text: "PostScript document text conforming DSC level " + strings.TrimSpace(first), mime: "application/postscript", charset: charset.name}
	}
	if text, mime := recordText(text); text != "" {
		return &fileKind{text: text, mime: mime, charset: charset.name}
	}
	isTable := isTable(head)
	for i, matcher := range compiledTextMarks() {
		mark, looked := textMarks[i], text
		if mark.near {
			if isTable {
				break
			}
			looked = text[:min(nearByteCount, len(text))]
		}
		if !matcher.MatchString(looked) {
			continue
		}
		if kind.mime = mark.mime; mark.alone {
			kind.text = mark.text
			return kind
		}
		said := words
		if mark.runs {
			said += " executable"
		}
		kind.text = mark.text + ", " + said + ends
		return kind
	}
	if isTable {
		kind.text, kind.mime = "CSV "+words+ends, "text/csv"
	}
	return kind
}

// What a card, a calendar or a mailbox is, "" for anything else.
func recordText(text string) (said string, mime string) {
	first, rest, _ := strings.Cut(text, "\n")
	version := ""
	if places := regexpVersion().FindStringSubmatch(rest); places != nil {
		version = places[1]
	}
	switch strings.TrimSuffix(first, "\r") {
	case "BEGIN:VCARD":
		if said, mime = "vCard visiting card", "text/vcard"; version != "" {
			said += ", version " + version
		}
		return said, mime
	case "BEGIN:VCALENDAR":
		if said, mime = "vCalendar calendar file", "text/x-vcalendar"; version == "" {
			said += ", without VERSION"
		} else if version == "2.0" {
			said, mime = "iCalendar calendar file", "text/calendar"
		}
		if !strings.HasSuffix(first, "\r") {
			said += ", without CRLF"
		}
		return said, mime
	}
	if strings.HasPrefix(first, "From ") {
		return fmt.Sprintf("Mailbox text, 1st line \"%s\"", strings.TrimSuffix(first, "\r")), "application/mbox"
	}
	return "", ""
}

var (
	regexpVersion = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(?m)^VERSION:([\d.]+)`) })
	regexpDiff    = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^(diff .*)\n(?:(?:index|new|old|similarity|rename) .*\n)*(---? .*)\n(\+\+\+ .*)\n`)
	})
	regexpPages = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`/Count[^0-9]*([0-9]+)`) })
	regexpXml   = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^\s*<\?xml version\s*=\s*["']([\d.]+)["']`) })
)

// What a text's lines are like: very long, ended otherwise than with a newline, or with what a terminal takes.
func lineEnds(data []byte, countsNel bool) string {
	returned, both, plain, nel, longest, length := 0, 0, 0, 0, 0, 0
	escapes, strikes := bytes.IndexByte(data, 27) >= 0, bytes.IndexByte(data, 8) >= 0
	for at := 0; at < len(data); at++ {
		isEnd := true
		switch c := data[at]; {
		case c == '\r' && at+1 < len(data) && data[at+1] == '\n':
			both += 1
			at += 1
		case c == '\r':
			returned += 1
		case c == '\n':
			plain += 1
		case c == 0x85 && countsNel:
			nel += 1
		default:
			isEnd = false
		}
		if length += 1; isEnd {
			longest, length = max(longest, length-1), 0
		} else if data[at] < utf8.RuneSelf || utf8.RuneStart(data[at]) {
			continue
		} else {
			length -= 1
		}
	}
	longest = max(longest, length)
	text := ""
	if longLineByteCount < longest {
		text += fmt.Sprintf(", with very long lines (%d)", longest)
	}
	switch {
	case both+returned+plain+nel == 0:
		text += ", with no line terminators"
	case 0 < both+returned+nel:
		kinds := []string{}
		for _, one := range []struct {
			count int
			name  string
		}{{both, "CRLF"}, {returned, "CR"}, {plain, "LF"}, {nel, "NEL"}} {
			if 0 < one.count {
				kinds = append(kinds, one.name)
			}
		}
		text += ", with " + strings.Join(kinds, ", ") + " line terminators"
	}
	if escapes {
		text += ", with escape sequences"
	}
	if strikes {
		text += ", with overstriking"
	}
	return text
}

// 1 for one JSON value, 2 for one on each line, 0 for neither. A number or a word alone is any text.
func jsonKind(data []byte) int {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' && trimmed[0] != '[' {
		return 0
	}
	decoder, count := json.NewDecoder(bytes.NewReader(trimmed)), 0
	for {
		value := json.RawMessage{}
		err := decoder.Decode(&value)
		if err == io.EOF {
			return min(count, 2)
		}
		if err != nil || value[0] != '{' && value[0] != '[' {
			return 0
		}
		count += 1
	}
}

// Whether a text is a table with commas: the same number of them, at least two, on each of its first lines.
func isTable(data []byte) bool {
	wanted, commas, lines, quoted := 0, 0, 0, false
	for _, c := range data {
		switch {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == ',':
			commas += 1
		case c == '\n':
			if lines += 1; lines == 1 {
				if wanted = commas; wanted < 2 {
					return false
				}
			} else if commas != wanted {
				return false
			}
			if lines == tableLineCount {
				return true
			}
			commas = 0
		}
	}
	return 1 < lines
}
