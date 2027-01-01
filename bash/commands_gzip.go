// Compression, member validation and file replacement for gzip, gunzip and zcat.
package bash

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"
)

// gzip, gunzip and zcat, in the steps of gzip 1.13. The last two are gzip with an option, and call themselves so.

const (
	gzipHeadByteCount = 10
	// The checksum and the size after what is packed.
	gzipTailByteCount = 8
)

var (
	errNotGzip     = errors.New("not in gzip format")
	errGzipEnd     = errors.New("unexpected end of file")
	errGzipTrash   = errors.New("decompression OK, trailing garbage ignored")
	errGzipFormat  = errors.New("invalid compressed data--format violated")
	errGzipSum     = errors.New("invalid compressed data--crc error")
	errGzipLength  = errors.New("invalid compressed data--length error")
	errGzipMethod  = errors.New("unknown method -- not supported")
	gzipSuffixes   = []string{".gz", ".z", ".taz", ".tgz", "-gz", "-z", "_z"}
	gzipExtensions = []string{".gz", ".z", "-gz", "-z", ".Z"}
)

type gzipper struct {
	call   *Call
	parsed *options
	level  int
	suffix string

	unpacks, prints, tests, lists, keeps, force, recursive, verbose, quiet, named bool

	status int
	listed bool
	// What -l adds up.
	packedSum, plainSum, headSum int64
	fileCount                    int
}

func gzipFiles(ctx context.Context, call *Call) int { return call.gzip(ctx) }

func gunzipFiles(ctx context.Context, call *Call) int {
	call.Args = append([]string{"-d"}, call.Args...)
	return call.gzip(ctx)
}

func zcatFiles(ctx context.Context, call *Call) int {
	call.Args = append([]string{"-cd"}, call.Args...)
	return call.gzip(ctx)
}

func (self *Call) gzip(ctx context.Context) int {
	self.Name = "gzip"
	parsed, status := self.options(optionSpec{short: "ab:cdfhklLmMnNqrS:tvZ123456789", order: "ascii to-stdout stdout decompress uncompress force keep list no-name name quiet silent synchronous recursive suffix test no-time verbose fast best bits rsyncable",
		long: map[string]string{"ascii": "a", "to-stdout": "c", "stdout": "c", "decompress": "d", "uncompress": "d", "force": "f", "keep": "k", "list": "l", "no-name": "n", "name": "N",
			"quiet": "q", "silent": "q", "synchronous": "a", "recursive": "r", "suffix=": "S", "test": "t", "no-time": "m", "verbose": "v", "fast": "1", "best": "9", "bits=": "b", "rsyncable": "a"}})
	if parsed == nil {
		fmt.Fprintln(self.Stderr, "Try `gzip --help' for more information.")
		return status
	}
	packs := &gzipper{call: self, parsed: parsed, level: defaultPackLevel, suffix: parsed.value("S", ".gz"), prints: parsed.has("c", "t", "l"), tests: parsed.has("t"), lists: parsed.has("l"),
		unpacks: parsed.has("d", "t", "l"), keeps: parsed.has("k"), force: parsed.has("f"), recursive: parsed.has("r"), verbose: parsed.last("q", "v") == "v", quiet: parsed.last("q", "v") == "q"}
	if digit := parsed.last("1", "2", "3", "4", "5", "6", "7", "8", "9"); digit != "" {
		packs.level = int(digit[0] - '0')
	}
	// a name is kept by itself when packing, and brought back only when it is asked for
	packs.named = parsed.last("n", "N") == "N" || !packs.unpacks && parsed.last("n", "N") == ""
	if len(parsed.operands) == 0 {
		packs.stream(ctx)
	}
	for _, name := range parsed.operands {
		if ctx.Err() != nil {
			return 1
		}
		if name == "-" {
			packs.stream(ctx)
		} else {
			packs.file(ctx, name)
		}
	}
	if packs.lists && 1 < packs.fileCount {
		packs.list(packs.packedSum, packs.plainSum, packs.headSum, "(totals)")
	}
	return packs.status
}

// Says that something went wrong, or with a status of 2 that something was left alone.
func (self *gzipper) fail(status int, format string, values ...any) {
	if status == 2 && self.quiet {
		self.status = max(self.status, 2)
		return
	}
	fmt.Fprintf(self.call.Stderr, format+"\n", values...)
	if self.status == 0 || status == 1 {
		self.status = status
	}
}

func (self *gzipper) failRead(name string, err error) {
	if isPipeClosed(err) {
		self.status = max(self.status, 1)
		return
	}
	status := 1
	if err == errGzipTrash {
		status = 2
	}
	self.fail(status, "\ngzip: %s: %s", name, errorText(err))
}

func (self *gzipper) stream(ctx context.Context) {
	call := self.call
	if self.lists {
		content, err := call.hold(call.Stdin)
		if err == nil {
			err = self.listContent(ctx, content, "stdout")
		}
		if err != nil {
			self.failRead("stdin", err)
		}
		return
	}
	if self.verbose {
		fmt.Fprint(call.Stderr, "stdin:\t")
	}
	out := call.Stdout
	if self.tests {
		out = io.Discard
	}
	sizes, err := self.convert(ctx, call.Stdin, out, nil)
	if err != nil {
		self.failRead("stdin", err)
		if err != errGzipTrash {
			return
		}
	}
	self.report(sizes, "")
}

// How much came in and went out, without gzip's own head and tail.
type gzipSizes struct {
	packed, plain int64
	name          string
	changed       time.Time
}

func (self *gzipper) report(sizes *gzipSizes, after string) {
	if !self.verbose {
		return
	}
	if self.tests {
		fmt.Fprint(self.call.Stderr, " OK\n")
		return
	}
	fmt.Fprintf(self.call.Stderr, "%s%s\n", ratioText(sizes.plain-sizes.packed, sizes.plain), after)
}

func ratioText(saved int64, whole int64) string {
	ratio := 0.0
	if whole != 0 {
		ratio = 100 * float64(saved) / float64(whole)
	}
	return fmt.Sprintf("%5.1f%%", ratio)
}

// The end of a name that says it is packed, "" for none.
func (self *gzipper) suffixOf(name string) string {
	lower := strings.ToLower(name)
	for _, suffix := range append([]string{strings.ToLower(self.suffix)}, gzipSuffixes...) {
		if at := len(name) - len(suffix); 0 < at && strings.HasSuffix(lower, suffix) && name[at-1] != '/' {
			return name[at:]
		}
	}
	return ""
}

func (self *gzipper) file(ctx context.Context, name string) {
	call := self.call
	info, err := call.look(ctx, name, true)
	if errors.Is(err, fs.ErrNotExist) && self.unpacks && self.suffixOf(name) == "" && name != "" {
		// a name without its ending
		for _, suffix := range append([]string{self.suffix}, gzipExtensions...) {
			if other, otherErr := call.look(ctx, name+suffix, true); otherErr == nil {
				name, info, err = name+suffix, other, nil
				break
			}
		}
		if err != nil {
			name += self.suffix
		}
	}
	if err == nil && !self.prints && !self.force {
		// the link would go, and what it leads to stay as it is
		if link, linkErr := call.look(ctx, name, false); linkErr == nil && link.Mode()&fs.ModeSymlink != 0 {
			err = ErrLinkLoop
		}
	}
	if err == nil && info.IsDir() {
		self.folder(ctx, name)
		return
	}
	var reader File
	if err == nil {
		reader, err = call.openStream(ctx, name, readOnly)
	}
	if err != nil {
		self.fail(1, "gzip: %s: %s", name, errorText(err))
		return
	}
	defer reader.Close()
	suffix, target := self.suffixOf(name), ""
	if !self.prints || self.lists || self.tests {
		switch {
		case self.unpacks && suffix == "" && (self.recursive || !self.tests && !self.lists):
			if self.verbose || !self.recursive {
				self.fail(2, "gzip: %s: unknown suffix -- ignored", name)
			}
			return
		case self.unpacks:
			target = strings.TrimSuffix(name, suffix)
			if lower := strings.ToLower(suffix); lower == ".tgz" || lower == ".taz" {
				target += ".tar"
			}
		case suffix != "" && !self.force:
			if self.verbose || !self.recursive && !self.quiet {
				fmt.Fprintf(call.Stderr, "gzip: %s already has %s suffix -- unchanged\n", name, suffix)
			}
			return
		default:
			target = name + self.suffix
		}
	}
	if !self.prints && 1 < nameCount(info) && !self.force {
		plural := "s"
		if nameCount(info) == 2 {
			plural = ""
		}
		self.fail(2, "gzip: %s has %d other link%s -- file ignored", name, nameCount(info)-1, plural)
		return
	}
	if self.lists {
		content, err := call.hold(reader)
		if err == nil {
			err = self.listContent(ctx, content, target)
		}
		if err != nil {
			self.failRead(name, err)
		}
		return
	}
	if self.verbose && self.prints {
		fmt.Fprintf(call.Stderr, "%s:\t", name)
	}
	if self.prints {
		out := call.Stdout
		if self.tests {
			out = io.Discard
		}
		sizes, err := self.convert(ctx, reader, out, &gzipSizes{name: path.Base(name), changed: info.ModTime()})
		if err != nil {
			self.failRead(name, err)
			if err != errGzipTrash {
				return
			}
		}
		self.report(sizes, "")
		return
	}
	self.replace(ctx, name, target, info, reader)
}

// Puts what a file becomes in its place.
func (self *gzipper) replace(ctx context.Context, name string, target string, info fs.FileInfo, reader io.Reader) {
	call := self.call
	buffered := bufio.NewReader(reader)
	if self.unpacks {
		head, err := readGzipHead(ctx, buffered, call.Settings.HoldByteCount)
		if err != nil {
			self.failRead(name, err)
			return
		}
		if self.named && head.name != "" {
			// where the file is now, by the name it had
			target = head.name
			if at := strings.LastIndexByte(name, '/'); 0 <= at {
				target = name[:at+1] + target
			}
		}
		if self.named && !head.changed.IsZero() {
			info = &Info{EntryName: info.Name(), ByteCount: info.Size(), FileMode: info.Mode(), Changed: head.changed}
		}
	}
	if self.verbose {
		fmt.Fprintf(call.Stderr, "%s:\t", name)
	}
	// Unlike force in some gzip versions, never erase the archive by restoring its own name.
	if call.entryPath(ctx, target) == call.entryPath(ctx, name) {
		self.fail(1, "gzip: %s: input and output are the same file", name)
		return
	}
	output := call.Path(target)
	destination, err := call.Files.Lstat(ctx, output)
	if err == nil {
		if !self.force {
			self.fail(2, "gzip: %s already exists;\tnot overwritten", target)
			return
		}
		if destination.IsDir() {
			self.fail(1, "gzip: %s: %s", target, errorText(ErrIsDirectory))
			return
		}
		// Keep the old destination until the new file is complete and closed.
		output = path.Join(path.Dir(output), ".gzip-"+rand.Text())
	} else if !errors.Is(err, fs.ErrNotExist) {
		self.fail(1, "gzip: %s: %s", target, errorText(err))
		return
	}
	file, err := call.openStream(ctx, output, writeNew)
	if err != nil {
		self.fail(1, "gzip: %s: %s", target, errorText(err))
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = call.Files.Remove(context.WithoutCancel(ctx), output)
		}
	}()
	var sizes *gzipSizes
	if self.unpacks {
		sizes, err = call.gunzipMembers(ctx, buffered, file, true)
	} else {
		sizes, err = self.convert(ctx, reader, file, &gzipSizes{name: path.Base(name), changed: info.ModTime()})
	}
	if closeErr := file.Close(); closeErr != nil && (err == nil || err == errGzipTrash) {
		err = closeErr
	}
	if err != nil {
		self.failRead(name, err)
		if err != errGzipTrash {
			return
		}
	}
	if info.Mode().Perm() != 0o644 {
		_ = call.setModeOf(ctx, output, info.Mode())
	}
	_ = call.Files.SetTime(ctx, output, info.ModTime())
	if output != call.Path(target) {
		if err := call.Files.Rename(ctx, output, call.Path(target)); err != nil {
			self.fail(1, "gzip: %s: %s", target, errorText(err))
			return
		}
	}
	committed = true
	what := " -- replaced with "
	if self.keeps {
		what = " -- created "
	} else if err := call.Files.Remove(ctx, call.Path(name)); err != nil {
		self.fail(1, "gzip: %s: %s", name, errorText(err))
		return
	}
	self.report(sizes, what+target)
}

func (self *gzipper) folder(ctx context.Context, name string) {
	call := self.call
	entries, err := call.Files.ReadDir(ctx, call.Path(name))
	if err != nil {
		self.fail(1, "gzip: %s: %s", name, errorText(err))
		return
	}
	if !self.recursive {
		self.fail(2, "gzip: %s is a directory -- ignored", name)
		return
	}
	if strings.Count(name, "/") > call.Settings.WalkDepth {
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		if info, err := entry.Info(); err == nil && isGenerated(info) {
			continue
		}
		self.file(ctx, joinName(name, entry.Name()))
	}
}

func (self *gzipper) convert(ctx context.Context, reader io.Reader, writer io.Writer, of *gzipSizes) (*gzipSizes, error) {
	if self.unpacks {
		return self.call.gunzip(ctx, bufio.NewReader(reader), writer, self.force && self.prints)
	}
	name, changed := "", time.Time{}
	if of != nil && self.named {
		name, changed = of.name, of.changed
	}
	return gzipTo(ctx, reader, writer, self.level, name, changed)
}

// Packs a whole input with gzip's head and tail around it.
func gzipTo(ctx context.Context, reader io.Reader, writer io.Writer, level int, name string, changed time.Time) (*gzipSizes, error) {
	head := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}
	if name != "" {
		head[3] = 8
	}
	if seconds := changed.Unix(); 0 < seconds && seconds < 1<<32 {
		binary.LittleEndian.PutUint32(head[4:], uint32(seconds))
	}
	switch level {
	case 1:
		head[8] = 4
	case 9:
		head[8] = 2
	}
	if name != "" {
		head = append(append(head, name...), 0)
	}
	if _, err := writer.Write(head); err != nil {
		return nil, err
	}
	sum := crc32.NewIEEE()
	packed, err := pack(ctx, writer, io.TeeReader(reader, sum), level, false)
	if err != nil {
		return nil, err
	}
	tail := binary.LittleEndian.AppendUint32(nil, sum.Sum32())
	tail = binary.LittleEndian.AppendUint32(tail, uint32(packed.inputByteCount))
	_, err = writer.Write(tail)
	return &gzipSizes{packed: packed.outputByteCount, plain: packed.inputByteCount}, err
}

// What stands before a packed content.
type gzipHead struct {
	name      string
	changed   time.Time
	byteCount int64
}

// Consume one header. Keep only the file name and feed each optional field to the
// checksum once, including its length or terminating zero.
func readGzipHead(ctx context.Context, reader *bufio.Reader, limit int64) (*gzipHead, error) {
	head := &gzipHead{}
	var sum uint32
	var checked bool
	consume := func(data []byte, err error) error {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return errGzipEnd
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		head.byteCount += int64(len(data))
		if limit < head.byteCount {
			return errHoldLimit
		}
		if checked {
			sum = crc32.Update(sum, crc32.IEEETable, data)
		}
		return nil
	}
	fixed := make([]byte, gzipHeadByteCount)
	if _, err := io.ReadFull(reader, fixed[:2]); err != nil {
		return nil, consume(nil, err)
	}
	if fixed[0] != 0x1f || fixed[1] != 0x8b {
		return nil, errNotGzip
	}
	if _, err := io.ReadFull(reader, fixed[2:]); err != nil {
		return nil, consume(nil, err)
	}
	if fixed[2] != 8 {
		return nil, errGzipMethod
	}
	if seconds := binary.LittleEndian.Uint32(fixed[4:]); seconds != 0 {
		head.changed = time.Unix(int64(seconds), 0)
	}
	flags := fixed[3]
	checked = flags&2 != 0
	if err := consume(fixed, nil); err != nil {
		return nil, err
	}
	if flags&4 != 0 {
		size := fixed[:2]
		_, err := io.ReadFull(reader, size)
		if err := consume(size, err); err != nil {
			return nil, err
		}
		for left := int(binary.LittleEndian.Uint16(size)); left > 0; {
			if _, err := reader.Peek(1); err != nil {
				return nil, consume(nil, err)
			}
			n := min(left, reader.Buffered())
			if err := consume(reader.Peek(n)); err != nil {
				return nil, err
			}
			_, _ = reader.Discard(n)
			left -= n
		}
	}
	for _, flag := range []byte{8, 16} {
		if flags&flag == 0 {
			continue
		}
		var name strings.Builder
		for {
			data, err := reader.ReadSlice(0)
			more := err == bufio.ErrBufferFull
			if more {
				err = nil
			}
			if err := consume(data, err); err != nil {
				return nil, err
			}
			if flag == 8 {
				if !more {
					data = data[:len(data)-1]
				}
				name.Write(data)
			}
			if !more {
				break
			}
		}
		if name.Len() != 0 {
			head.name = path.Base(name.String())
		}
	}
	if checked {
		checked = false
		stored := fixed[:2]
		_, err := io.ReadFull(reader, stored)
		if err := consume(stored, err); err != nil {
			return nil, err
		}
		if binary.LittleEndian.Uint16(stored) != uint16(sum) {
			return nil, errGzipSum
		}
	}
	return head, nil
}

type countedReader struct {
	*bufio.Reader
	byteCount int64
}

func (self *countedReader) Read(data []byte) (int, error) {
	count, err := self.Reader.Read(data)
	self.byteCount += int64(count)
	return count, err
}

func (self *countedReader) ReadByte() (byte, error) {
	c, err := self.Reader.ReadByte()
	if err == nil {
		self.byteCount += 1
	}
	return c, err
}

// Unpacks every member of an input. passes lets one that isn't packed through as it is.
func (self *Call) gunzip(ctx context.Context, reader *bufio.Reader, writer io.Writer, passes bool) (*gzipSizes, error) {
	if passes {
		mark, err := reader.Peek(2)
		if err != nil && err != io.EOF {
			return nil, err
		}
		if !bytes.Equal(mark, []byte{0x1f, 0x8b}) {
			_, err := io.Copy(struct{ io.Writer }{Writer: writer}, struct{ io.Reader }{Reader: reader})
			return &gzipSizes{}, err
		}
	}
	return self.gunzipMembers(ctx, reader, writer, false)
}

// File replacement has already read the first header to choose the destination.
func (self *Call) gunzipMembers(ctx context.Context, reader *bufio.Reader, writer io.Writer, firstHeadRead bool) (*gzipSizes, error) {
	sizes, left := &gzipSizes{}, self.Settings.UnpackByteCount
	for member := 0; ; member++ {
		if 0 < member {
			// zeros fill a tape up, and are nothing
			skipped := false
			for {
				if err := ctx.Err(); err != nil {
					return sizes, err
				}
				next, err := reader.Peek(1)
				if err == io.EOF {
					return sizes, nil
				}
				if err != nil {
					return sizes, err
				}
				if next[0] != 0 {
					break
				}
				skipped = true
				_, _ = reader.Discard(1)
			}
			mark, err := reader.Peek(2)
			if err != nil && err != io.EOF {
				return sizes, err
			}
			if len(mark) < 2 {
				return sizes, errGzipEnd
			}
			if skipped || !bytes.Equal(mark, []byte{0x1f, 0x8b}) {
				return sizes, errGzipTrash
			}
		}
		if member > 0 || !firstHeadRead {
			if _, err := readGzipHead(ctx, reader, self.Settings.HoldByteCount); err != nil {
				return sizes, err
			}
		}
		counted := &countedReader{Reader: reader}
		unpacked, sum, byteCount := flate.NewReader(counted), crc32.NewIEEE(), int64(0)
		window := make([]byte, windowByteCount)
		for {
			if err := ctx.Err(); err != nil {
				return sizes, err
			}
			count, err := io.ReadFull(unpacked, window)
			if err != nil && err != io.EOF && (err != io.ErrUnexpectedEOF || !isUnpacked(unpacked)) {
				if corrupt := flate.CorruptInputError(0); errors.As(err, &corrupt) {
					return sizes, errGzipFormat
				}
				if errors.Is(err, io.ErrUnexpectedEOF) {
					// what there is of it is still of use
					_, _ = writer.Write(window[:count])
					return sizes, errGzipEnd
				}
				return sizes, err
			}
			if left -= int64(count); left < 0 {
				return sizes, errHoldLimit
			}
			byteCount += int64(count)
			sum.Write(window[:count])
			if _, err := writer.Write(window[:count]); err != nil {
				return sizes, err
			}
			if err != nil {
				break
			}
		}
		sizes.packed, sizes.plain = sizes.packed+counted.byteCount, sizes.plain+byteCount
		tail := make([]byte, gzipTailByteCount)
		if _, err := io.ReadFull(reader, tail); err != nil {
			return sizes, errGzipEnd
		}
		if binary.LittleEndian.Uint32(tail) != sum.Sum32() {
			return sizes, errGzipSum
		}
		if binary.LittleEndian.Uint32(tail[4:]) != uint32(byteCount) {
			return sizes, errGzipLength
		}
	}
}

// Whether a reader is at the end of what was packed, and not only of its input: it says so again.
func isUnpacked(reader io.Reader) bool {
	_, err := reader.Read(make([]byte, 1))
	return err == io.EOF
}

// Read the bounded header and trailer for a listing without inflating the payload.
func (self *gzipper) listContent(ctx context.Context, content []byte, name string) error {
	reader := bufio.NewReader(bytes.NewReader(content))
	head, err := readGzipHead(ctx, reader, self.call.Settings.HoldByteCount)
	if err != nil {
		return err
	}
	if int64(len(content)) < head.byteCount+gzipTailByteCount {
		return errGzipEnd
	}
	if self.named && head.name != "" {
		name = head.name
	}
	tail := content[len(content)-gzipTailByteCount:]
	plain, heads := int64(binary.LittleEndian.Uint32(tail[4:])), head.byteCount+gzipTailByteCount
	self.packedSum, self.plainSum, self.headSum, self.fileCount = self.packedSum+int64(len(content)), self.plainSum+plain, self.headSum+heads, self.fileCount+1
	if !self.listed && !self.quiet {
		if self.verbose {
			self.call.print("method  crc     date  time  ")
		}
		self.call.print("         compressed        uncompressed  ratio uncompressed_name\n")
	}
	self.listed = true
	if self.verbose {
		changed := cmp.Or(head.changed, self.call.now()).In(self.call.zone())
		self.call.print("defla %08x %s ", binary.LittleEndian.Uint32(tail), changed.Format("Jan _2 15:04"))
	}
	self.list(int64(len(content)), plain, heads, name)
	return nil
}

func (self *gzipper) list(packed int64, plain int64, heads int64, name string) {
	self.call.print("%19d %19d %s %s\n", packed, plain, ratioText(plain-(packed-heads), plain), name)
}
