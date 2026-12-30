package bash

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// dd and shred, which work on a file's blocks.

var (
	copyConversions = []string{"ascii", "ebcdic", "ibm", "block", "unblock", "lcase", "ucase", "sparse", "swab", "sync", "excl", "nocreat", "notrunc", "noerror", "fdatasync", "fsync"}
	copyFlags       = []string{"append", "binary", "cio", "direct", "directory", "dsync", "noatime", "nocache", "noctty", "nofollow", "nolinks", "nonblock", "sync", "text"}
	copyStatuses    = []string{"none", "noxfer", "progress"}
)

// The bytes that conv=ascii, ebcdic and ibm change each other to, as POSIX has them.
var recodedBytes = sync.OnceValue(func() map[string][]byte {
	nameCodes := map[string][]byte{}
	for name, text := range map[string]string{
		"ebcdic": "00010203372d2e2f1605250b0c0d0e0f101112133c3d322618193f271c1d1e1f405a7f7b5b6c507d4d5d5c4e6b604b61f0f1f2f3f4f5f6f7f8f97a5e4c7e6e6f7cc1c2c3c4c5c6c7c8c9d1d2d3d4d5d6d7d8d9e2e3e4e5e6e7e8e9ade0bd9a6d79818283848586878889919293949596979899a2a3a4a5a6a7a8a9c04fd05f07" +
			"202122232415061728292a2b2c090a1b30311a333435360838393a3b04143ee14142434445464748495152535455565758596263646566676869707172737475767778808a8b8c8d8e8f906a9b9c9d9e9fa0aaabac4aaeafb0b1b2b3b4b5b6b7b8b9babbbca1bebfcacbcccdcecfdadbdcdddedfeaebecedeeeffafbfcfdfeff",
		"ibm": "00010203372d2e2f1605250b0c0d0e0f101112133c3d322618193f271c1d1e1f405a7f7b5b6c507d4d5d5c4e6b604b61f0f1f2f3f4f5f6f7f8f97a5e4c7e6e6f7cc1c2c3c4c5c6c7c8c9d1d2d3d4d5d6d7d8d9e2e3e4e5e6e7e8e9ade0bd5f6d79818283848586878889919293949596979899a2a3a4a5a6a7a8a9c04fd0a107" +
			"202122232415061728292a2b2c090a1b30311a333435360838393a3b04143ee14142434445464748495152535455565758596263646566676869707172737475767778808a8b8c8d8e8f909a9b9c9d9e9fa0aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfcacbcccdcecfdadbdcdddedfeaebecedeeeffafbfcfdfeff",
	} {
		nameCodes[name], _ = hex.DecodeString(text)
	}
	nameCodes["ascii"] = make([]byte, 256)
	for plain, code := range nameCodes["ebcdic"] {
		nameCodes["ascii"][code] = byte(plain)
	}
	return nameCodes
})

// What dd is asked for.
type blockCopy struct {
	call                    *Call
	input, output           string
	hasInput, hasOutput     bool
	inputBlock, outputBlock int64
	// The length of a record for conv=block and unblock.
	recordLength int64
	// In bytes, and count in blocks too, -1 for no end.
	skipBytes, seekBytes, countBytes, count int64
	conversions, inputFlags, outputFlags    []string
	report                                  string
	// What each byte becomes by conv=ascii, ebcdic or ibm, nil for itself.
	codes []byte
	// Blocks are written as they were read, and not gathered into others.
	asRead bool

	out                                  io.Writer
	gathered                             []byte
	column                               int64
	spaces                               int64
	kept                                 []byte
	fullOut, partialOut, truncated, sent int64
}

// A number as dd takes one: 2x3, 4K, 1kB, 2w, and with a B after it one of bytes.
func (self *Call) blockNumber(text string) (value int64, isBytes bool, ok bool) {
	value = 1
	parts := strings.Split(text, "x")
	for i, part := range parts {
		digits := strings.TrimLeft(part, "0123456789")
		count, err := strconv.ParseInt(part[:len(part)-len(digits)], 10, 64)
		if err != nil {
			return 0, false, false
		}
		if i == 0 && part == "0" && 1 < len(parts) {
			self.Fail("warning: '0x' is a zero multiplier; use '00x' if that is intended")
		}
		unit := int64(1)
		switch digits {
		case "", "c":
		case "w":
			unit = 2
		case "b":
			unit = 512
		case "B":
			if i == len(parts)-1 {
				isBytes = true
			}
		default:
			if digits[0] == 'k' && digits != "kB" && digits != "k" {
				return 0, false, false
			}
			if unit, err = parseSize("1" + digits); err != nil {
				return 0, false, false
			}
			isBytes = isBytes || i == len(parts)-1 && strings.HasSuffix(digits, "B")
		}
		if unit != 0 && math.MaxInt64/unit < count || count*unit != 0 && math.MaxInt64/(count*unit) < value {
			return 0, false, false
		}
		value *= count * unit
	}
	return value, isBytes, true
}

func copyBlocks(ctx context.Context, call *Call) int {
	copies := &blockCopy{call: call, inputBlock: 512, outputBlock: 512, count: -1, countBytes: -1}
	parsed, status := call.options(optionSpec{})
	if parsed == nil {
		return status
	}
	if !copies.read(parsed.operands) {
		return 1
	}
	return copies.run(ctx)
}

// Reads the operands. It has said what is wrong where it answers false.
func (self *blockCopy) read(words []string) bool {
	call := self.call
	type number struct {
		value   int64
		isBytes bool
	}
	numbers := map[string]number{}
	lists := map[string]*[]string{"conv": &self.conversions, "iflag": &self.inputFlags, "oflag": &self.outputFlags}
	for _, word := range words {
		name, value, ok := strings.Cut(word, "=")
		switch name {
		case "if":
			self.input, self.hasInput = value, true
		case "of":
			self.output, self.hasOutput = value, true
		case "status":
			if !slices.Contains(copyStatuses, value) {
				call.Fail("invalid status level: %s", call.quoteWord(value))
				return false
			}
			self.report = value
		case "conv", "iflag", "oflag":
			known, what := copyConversions, "conversion"
			if name != "conv" {
				known, what = append([]string{"count_bytes", "skip_bytes", "fullblock"}, copyFlags...), "input flag"
				if name == "oflag" {
					known, what = append([]string{"seek_bytes"}, copyFlags...), "output flag"
				}
			}
			for part := range strings.SplitSeq(value, ",") {
				if !slices.Contains(known, part) {
					call.Fail("invalid %s: %s", what, call.quoteWord(part))
					return false
				}
				*lists[name] = append(*lists[name], part)
			}
		case "bs", "ibs", "obs", "cbs", "count", "skip", "iseek", "seek", "oseek":
			if !ok {
				call.Fail("unrecognized operand %s", call.quoteWord(word))
				return false
			}
			count, isBytes, ok := call.blockNumber(value)
			isSize := strings.HasSuffix(name, "bs")
			if !ok || isSize && count == 0 {
				call.Fail("invalid number: %s", call.quoteWord(value))
				return false
			}
			if isSize && call.Settings.HoldByteCount < count {
				call.Fail("invalid number: %s: Value too large for defined data type", call.quoteWord(value))
				return false
			}
			if other := map[string]string{"iseek": "skip", "oseek": "seek"}[name]; other != "" {
				name = other
			}
			numbers[name] = number{value: count, isBytes: isBytes}
		default:
			call.Fail("unrecognized operand %s", call.quoteWord(word))
			return false
		}
	}
	has := func(name string) bool { return slices.Contains(self.conversions, name) }
	for _, pair := range [][2]string{{"block", "unblock"}, {"lcase", "ucase"}, {"excl", "nocreat"}} {
		if has(pair[0]) && has(pair[1]) {
			call.Fail("cannot combine %s and %s", pair[0], pair[1])
			return false
		}
	}
	codes := slices.DeleteFunc(slices.Clone(self.conversions), func(name string) bool { return recodedBytes()[name] == nil })
	if slices.Sort(codes); 1 < len(slices.Compact(slices.Clone(codes))) {
		call.Fail("cannot combine any two of {ascii,ebcdic,ibm}")
		return false
	}
	if 0 < len(codes) {
		self.codes = recodedBytes()[codes[0]]
		if records := map[bool]string{true: "unblock", false: "block"}[codes[0] == "ascii"]; !has(records) {
			// a line there is a record of its own length
			self.conversions = append(self.conversions, records)
		}
	}
	self.recordLength = numbers["cbs"].value
	if size, ok := numbers["bs"]; ok {
		self.inputBlock, self.outputBlock = size.value, size.value
		self.asRead = self.codes == nil && !has("block") && !has("unblock") && !has("lcase") && !has("ucase") && !has("swab")
	} else {
		self.inputBlock = cmp.Or(numbers["ibs"].value, self.inputBlock)
		self.outputBlock = cmp.Or(numbers["obs"].value, self.outputBlock)
	}
	if self.recordLength == 0 {
		// without a length of records there is nothing to convert
		self.conversions = slices.DeleteFunc(self.conversions, func(name string) bool { return name == "block" || name == "unblock" })
	}
	inBytes := func(name string, flags []string, flag string, block int64) int64 {
		given := numbers[name]
		if given.isBytes || slices.Contains(flags, flag) {
			return given.value
		}
		if math.MaxInt64/block < given.value {
			return math.MaxInt64
		}
		return given.value * block
	}
	self.skipBytes = inBytes("skip", self.inputFlags, "skip_bytes", self.inputBlock)
	self.seekBytes = inBytes("seek", self.outputFlags, "seek_bytes", self.outputBlock)
	if given, ok := numbers["count"]; ok {
		if self.count = given.value; given.isBytes || slices.Contains(self.inputFlags, "count_bytes") {
			self.count, self.countBytes = -1, given.value
		}
	}
	return true
}

func (self *blockCopy) run(ctx context.Context) (status int) {
	call, started := self.call, self.call.now()
	has := func(name string) bool { return slices.Contains(self.conversions, name) }
	reader, inputName := io.Reader(call.Stdin), "standard input"
	if self.hasInput {
		inputName = self.input
		file, err := call.openStream(ctx, self.input, readOnly)
		if self.input == "" {
			err = fs.ErrNotExist
		}
		if err == nil && slices.Contains(self.inputFlags, "directory") {
			if info, statErr := call.look(ctx, self.input, true); statErr == nil && !info.IsDir() {
				err = ErrNotDirectory
			}
		}
		if err != nil {
			return call.Fail("failed to open %s: %s", call.quoteFile(self.input), errorText(err))
		}
		defer file.Close()
		reader = file
	}
	self.out = call.Stdout
	outputName := "standard output"
	if self.hasOutput {
		outputName = self.output
		finish, err := self.openOutput(ctx, has)
		if err != nil {
			return call.Fail("failed to open %s: %s", call.quoteFile(self.output), errorText(err))
		}
		defer func() {
			if err := finish(); err != nil {
				status = call.Fail("closing output file %s: %s", call.quoteFile(self.output), errorText(err))
			}
		}()
	}
	if 0 < self.skipBytes {
		skipped, err := io.CopyN(io.Discard, reader, self.skipBytes)
		if err == io.EOF && self.hasInput && skipped < self.skipBytes && self.report != "none" {
			call.Fail("%s: cannot skip to specified offset", call.quoteFile(inputName))
		}
	}
	full, partial, inputBytes := int64(0), int64(0), int64(0)
	block := make([]byte, self.inputBlock)
	for {
		if ctx.Err() != nil {
			return 1
		}
		wanted := block
		if 0 <= self.count && self.count <= full+partial {
			break
		}
		if 0 <= self.countBytes {
			if self.countBytes <= inputBytes {
				break
			}
			wanted = block[:min(int64(len(block)), self.countBytes-inputBytes)]
		}
		count, err := io.ReadFull(reader, wanted)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			status = call.Fail("error reading %s: %s", call.quoteFile(inputName), errorText(err))
			if !has("noerror") || count == 0 {
				break
			}
		}
		if count == 0 {
			break
		}
		inputBytes += int64(count)
		data := wanted[:count]
		if count == len(block) {
			full += 1
		} else {
			partial += 1
			if has("sync") {
				fill := byte(0)
				if has("block") || has("unblock") {
					fill = ' '
				}
				data = append(slices.Clone(data), bytes.Repeat([]byte{fill}, len(block)-count)...)
			}
		}
		if writeErr := self.convert(data, has); writeErr != nil {
			if !isPipeClosed(writeErr) {
				status = call.Fail("error writing %s: %s", call.quoteFile(outputName), errorText(writeErr))
			}
			break
		}
		if err != nil {
			break
		}
	}
	if err := self.end(has); err != nil && !isPipeClosed(err) {
		status = call.Fail("error writing %s: %s", call.quoteFile(outputName), errorText(err))
	}
	if self.report == "none" {
		return status
	}
	fmt.Fprintf(call.Stderr, "%d+%d records in\n%d+%d records out\n", full, partial, self.fullOut, self.partialOut)
	if 0 < self.truncated {
		plural := "s"
		if self.truncated == 1 {
			plural = ""
		}
		fmt.Fprintf(call.Stderr, "%d truncated record%s\n", self.truncated, plural)
	}
	if self.report != "noxfer" {
		fmt.Fprintln(call.Stderr, copyReport(self.sent, call.now().Sub(started)))
	}
	return status
}

// The last line of dd's report.
func copyReport(byteCount int64, took time.Duration) string {
	text := strconv.FormatInt(byteCount, 10) + " bytes"
	if byteCount == 1 {
		text = "1 byte"
	}
	if 1000 <= byteCount {
		text += " (" + nearestSize(float64(byteCount), 1000)
		if 1024 <= byteCount {
			text += ", " + nearestSize(float64(byteCount), 1024)
		}
		text += ")"
	}
	rate := "Infinity B"
	if 0 < took {
		rate = nearestSize(float64(byteCount)/took.Seconds(), 1000)
	}
	return fmt.Sprintf("%s copied, %s s, %s/s", text, strconv.FormatFloat(took.Seconds(), 'g', 6, 64), rate)
}

// A size to the nearest tenth of its unit, as "3.2 kB" and "3.1 KiB".
func nearestSize(size float64, base float64) string {
	unit := 0
	for ; base <= size && unit < 6; unit++ {
		size /= base
	}
	name := []string{"B", "kB", "MB", "GB", "TB", "PB", "EB"}[unit]
	if base == 1024 {
		name = []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"}[unit]
	}
	if unit != 0 && size < 9.95 {
		return strconv.FormatFloat(size, 'f', 1, 64) + " " + name
	}
	return strconv.FormatFloat(size, 'f', 0, 64) + " " + name
}

// Opens the file that is written. finish keeps it.
func (self *blockCopy) openOutput(ctx context.Context, has func(name string) bool) (finish func() error, err error) {
	call := self.call
	if self.output == "" {
		return nil, fs.ErrNotExist
	}
	flag := writeNew
	if has("excl") {
		flag |= os.O_EXCL
	}
	if has("nocreat") {
		flag &^= os.O_CREATE
		if _, err := call.look(ctx, self.output, true); err != nil {
			return nil, err
		}
	}
	if slices.Contains(self.outputFlags, "append") {
		flag = flag&^os.O_TRUNC | os.O_APPEND
		if !has("notrunc") {
			flag |= os.O_TRUNC
		}
	} else if has("notrunc") || 0 < self.seekBytes {
		// what is there stays, so the whole is held and written again
		old := []byte{}
		if file, err := call.openStream(ctx, self.output, readOnly); err == nil {
			old, err = call.hold(file)
			file.Close()
			if err != nil {
				return nil, err
			}
		} else if !errors.Is(err, fs.ErrNotExist) || has("nocreat") {
			return nil, err
		} else if err := call.vacant(ctx, self.output); err != nil {
			return nil, err
		}
		if has("excl") {
			if _, err := call.look(ctx, self.output, false); err == nil {
				return nil, fs.ErrExist
			}
		}
		if call.Settings.HoldByteCount < self.seekBytes {
			return nil, errors.New("File too large")
		}
		patched := &overwriter{content: old, at: int(self.seekBytes), limit: int(call.Settings.HoldByteCount), cut: !has("notrunc")}
		self.out = patched
		return func() error { return call.writeFile(ctx, self.output, patched.result()) }, nil
	}
	file, err := call.openStream(ctx, self.output, flag)
	if err != nil {
		return nil, err
	}
	self.out = file
	return file.Close, nil
}

// Changes a block as conv says and gathers it for the output.
func (self *blockCopy) convert(data []byte, has func(name string) bool) error {
	if self.asRead {
		return self.write(data)
	}
	if has("lcase") || has("ucase") || self.codes != nil {
		data = slices.Clone(data)
		for i, c := range data {
			if self.codes != nil && has("ascii") {
				c = self.codes[c]
				data[i] = c
			}
			switch {
			case has("ucase") && 'a' <= c && c <= 'z', has("lcase") && 'A' <= c && c <= 'Z':
				data[i] = c ^ 0x20
			}
			if self.codes != nil && !has("ascii") {
				data[i] = self.codes[data[i]]
			}
		}
	}
	if has("swab") {
		// the odd byte waits for the next block
		data = append(self.kept, data...)
		self.kept = nil
		if len(data)%2 != 0 {
			self.kept = []byte{data[len(data)-1]}
			data = data[:len(data)-1]
		}
		data = slices.Clone(data)
		for i := 0; i+1 < len(data); i += 2 {
			data[i], data[i+1] = data[i+1], data[i]
		}
	}
	switch {
	case has("block"):
		return self.block(data)
	case has("unblock"):
		return self.unblock(data)
	}
	return self.gather(data)
}

// Fills each line with spaces to the length of a record, or cuts it there.
func (self *blockCopy) block(data []byte) error {
	for _, c := range data {
		if c == '\n' {
			if err := self.gatherSpaces(self.recordLength - self.column); err != nil {
				return err
			}
			self.column = 0
			continue
		}
		if self.column == self.recordLength {
			self.truncated += 1
		} else if self.column < self.recordLength {
			if err := self.gather([]byte{c}); err != nil {
				return err
			}
		}
		self.column += 1
	}
	return nil
}

// Makes a line of each record, without the spaces at its end.
func (self *blockCopy) unblock(data []byte) error {
	for _, c := range data {
		if self.column == self.recordLength {
			self.column, self.spaces = 0, 0
			if err := self.gather([]byte{'\n'}); err != nil {
				return err
			}
		}
		if self.column += 1; c == ' ' {
			self.spaces += 1
			continue
		}
		if err := self.gatherSpaces(self.spaces); err != nil {
			return err
		}
		self.spaces = 0
		if err := self.gather([]byte{c}); err != nil {
			return err
		}
	}
	return nil
}

func (self *blockCopy) gatherSpaces(count int64) error {
	for ; 0 < count; count-- {
		if err := self.gather([]byte{' '}); err != nil {
			return err
		}
	}
	return nil
}

// Adds to the output's block and writes it once it is full.
func (self *blockCopy) gather(data []byte) error {
	for 0 < len(data) {
		taken := min(self.outputBlock-int64(len(self.gathered)), int64(len(data)))
		self.gathered = append(self.gathered, data[:taken]...)
		data = data[taken:]
		if int64(len(self.gathered)) == self.outputBlock {
			if err := self.write(self.gathered); err != nil {
				return err
			}
			self.gathered = self.gathered[:0]
		}
	}
	return nil
}

func (self *blockCopy) write(data []byte) error {
	count, err := self.out.Write(data)
	self.sent += int64(count)
	if err != nil {
		return err
	}
	if int64(count) == self.outputBlock {
		self.fullOut += 1
	} else {
		self.partialOut += 1
	}
	return nil
}

// Writes what is left once the input is over.
func (self *blockCopy) end(has func(name string) bool) error {
	if len(self.kept) != 0 {
		if err := self.gather(self.kept); err != nil {
			return err
		}
	}
	if has("block") && 0 < self.column {
		if err := self.gatherSpaces(self.recordLength - self.column); err != nil {
			return err
		}
	}
	if has("unblock") && 0 < self.column {
		if err := self.gather([]byte{'\n'}); err != nil {
			return err
		}
	}
	if len(self.gathered) == 0 {
		return nil
	}
	return self.write(self.gathered)
}

// Writes over a content from a place on.
type overwriter struct {
	content []byte
	at      int
	limit   int
	cut     bool
}

func (self *overwriter) Write(data []byte) (int, error) {
	if self.limit < self.at+len(data) {
		return 0, errHoldLimit
	}
	self.reach(self.at + len(data))
	copy(self.content[self.at:], data)
	self.at += len(data)
	return len(data), nil
}

func (self *overwriter) reach(size int) {
	if missing := size - len(self.content); 0 < missing {
		self.content = append(self.content, make([]byte, missing)...)
	}
}

func (self *overwriter) result() []byte {
	if self.cut {
		self.reach(self.at)
		return self.content[:self.at]
	}
	return self.content
}

// shred writes over a file in place, which only files that are kept as a disk keeps them have.
func shred(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "fn:s:uvxz", order: "exact force iterations size random-source remove verbose zero",
		long: map[string]string{"exact": "x", "force": "f", "iterations=": "n", "size=": "s", "random-source=": "source", "remove?": "remove", "verbose": "v", "zero": "z"}})
	if parsed == nil {
		return status
	}
	passCount, size, how := int64(3), int64(-1), ""
	for _, given := range parsed.given {
		switch given.name {
		case "n":
			count, err := strconv.ParseInt(given.value, 10, 32)
			if err != nil || count < 0 {
				return call.Fail("invalid number of passes: %s", call.quoteWord(given.value))
			}
			passCount = count
		case "s":
			count, err := parseSize(given.value)
			if err != nil {
				return call.Fail("invalid file size: %s", call.quoteWord(given.value))
			}
			size = count
		case "u":
			how = "wipesync"
		case "remove":
			if how = "wipesync"; given.value != "" {
				var ok bool
				if how, ok = call.chosen("--remove", given.value, "unlink", "wipe", "wipesync"); !ok {
					return 1
				}
			}
		}
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing file operand")
	}
	for _, name := range parsed.operands {
		if err := call.shred(ctx, name, &shredded{parsed: parsed, passCount: passCount, size: size, how: how}); err != nil {
			if ctx.Err() != nil {
				return 1
			}
			status = call.Fail("%s: %s", call.quoteName(name), err)
		}
	}
	return status
}

type shredded struct {
	parsed    *options
	passCount int64
	// -1 for the whole file.
	size int64
	// How the file goes afterwards: "" not at all, unlink, or wipe, which hides its name first.
	how string
}

func (self *Call) shred(ctx context.Context, name string, how *shredded) error {
	failOpen := func(err error) error { return errors.New("failed to open for writing: " + errorText(err)) }
	info, err := self.look(ctx, name, true)
	if err == nil && info.IsDir() {
		err = ErrIsDirectory
	}
	if err != nil {
		return failOpen(err)
	}
	if info.Mode()&(fs.ModeDevice|fs.ModeNamedPipe|fs.ModeSocket) != 0 {
		return errors.New("invalid file type")
	}
	if err := self.setModeOf(ctx, name, info.Mode()); errors.Is(err, ErrUnsupported) {
		return errors.New("overwriting doesn't erase a repository's files, whose history is kept; ur evs erase does")
	}
	if how.parsed.has("f") && info.Mode()&mayWrite == 0 {
		_ = self.setModeOf(ctx, name, mayWrite)
	}
	size := how.size
	if size < 0 {
		if size = info.Size(); !how.parsed.has("x") {
			// to the end of its last block, where there may be something of what it was
			size = (size + blockByteCount - 1) / blockByteCount * blockByteCount
		}
	}
	passes := how.passCount
	if how.parsed.has("z") {
		passes += 1
	}
	said := self.quoteName(name)
	for pass := range passes {
		if err := ctx.Err(); err != nil {
			return err
		}
		source, kind := rand.Reader, "random"
		if pass == how.passCount {
			source, kind = zeroReader{}, "000000"
		}
		if how.parsed.has("v") {
			self.Fail("%s: pass %d/%d (%s)...", said, pass+1, passes, kind)
		}
		file, err := self.Files.Open(ctx, self.Path(name), os.O_WRONLY)
		if err != nil {
			return failOpen(err)
		}
		_, err = io.CopyBuffer(struct{ io.Writer }{file}, io.LimitReader(source, size), make([]byte, self.Settings.CopyByteCount))
		if err = errors.Join(err, file.Close()); err != nil {
			return errors.New("error writing: " + errorText(err))
		}
	}
	if how.how == "" {
		return nil
	}
	if err := self.writeFile(ctx, name, nil); err != nil {
		return failOpen(err)
	}
	if how.parsed.has("v") {
		self.Fail("%s: removing", said)
	}
	if err := self.Files.Remove(ctx, self.Path(name)); err != nil {
		return errors.New("failed to remove: " + errorText(err))
	}
	if how.parsed.has("v") {
		if how.how != "unlink" {
			// each shorter name hides one more letter of what it was called
			folder, last := path.Split(name)
			for length := len(last); 0 < length; length-- {
				next := strings.Repeat("0", length)
				self.Fail("%s: renamed to %s", self.quoteName(folder+last), self.quoteName(folder+next))
				last = next
			}
		}
		self.Fail("%s: removed", said)
	}
	return nil
}
