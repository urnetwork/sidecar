package bash

import (
	"bufio"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"strconv"
	"strings"
)

// base64, base32 and basenc: bytes written with a few letters, and read again.

type byteEncoding struct {
	letters string
	// how many letters stand for a whole number of bytes
	group int
	// Writes bytes, and all but the last ones are a whole number of groups.
	encode func(content []byte) string
	// Reads one group, or less at the end of the input, and answers false after what it could read.
	decode func(group []byte) ([]byte, bool)
}

var errEncodingLength = errors.New("invalid input (length must be multiple of 4 characters)")

const (
	capitalLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lowerLetters   = "abcdefghijklmnopqrstuvwxyz"
	digitLetters   = "0123456789"
	z85Letters     = digitLetters + lowerLetters + capitalLetters + ".-:+=^!/*?&<>()[]{}@%$#"
)

var byteEncodings = map[string]*byteEncoding{
	"base64": {letters: capitalLetters + lowerLetters + digitLetters + "+/", group: 4, encode: base64.StdEncoding.EncodeToString,
		decode: decodesBits(capitalLetters+lowerLetters+digitLetters+"+/", 6)},
	"base64url": {letters: capitalLetters + lowerLetters + digitLetters + "-_", group: 4, encode: base64.URLEncoding.EncodeToString,
		decode: decodesBits(capitalLetters+lowerLetters+digitLetters+"-_", 6)},
	"base32":    {letters: capitalLetters + "234567", group: 8, encode: base32.StdEncoding.EncodeToString, decode: decodesBits(capitalLetters+"234567", 5)},
	"base32hex": {letters: digitLetters + capitalLetters[:22], group: 8, encode: base32.HexEncoding.EncodeToString, decode: decodesBits(digitLetters+capitalLetters[:22], 5)},
	"base16": {letters: digitLetters + "ABCDEFabcdef", group: 2, encode: func(content []byte) string { return strings.ToUpper(hex.EncodeToString(content)) },
		decode: func(group []byte) ([]byte, bool) {
			content, err := hex.DecodeString(string(group))
			return content, err == nil
		}},
	"base2msbf": {letters: "01", group: 8, encode: func(content []byte) string { return writeBits(content, false) }, decode: func(group []byte) ([]byte, bool) { return readBits(group, false) }},
	"base2lsbf": {letters: "01", group: 8, encode: func(content []byte) string { return writeBits(content, true) }, decode: func(group []byte) ([]byte, bool) { return readBits(group, true) }},
	"z85":       {letters: z85Letters, group: 5, encode: writeZ85, decode: readZ85},
}

// Reads a group of letters that stand for so many bits each, with = in the place of what isn't there. Letters are for a
// byte from its first bit on, and what is left over has to be 0.
func decodesBits(letters string, width int) func(group []byte) ([]byte, bool) {
	size := 24 / width
	if width == 5 {
		size = 8
	}
	return func(group []byte) ([]byte, bool) {
		if len(group) < size {
			if group[len(group)-1] != '=' {
				// what an input leaves out at its end
				group = append(group[:len(group):len(group)], strings.Repeat("=", size-len(group))...)
			} else if width == 5 {
				return nil, false
			}
		}
		content, value, held := []byte{}, 0, 0
		for i, letter := range group {
			at := strings.IndexByte(letters, letter)
			if at < 0 {
				// only = follows, a whole byte has ended and nothing of the next has begun
				rest := strings.Trim(string(group[i:]), "=")
				ok := letter == '=' && rest == "" && len(group) == size && 0 < len(content) && held < width && value&(1<<held-1) == 0
				return content, ok
			}
			value, held = value<<width|at, held+width
			if 8 <= held {
				held -= 8
				content = append(content, byte(value>>held))
			}
		}
		return content, len(group) == size
	}
}

func writeBits(content []byte, isTurned bool) string {
	text := strings.Builder{}
	for _, c := range content {
		if isTurned {
			c = bits.Reverse8(c)
		}
		fmt.Fprintf(&text, "%08b", c)
	}
	return text.String()
}

func readBits(group []byte, isTurned bool) ([]byte, bool) {
	value, err := strconv.ParseUint(string(group), 2, 8)
	if err != nil || len(group) != 8 {
		return nil, false
	}
	if isTurned {
		return []byte{bits.Reverse8(byte(value))}, true
	}
	return []byte{byte(value)}, true
}

func writeZ85(content []byte) string {
	text := strings.Builder{}
	for ; 4 <= len(content); content = content[4:] {
		value, letters := binary.BigEndian.Uint32(content), [5]byte{}
		for i := len(letters) - 1; 0 <= i; i-- {
			letters[i] = z85Letters[value%85]
			value /= 85
		}
		text.Write(letters[:])
	}
	return text.String()
}

func readZ85(group []byte) ([]byte, bool) {
	value := uint64(0)
	for _, letter := range group {
		at := strings.IndexByte(z85Letters, letter)
		if at < 0 {
			return nil, false
		}
		value = 85*value + uint64(at)
	}
	if len(group) != 5 || value>>32 != 0 {
		return nil, false
	}
	return binary.BigEndian.AppendUint32(nil, uint32(value)), true
}

func encodes(kind string) Command {
	return func(ctx context.Context, call *Call) int {
		long := map[string]string{"decode": "d", "ignore-garbage": "i", "wrap=": "w"}
		if kind == "" {
			for name := range byteEncodings {
				long[name] = name
			}
		}
		parsed, status := call.options(optionSpec{short: "diw:", long: long})
		if parsed == nil {
			return status
		}
		encoding, width := byteEncodings[kind], uint64(76)
		for _, given := range parsed.given {
			if named := byteEncodings[given.name]; named != nil {
				encoding = named
			}
			if given.name == "w" {
				var err error
				if width, err = strconv.ParseUint(strings.TrimPrefix(given.value, "+"), 10, 63); errors.Is(err, strconv.ErrRange) {
					width = 0
				} else if err != nil {
					return call.Fail("invalid wrap size: %s", quoteOperand(given.value))
				}
			}
		}
		if encoding == nil {
			return call.Fail("missing encoding type")
		}
		if 1 < len(parsed.operands) {
			return call.Fail("extra operand %s", quoteOperand(parsed.operands[1]))
		}
		name := append(parsed.operands, "-")[0]
		reader, err := call.openInput(ctx, name)
		if errors.Is(err, ErrIsDirectory) {
			return call.Fail("read error: %s", errorText(err))
		}
		if err != nil {
			return call.FailFile(name, err)
		}
		defer reader.Close()
		out := bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount)
		if parsed.has("d") {
			err = encoding.read(ctx, bufio.NewReaderSize(reader, call.Settings.CopyByteCount), out, parsed.has("i"))
		} else {
			err = encoding.write(ctx, reader, out, width, call.Settings.CopyByteCount)
		}
		if err == errEncodingKind {
			// GNU's looks for these before it reads a part
			out.Reset(call.Stdout)
			err = errEncoding
		}
		if flushErr := out.Flush(); flushErr != nil {
			return 1
		}
		switch {
		case err == errEncoding || err == errEncodingLength:
			return call.Fail("%s", err)
		case err != nil:
			return call.Fail("read error: %s", errorText(err))
		}
		return 0
	}
}

var errEncoding = errors.New("invalid input")

// A letter of base64 in what should be base64url.
var errEncodingKind = errors.New("a letter of base64")

// Writes an input in lines of a width, 0 for one line without an end.
func (self *byteEncoding) write(ctx context.Context, reader io.Reader, out *bufio.Writer, width uint64, byteCount int) error {
	// a size that whole groups of every kind divide
	block, used := make([]byte, max(1, byteCount/60)*60), uint64(0)
	for ctx.Err() == nil {
		count, err := io.ReadFull(reader, block)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		if self.group == 5 && count%4 != 0 {
			return errEncodingLength
		}
		for text := self.encode(block[:count]); text != ""; {
			part := text
			if width != 0 && width-used < uint64(len(text)) {
				part = text[:width-used]
			}
			text = text[len(part):]
			if _, err := out.WriteString(part); err != nil {
				return nil
			}
			if used += uint64(len(part)); used == width {
				out.WriteByte('\n')
				used = 0
			}
		}
		if err != nil {
			break
		}
	}
	if width != 0 && used != 0 {
		out.WriteByte('\n')
	}
	return ctx.Err()
}

func (self *byteEncoding) read(ctx context.Context, reader *bufio.Reader, out *bufio.Writer, isIgnoring bool) error {
	group := make([]byte, 0, self.group)
	flush := func() bool {
		content, ok := self.decode(group)
		group = group[:0]
		out.Write(content)
		return ok
	}
	for count := 0; ; count++ {
		if count&0xffff == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		c, err := reader.ReadByte()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if c == '\n' || isIgnoring && c != '=' && strings.IndexByte(self.letters, c) < 0 {
			continue
		}
		if self == byteEncodings["base64url"] && (c == '+' || c == '/') {
			return errEncodingKind
		}
		if group = append(group, c); len(group) == self.group && !flush() {
			return errEncoding
		}
	}
	if 0 < len(group) && !flush() {
		return errEncoding
	}
	return nil
}
