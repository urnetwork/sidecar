package bash

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"io/fs"
	"strconv"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// The sums of files: md5sum and the like, and cksum, which knows them all. They write lists of sums, plain or tagged
// with the kind, and check them.

type digestKind struct {
	// as cksum -a names it
	name string
	// as a tagged line names it
	tag string
	// in bytes
	size int
	// for a digest of so many bytes
	make func(size int) hash.Hash
}

func madeBy(make func() hash.Hash) func(int) hash.Hash {
	return func(int) hash.Hash { return make() }
}

func newBlake(size int) hash.Hash {
	// without a key and with a size of 1 to 64 there is no error
	sum, _ := blake2b.New(size, nil)
	return sum
}

var digestKinds = []digestKind{{"md5", "MD5", md5.Size, madeBy(md5.New)}, {"sha1", "SHA1", sha1.Size, madeBy(sha1.New)}, {"sha224", "SHA224", sha256.Size224, madeBy(sha256.New224)},
	{"sha256", "SHA256", sha256.Size, madeBy(sha256.New)}, {"sha384", "SHA384", sha512.Size384, madeBy(sha512.New384)}, {"sha512", "SHA512", sha512.Size, madeBy(sha512.New)},
	{"blake2b", "BLAKE2b", blake2b.Size, newBlake}, {"sm3", "SM3", 32, madeBy(newSm3)}}

func digestNamed(name string) *digestKind {
	for i := range digestKinds {
		if digestKinds[i].name == name {
			return &digestKinds[i]
		}
	}
	return nil
}

// The kinds of cksum that make a number and no digest.
var checksumNames = [][]string{{"bsd"}, {"sysv"}, {"crc"}, {"crc32b"}}

var digestLong = map[string]string{"binary": "b", "check": "c", "text": "t", "warn": "w", "zero": "z", "tag": "tag", "quiet": "quiet", "status": "status", "strict": "strict", "ignore-missing": "ignore"}

// One call of a command for sums.
type digestCall struct {
	*Call
	kind *digestKind
	// how long a digest is, in bytes
	size int
	// for cksum, which finds the kind of a tagged line itself unless it was given one
	isAny, isKindGiven bool
	hasTag             bool
	isBinary           bool
	isBase64, isRaw    bool
	end                byte

	isQuiet, isStatus, isWarn, isStrict, isIgnoring bool
	// whether the list has one space before its names, -1 before that is known
	reversed int
}

func sums(name string) Command {
	return func(ctx context.Context, call *Call) int {
		long, short := digestLong, "bctwz"
		if name == "blake2b" {
			long, short = map[string]string{"length=": "l"}, "bctwzl:"
			for key, value := range digestLong {
				long[key] = value
			}
		}
		parsed, status := call.options(optionSpec{short: short, long: long})
		if parsed == nil {
			return status
		}
		return (&digestCall{Call: call, kind: digestNamed(name)}).command(ctx, parsed)
	}
}

func cksum(ctx context.Context, call *Call) int {
	long := map[string]string{"algorithm=": "a", "length=": "l", "untagged": "untagged", "base64": "base64", "raw": "raw", "debug": "debug"}
	for key, value := range digestLong {
		long[key] = value
	}
	parsed, status := call.options(optionSpec{short: "a:bctwzl:", long: long})
	if parsed == nil {
		return status
	}
	made := &digestCall{Call: call, isAny: true, isKindGiven: parsed.has("a")}
	names, name := checksumNames, "crc"
	for _, kind := range digestKinds {
		names = append(names[:len(names):len(names)], []string{kind.name})
	}
	if parsed.has("a") {
		name = parsed.value("a", "")
		isNamed := digestNamed(name) != nil
		for _, one := range checksumNames {
			isNamed = isNamed || one[0] == name
		}
		if !isNamed {
			call.failArgument("invalid", "--algorithm", name, names)
			return 1
		}
	}
	made.kind = digestNamed(name)
	if made.kind == nil {
		made.kind = &digestKind{name: name, tag: strings.ToUpper(name)}
	}
	return made.command(ctx, parsed)
}

func (self *digestCall) command(ctx context.Context, parsed *options) int {
	self.reversed, self.size, self.end = -1, self.kind.size, '\n'
	mode := ""
	self.hasTag = self.isAny
	for _, given := range parsed.given {
		switch given.name {
		case "l":
			length, err := strconv.ParseUint(given.value, 10, 64)
			if err != nil && !errors.Is(err, strconv.ErrRange) {
				return self.Fail("invalid length: %s", quoteOperand(given.value))
			}
			if self.kind.name != "blake2b" {
				return self.Fail("--length is only supported with --algorithm=blake2b")
			}
			if length = min(length, blake2b.Size*8); length%8 != 0 {
				self.Fail("invalid length: %s", quoteOperand(given.value))
				return self.Fail("length is not a multiple of 8")
			}
			if self.size = int(length / 8); self.size == 0 {
				self.size = blake2b.Size
			}
		case "b", "t":
			mode = given.name
		case "tag":
			self.hasTag, mode = true, "b"
		case "untagged":
			if self.hasTag {
				mode = ""
			}
			self.hasTag = false
		case "z":
			self.end = 0
		case "quiet":
			self.isQuiet, self.isStatus, self.isWarn = true, false, false
		case "status":
			self.isQuiet, self.isStatus, self.isWarn = false, true, false
		case "w":
			self.isQuiet, self.isStatus, self.isWarn = false, false, true
		case "strict":
			self.isStrict = true
		case "ignore":
			self.isIgnoring = true
		case "base64":
			self.isBase64 = true
		case "raw":
			self.isRaw = true
		}
	}
	isCheck := parsed.has("c")
	self.isBinary = mode == "b"
	if isCheck && self.kind.make == nil && self.isKindGiven {
		return self.Fail("--check is not supported with --algorithm={bsd,sysv,crc,crc32b}")
	}
	switch {
	case self.isBase64 && self.isRaw:
		return self.Fail("--base64 and --raw are mutually exclusive")
	case self.hasTag && mode == "t" && self.isAny:
		return self.Fail("--text mode is only supported with --untagged")
	case self.hasTag && mode == "t":
		return self.Fail("--tag does not support --text mode")
	case isCheck && self.end != '\n':
		return self.Fail("the --zero option is not supported when verifying checksums")
	case isCheck && parsed.has("tag") && !self.isAny:
		return self.Fail("the --tag option is meaningless when verifying checksums")
	case isCheck && mode != "":
		return self.Fail("the --binary and --text options are meaningless when verifying checksums")
	}
	for _, one := range []struct {
		isGiven bool
		name    string
	}{{self.isIgnoring, "ignore-missing"}, {self.isStatus, "status"}, {self.isWarn, "warn"}, {self.isQuiet, "quiet"}, {self.isStrict, "strict"}} {
		if one.isGiven && !isCheck {
			return self.Fail("the --%s option is meaningful only when verifying checksums", one.name)
		}
	}
	names, status := parsed.operands, 0
	if 1 < len(names) && self.isRaw {
		return self.Fail("the --raw option is not supported with multiple files")
	}
	isNamed := 0 < len(names)
	if !isNamed {
		names = []string{"-"}
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return 1
		}
		if isCheck {
			if !self.check(ctx, name) {
				status = 1
			}
			continue
		}
		var err error
		if self.kind.make == nil {
			err = self.writeChecksum(ctx, name, isNamed)
		} else {
			err = self.writeDigest(ctx, name)
		}
		if err != nil {
			status = self.FailFile(name, err)
		}
	}
	return status
}

// Reads a file through sum.
func (self *digestCall) read(ctx context.Context, name string, sum io.Writer) (int64, error) {
	if info, err := self.Files.Stat(ctx, self.Path(name)); name != "-" && name != "" && err == nil && info.IsDir() {
		return 0, ErrIsDirectory
	}
	reader, err := self.openInput(ctx, name)
	if err != nil {
		return 0, err
	}
	defer reader.Close()
	return io.CopyBuffer(sum, struct{ io.Reader }{reader}, make([]byte, self.Settings.CopyByteCount))
}

func (self *digestCall) digest(ctx context.Context, name string, kind *digestKind, size int) ([]byte, error) {
	sum := kind.make(size)
	if _, err := self.read(ctx, name, sum); err != nil {
		return nil, err
	}
	return sum.Sum(nil), nil
}

// A name with its lines and backslashes written out, and whether it had any.
func escapeSumName(name string) (string, bool) {
	escaped := strings.NewReplacer("\\", `\\`, "\n", `\n`, "\r", `\r`).Replace(name)
	return escaped, escaped != name
}

func (self *digestCall) writeDigest(ctx context.Context, name string) error {
	sum, err := self.digest(ctx, name, self.kind, self.size)
	if err != nil {
		return err
	}
	if self.isRaw {
		_, err := self.Stdout.Write(sum)
		return err
	}
	shown, before := name, ""
	if escaped, ok := escapeSumName(name); ok && self.end == '\n' {
		shown, before = escaped, `\`
	}
	text := hex.EncodeToString(sum)
	if self.isBase64 {
		text = base64.StdEncoding.EncodeToString(sum)
	}
	if self.hasTag {
		tag := self.kind.tag
		if self.size != self.kind.size {
			tag += "-" + strconv.Itoa(8*self.size)
		}
		self.print("%s%s (%s) = %s%c", before, tag, shown, text, self.end)
		return nil
	}
	mark := ' '
	if self.isBinary {
		mark = '*'
	}
	self.print("%s%s %c%s%c", before, text, mark, shown, self.end)
	return nil
}

// Writes the number of cksum's old kinds, with the file's size.
func (self *digestCall) writeChecksum(ctx context.Context, name string, isNamed bool) error {
	sum := map[string]checksum{"bsd": &bsdSum{}, "sysv": &sysvSum{}, "crc": &posixSum{}, "crc32b": &tableSum{}}[self.kind.name]
	length, err := self.read(ctx, name, sum)
	if err != nil {
		return err
	}
	value := sum.value(length)
	if self.isRaw {
		content := binary.BigEndian.AppendUint32(nil, value)
		if self.kind.name == "bsd" || self.kind.name == "sysv" {
			content = content[2:]
		}
		_, err := self.Stdout.Write(content)
		return err
	}
	shown := ""
	if isNamed {
		shown = " " + name
	}
	switch self.kind.name {
	case "bsd":
		self.print("%05d %5d%s%c", value, (length+1023)/1024, shown, self.end)
	case "sysv":
		self.print("%d %d%s%c", value, (length+511)/512, shown, self.end)
	default:
		self.print("%d %d%s%c", value, length, shown, self.end)
	}
	return nil
}

// A number that is made of a file's bytes, and for cksum of its length too.
type checksum interface {
	io.Writer
	value(length int64) uint32
}

type bsdSum struct{ sum uint16 }

func (self *bsdSum) Write(data []byte) (int, error) {
	for _, c := range data {
		self.sum = self.sum>>1 | self.sum<<15
		self.sum += uint16(c)
	}
	return len(data), nil
}

func (self *bsdSum) value(int64) uint32 { return uint32(self.sum) }

type sysvSum struct{ sum uint32 }

func (self *sysvSum) Write(data []byte) (int, error) {
	for _, c := range data {
		self.sum += uint32(c)
	}
	return len(data), nil
}

func (self *sysvSum) value(int64) uint32 {
	sum := self.sum&0xffff + self.sum>>16
	return sum&0xffff + sum>>16
}

type posixSum struct {
	table [256]uint32
	sum   uint32
}

func (self *posixSum) Write(data []byte) (int, error) {
	if self.table[1] == 0 {
		for i := range self.table {
			value := uint32(i) << 24
			for range 8 {
				if value&(1<<31) != 0 {
					value = value<<1 ^ 0x04c11db7
				} else {
					value <<= 1
				}
			}
			self.table[i] = value
		}
	}
	for _, c := range data {
		self.sum = self.sum<<8 ^ self.table[byte(self.sum>>24)^c]
	}
	return len(data), nil
}

func (self *posixSum) value(length int64) uint32 {
	digits := []byte{}
	for left := length; left != 0; left >>= 8 {
		digits = append(digits, byte(left))
	}
	self.Write(digits)
	return ^self.sum
}

type tableSum struct{ sum uint32 }

func (self *tableSum) Write(data []byte) (int, error) {
	self.sum = crc32.Update(self.sum, crc32.IEEETable, data)
	return len(data), nil
}

func (self *tableSum) value(int64) uint32 { return self.sum }

// One line of a list: the digest a file should have.
type digestLine struct {
	kind   *digestKind
	size   int
	digest string
	name   string
}

func (self *digestLine) isRight(sum []byte) bool {
	if len(self.digest) == base64.StdEncoding.EncodedLen(self.size) {
		return self.digest == base64.StdEncoding.EncodeToString(sum)
	}
	return strings.EqualFold(self.digest, hex.EncodeToString(sum))
}

// Reads a line of a list, or answers nil where it is none.
func (self *digestCall) line(text string) *digestLine {
	text = strings.TrimLeft(text, " \t")
	escaped := strings.HasPrefix(text, `\`)
	text = strings.TrimPrefix(text, `\`)
	name := func(shown string) (string, bool) {
		if !escaped {
			return shown, true
		}
		plain := strings.Builder{}
		for i := 0; i < len(shown); i++ {
			if shown[i] == '\\' {
				i += 1
				at := -1
				if i < len(shown) {
					at = strings.IndexByte(`\nr`, shown[i])
				}
				if at < 0 {
					return "", false
				}
				plain.WriteByte("\\\n\r"[at])
				continue
			}
			plain.WriteByte(shown[i])
		}
		return plain.String(), true
	}
	one := &digestLine{kind: self.kind, size: self.size}
	tag := text[:len(text)-len(strings.TrimLeft(text, "ABCDEFGHIJKLMNOPQRSTUVWXYZb0123456789"))]
	if self.isAny {
		for i := range digestKinds {
			if digestKinds[i].tag == tag {
				if self.isKindGiven && self.kind != &digestKinds[i] {
					return nil
				}
				one.kind, one.size = &digestKinds[i], digestKinds[i].size
			}
		}
	}
	isDigest := func(digest string) bool {
		if self.isAny && len(digest) == base64.StdEncoding.EncodedLen(one.size) {
			_, err := base64.StdEncoding.DecodeString(digest)
			return err == nil
		}
		_, err := hex.DecodeString(digest)
		return err == nil && len(digest) == 2*one.size
	}
	if rest, ok := strings.CutPrefix(text, one.kind.tag); ok && one.kind.make != nil {
		if length, ok := strings.CutPrefix(rest, "-"); ok && one.kind.name == "blake2b" {
			end := len(length) - len(strings.TrimLeft(length, "0123456789"))
			bits, err := strconv.Atoi(length[:end])
			if err != nil || bits < 8 || 8*one.kind.size < bits || bits%8 != 0 {
				return nil
			}
			one.size, rest = bits/8, length[end:]
		} else if one.kind.name == "blake2b" {
			one.size = one.kind.size
		}
		rest = strings.TrimPrefix(rest, " ")
		at := strings.LastIndexByte(rest, ')')
		if !strings.HasPrefix(rest, "(") || at < 0 {
			return nil
		}
		digest, ok := strings.CutPrefix(strings.TrimLeft(rest[at+1:], " \t"), "=")
		one.digest = strings.TrimLeft(digest, " \t")
		if !ok || !isDigest(one.digest) {
			return nil
		}
		if one.name, ok = name(rest[1:at]); !ok {
			return nil
		}
		return one
	}
	at := strings.IndexAny(text, " \t")
	if at < 0 || at+1 == len(text) || one.kind.make == nil || self.isAny && !self.isKindGiven {
		return nil
	}
	if one.digest = text[:at]; one.kind.name == "blake2b" {
		if one.size = len(one.digest) / 2; one.size < 1 || one.kind.size < one.size {
			return nil
		}
	}
	if !isDigest(one.digest) {
		return nil
	}
	rest := text[at+1:]
	if len(rest) == 1 || rest[0] != ' ' && rest[0] != '*' {
		// one space, as BSD's -r has it, and only where every line does
		if self.reversed == 0 {
			return nil
		}
		self.reversed = 1
	} else if self.reversed != 1 {
		self.reversed, rest = 0, rest[1:]
	}
	var ok bool
	if one.name, ok = name(rest); !ok {
		return nil
	}
	return one
}

// Checks the files of a list, and answers whether all is well.
func (self *digestCall) check(ctx context.Context, list string) bool {
	shown := quoteName(list)
	if list == "-" {
		shown = "'standard input'"
	}
	if info, err := self.Files.Stat(ctx, self.Path(list)); list != "-" && err == nil && info.IsDir() {
		self.Fail("%s: read error", shown)
		return false
	}
	reader, err := self.openInput(ctx, list)
	if err != nil {
		self.FailFile(list, err)
		return false
	}
	defer reader.Close()
	number, badCount, failedCount, missingCount, goodCount, isAnyLine := 0, 0, 0, 0, 0, false
	err = self.lines(reader, '\n').each(func(line []byte, _ bool) error {
		if number += 1; ctx.Err() != nil {
			return ctx.Err()
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 || line[0] == '#' {
			return nil
		}
		one := self.line(string(line))
		if one == nil || list == "-" && one.name == "-" {
			badCount += 1
			if self.isWarn {
				self.Fail("%s: %d: improperly formatted %s checksum line", shown, number, self.kind.tag)
			}
			return nil
		}
		isAnyLine = true
		name, isEscaped := escapeSumName(one.name)
		if isEscaped {
			name = `\` + name
		}
		sum, err := self.digest(ctx, one.name, one.kind, one.size)
		switch {
		case err != nil && self.isIgnoring && errors.Is(err, fs.ErrNotExist):
		case err != nil:
			missingCount += 1
			self.FailFile(one.name, err)
			if !self.isStatus {
				self.print("%s: FAILED open or read\n", name)
			}
		case one.isRight(sum):
			goodCount += 1
			if !self.isStatus && !self.isQuiet {
				self.print("%s: OK\n", name)
			}
		default:
			failedCount += 1
			if !self.isStatus {
				self.print("%s: FAILED\n", name)
			}
		}
		return nil
	})
	if err != nil {
		self.FailFile(list, err)
		return false
	}
	if !isAnyLine {
		self.Fail("%s: no properly formatted checksum lines found", shown)
		return false
	}
	for _, one := range []struct {
		count     int
		one, many string
	}{{badCount, "line is improperly formatted", "lines are improperly formatted"}, {missingCount, "listed file could not be read", "listed files could not be read"},
		{failedCount, "computed checksum did NOT match", "computed checksums did NOT match"}} {
		text := one.many
		if one.count == 1 {
			text = one.one
		}
		if one.count != 0 && !self.isStatus {
			self.Fail("WARNING: %d %s", one.count, text)
		}
	}
	if goodCount == 0 && self.isIgnoring {
		self.Fail("%s: no file was verified", shown)
	}
	return goodCount != 0 && failedCount+missingCount == 0 && !(self.isStrict && badCount != 0)
}

// Perl's shasum, which a Mac has in place of sha256sum: -a names the sum, and a list says it by the length of its
// digests.
func shasum(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "a:bctqsSw", long: map[string]string{"algorithm=": "a", "binary": "b", "check": "c", "text": "t", "warn": "w", "tag": "tag", "quiet": "q", "status": "s",
		"strict": "S", "ignore-missing": "ignore"}})
	if parsed == nil {
		return status
	}
	kind := digestNamed("sha" + parsed.value("a", "1"))
	if kind == nil {
		return call.Fail("Unrecognized algorithm")
	}
	names := map[string]string{"q": "quiet", "s": "status", "S": "strict"}
	given := []option{}
	for _, one := range parsed.given {
		if name := names[one.name]; name != "" {
			one.name = name
		}
		if one.name != "a" {
			given = append(given, one)
		}
	}
	if list := parsed.operands; parsed.has("c") && !parsed.has("a") && 0 < len(list) {
		if content, err := call.scriptFile(ctx, list[0]); err == nil {
			for _, line := range strings.Split(content, "\n") {
				digest, _, _ := strings.Cut(line, " ")
				for i := range digestKinds {
					if one := &digestKinds[i]; strings.HasPrefix(one.name, "sha") && 2*one.size == len(digest) {
						kind = one
					}
				}
			}
		}
	}
	return (&digestCall{Call: call, kind: kind}).command(ctx, &options{given: given, operands: parsed.operands})
}

func blockSum(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "rs", long: map[string]string{"sysv": "s"}})
	if parsed == nil {
		return status
	}
	kind := "bsd"
	if parsed.last("r", "s") == "s" {
		kind = "sysv"
	}
	return (&digestCall{Call: call, kind: &digestKind{name: kind}}).command(ctx, &options{operands: parsed.operands})
}

// SM3, the digest of the Chinese standard GB/T 32905, which cksum knows.
type sm3 struct {
	state  [8]uint32
	block  []byte
	length uint64
}

func newSm3() hash.Hash {
	sum := &sm3{}
	sum.Reset()
	return sum
}

func (self *sm3) Reset() {
	*self = sm3{state: [8]uint32{0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e}}
}

func (self *sm3) Size() int      { return 32 }
func (self *sm3) BlockSize() int { return 64 }

func (self *sm3) Write(data []byte) (int, error) {
	self.length += uint64(len(data))
	self.block = append(self.block, data...)
	for 64 <= len(self.block) {
		self.add(self.block[:64])
		self.block = self.block[64:]
	}
	self.block = bytes.Clone(self.block)
	return len(data), nil
}

func (self *sm3) Sum(before []byte) []byte {
	last := &sm3{state: self.state}
	rest := append(bytes.Clone(self.block), 0x80)
	for len(rest)%64 != 56 {
		rest = append(rest, 0)
	}
	last.Write(binary.BigEndian.AppendUint64(rest, 8*self.length))
	for _, word := range last.state {
		before = binary.BigEndian.AppendUint32(before, word)
	}
	return before
}

func (self *sm3) add(block []byte) {
	turn := func(word uint32, count int) uint32 { return word<<(count&31) | word>>(32-count&31) }
	words := [68]uint32{}
	for i := range 16 {
		words[i] = binary.BigEndian.Uint32(block[4*i:])
	}
	for i := 16; i < len(words); i++ {
		mixed := words[i-16] ^ words[i-9] ^ turn(words[i-3], 15)
		words[i] = mixed ^ turn(mixed, 15) ^ turn(mixed, 23) ^ turn(words[i-13], 7) ^ words[i-6]
	}
	a, b, c, d, e, f, g, h := self.state[0], self.state[1], self.state[2], self.state[3], self.state[4], self.state[5], self.state[6], self.state[7]
	for i := range 64 {
		constant, first, second := uint32(0x79cc4519), a^b^c, e^f^g
		if 16 <= i {
			constant, first, second = 0x7a879d8a, a&b|a&c|b&c, e&f|^e&g
		}
		part := turn(turn(a, 12)+e+turn(constant, i%32), 7)
		left := first + d + (part ^ turn(a, 12)) + (words[i] ^ words[i+4])
		right := second + h + part + words[i]
		a, b, c, d = left, a, turn(b, 9), c
		e, f, g, h = right^turn(right, 9)^turn(right, 17), e, turn(f, 19), g
	}
	for i, word := range []uint32{a, b, c, d, e, f, g, h} {
		self.state[i] ^= word
	}
}
