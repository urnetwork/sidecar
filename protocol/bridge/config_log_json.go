package bridge

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io"
	"strconv"
)

// ErrConfigLogJSON identifies malformed authorization log framing.
var ErrConfigLogJSON = errors.New("invalid config log JSON")

// encoding/json's nesting limit counts all open objects and arrays, including
// those that surround a skipped field.
const configLogJSONMaxDepth = 10_000

// ConfigLogJSONReader reads fixed-schema authorization messages and streams
// their quoted base64 values. Create one reader for the complete HTTP body.
type ConfigLogJSONReader struct {
	*bufio.Reader
	depth int
}

func NewConfigLogJSONReader(body io.Reader) *ConfigLogJSONReader {
	return &ConfigLogJSONReader{Reader: bufio.NewReader(body)}
}

func (self *ConfigLogJSONReader) next() (byte, error) {
	for {
		b, err := self.ReadByte()
		if err != nil {
			return 0, err
		}
		switch b {
		case ' ', '\t', '\r', '\n':
		default:
			return b, nil
		}
	}
}

func (self *ConfigLogJSONReader) expect(expected byte) error {
	b, err := self.next()
	if err != nil {
		return err
	}
	if b != expected {
		return ErrConfigLogJSON
	}
	return nil
}

func (self *ConfigLogJSONReader) ReadObject(fieldByteCount int, field func(string) error) error {
	seen := map[string]bool{}
	return self.readObject(func() (string, error) {
		return self.ReadString(fieldByteCount)
	}, func(name string) error {
		if seen[name] {
			return ErrConfigLogJSON
		}
		seen[name] = true
		return field(name)
	})
}

func (self *ConfigLogJSONReader) readObject(readName func() (string, error), field func(string) error) error {
	if err := self.expect('{'); err != nil {
		return err
	}
	if self.depth >= configLogJSONMaxDepth {
		return ErrConfigLogJSON
	}
	self.depth++
	defer func() { self.depth-- }()
	next, err := self.next()
	if err != nil || next == '}' {
		return err
	}
	if err := self.UnreadByte(); err != nil {
		return err
	}
	for {
		name, err := readName()
		if err != nil {
			return err
		}
		if err := self.expect(':'); err != nil {
			return err
		}
		if err := field(name); err != nil {
			return err
		}
		next, err := self.next()
		if err != nil || next == '}' {
			return err
		}
		if next != ',' {
			return ErrConfigLogJSON
		}
	}
}

func (self *ConfigLogJSONReader) ReadUint64() (uint64, error) {
	var digits [20]byte // the longest decimal uint64
	first, err := self.next()
	if err != nil {
		return 0, err
	}
	if err := self.UnreadByte(); err != nil {
		return 0, err
	}
	count := 0
	for {
		b, err := self.ReadByte()
		if err != nil {
			return 0, err
		}
		if b < '0' || b > '9' {
			if err := self.UnreadByte(); err != nil {
				return 0, err
			}
			break
		}
		if count == len(digits) || (first == '0' && count != 0) {
			return 0, ErrConfigLogJSON
		}
		digits[count] = b
		count++
	}
	return strconv.ParseUint(string(digits[:count]), 10, 64)
}

func (self *ConfigLogJSONReader) literal(suffix string) error {
	for i := range len(suffix) {
		b, err := self.ReadByte()
		if err != nil {
			return err
		}
		if b != suffix[i] {
			return ErrConfigLogJSON
		}
	}
	return nil
}

func (self *ConfigLogJSONReader) ReadBool() (bool, error) {
	b, err := self.next()
	if err != nil {
		return false, err
	}
	switch b {
	case 't':
		return true, self.literal("rue")
	case 'f':
		return false, self.literal("alse")
	default:
		return false, ErrConfigLogJSON
	}
}

// ReadNull consumes a null value, or leaves the other kind of value unread.
func (self *ConfigLogJSONReader) ReadNull() (bool, error) {
	b, err := self.next()
	if err != nil {
		return false, err
	}
	if b != 'n' {
		return false, self.UnreadByte()
	}
	return true, self.literal("ull")
}

func (self *ConfigLogJSONReader) ReadArray(read func() error) error {
	if empty, err := self.ReadNull(); err != nil || empty {
		return err
	}
	if err := self.expect('['); err != nil {
		return err
	}
	if self.depth >= configLogJSONMaxDepth {
		return ErrConfigLogJSON
	}
	self.depth++
	defer func() { self.depth-- }()
	next, err := self.next()
	if err != nil || next == ']' {
		return err
	}
	if err := self.UnreadByte(); err != nil {
		return err
	}
	for {
		if err := read(); err != nil {
			return err
		}
		next, err = self.next()
		if err != nil || next == ']' {
			return err
		}
		if next != ',' {
			return ErrConfigLogJSON
		}
	}
}

// ReadBase64 opens one decoded string. Read it to EOF before the next member.
func (self *ConfigLogJSONReader) ReadBase64() (io.Reader, error) {
	value, err := self.quoted()
	if err != nil {
		return nil, err
	}
	return base64.NewDecoder(base64.StdEncoding, &configLogBase64Text{value: value}), nil
}

type configLogBase64Text struct {
	value   io.Reader
	padding int
}

func (self *configLogBase64Text) Read(p []byte) (int, error) {
	size, err := self.value.Read(p)
	for i, b := range p[:size] {
		switch b {
		case '\r', '\n':
		case '=':
			self.padding++
			if 2 < self.padding {
				return i, ErrConfigLogJSON
			}
		default:
			// A base64 stream ends at its padding even when the next bytes
			// arrive in another decoder read.
			if self.padding != 0 {
				return i, ErrConfigLogJSON
			}
		}
	}
	return size, err
}

func (self *ConfigLogJSONReader) End() error {
	if _, err := self.next(); err != io.EOF {
		if err != nil {
			return err
		}
		return ErrConfigLogJSON
	}
	return nil
}

func (self *ConfigLogJSONReader) quoted() (*configLogJSONString, error) {
	if err := self.expect('"'); err != nil {
		return nil, err
	}
	return &configLogJSONString{input: self.Reader}, nil
}

func (self *ConfigLogJSONReader) ReadString(byteCount int) (string, error) {
	value, err := self.quoted()
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(value, int64(byteCount)+1))
	if err != nil {
		return "", err
	}
	if len(data) > byteCount {
		return "", ErrConfigLogJSON
	}
	return string(data), nil
}

func (self *ConfigLogJSONReader) ReadBytes(byteCount int) ([]byte, error) {
	value, err := self.ReadBase64()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(value, int64(byteCount)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > byteCount {
		return nil, ErrConfigLogJSON
	}
	return data, nil
}

// The quoted fields use ASCII. Accept its JSON escapes, including escaped
// slashes and CR/LF that the standard base64 decoder ignores.
type configLogJSONString struct {
	input *bufio.Reader
	done  bool
}

func (self *configLogJSONString) Read(p []byte) (int, error) {
	if self.done {
		return 0, io.EOF
	}
	for i := range p {
		b, err := self.input.ReadByte()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return i, err
		}
		switch {
		case b == '"':
			self.done = true
			return i, io.EOF
		case b == '\\':
			b, err = self.escapedByte()
			if err != nil {
				return i, err
			}
		case b < ' ' || b >= 0x80:
			return i, ErrConfigLogJSON
		}
		p[i] = b
	}
	return len(p), nil
}

func (self *configLogJSONString) escapedByte() (byte, error) {
	b, err := self.input.ReadByte()
	if err != nil {
		return 0, err
	}
	switch b {
	case '"', '\\', '/':
		return b, nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 't':
		return '\t', nil
	case 'u':
		var encoded [4]byte
		if _, err := io.ReadFull(self.input, encoded[:]); err != nil {
			return 0, err
		}
		value, err := strconv.ParseUint(string(encoded[:]), 16, 7)
		if err != nil {
			return 0, ErrConfigLogJSON
		}
		return byte(value), nil
	default:
		return 0, ErrConfigLogJSON
	}
}
