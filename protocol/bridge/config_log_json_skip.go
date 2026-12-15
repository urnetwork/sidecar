package bridge

import (
	"strconv"
	"unicode/utf8"
)

// ReadObjectFields reads an extensible object. Names beyond fieldByteCount
// arrive as empty strings so a consumer can skip unknown values in a fixed
// working set. The caller can choose how to handle repeated members.
func (self *ConfigLogJSONReader) ReadObjectFields(fieldByteCount int, field func(string) error) error {
	return self.readObject(func() (string, error) {
		return self.readFieldString(fieldByteCount)
	}, field)
}

func (self *ConfigLogJSONReader) readFieldString(byteCount int) (string, error) {
	if err := self.expect('"'); err != nil {
		return "", err
	}
	var field []byte
	tooLong := false
	for {
		b, err := self.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '"' {
			if tooLong {
				return "", nil
			}
			return string(field), nil
		}
		if b < ' ' {
			return "", ErrConfigLogJSON
		}
		var encoded [utf8.UTFMax]byte
		encoded[0] = b
		size := 1
		if b == '\\' {
			escaped, err := self.Peek(1)
			if err != nil {
				return "", err
			}
			if escaped[0] == 'u' {
				var hex [5]byte
				for i := range hex {
					hex[i], err = self.ReadByte()
					if err != nil {
						return "", err
					}
				}
				value, err := strconv.ParseUint(string(hex[1:]), 16, 16)
				if err != nil {
					return "", ErrConfigLogJSON
				}
				size = utf8.EncodeRune(encoded[:], rune(value))
			} else {
				b, err := (&configLogJSONString{input: self.Reader}).escapedByte()
				if err != nil {
					return "", err
				}
				encoded[0] = b
			}
		}
		if byteCount-len(field) < size {
			tooLong = true
		}
		if !tooLong {
			field = append(field, encoded[:size]...)
		}
	}
}

// SkipValue validates an unknown JSON member without retaining its contents.
func (self *ConfigLogJSONReader) SkipValue() error {
	const (
		arrayStart  byte = '['
		arrayComma  byte = ']'
		objectStart byte = '{'
		objectComma byte = '}'
	)
	first, err := self.skipValueStart()
	if err != nil || first == 0 {
		return err
	}
	if self.depth >= configLogJSONMaxDepth {
		return ErrConfigLogJSON
	}
	var containers [configLogJSONMaxDepth]byte
	containers[0] = first
	for depth := 1; depth != 0; {
		container := containers[depth-1]
		next, err := self.next()
		if err != nil {
			return err
		}
		object := container == objectStart || container == objectComma
		end := byte(']')
		if object {
			end = '}'
		}
		if next == end {
			depth--
			continue
		}
		if container == arrayStart || container == objectStart {
			if err := self.UnreadByte(); err != nil {
				return err
			}
		} else if next != ',' {
			return ErrConfigLogJSON
		}
		if object {
			if _, err := self.readFieldString(0); err != nil {
				return err
			}
			if err := self.expect(':'); err != nil {
				return err
			}
			containers[depth-1] = objectComma
		} else {
			containers[depth-1] = arrayComma
		}
		child, err := self.skipValueStart()
		if err != nil {
			return err
		}
		if child != 0 {
			if self.depth+depth >= len(containers) {
				return ErrConfigLogJSON
			}
			containers[depth] = child
			depth++
		}
	}
	return nil
}

// Reads a scalar or opens a container for SkipValue's iterative walk.
func (self *ConfigLogJSONReader) skipValueStart() (byte, error) {
	next, err := self.next()
	if err != nil {
		return 0, err
	}
	switch next {
	case 'n':
		return 0, self.literal("ull")
	case 't':
		return 0, self.literal("rue")
	case 'f':
		return 0, self.literal("alse")
	case '{', '[':
		return next, nil
	}
	if err := self.UnreadByte(); err != nil {
		return 0, err
	}
	if next == '"' {
		_, err := self.readFieldString(0)
		return 0, err
	}
	return 0, self.skipNumber()
}

func (self *ConfigLogJSONReader) skipNumber() error {
	peek := func() byte {
		value, _ := self.Peek(1)
		if len(value) == 0 {
			return 0
		}
		return value[0]
	}
	skip := func() { _, _ = self.Discard(1) }
	digits := func() bool {
		found := false
		for b := peek(); '0' <= b && b <= '9'; b = peek() {
			skip()
			found = true
		}
		return found
	}
	if peek() == '-' {
		skip()
	}
	if peek() == '0' {
		skip()
	} else if !digits() {
		return ErrConfigLogJSON
	}
	if peek() == '.' {
		skip()
		if !digits() {
			return ErrConfigLogJSON
		}
	}
	if b := peek(); b == 'e' || b == 'E' {
		skip()
		if b := peek(); b == '-' || b == '+' {
			skip()
		}
		if !digits() {
			return ErrConfigLogJSON
		}
	}
	return nil
}
