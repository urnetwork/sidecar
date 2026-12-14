package bridge

import "io"

// ReadByteArray opens the legacy JSON numeric form of a byte string. A
// null element leaves the previous byte at that position, or zero where
// there was none. A non-array is left unread.
func (self *ConfigLogJSONReader) ReadByteArray(previous io.ReaderAt) (io.Reader, bool, error) {
	next, err := self.next()
	if err != nil {
		return nil, false, err
	}
	if next != '[' {
		return nil, false, self.UnreadByte()
	}
	// This leaf array admits only byte values and null.
	if self.depth >= configLogJSONMaxDepth {
		return nil, true, ErrConfigLogJSON
	}
	return &configLogByteArray{wire: self, previous: previous}, true, nil
}

type configLogByteArray struct {
	wire     *ConfigLogJSONReader
	previous io.ReaderAt
	at       int64
	err      error
}

func (self *configLogByteArray) Read(p []byte) (int, error) {
	if self.err != nil {
		return 0, self.err
	}
	for i := range p {
		b, err := self.next()
		if err != nil {
			self.err = err
			return i, err
		}
		p[i] = b
		self.at++
	}
	return len(p), nil
}

func (self *configLogByteArray) next() (byte, error) {
	next, err := self.wire.next()
	if err != nil {
		return 0, configLogByteArrayReadError(err)
	}
	if next == ']' {
		return 0, io.EOF
	}
	if self.at == 0 {
		if err := self.wire.UnreadByte(); err != nil {
			return 0, err
		}
	} else if next != ',' {
		return 0, ErrConfigLogJSON
	}
	skip, err := self.wire.ReadNull()
	if err != nil {
		return 0, configLogByteArrayReadError(err)
	}
	if skip {
		var value [1]byte
		if self.previous != nil {
			if _, err := self.previous.ReadAt(value[:], self.at); err != nil && err != io.EOF {
				return 0, err
			}
		}
		return value[0], nil
	}
	value, err := self.wire.ReadUint64()
	if err != nil {
		return 0, configLogByteArrayReadError(err)
	}
	if value > 255 {
		return 0, ErrConfigLogJSON
	}
	return byte(value), nil
}

func configLogByteArrayReadError(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
