package bash

import (
	"bufio"
	"bytes"
	"io"
)

// Lines of an input, each with its end where it has one, as commands that work by lines take them.
type lineReader struct {
	reader *bufio.Reader
	// The script's own input from a file, which gets back what was read of it and not used.
	shared    *sharedInput
	end       byte
	byteCount int
}

func (self *Call) lines(reader io.Reader, end byte) *lineReader {
	made := &lineReader{reader: bufio.NewReaderSize(reader, self.Settings.CopyByteCount), end: end, byteCount: self.Settings.LineByteCount}
	if input, ok := reader.(standardInput); ok {
		made.shared, _ = input.Reader.(*sharedInput)
	}
	return made
}

// Gives a file that is standard input back what was read ahead, line first, for the command that reads on.
func (self *lineReader) giveBack(line []byte) {
	if self.shared != nil {
		ahead, _ := self.reader.Peek(self.reader.Buffered())
		self.shared.giveBack(append(bytes.Clone(line), ahead...))
	}
}

// The next line without its end, and whether it had one. io.EOF after the last. The bytes are the caller's to keep.
func (self *lineReader) next() (line []byte, ended bool, err error) {
	for {
		part, err := self.reader.ReadSlice(self.end)
		line = append(line, part...)
		if self.byteCount < len(line) {
			return nil, false, errLineLimit
		}
		switch err {
		case nil:
			return line[:len(line)-1], true, nil
		case bufio.ErrBufferFull:
			continue
		case io.EOF:
			if len(line) == 0 {
				return nil, false, io.EOF
			}
			return line, false, nil
		}
		return nil, false, err
	}
}

// Calls visit with each line.
func (self *lineReader) each(visit func(line []byte, ended bool) error) error {
	for {
		line, ended, err := self.next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := visit(line, ended); err != nil {
			self.giveBack(nil)
			return err
		}
	}
}

// All of an input, up to what a command may hold.
func (self *Call) hold(reader io.Reader) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(reader, self.Settings.HoldByteCount+1))
	if err != nil {
		return nil, err
	}
	if self.Settings.HoldByteCount < int64(len(content)) {
		return nil, errHoldLimit
	}
	return content, nil
}

// The lines of content without their ends, and whether the last had one.
func splitLines(content []byte, end byte) (lines [][]byte, ended bool) {
	if len(content) == 0 {
		return nil, true
	}
	ended = content[len(content)-1] == end
	if ended {
		content = content[:len(content)-1]
	}
	return bytes.Split(content, []byte{end}), ended
}
