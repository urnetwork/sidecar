//go:build !unix

package bash

import (
	"io"
	"os"
)

// The same input, which the statement that has it doesn't close.
func doubleInput(file *os.File) (io.ReadWriteCloser, error) {
	return &inputFile{Reader: file}, nil
}

// Without it, an input is kept until its script ends.
func isClosedInput(any) bool { return false }

func (self *script) standing(reader io.Reader) io.Reader { return reader }

// The two ends of a pipe as streams. Several have the one that is read, so that none closes it.
func newStreams() (reader *stream, writer *stream, err error) {
	input, output := io.Pipe()
	return &stream{reader: input}, &stream{writer: output, shared: (&sharedFile{file: output}).use()}, nil
}
