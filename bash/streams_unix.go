//go:build unix

package bash

import (
	"io"
	"os"
	"syscall"
)

// The same input once more, which reads on where the other one is.
func doubleInput(file *os.File) (io.ReadWriteCloser, error) {
	connection, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	number, doubleErr := 0, error(nil)
	if err := connection.Control(func(fd uintptr) { number, doubleErr = syscall.Dup(int(fd)) }); err != nil {
		return nil, err
	}
	if doubleErr != nil {
		return nil, doubleErr
	}
	syscall.CloseOnExec(number)
	return os.NewFile(uintptr(number), file.Name()), nil
}

// Whether the interpreter has closed an input that stood for another.
func isClosedInput(input any) bool {
	file, ok := input.(*os.File)
	if !ok {
		return false
	}
	connection, err := file.SyscallConn()
	return err != nil || connection.Control(func(uintptr) {}) != nil
}

// An input that commands take turns to read.
func (self *script) standing(reader io.Reader) io.Reader {
	switch reader.(type) {
	case *os.File, folderInput, *closedStream:
		return reader
	}
	file, err := openOwnInput(reader)
	if err != nil {
		return reader
	}
	return file
}

// The two ends of a pipe as streams.
func newStreams() (reader *stream, writer *stream, err error) {
	input, output, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	return &stream{reader: input, shared: (&sharedFile{file: input}).use()}, &stream{writer: output, shared: (&sharedFile{file: output}).use()}, nil
}
