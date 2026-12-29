//go:build !js

package bash

import (
	"errors"
	"io"
	"os"
)

// A script's own standard input as a file, which the interpreter then takes as it is. Of any other reader it would make a
// pipe that nobody else can tell from a command's.
func openOwnInput(stdin io.Reader) (io.Reader, error) {
	if file, ok := stdin.(*os.File); ok {
		return file, nil
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	go func() {
		// it ends with the input, or with the reader once the script is over
		_, _ = io.Copy(writer, stdin)
		_ = writer.Close()
	}()
	return reader, nil
}

// A redirection's file as the interpreter takes one, a pipe that it is copied into. The pipe is ours, so that a command
// can tell the file behind it, and why there is nothing more to read.
func (self *shell) openInputFile(name string, file File) (io.ReadWriteCloser, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	input := &inputFile{name: name, stream: reader, given: reader}
	self.addInput(input)
	go func() {
		// it ends with the file, or with the reader once the statement is over
		if _, err := io.Copy(writer, file); err != nil {
			input.fail(err)
		}
		_ = file.Close()
		_ = writer.Close()
	}()
	return reader, nil
}

func isClosedInput(stream io.Reader) bool {
	file, ok := stream.(*os.File)
	if !ok {
		return false
	}
	_, err := file.Stat()
	return errors.Is(err, os.ErrClosed)
}

// Whether an output is the interpreter's end of a pipe.
func isPipeEnd(stdout io.Writer) bool {
	_, ok := stdout.(*os.File)
	return ok
}
