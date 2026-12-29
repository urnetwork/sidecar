//go:build !js

package bash

import (
	"errors"
	"io"
	"os"
	"sync"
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
// can tell the file behind it, and why there is nothing more to read. With waits set, it is read once somebody reads.
func (self *shell) openInputFile(name string, file File, waits bool) (io.ReadWriteCloser, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	input, begun := &inputFile{name: name, stream: reader, given: reader}, &sync.Once{}
	end := func() {
		_ = file.Close()
		_ = writer.Close()
	}
	input.start = func() {
		begun.Do(func() {
			go func() {
				defer end()
				// it ends with the file, or with the reader once the statement is over
				if _, err := io.Copy(writer, file); err != nil {
					input.fail(err)
				}
			}()
		})
	}
	input.drop = func() { begun.Do(end) }
	self.addInput(input)
	if !waits {
		input.start()
	}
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
