package bash

import "io"

// The interpreter puts a struct around it, and no pipe.
func openOwnInput(stdin io.Reader) (io.Reader, error) { return stdin, nil }

// A redirection's file as it is.
func (self *shell) openInputFile(name string, file File, _ bool) (io.ReadWriteCloser, error) {
	given := &redirectedInput{inputFile: &inputFile{name: name, stream: file}, file: file}
	given.given = given
	return given, nil
}

func isClosedInput(io.Reader) bool { return false }

// Whether an output is the interpreter's end of a pipe.
func isPipeEnd(stdout io.Writer) bool {
	_, ok := stdout.(*io.PipeWriter)
	return ok
}
