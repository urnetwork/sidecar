package bash

import (
	"context"
	"io"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/interp"
)

// A file that a redirection gave as standard input. The interpreter's builtins and our commands each take from the same
// place in it, one after the other, as they do on a disk.
type inputFile struct {
	// The file's whole name.
	name string
	// What it is read from, and what the interpreter has for it: outside a page both are a pipe that it is copied into.
	stream io.Reader
	given  io.Reader
	// Begins to fill the pipe. It waits for somebody to read, since the command may cut or write the file before.
	start func()
	// Closes the file where nobody has read.
	drop func()

	stateLock sync.Mutex
	// Why the file couldn't be read, which is known before the stream ends.
	failure error
	// What a command took and gave back, for the next one.
	returned []byte
}

// Gives back what was read past the end of what a command means to take. The interpreter's builtins don't see it.
func (self *inputFile) unread(data []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.returned = append(slices.Clone(data), self.returned...)
}

func (self *inputFile) takeReturned(buffer []byte) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := copy(buffer, self.returned)
	self.returned = self.returned[count:]
	return count
}

func (self *inputFile) fail(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failure = err
}

func (self *inputFile) Read(buffer []byte) (int, error) {
	if count := self.takeReturned(buffer); 0 < count {
		return count, nil
	}
	if self.start != nil {
		self.start()
	}
	count, err := self.stream.Read(buffer)
	if err != io.EOF {
		return count, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failure != nil {
		return count, self.failure
	}
	return count, io.EOF
}

// Notes a redirection's file by the stream the interpreter has for it, and forgets those that are over.
func (self *shell) addInput(input *inputFile) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.streamInputs == nil {
		self.streamInputs = map[io.Reader]*inputFile{}
	}
	for stream, old := range self.streamInputs {
		if isClosedInput(stream) {
			old.drop()
			delete(self.streamInputs, stream)
		}
	}
	self.streamInputs[input.given] = input
}

// Closes the files that no command has read, once the script is over.
func (self *shell) dropInputs() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, input := range self.streamInputs {
		input.drop()
	}
}

// Lets a redirection's file flow for what reads it past us: the interpreter's own commands and functions.
func (self *script) startInput(stdin io.Reader, name string) {
	if self.commands[name] != nil && !interp.IsBuiltin(name) {
		return
	}
	if interp.IsBuiltin(name) && !slices.Contains([]string{"read", "mapfile", "readarray", "source", ".", "eval", "command", "builtin"}, name) {
		return
	}
	if input := self.inputOf(stdin); input != nil && input.start != nil {
		input.start()
	}
}

// The redirection's file behind a standard input, or nil for a pipe and for the script's own.
func (self *shell) inputOf(stdin io.Reader) *inputFile {
	if input, ok := stdin.(*inputFile); ok {
		return input
	}
	if within := reflect.ValueOf(stdin); within.Kind() == reflect.Struct {
		// what the interpreter puts around a reader in a page
		if reader := within.FieldByName("Reader"); reader.IsValid() && reader.CanInterface() {
			if input, ok := reader.Interface().(*redirectedInput); ok {
				return input.inputFile
			}
		}
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.streamInputs[stdin]
}

// A redirection's file as a page's interpreter has it.
type redirectedInput struct {
	*inputFile
	file File
}

func (self *redirectedInput) Write([]byte) (int, error) { return 0, fs.ErrPermission }
func (self *redirectedInput) Close() error              { return self.file.Close() }

// The name of the file that is the call's standard input, "" where it is a pipe or a device.
func (self *Call) inputFileName() string {
	if input, ok := self.Stdin.(*inputFile); ok && !strings.HasPrefix(input.name, deviceFolder+"/") {
		return input.name
	}
	return ""
}

// The output of a command in a pipeline. Where the reader has gone, the command ends as one does that SIGPIPE ends.
type pipeOutput struct {
	io.Writer

	stateLock sync.Mutex
	broken    bool
	// The command goes on without its reader, as tee -p does.
	ignored bool
}

func (self *pipeOutput) Write(data []byte) (int, error) {
	count, err := self.Writer.Write(data)
	if err != nil && isPipeClosed(err) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.broken = !self.ignored
	}
	return count, err
}

func (self *pipeOutput) ignore() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ignored = true
}

// Whether nobody reads the pipe any more, for a command that waits and writes nothing meanwhile.
func (self *pipeOutput) isReaderGone() bool { return self.isBroken() || isReaderGone(self.Writer) }

func (self *pipeOutput) isBroken() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.broken
}

// A command's output as it writes to it: a pipe's is watched, for this command alone.
func watchedOutput(stdout io.Writer) io.Writer {
	if outer, ok := stdout.(*pipeOutput); ok {
		return &pipeOutput{Writer: outer.Writer}
	}
	if isPipeEnd(stdout) {
		return &pipeOutput{Writer: stdout}
	}
	return stdout
}

// Whether each folder that a name goes through and out of again is there: path.Clean leaves them out.
func (self *Call) checkFolders(ctx context.Context, name string) error {
	parts := strings.Split(name, "/")
	for at, part := range parts {
		if part != ".." || at == 0 || parts[at-1] == ".." {
			continue
		}
		folder := strings.Join(parts[:at], "/")
		if folder == "" {
			continue
		}
		info, err := self.Files.Stat(ctx, self.Path(folder))
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return pathError("open", name, ErrNotDirectory)
		}
	}
	return nil
}

// Whether a file is the one that the call writes to, past its own end, so that reading it would only make it longer.
func (self *Call) isOwnOutput(ctx context.Context, name string) bool {
	output, ok := self.Stdout.(*redirectedFile)
	if !ok || strings.HasPrefix(output.name, deviceFolder+"/") {
		return false
	}
	if name == "-" {
		if name = self.inputFileName(); name == "" {
			return false
		}
	}
	input, err := self.resolve(ctx, name, 0)
	if err != nil {
		return false
	}
	if target, err := self.resolve(ctx, output.name, 0); err != nil || target != input {
		return false
	}
	if output.written.Load() {
		return true
	}
	info, err := self.Files.Stat(ctx, input)
	return err == nil && output.appends && 0 < info.Size()
}
