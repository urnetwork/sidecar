package bash

import (
	"context"
	"strings"
)

// The name of the file that is the call's standard input, "" where it is a pipe or a device.
func (self *Call) inputFileName() string {
	if input, ok := self.Stdin.(*sharedInput); ok && !strings.HasPrefix(input.name, deviceFolder+"/") {
		return input.name
	}
	return ""
}

// The file that a redirection gave as the call's standard output, or nil.
func (self *Call) output() *redirectedFile {
	writer := self.Stdout
	if watched, ok := writer.(*watchedOutput); ok {
		writer = watched.writer
	}
	file, _ := writer.(*redirectedFile)
	return file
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
	output := self.output()
	if output == nil || output.isHeld() || strings.HasPrefix(output.name, deviceFolder+"/") {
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
