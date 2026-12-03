//go:build linux && ur_enclave

// The scratch volume's runner (enclave_scratch.go's EnclaveScratchRunner), built only into ur's enclave build: each of
// the plan's commands as a process of the image's tools, run by its absolute path with an empty environment, its keys
// through pipes alone. The crypt key is written into a pipe whose read end is the process's stdin, and the integrity key
// into another whose read end is its descriptor 3 (ExtraFiles[0]), each written whole and its write end closed before
// the process starts, so a key never sits in argv, the environment or a file, and a pipe's buffer holds it without the
// writer waiting. The tools' own words on a failure reach the error, trimmed; they never echo a key.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Gives the volume this leg's runner.
func init() {
	enclaveScratchBuildRunner = func(settings *EnclaveScratchSettings) EnclaveScratchRunner {
		return &enclaveScratchProcessRunner{settings: settings}
	}
}

// The tools as processes. Safe for concurrent use: each run is its own process.
type enclaveScratchProcessRunner struct {
	settings *EnclaveScratchSettings
}

// A pipe holding key, its write end closed: the read end, for the process, which the caller closes once it started.
func enclaveScratchKeyPipe(key []byte) (*os.File, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	_, writeErr := writer.Write(key)
	closeErr := writer.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		reader.Close()
		return nil, err
	}
	return reader, nil
}

// See EnclaveScratchRunner.
func (self *enclaveScratchProcessRunner) Run(ctx context.Context, argv []string, stdinKey []byte, descriptorKey []byte) error {
	if len(argv) == 0 {
		return errors.New("no command")
	}
	command := exec.CommandContext(ctx, argv[0], argv[1:]...)
	command.Env = []string{}
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if stdinKey != nil {
		stdin, err := enclaveScratchKeyPipe(stdinKey)
		if err != nil {
			return err
		}
		defer stdin.Close()
		command.Stdin = stdin
	}
	if descriptorKey != nil {
		descriptor, err := enclaveScratchKeyPipe(descriptorKey)
		if err != nil {
			return err
		}
		defer descriptor.Close()
		// ExtraFiles[0] is the child's descriptor 3 (enclaveScratchKeyDescriptor)
		command.ExtraFiles = []*os.File{descriptor}
	}
	if err := command.Run(); err != nil {
		said := strings.TrimSpace(stderr.String())
		if max(self.settings.CommandOutputMaxByteCount, 0) < len(said) {
			said = said[:max(self.settings.CommandOutputMaxByteCount, 0)]
		}
		return fmt.Errorf("%s: %w: %s", argv[0], err, said)
	}
	return nil
}
