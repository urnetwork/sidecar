//go:build (darwin && (!ios || macos)) || (linux && !android) || windows

// The toolchain on a desktop: Go's compiler and linker as a native program, a process of its own for each call (§58.3,
// Q-WASM-9; IC-36). It starts that one program, by its path in the toolchain's folder, and nothing else.

package goapp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

type ProcessToolRunner struct {
	settings *BuildSettings
	// the toolchain's folder, with manifest.json in it
	directory string
	toolPath  string
	// where the calls' folders are made; empty for the system's
	temporaryDirectory string
}

// A runner over the toolchain unpacked in directory, whose files the caller has checked against the release.
func NewProcessToolRunner(toolchain *Toolchain, directory string, temporaryDirectory string, settings *BuildSettings) (*ProcessToolRunner, error) {
	if settings == nil {
		settings = DefaultBuildSettings()
	}
	absoluteDirectory, err := filepath.Abs(directory)
	if err != nil {
		return nil, err
	}
	for _, tool := range toolchain.Manifest.NativeTools {
		if tool.Goos != runtime.GOOS || tool.Goarch != runtime.GOARCH {
			continue
		}
		toolPath, err := toolchainPath(absoluteDirectory, tool.File)
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(toolPath); err != nil {
			return nil, err
		}
		return &ProcessToolRunner{settings: settings, directory: absoluteDirectory, toolPath: toolPath, temporaryDirectory: temporaryDirectory}, nil
	}
	return nil, fmt.Errorf("the Go toolchain has no compiler for %s/%s", runtime.GOOS, runtime.GOARCH)
}

// A path of the manifest or of a call under directory, or an error for one that leaves it.
func toolchainPath(directory string, name string) (string, error) {
	local, err := filepath.Localize(name)
	if err != nil || name == "." {
		return "", fmt.Errorf("%q is no file of a tool's folder", name)
	}
	return filepath.Join(directory, local), nil
}

func (self *ProcessToolRunner) RunTool(ctx context.Context, call *ToolCall) (*ToolResult, error) {
	callDirectory, err := os.MkdirTemp(self.temporaryDirectory, "go-app-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(callDirectory)
	for name, file := range call.PathFiles {
		if err := self.place(callDirectory, name, file); err != nil {
			return nil, err
		}
	}
	for _, name := range call.OutputPaths {
		outputPath, err := toolchainPath(callDirectory, name)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(outputPath), 0o700); err != nil {
			return nil, err
		}
	}

	command := exec.CommandContext(ctx, self.toolPath, call.Arguments...)
	command.Dir = callDirectory
	// not nil, which would hand on this process's own
	command.Env = []string{}
	stdout := &limitedBuffer{maxByteCount: self.settings.ToolOutputMaxByteCount}
	stderr := &limitedBuffer{maxByteCount: self.settings.ToolOutputMaxByteCount}
	command.Stdout, command.Stderr = stdout, stderr
	command.WaitDelay = time.Second
	err = command.Run()
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	exitErr := (*exec.ExitError)(nil)
	if err != nil && (!errors.As(err, &exitErr) || exitErr.ExitCode() < 0) {
		// it didn't start, or a signal ended it
		return nil, fmt.Errorf("Go's %s: %w", call.Arguments[0], err)
	}
	result := &ToolResult{ExitCode: command.ProcessState.ExitCode(), Stdout: stdout.content, Stderr: stderr.content, PathOutputs: map[string][]byte{}}
	for _, name := range call.OutputPaths {
		outputPath, err := toolchainPath(callDirectory, name)
		if err != nil {
			return nil, err
		}
		output, err := os.ReadFile(outputPath)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		result.PathOutputs[name] = output
	}
	return result, nil
}

// Puts one input under the call's folder: its bytes, or a link to the toolchain's file. Where the system lets nobody
// link, as Windows often does, it copies as much of the file as the tool reads.
func (self *ProcessToolRunner) place(callDirectory string, name string, file *ToolFile) error {
	placedPath, err := toolchainPath(callDirectory, name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(placedPath), 0o700); err != nil {
		return err
	}
	if file.ToolchainFile == "" {
		return os.WriteFile(placedPath, file.Content, 0o600)
	}
	sourcePath, err := toolchainPath(self.directory, file.ToolchainFile)
	if err != nil {
		return err
	}
	if os.Symlink(sourcePath, placedPath) == nil {
		return nil
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer source.Close()
	placed, err := os.OpenFile(placedPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	reader := io.Reader(source)
	if 0 < file.Size {
		reader = io.LimitReader(source, file.Size)
	}
	_, err = io.Copy(placed, reader)
	return errors.Join(err, placed.Close())
}

// Keeps the first maxByteCount bytes and takes the rest without keeping it, so a tool never waits on a full pipe.
type limitedBuffer struct {
	content      []byte
	maxByteCount int
}

func (self *limitedBuffer) Write(content []byte) (int, error) {
	self.content = append(self.content, content[:min(len(content), max(0, self.maxByteCount-len(self.content)))]...)
	return len(content), nil
}
