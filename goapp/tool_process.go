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
	"time"
)

type ProcessToolRunnerArgs struct {
	// nil for the defaults
	Settings *BuildSettings
	// go-tool for this computer, a file of the same signed release as the app
	ToolPath string
	// the toolchain's other files by the manifest's paths: a folder, or a zip file opened
	Files fs.FS
	// where the calls' folders are made; empty for the system's
	TemporaryDirectory string
}

type ProcessToolRunner struct {
	args     *ProcessToolRunnerArgs
	settings *BuildSettings
}

func NewProcessToolRunner(args *ProcessToolRunnerArgs) *ProcessToolRunner {
	settings := args.Settings
	if settings == nil {
		settings = DefaultBuildSettings()
	}
	return &ProcessToolRunner{args: args, settings: settings}
}

// A path of a call under its folder, or an error for one that leaves it.
func toolFilePath(directory string, name string) (string, error) {
	local, err := filepath.Localize(name)
	if err != nil || name == "." {
		return "", fmt.Errorf("%q is no file of a tool's folder", name)
	}
	return filepath.Join(directory, local), nil
}

func (self *ProcessToolRunner) RunTool(ctx context.Context, call *ToolCall) (*ToolResult, error) {
	callDirectory, err := os.MkdirTemp(self.args.TemporaryDirectory, "go-app-")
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
		outputPath, err := toolFilePath(callDirectory, name)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(outputPath), 0o700); err != nil {
			return nil, err
		}
	}

	command := exec.CommandContext(ctx, self.args.ToolPath, call.Arguments...)
	command.Dir = callDirectory
	// not nil, which would hand on this process's own
	command.Env = []string{}
	stdout := &ToolOutput{MaxByteCount: self.settings.ToolOutputMaxByteCount}
	stderr := &ToolOutput{MaxByteCount: self.settings.ToolOutputMaxByteCount}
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
	result := &ToolResult{ExitCode: command.ProcessState.ExitCode(), Stdout: stdout.Content, Stderr: stderr.Content, PathOutputs: map[string][]byte{}}
	for _, name := range call.OutputPaths {
		outputPath, err := toolFilePath(callDirectory, name)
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

// Puts one input under the call's folder: its bytes, or as much of the toolchain's file as the tool reads.
func (self *ProcessToolRunner) place(callDirectory string, name string, file *ToolFile) error {
	placedPath, err := toolFilePath(callDirectory, name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(placedPath), 0o700); err != nil {
		return err
	}
	if file.ToolchainFile == "" {
		return os.WriteFile(placedPath, file.Content, 0o600)
	}
	source, err := self.args.Files.Open(file.ToolchainFile)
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

// What a runner keeps of one of a tool's two output streams: the first MaxByteCount bytes. It takes the rest without
// keeping it, so a tool never waits on a full pipe.
type ToolOutput struct {
	Content      []byte
	MaxByteCount int
}

func (self *ToolOutput) Write(content []byte) (int, error) {
	self.Content = append(self.Content, content[:min(len(content), max(0, self.MaxByteCount-len(self.Content)))]...)
	return len(content), nil
}
