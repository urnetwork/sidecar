//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

// The toolchain of an app that runs the sidecar in its own process (§58.3; owner decisions 1227, 1253 and 1258): a folder
// of the app's own release with the compiler as a wasm file, which wazero runs inside this process. No other program is
// started. A build sees the files that the driver gives it, in memory, and nothing else of the computer.

package goappbuilder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/urnetwork/sidecar/goapp"
	"github.com/urnetwork/sidecar/goappengine"
)

// The compiler's first argument, its own name.
const folderToolName = "go-tool"

// Opens the toolchain in folder, whose files are named by its manifest.json as cmd/gotoolchain writes them: the compiler,
// the library's archives and Go's license. Nothing writes there. The compiler's machine code is kept in
//
//	<state>/goapps/compiler
//
// for every network, since it holds nothing of a person's. It reads the manifest and nothing else; the first build loads
// the compiler, and every toolchain that is open on the same two folders shares it.
func OpenDesktopToolchainFolder(folder string, stateDirectory string) (*DesktopToolchain, error) {
	files := os.DirFS(folder)
	manifest, err := fs.ReadFile(files, desktopManifestName)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNoDesktopToolchain
		}
		return nil, err
	}
	toolchain, err := goapp.ReadToolchain(manifest)
	if err != nil {
		return nil, err
	}
	toolFile := toolchain.Manifest.WasmTool.File
	if _, err := fs.Stat(files, toolFile); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNoDesktopToolchain
		}
		return nil, err
	}
	compiler := openCompilers.open(filepath.Join(folder, filepath.FromSlash(toolFile)), filepath.Join(stateDirectory, stateTreeName, "compiler"))
	runner := &programToolRunner{program: compiler.program, files: files, outputMaxByteCount: goapp.DefaultBuildSettings().ToolOutputMaxByteCount}
	prepared := &PreparedCompiler{
		Prepare: func(ctx context.Context, progress func(thousandths int64)) error {
			return programFault(compiler.program.Load(ctx, progress))
		},
		KeptByteCount: compiler.program.KeptByteCount, RemoveKept: compiler.program.RemoveKept,
	}
	return &DesktopToolchain{Toolchain: toolchain, Manifest: manifest, Runner: runner, Prepared: prepared, library: &compilerUse{compiler: compiler}}, nil
}

// The fault in the words that a person reads, where there are any.
func programFault(err error) error {
	if errors.Is(err, goappengine.ErrProgramMemory) {
		return ErrTooLittleMemory
	}
	return err
}

// The compilers that this process has open, by their two paths: an app can host several networks, and each has a builder
// of its own.
var openCompilers = &compilers{pathsCompiler: map[[2]string]*sharedCompiler{}}

type compilers struct {
	stateLock     sync.Mutex
	pathsCompiler map[[2]string]*sharedCompiler
}

type sharedCompiler struct {
	paths   [2]string
	program *goappengine.Program
	// under compilers.stateLock
	useCount int
}

func (self *compilers) open(toolPath string, directory string) *sharedCompiler {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	paths := [2]string{toolPath, directory}
	compiler := self.pathsCompiler[paths]
	if compiler == nil {
		compiler = &sharedCompiler{paths: paths, program: goappengine.NewProgram(&goappengine.ProgramArgs{
			ReadFile: func() ([]byte, error) { return os.ReadFile(toolPath) }, Directory: directory,
		})}
		self.pathsCompiler[paths] = compiler
	}
	compiler.useCount += 1
	return compiler
}

// Lets go of one use, and of the compiler with the last. That waits for the builds that are out.
func (self *compilers) close(compiler *sharedCompiler) {
	isLast := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		compiler.useCount -= 1
		if compiler.useCount == 0 {
			delete(self.pathsCompiler, compiler.paths)
		}
		return compiler.useCount == 0
	}()
	if isLast {
		compiler.program.Close()
	}
}

// One toolchain's use of a compiler, which ends once.
type compilerUse struct {
	compiler *sharedCompiler
	once     sync.Once
}

var _ io.Closer = (*compilerUse)(nil)

func (self *compilerUse) Close() error {
	self.once.Do(func() { openCompilers.close(self.compiler) })
	return nil
}

// Runs the wasm compiler and linker inside this process.
type programToolRunner struct {
	program            *goappengine.Program
	files              fs.FS
	outputMaxByteCount int
}

var _ goapp.ToolRunner = (*programToolRunner)(nil)

func (self *programToolRunner) RunTool(ctx context.Context, call *goapp.ToolCall) (*goapp.ToolResult, error) {
	pathFiles := map[string][]byte{}
	for name, file := range call.PathFiles {
		content, err := self.read(file)
		if err != nil {
			return nil, err
		}
		pathFiles[name] = content
	}
	stdout, stderr := &goapp.ToolOutput{MaxByteCount: self.outputMaxByteCount}, &goapp.ToolOutput{MaxByteCount: self.outputMaxByteCount}
	end, err := self.program.Run(ctx, &goappengine.ProgramRun{
		Arguments: append([]string{folderToolName}, call.Arguments...), PathFiles: pathFiles, OutputPaths: call.OutputPaths, Stdout: stdout, Stderr: stderr,
	})
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	if fault := programFault(err); errors.Is(fault, ErrTooLittleMemory) {
		return nil, fault
	}
	if err != nil {
		return nil, fmt.Errorf("Go's %s: %w", call.Arguments[0], err)
	}
	return &goapp.ToolResult{ExitCode: end.ExitCode, Stdout: stdout.Content, Stderr: stderr.Content, PathOutputs: end.PathOutputs}, nil
}

// One input's bytes, or as much of the toolchain's file as the tool reads. They are this call's own.
func (self *programToolRunner) read(file *goapp.ToolFile) ([]byte, error) {
	if file.ToolchainFile == "" {
		return bytes.Clone(file.Content), nil
	}
	if file.Size <= 0 {
		return fs.ReadFile(self.files, file.ToolchainFile)
	}
	source, err := self.files.Open(file.ToolchainFile)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	content := make([]byte, file.Size)
	read, err := io.ReadFull(source, content)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return content[:read], nil
}
