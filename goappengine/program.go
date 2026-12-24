//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/experimental"
	"github.com/tetratelabs/wazero/experimental/sysfs"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"
)

var (
	ErrProgramClosed  = errors.New("the program was closed")
	ErrProgramTimeout = errors.New("the program ran for too long")

	errProgramStopped = errors.New("the program was stopped")
)

type ProgramSettings struct {
	// one run's memory, and beside it one run's files, what it is given included
	MaxMemoryByteCount int64
	MaxFileByteCount   int64
	// one run, without the time that the program takes to load
	RunTimeout time.Duration
	// how many threads compile the program's file to machine code, at the first run after an update
	CompileWorkerCount int
	// how long the loaded program stays in memory after its last run
	IdleTimeout time.Duration
	// how many passes of the program's loops may go by until it can be stopped (withYields)
	YieldLoopCount uint32
}

func DefaultProgramSettings() *ProgramSettings {
	return &ProgramSettings{
		MaxMemoryByteCount: 2 * 1024 * 1024 * 1024,
		MaxFileByteCount:   1024 * 1024 * 1024,
		RunTimeout:         10 * time.Minute,
		CompileWorkerCount: max(1, runtime.NumCPU()/2),
		IdleTimeout:        time.Minute,
		YieldLoopCount:     100000,
	}
}

type ProgramArgs struct {
	// nil for the defaults
	Settings *ProgramSettings
	// the program's file, read whenever the program is loaded
	ReadFile func() ([]byte, error)
	// where the file's machine code is kept, for this program alone. It holds code that runs in this process, so nobody
	// but its owner may write there
	Directory string
}

// A program that a file of our own release holds, such as Go's compiler, run inside this process: it gets its
// arguments, the files it is given and the time, in memory alone, and nothing else of the computer or of the bridge.
// Every run is a new one that knows nothing of the others. Safe for concurrent use.
type Program struct {
	args     *ProgramArgs
	settings *ProgramSettings

	stateLock sync.Mutex
	loaded    *loadedProgram
	isClosed  bool
	// the loaded programs that still hold memory
	held sync.WaitGroup
}

type loadedProgram struct {
	// closed once the fields up to err are set
	ready chan struct{}
	host  wazero.Runtime
	cache wazero.CompilationCache
	file  wazero.CompiledModule
	err   error

	// under Program.stateLock: the runs that use it or wait for it, and what lets go of it after the last
	runCount int
	idle     *time.Timer
}

func NewProgram(args *ProgramArgs) *Program {
	settings := args.Settings
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	return &Program{args: args, settings: settings}
}

type ProgramRun struct {
	// the program's own name first
	Arguments []string
	// The files it starts with, by paths that are relative to its folder with forward slashes. The program may write to
	// them, so each is this run's own
	PathFiles map[string][]byte
	// what is returned of the files that it leaves. Their folders are there from the start
	OutputPaths []string
	Stdout      io.Writer
	Stderr      io.Writer
}

type ProgramEnd struct {
	ExitCode int
	// those of OutputPaths that were there afterwards
	PathOutputs map[string][]byte
}

// Runs the program until it exits. An error means that it didn't run or was ended: by ctx, its time or a fault that a
// program can't exit by itself with. A run that ctx ends is gone when this returns, except where the program was still
// being loaded, which goes on for the next one.
func (self *Program) Run(ctx context.Context, run *ProgramRun) (*ProgramEnd, error) {
	files, err := self.files(run)
	if err != nil {
		return nil, err
	}
	loaded, err := self.begin()
	if err != nil {
		return nil, err
	}
	defer self.finish(loaded)
	select {
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-loaded.ready:
	}
	if loaded.err != nil {
		return nil, loaded.err
	}

	runCtx, cancel := context.WithTimeoutCause(ctx, self.settings.RunTimeout, ErrProgramTimeout)
	defer cancel()
	// a call of the program's returns by a panic alone, which the engine turns into this run's error
	endIfDone := func() {
		if runCtx.Err() != nil {
			panic(errProgramStopped)
		}
	}
	config := wazero.NewModuleConfig().WithName("").WithArgs(run.Arguments...).WithStdout(run.Stdout).WithStderr(run.Stderr).
		WithRandSource(rand.Reader).WithSysWalltime().WithSysNanotime().
		WithNanosleep(func(nanos int64) { sleepUntilDone(runCtx, nanos); endIfDone() }).
		WithOsyield(func() { endIfDone(); runtime.Gosched() }).
		WithFSConfig(wazero.NewFSConfig().(sysfs.FSConfig).WithSysFSMount(files, "/"))
	instance, err := loaded.host.InstantiateModule(runCtx, loaded.file, config)
	if instance != nil {
		defer instance.Close(context.WithoutCancel(ctx))
	}
	if runCtx.Err() != nil {
		return nil, context.Cause(runCtx)
	}
	end := &ProgramEnd{PathOutputs: map[string][]byte{}}
	if exit := (*sys.ExitError)(nil); errors.As(err, &exit) {
		end.ExitCode = int(int32(exit.ExitCode()))
	} else if err != nil {
		return nil, errors.New(firstLine(err))
	}
	for _, name := range run.OutputPaths {
		if node, _, _, errno := files.find(name); errno == 0 && node != nil && node.children == nil {
			end.PathOutputs[name] = node.content
		}
	}
	return end, nil
}

// The files that a run starts with.
func (self *Program) files(run *ProgramRun) (*memoryFiles, error) {
	files := newMemoryFiles(self.settings.MaxFileByteCount)
	folder := func(name string) (*memoryNode, error) {
		node := files.root
		if name == "." {
			return node, nil
		}
		for part := range strings.SplitSeq(name, "/") {
			child := node.children[part]
			if child == nil {
				if child = files.add(node, part, true); child == nil {
					return nil, fmt.Errorf("the program's files are over their limit")
				}
			}
			if child.children == nil {
				return nil, fmt.Errorf("%q is a file and a folder of the program", name)
			}
			node = child
		}
		return node, nil
	}
	for _, name := range slices.Concat(slices.Sorted(maps.Keys(run.PathFiles)), run.OutputPaths) {
		if !fs.ValidPath(name) || name == "." {
			return nil, fmt.Errorf("%q is no file of the program's folder", name)
		}
		parent, err := folder(path.Dir(name))
		if err != nil {
			return nil, err
		}
		content, isGiven := run.PathFiles[name]
		if !isGiven || parent.children[path.Base(name)] != nil {
			continue
		}
		node := files.add(parent, path.Base(name), false)
		if node == nil || self.settings.MaxFileByteCount-files.byteCount < int64(len(content)) {
			return nil, fmt.Errorf("the program's files are over their limit")
		}
		node.content = content
		files.byteCount += int64(len(content))
	}
	return files, nil
}

// The loaded program for one run, which waits until it is ready. The first run loads it.
func (self *Program) begin() (*loadedProgram, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.isClosed {
		return nil, ErrProgramClosed
	}
	if self.loaded == nil {
		self.loaded = &loadedProgram{ready: make(chan struct{})}
		self.held.Add(1)
		// compiling doesn't listen to a context, so who stops waiting leaves it behind
		go self.load(self.loaded)
	}
	loaded := self.loaded
	loaded.runCount += 1
	if loaded.idle != nil {
		loaded.idle.Stop()
		loaded.idle = nil
	}
	return loaded, nil
}

func (self *Program) finish(loaded *loadedProgram) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	loaded.runCount -= 1
	if 0 < loaded.runCount {
		return
	}
	select {
	case <-loaded.ready:
		if loaded.err != nil && self.loaded == loaded {
			// the next run tries again
			self.loaded = nil
		}
	default:
	}
	if self.isClosed || self.loaded != loaded {
		self.loaded = nil
		go self.release(loaded)
		return
	}
	loaded.idle = time.AfterFunc(self.settings.IdleTimeout, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.loaded == loaded && loaded.runCount == 0 {
			self.loaded = nil
			go self.release(loaded)
		}
	})
}

// Gives a loaded program's memory back once it is no longer being loaded: wazero writes to its cache at a compile's end.
func (self *Program) release(loaded *loadedProgram) {
	defer self.held.Done()
	<-loaded.ready
	ctx := context.Background()
	// it holds memory alone, so there is nothing to tell anybody
	if loaded.host != nil {
		_ = loaded.host.Close(ctx)
	}
	if loaded.cache != nil {
		_ = loaded.cache.Close(ctx)
	}
}

// Forgets the program, after the runs that are out. It waits for them, and for a load that a stopped run left behind.
func (self *Program) Close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.isClosed = true
		if loaded := self.loaded; loaded != nil && loaded.runCount == 0 {
			if loaded.idle != nil {
				loaded.idle.Stop()
			}
			self.loaded = nil
			go self.release(loaded)
		}
	}()
	self.held.Wait()
}

func (self *Program) load(loaded *loadedProgram) {
	defer close(loaded.ready)
	file, err := self.args.ReadFile()
	if err != nil {
		loaded.err = err
		return
	}
	if file, err = withYields(file, self.settings.YieldLoopCount); err != nil {
		loaded.err = err
		return
	}
	directory := self.args.Directory
	if err := errors.Join(os.MkdirAll(directory, 0o700), os.Chmod(directory, 0o700)); err != nil {
		loaded.err = err
		return
	}
	if loaded.err = self.compile(loaded, file); loaded.err != nil {
		// what was kept can be damaged, and is made again
		loaded.host.Close(context.Background())
		loaded.cache.Close(context.Background())
		dropCompiled(directory, time.Now().Add(time.Hour))
		loaded.err = self.compile(loaded, file)
	}
}

func (self *Program) compile(loaded *loadedProgram, file []byte) error {
	started := time.Now()
	ctx := context.Background()
	cache, err := wazero.NewCompilationCacheWithDir(self.args.Directory)
	if err != nil {
		return err
	}
	config := wazero.NewRuntimeConfigInterpreter()
	if canCompile() {
		config = wazero.NewRuntimeConfigCompiler()
	}
	pages := min(max(1, self.settings.MaxMemoryByteCount/memoryPageBytes), 65536)
	loaded.cache, loaded.host = cache, wazero.NewRuntimeWithConfig(ctx, config.WithCompilationCache(cache).WithMemoryLimitPages(uint32(pages)))
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, loaded.host); err != nil {
		return err
	}
	loaded.file, err = loaded.host.CompileModule(experimental.WithCompilationWorkers(ctx, self.settings.CompileWorkerCount), file)
	if err != nil {
		return err
	}
	dropReplaced(self.args.Directory, started)
	return nil
}

// Removes what another version left in directory, once a file was written there since started: it is this version's, and
// one is all that the program needs. Where none was written, the one that is there was used.
func dropReplaced(directory string, started time.Time) {
	// a file system may keep whole seconds
	before := started.Add(-2 * time.Second)
	isWritten := false
	_ = filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			if info, err := entry.Info(); err == nil && !info.ModTime().Before(before) {
				isWritten = true
			}
		}
		return nil
	})
	if isWritten {
		dropCompiled(directory, before)
	}
}

func sleepUntilDone(ctx context.Context, nanos int64) {
	timer := time.NewTimer(time.Duration(nanos))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}
