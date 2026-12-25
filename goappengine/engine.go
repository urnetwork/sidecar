//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

// What runs a Go app's file on a desktop and on a cloud computer: wazero, compiled to the computer's own code
// (DESIGN-COMPUTE.md §58.2, §58.4; CO-194), for ur and for a desktop app that runs the sidecar in its own process. A phone
// and ur.io run the same file in the browser engine that the device has. For them, and for a network extension, this
// package has no file at all, so a build that names it fails; check holds the same for what they link.
//
// The file and its host talk by the contract that every engine of the apps keeps (version 2, §58.5):
//
//	exports    memory; _initialize(), ur_start(), ur_data(byteCount), ur_wake(). The host calls one at a time and each
//	           returns once every goroutine waits
//	ur.rt      idle(due) is the runtime's last word before each of those returns: the nanoseconds to its next timer, 0
//	           for at once, -1 for none
//	ur.pipe    write(pointer, byteCount) takes whole frames for the app and returns at once. read(pointer, byteCount)
//	           copies the frames of the ur_data that runs, which reads them all as its first act
//	ur.<area>  open(stream) begins a stream of that area. The frames are protocol/wire's, and what they say is the app's
//	WASI       a clock, random numbers, arguments, output and files in memory. No environment, no folder of the
//	           computer's and no socket
//	_start     a file with this and no ur_start is an ordinary program and runs to its end at once
//
// A file that breaks a rule of the bridge ends at once as failed. An import that the host doesn't offer refuses the file
// before its first instruction. The file has only what it is handed here: the permissions are the core's.
package goappengine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/experimental"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"

	"golang.org/x/sys/cpu"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/wire"
)

const (
	runtimeModule    = "ur.rt"
	pipeModule       = "ur.pipe"
	wasiModule       = wasi_snapshot_preview1.ModuleName
	memoryPageBytes  = 64 * 1024
	wasiNotSupported = 58
)

// Why a file was refused, beside sidecar.GoAppEndUnknownImport.
const refusedInvalid = "invalid_file"

type Settings struct {
	// how many streams a file may have open, or open without waiting once. The app refuses new ones long before it, so past
	// it the file is one that never reads an answer, and it is ended
	OpenStreamCount int
	// how much of what waits for a file it gets at a time
	TurnByteCount int
	// what a file prints: this much at first and this much more in each second. The rest is counted
	OutputByteCount       int64
	OutputSecondByteCount int64
	// how many threads compile one file
	CompileWorkerCount int
	// a file that was compiled longer ago than this is compiled anew
	CompiledKeepTimeout time.Duration
	// interpret files, as where nothing can be compiled (canCompile)
	Interpret bool
	// an interpreted file that computes longer than this at once is slow, and the core hears it (GoAppEngineRun.Slow)
	SlowTurnTimeout time.Duration
}

func DefaultSettings() *Settings {
	return &Settings{
		OpenStreamCount:       4 * wire.OpenStreamCount,
		TurnByteCount:         1024 * 1024,
		OutputByteCount:       4 * 1024 * 1024,
		OutputSecondByteCount: 1024 * 1024,
		CompileWorkerCount:    max(1, runtime.NumCPU()/2),
		CompiledKeepTimeout:   30 * 24 * time.Hour,
		SlowTurnTimeout:       2 * time.Second,
	}
}

// Whether this computer lets a program compile to its own code: it may not on an unusual processor, or where the system
// refuses executable memory. Interpreting is 9 to 60 times slower (24 December 2026, on x86-64: JSON 9, sorting 18, text
// 28, SHA-256 59), but a file starts sooner.
var canCompile = sync.OnceValue(func() (compiles bool) {
	defer func() {
		if recover() != nil {
			compiles = false
		}
	}()
	// A Mac's ur is signed with the hardened runtime and may make no memory executable: it holds the person's keys, so it
	// gets no exception for this. Nothing asks there, not even this test, since what macOS does then isn't known. The Mac
	// apps have the system's web engine instead.
	if runtime.GOOS == "darwin" || runtime.GOARCH == "amd64" && !cpu.X86.HasSSE41 {
		return false
	}
	ctx := context.Background()
	return wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigCompiler()).Close(ctx) == nil
})

// Runs files with wazero. Safe for concurrent use.
type Engine struct {
	settings  *Settings
	directory string
	cache     wazero.CompilationCache
	// it interprets, by its settings or since this computer lets nothing be compiled
	interprets bool
	// the files that are being compiled, which can outlast their runs
	compiles sync.WaitGroup
}

var _ sidecar.GoAppEngine = (*Engine)(nil)

// An engine that keeps what it compiled in directory, by the hash of the file it is from. The directory holds code that
// runs in this process, so nobody but its owner may write there. nil settings are the default ones.
func New(directory string, settings *Settings) (*Engine, error) {
	if settings == nil {
		settings = DefaultSettings()
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return nil, err
	}
	dropCompiled(directory, time.Now().Add(-settings.CompiledKeepTimeout))
	cache, err := wazero.NewCompilationCacheWithDir(directory)
	if err != nil {
		return nil, err
	}
	return &Engine{settings: settings, directory: directory, cache: cache, interprets: settings.Interpret || !canCompile()}, nil
}

// Forgets what every run compiled in this process. After the last run; it waits for a file that is still being compiled
// for a run that was stopped, since wazero would add it to a cache that is gone.
func (self *Engine) Close(ctx context.Context) error {
	self.compiles.Wait()
	return self.cache.Close(ctx)
}

// Removes the compiled files from before that time, another version's too. What can't be removed only takes space.
func dropCompiled(directory string, before time.Time) {
	_ = filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return nil
		}
		if info, err := entry.Info(); err == nil && info.ModTime().Before(before) {
			_ = os.Remove(path)
		}
		return nil
	})
}

// Runs one file until it ends (sidecar.GoAppEngine).
func (self *Engine) RunGoApp(ctx context.Context, run *sidecar.GoAppEngineRun) (*sidecar.GoAppEnd, error) {
	pages := min(max(1, run.MaxMemoryByteCount/memoryPageBytes), 65536)
	config := wazero.NewRuntimeConfigCompiler()
	if self.interprets {
		config = wazero.NewRuntimeConfigInterpreter()
	}
	config = config.WithCompilationCache(self.cache).WithMemoryLimitPages(uint32(pages)).WithCloseOnContextDone(true)
	host := wazero.NewRuntimeWithConfig(ctx, config)
	// compiling doesn't listen to ctx, so who waits for this run doesn't wait for that
	type compiling struct {
		file wazero.CompiledModule
		err  error
	}
	compiled := make(chan *compiling, 1)
	self.compiles.Add(1)
	go func() {
		defer self.compiles.Done()
		file, err := host.CompileModule(experimental.WithCompilationWorkers(context.WithoutCancel(ctx), self.settings.CompileWorkerCount), run.File)
		compiled <- &compiling{file: file, err: err}
	}()
	var file wazero.CompiledModule
	select {
	case <-ctx.Done():
		go func() {
			<-compiled
			_ = host.Close(context.WithoutCancel(ctx))
		}()
		return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndStopped}, nil
	case done := <-compiled:
		defer host.Close(context.WithoutCancel(ctx))
		if done.err != nil {
			return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndRefused, Code: refusedInvalid, Message: firstLine(done.err)}, nil
		}
		file = done.file
	}
	modules, refused := checkImports(file, run.Areas)
	if refused != nil {
		return refused, nil
	}

	bridge := newBridge(ctx, self.settings, run)
	if self.interprets && run.Slow != nil {
		bridge.slow = sync.OnceFunc(run.Slow)
	}
	defer bridge.close()
	if err := bridge.offer(ctx, host, modules); err != nil {
		return nil, err
	}
	files := newMemoryFiles(run.MaxFileByteCount)
	module := bridge.module(files)
	if file.ExportedFunctions()["ur_start"] == nil && file.ExportedFunctions()["_start"] == nil {
		return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndRefused, Code: refusedInvalid, Message: "it has nothing to start"}, nil
	}
	if file.ExportedMemories()["memory"] == nil {
		return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndRefused, Code: refusedInvalid, Message: "it doesn't share its memory"}, nil
	}
	if run.Pipe != nil {
		run.Pipe.Attach(bridge.send)
	}
	if run.Started != nil {
		run.Started(modules)
	}
	instance, err := host.InstantiateModule(ctx, file, module)
	if err != nil {
		return bridge.ended(err), nil
	}
	return bridge.run(instance), nil
}

// The app's modules that a file names, or why it isn't run: it names something the host doesn't have, or has in another
// form.
func checkImports(file wazero.CompiledModule, offered []string) ([]string, *sidecar.GoAppEnd) {
	unknown := func(module string, name string) *sidecar.GoAppEnd {
		return &sidecar.GoAppEnd{Reason: sidecar.GoAppEndRefused, Code: sidecar.GoAppEndUnknownImport, Message: module + " " + name}
	}
	for _, memory := range file.ImportedMemories() {
		module, name, _ := memory.Import()
		return nil, unknown(module, name)
	}
	modules := []string{}
	for _, function := range file.ImportedFunctions() {
		module, name, _ := function.Import()
		switch {
		case module == wasiModule:
			if _, ok := wasiFunctions[name]; !ok {
				return nil, unknown(module, name)
			}
			continue
		case module == runtimeModule && name == "idle":
			if slices.Equal(function.ParamTypes(), []api.ValueType{api.ValueTypeI64}) && len(function.ResultTypes()) == 0 {
				continue
			}
		case module == pipeModule && name == "read":
			if slices.Equal(function.ParamTypes(), placeParams) && slices.Equal(function.ResultTypes(), []api.ValueType{api.ValueTypeI32}) {
				continue
			}
		case module == pipeModule && name == "write":
			if slices.Equal(function.ParamTypes(), placeParams) && len(function.ResultTypes()) == 0 {
				continue
			}
		case name == "open" && slices.Contains(offered, module):
			if slices.Equal(function.ParamTypes(), []api.ValueType{api.ValueTypeI32}) && len(function.ResultTypes()) == 0 {
				if !slices.Contains(modules, module) {
					modules = append(modules, module)
				}
				continue
			}
		}
		return nil, unknown(module, name)
	}
	slices.Sort(modules)
	return modules, nil
}

// Where bytes are in the file's memory, and how many.
var placeParams = []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}

// The functions of WASI that a file may import. What concerns a socket answers that there is none.
var wasiFunctions = func() map[string]bool {
	names := map[string]bool{}
	for _, name := range strings.Fields(`args_get args_sizes_get clock_res_get clock_time_get environ_get environ_sizes_get fd_advise fd_allocate
		fd_close fd_datasync fd_fdstat_get fd_fdstat_set_flags fd_fdstat_set_rights fd_filestat_get fd_filestat_set_size fd_filestat_set_times
		fd_pread fd_prestat_dir_name fd_prestat_get fd_pwrite fd_read fd_readdir fd_renumber fd_seek fd_sync fd_tell fd_write path_create_directory
		path_filestat_get path_filestat_set_times path_link path_open path_readlink path_remove_directory path_rename path_symlink path_unlink_file
		poll_oneoff proc_exit proc_raise random_get sched_yield sock_accept sock_recv sock_send sock_shutdown`) {
		names[name] = true
	}
	return names
}()

// How many numbers each socket function takes; it answers one.
var socketParamCounts = map[string]int{"sock_accept": 3, "sock_recv": 6, "sock_send": 5, "sock_shutdown": 2}

// The engine's words without its trace of the file's own functions.
func firstLine(err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")
	return strings.TrimSuffix(line, " (recovered by wazero)")
}

var errBroken = errors.New("the file broke a rule of the bridge")

func broken(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errBroken}, args...)...)
}
