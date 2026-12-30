//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
)

// An ordinary program of the installed Go, as the compiler's is of its own release.
var testToolFile = sync.OnceValues(func() ([]byte, error) {
	source, err := os.ReadFile("testdata/tool.go.txt")
	if err != nil {
		return nil, err
	}
	directory, err := os.MkdirTemp("", "goappengine-tool")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(directory)
	if err := os.WriteFile(filepath.Join(directory, "main.go"), source, 0o600); err != nil {
		return nil, err
	}
	command := exec.Command("go", "build", "-ldflags", "-s -w", "-o", "tool.wasm", "main.go")
	command.Dir = directory
	command.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0", "GOFLAGS=")
	if output, err := command.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("building the tool: %w\n%s", err, output)
	}
	return os.ReadFile(filepath.Join(directory, "tool.wasm"))
})

// A program with its machine code in directory, and how often its file was read.
func newTestProgram(t *testing.T, directory string, change func(settings *ProgramSettings)) (*Program, *int) {
	t.Helper()
	file, err := testToolFile()
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultProgramSettings()
	settings.MaxMemoryByteCount, settings.MaxFileByteCount = 128*1024*1024, 16*1024*1024
	settings.CompileFreeByteCount, settings.LoadFreeByteCount, settings.RunFreeByteCount = 0, 0, 0
	if change != nil {
		change(settings)
	}
	readCount := 0
	program := NewProgram(&ProgramArgs{Settings: settings, Directory: directory, ReadFile: func() ([]byte, error) { readCount += 1; return file, nil }})
	t.Cleanup(program.Close)
	return program, &readCount
}

// The first of these tests compiles the program, and the others find what it kept.
var testToolDirectory = sync.OnceValues(func() (string, error) { return os.MkdirTemp("", "goappengine-tool-compiled") })

func sharedTestProgram(t *testing.T, change func(settings *ProgramSettings)) *Program {
	t.Helper()
	directory, err := testToolDirectory()
	if err != nil {
		t.Fatal(err)
	}
	program, _ := newTestProgram(t, directory, change)
	return program
}

// Tells once something was printed.
type testPrinted struct {
	bytes.Buffer
	printed chan struct{}
	once    sync.Once
}

func newTestPrinted() *testPrinted { return &testPrinted{printed: make(chan struct{})} }

func (self *testPrinted) Write(content []byte) (int, error) {
	defer self.once.Do(func() { close(self.printed) })
	return self.Buffer.Write(content)
}

func TestProgramHasItsFilesAlone(t *testing.T) {
	t.Setenv("GO_APP_TEST_SECRET", "not for the program")
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("not for the program"), 0o600); err != nil {
		t.Fatal(err)
	}
	program := sharedTestProgram(t, nil)
	given := []byte("package main")
	for range 2 {
		stdout, stderr := bytes.Buffer{}, bytes.Buffer{}
		end, err := program.Run(t.Context(), &ProgramRun{
			Arguments: []string{"tool", "report", "src/app/main.go", "../src/app/main.go", filepath.ToSlash(outside), "out/report"},
			PathFiles: map[string][]byte{"src/app/main.go": given}, OutputPaths: []string{"out/report", "out/other"}, Stdout: &stdout, Stderr: &stderr,
		})
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(stdout.String(), "\n")
		if !strings.HasSuffix(lines[0], "environment []") || lines[1] != "src/app/main.go package main false" {
			t.Errorf("the program saw %q", lines)
		}
		// its folder is the top, which .. doesn't leave; the second run knows nothing of the first one's file
		for _, line := range lines[3:5] {
			if !strings.HasSuffix(line, "  true") {
				t.Errorf("the program read %q", line)
			}
		}
		if strings.Contains(stdout.String(), "not for the program") {
			t.Error("the program read a file of the computer's")
		}
		if end.ExitCode != 0 || len(end.PathOutputs) != 1 || string(end.PathOutputs["out/report"]) != "done" || stderr.String() != "wrote <nil>\n" {
			t.Errorf("end %+v, %q", end, stderr.String())
		}
	}
}

func TestProgramsExitCode(t *testing.T) {
	stdout := bytes.Buffer{}
	end, err := sharedTestProgram(t, nil).Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "fail"}, Stdout: &stdout})
	if err != nil || end.ExitCode != 2 || stdout.String() != "main.go:1:1: a fault\n" {
		t.Errorf("%+v, %v, %q", end, err, stdout.String())
	}
}

// A run that calls nothing ends with its context, and the rest of this process goes on meanwhile: a collection has to
// stop every goroutine once.
func TestProgramEndsWithItsContext(t *testing.T) {
	program := sharedTestProgram(t, nil)
	for _, way := range []string{"spin", "recurse", "sleep"} {
		errStop := errors.New("stopped by the test")
		ctx, cancel := context.WithCancelCause(t.Context())
		stdout, ended := newTestPrinted(), make(chan error, 1)
		go func() {
			_, err := program.Run(ctx, &ProgramRun{Arguments: []string{"tool", way}, Stdout: stdout})
			ended <- err
		}()
		select {
		case <-stdout.printed:
		case err := <-ended:
			t.Fatalf("%s ended by itself: %v", way, err)
		}
		for range 3 {
			runtime.GC()
		}
		select {
		case err := <-ended:
			t.Errorf("%s ended by itself: %v", way, err)
		default:
			cancel(errStop)
			if err := <-ended; !errors.Is(err, errStop) {
				t.Errorf("%s: %v", way, err)
			}
		}
		cancel(nil)
	}
	// the next run finds the program as it was
	if end, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "fail"}}); err != nil || end.ExitCode != 2 {
		t.Errorf("after the stops: %+v, %v", end, err)
	}
}

func TestProgramsLimits(t *testing.T) {
	program := sharedTestProgram(t, func(settings *ProgramSettings) { settings.RunTimeout = 20 * time.Second })
	stderr := bytes.Buffer{}
	end, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "grow"}, Stderr: &stderr})
	if err != nil || end.ExitCode != 2 || !strings.Contains(stderr.String(), "out of memory") {
		t.Errorf("a program without an end to its memory: %+v, %v, %.200s", end, err, stderr.String())
	}
	stdout := bytes.Buffer{}
	end, err = program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "fill"}, OutputPaths: []string{"out/report"}, Stdout: &stdout})
	if err != nil || stdout.String() != "full\n" || 16*1024*1024 < len(end.PathOutputs["out/report"]) {
		t.Errorf("a program without an end to its files: %v, %q", err, stdout.String())
	}
	if _, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "report"}, PathFiles: map[string][]byte{"large": make([]byte, 17*1024*1024)}}); err == nil {
		t.Error("a program was given files over its limit")
	}
	for _, name := range []string{"../out", "/etc/out", "a/../../out", "."} {
		if _, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "report"}, PathFiles: map[string][]byte{name: nil}}); err == nil {
			t.Errorf("a file at %q", name)
		}
		if _, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "report"}, OutputPaths: []string{name}}); err == nil {
			t.Errorf("an output at %q", name)
		}
	}
	program = sharedTestProgram(t, func(settings *ProgramSettings) { settings.RunTimeout = 200 * time.Millisecond })
	if _, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "spin"}}); !errors.Is(err, ErrProgramTimeout) {
		t.Errorf("a program without an end: %v", err)
	}
}

// The program computes the same whether it yields often, seldom or by wazero's own remedy.
func TestYieldsChangeNoResult(t *testing.T) {
	results := []string{}
	for _, loopCount := range []uint32{1, 1000, 1 << 30} {
		program, _ := newTestProgram(t, t.TempDir(), func(settings *ProgramSettings) { settings.YieldLoopCount = loopCount })
		end, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "compute"}, OutputPaths: []string{"out/report"}})
		if err != nil || end.ExitCode != 0 {
			t.Fatalf("%d: %+v, %v", loopCount, end, err)
		}
		results = append(results, string(end.PathOutputs["out/report"]))
	}
	if results[0] == "" || results[0] != results[1] || results[1] != results[2] {
		t.Error("the results differ")
	}
	file, err := testToolFile()
	if err != nil {
		t.Fatal(err)
	}
	for _, damaged := range [][]byte{nil, []byte("text"), file[:len(file)/2], append(bytes.Clone(file[:8]), wasmCodeSection, 1, 0)} {
		if _, err := withYields(damaged, 1000); !errors.Is(err, errNoYield) {
			t.Errorf("a file of %d bytes: %v", len(damaged), err)
		}
	}
}

func testKeptFiles(t *testing.T, directory string) []string {
	t.Helper()
	paths := []string{}
	if err := filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() && entry.Name() != madeOfName {
			paths = append(paths, path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return paths
}

// Runs at once share one loaded program, an unused one is let go, and what is kept on the disk is this version's alone and
// made anew when it is damaged.
func TestProgramIsLoadedOnce(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "compiler")
	fail := func(program *Program) error {
		end, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "fail"}})
		if err == nil && end.ExitCode != 2 {
			err = fmt.Errorf("exit code %d", end.ExitCode)
		}
		return err
	}
	program, readCount := newTestProgram(t, directory, nil)
	errs := make(chan error)
	for range 8 {
		go func() { errs <- fail(program) }()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if *readCount != 1 {
		t.Errorf("the file was read %d times", *readCount)
	}
	if info, err := os.Stat(directory); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Errorf("the folder's rights: %v, %v", info, err)
	}
	kept := testKeptFiles(t, directory)
	if len(kept) != testCompiledCount() {
		t.Fatalf("kept %q", kept)
	}
	program.Close()
	if err := fail(program); !errors.Is(err, ErrProgramClosed) {
		t.Errorf("after the close: %v", err)
	}

	// another version's file goes once this one's is written, and a damaged one is replaced
	hourAgo := time.Now().Add(-time.Hour)
	for _, path := range kept {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		content[len(content)/2] ^= 0xff
		for path, content := range map[string][]byte{filepath.Join(filepath.Dir(path), "old"): []byte("old"), path: content} {
			if err := errors.Join(os.WriteFile(path, content, 0o600), os.Chtimes(path, hourAgo, hourAgo)); err != nil {
				t.Fatal(err)
			}
		}
	}
	program, readCount = newTestProgram(t, directory, func(settings *ProgramSettings) { settings.IdleTimeout = 10 * time.Millisecond })
	if err := fail(program); err != nil {
		t.Errorf("with a damaged file: %v", err)
	}
	if left := testKeptFiles(t, directory); !slices.Equal(left, kept) {
		t.Errorf("left %q", left)
	}
	// the idle one is gone, and the next run loads it again
	program.held.Wait()
	if err := fail(program); err != nil || *readCount != 2 {
		t.Errorf("after a while: %v, read %d times", err, *readCount)
	}
}

// A folder that the engine can't make its own one in, as on a full disk, fails the load and nothing else, and the next one
// starts over.
func TestProgramWithoutItsFolder(t *testing.T) {
	directory := t.TempDir()
	cache, err := wazero.NewCompilationCacheWithDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	folders, err := os.ReadDir(directory)
	if err != nil || len(folders) != 1 {
		t.Fatalf("the engine's folder: %v, %v", folders, err)
	}
	folder := filepath.Join(directory, folders[0].Name())
	if err := os.Remove(folder); err != nil {
		t.Fatal(err)
	}
	// nothing can be made under a name that a link to nowhere has
	if err := os.Symlink(filepath.Join(directory, "gone", "folder"), folder); err != nil {
		t.Skipf("no links here: %v", err)
	}
	program, _ := newTestProgram(t, directory, func(settings *ProgramSettings) { settings.IdleTimeout = 10 * time.Millisecond })
	if err := program.Load(t.Context(), nil); err == nil {
		t.Error("loaded without a folder")
	}
	program.held.Wait()
	if err := os.Remove(folder); err != nil {
		t.Fatal(err)
	}
	if err := program.Load(t.Context(), nil); err != nil {
		t.Errorf("with a folder again: %v", err)
	}
}

// A load that nobody waits for any more ends, leaves nothing half made, and the next one starts over.
func TestProgramsLoadIsStopped(t *testing.T) {
	directory := t.TempDir()
	program, readCount := newTestProgram(t, directory, nil)
	errStop := errors.New("stopped by the test")
	ctx, cancel := context.WithCancelCause(t.Context())
	time.AfterFunc(50*time.Millisecond, func() { cancel(errStop) })
	if err := program.Load(ctx, nil); !errors.Is(err, errStop) {
		t.Errorf("a stopped load: %v", err)
	}
	if _, err := program.Run(ctx, &ProgramRun{Arguments: []string{"tool", "fail"}}); !errors.Is(err, errStop) {
		t.Errorf("a stopped run: %v", err)
	}
	// both are gone, and with them what they held
	program.held.Wait()
	if kept := testKeptFiles(t, directory); len(kept) != 0 {
		t.Errorf("a stopped load left %q", kept)
	}
	// what an app that ended in the middle of its writing left
	if err := os.WriteFile(filepath.Join(directory, "half.123.tmp"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := program.Load(t.Context(), func(int64) {}); err != nil {
		t.Fatal(err)
	}
	if *readCount != 3 {
		t.Errorf("the file was read %d times", *readCount)
	}
	kept := testKeptFiles(t, directory)
	if len(kept) != testCompiledCount() || slices.Contains(kept, filepath.Join(directory, "half.123.tmp")) || canCompile() && program.KeptByteCount() < 1024 {
		t.Errorf("kept %q of %d bytes", kept, program.KeptByteCount())
	}
	// it is loaded, so it runs without what is on the disk
	if err := program.RemoveKept(); err != nil || program.KeptByteCount() != 0 {
		t.Errorf("removed: %v, %d bytes", err, program.KeptByteCount())
	}
	if end, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "fail"}}); err != nil || end.ExitCode != 2 {
		t.Errorf("after the removal: %+v, %v", end, err)
	}
}

// Whoever frees the space while the program is being compiled neither fails that nor leaves half a file.
func TestProgramsKeptCodeIsRemovedInACompile(t *testing.T) {
	directory := t.TempDir()
	program, readCount := newTestProgram(t, directory, func(settings *ProgramSettings) { settings.IdleTimeout = 10 * time.Millisecond })
	loaded := make(chan error, 1)
	go func() { loaded <- program.Load(t.Context(), nil) }()
	for running := true; running; {
		select {
		case err := <-loaded:
			if err != nil {
				t.Errorf("the load: %v", err)
			}
			running = false
		default:
			if err := program.RemoveKept(); err != nil {
				t.Errorf("the removal: %v", err)
				running = false
			}
			runtime.Gosched()
		}
	}
	program.held.Wait()
	for _, path := range testKeptFiles(t, directory) {
		if strings.HasSuffix(path, unfinishedSuffix) {
			t.Errorf("left %q", path)
		}
	}
	if end, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "fail"}}); err != nil || end.ExitCode != 2 || *readCount != 2 {
		t.Errorf("afterwards: %+v, %v, read %d times", end, err, *readCount)
	}
}

func TestProgramNeedsFreeMemory(t *testing.T) {
	if _, err := freeMemory(); err != nil {
		t.Skipf("this system isn't asked: %v", err)
	}
	directory := t.TempDir()
	program, _ := newTestProgram(t, directory, func(settings *ProgramSettings) { settings.CompileFreeByteCount = 1 << 50 })
	if err := program.Load(t.Context(), nil); !errors.Is(err, ErrProgramMemory) {
		t.Errorf("a compile without memory: %v", err)
	}
	program, _ = newTestProgram(t, directory, func(settings *ProgramSettings) { settings.LoadFreeByteCount = 1 << 50 })
	if err := program.Load(t.Context(), nil); err != nil {
		t.Errorf("a compile was held to what a load needs: %v", err)
	}
	program, _ = newTestProgram(t, directory, func(settings *ProgramSettings) { settings.LoadFreeByteCount = 1 << 50 })
	if err := program.Load(t.Context(), nil); !errors.Is(err, ErrProgramMemory) {
		t.Errorf("a load without memory: %v", err)
	}
	// what is kept needs no compile, and tells of none
	program, _ = newTestProgram(t, directory, func(settings *ProgramSettings) { settings.CompileFreeByteCount = 1 << 50 })
	if err := program.Load(t.Context(), func(thousandths int64) { t.Errorf("a load told of a compile at %d", thousandths) }); err != nil {
		t.Errorf("a load was held to what a compile needs: %v", err)
	}
	program = sharedTestProgram(t, func(settings *ProgramSettings) { settings.RunFreeByteCount = 1 << 50 })
	if _, err := program.Run(t.Context(), &ProgramRun{Arguments: []string{"tool", "fail"}}); !errors.Is(err, ErrProgramMemory) {
		t.Errorf("a run without memory: %v", err)
	}
}

// The heap's limit is the process's own again after a compile, and one that somebody set meanwhile stays.
func TestHeapLimitGoesBack(t *testing.T) {
	before := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(before)
	limit := limitHeap(1024 * 1024 * 1024)
	if set := debug.SetMemoryLimit(-1); before <= set {
		t.Errorf("the limit is %d, and was %d", set, before)
	}
	limit.end()
	if after := debug.SetMemoryLimit(-1); after != before {
		t.Errorf("the limit stayed at %d", after)
	}
	limit = limitHeap(1024 * 1024 * 1024)
	debug.SetMemoryLimit(5 << 30)
	limit.end()
	if after := debug.SetMemoryLimit(-1); after != 5<<30 {
		t.Errorf("somebody else's limit became %d", after)
	}
}

func TestCompileProgressOnlyGoesUp(t *testing.T) {
	const fileByteCount = 1000
	last := int64(-1)
	for allocated := uint64(0); allocated <= 30*fileByteCount; allocated += 100 {
		progress := compileProgress(allocated, fileByteCount)
		if progress < last || progress > 990 {
			t.Fatalf("%d after %d, at %d bytes", progress, last, allocated)
		}
		last = progress
	}
	if first := compileProgress(0, fileByteCount); first != 0 || last != 990 {
		t.Errorf("from %d to %d", first, last)
	}
	if progress := compileProgress(100, 0); progress != 990 {
		t.Errorf("an empty file: %d", progress)
	}
}
