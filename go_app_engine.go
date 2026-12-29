//go:build !ios_extension && !sidecar_http

// What a host gives the core for Go apps (DESIGN-COMPUTE.md §58.2 to §58.4): the engine that runs a file and the
// builder that makes one. A desktop's and a cloud computer's engine is wazero, in ur (cli/); a phone's and ur.io's is
// the browser engine that the device has anyway, in the sdk. The core links neither, so no phone build can link wazero
// by it. A host without an engine runs no Go app, and one without a builder builds none; both say so.

package sidecar

import (
	"context"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// How a file ended.
const (
	// it ended by itself, with GoAppEnd.ExitCode
	GoAppEndExited = "exited"
	GoAppEndFailed = "failed"
	// it was never started; GoAppEndUnknownImport where it needs a newer app
	GoAppEndRefused = "refused"
	// every goroutine waited, for nothing that could come
	GoAppEndDeadlock = "deadlock"
	// the run's context ended
	GoAppEndStopped = "stopped"
)

const GoAppEndUnknownImport = "unknown_import"

// One run of a file as the engine gets it. The functions are called on the engine's own goroutine and return at once.
type GoAppEngineRun struct {
	File []byte
	// the file's own, as the core computed it, for a cache of what was compiled
	Sha256 string
	// the program's arguments, its name first. It gets no environment
	Args []string
	// the import modules that the app offers, as "ur.evs", each with its one function, open. A file that names another
	// isn't started
	Areas []string
	// the app's end of the pipe to the file; nil without Areas
	Pipe               GoAppPipe
	MaxMemoryByteCount int64
	MaxFileByteCount   int64
	// the areas that the file imports, before its first instruction
	Started func(areas []string)
	// what it printed, and how much more it printed than the engine passes on
	Output func(isErr bool, content []byte, droppedByteCount int64)
	// once, from any goroutine: this device interprets the file, and that has made the person wait. An engine that compiles
	// never calls it. nil where nobody asks
	Slow func()
}

// The app's end of the pipe between a file and its app (§58.5; its format is protocol/wire's). An engine passes frames on and
// changes none. None of the functions waits, since the first two hold the file's one thread, and none is called once
// RunGoApp has returned.
type GoAppPipe interface {
	// Once, before the file's first instruction. send takes whole frames to the file, in the order of its calls and from any
	// goroutine; frames is not its own once it returned. After the file has ended it does nothing.
	Attach(send func(frames []byte))
	// The file opened a stream of an area, before it writes to it.
	Open(area string, stream uint32)
	// Whole frames from the file. They are the receiver's own.
	Write(frames []byte)
}

// How a run ended.
type GoAppEnd struct {
	Reason   string
	ExitCode int
	// of a refused file: why, in one word
	Code string
	// the engine's own words
	Message string
}

// Runs files. Safe for concurrent use.
type GoAppEngine interface {
	// Runs one file until it ends. Ending ctx ends it within a second, an endless loop too. An error is the engine's own
	// failure, and the file may have run a part of its way.
	RunGoApp(ctx context.Context, run *GoAppEngineRun) (*GoAppEnd, error)
}

// Where a build is.
const (
	// the compiler and the library come first, by bytes
	GoAppPhaseTools = "tools"
	// the compiler is made ready for this device, once after an update of the app, in thousandths (GoAppBuilderPreparer)
	GoAppPhasePrepare = "prepare"
	// the modules, by count
	GoAppPhaseModules = "modules"
	// the packages, by count, and the link after them
	GoAppPhaseCompile = "compile"
)

// How far a build is within its phase.
type GoAppBuildProgress struct {
	Phase      string
	DoneCount  int64
	TotalCount int64
}

// One build that a builder is asked for.
type GoAppBuildRun struct {
	// the Go app's folder, go.mod at its top. The builder only reads it
	Source fs.FS
	// adds the modules of packages that no module of go.mod has
	AddModules bool
	// downloads no module: one that isn't kept yet is a *GoAppModulesError
	Offline bool
	// from any goroutine
	Progress func(progress *GoAppBuildProgress)
}

// What a build made.
type GoAppBuilt struct {
	File []byte
	// as "go1.27.1"
	GoVersion string
	// the import modules it names, as "ur.evs"
	Modules []string
	// go.mod and go.sum with what the build added, by path in the folder
	ChangedFiles map[string][]byte
}

// The source's faults, all of them, in the order they are read.
type GoAppSourceError struct {
	Faults []*GoAppFault
}

// The first fault's words.
func (self *GoAppSourceError) Error() string {
	if len(self.Faults) == 0 {
		return "the source has faults"
	}
	return self.Faults[0].Message
}

// Modules that couldn't be fetched.
type GoAppModulesError struct {
	Modules []string
	Cause   error
}

// The modules' names.
func (self *GoAppModulesError) Error() string {
	return "these modules couldn't be fetched: " + strings.Join(self.Modules, ", ")
}

// Why the first of them couldn't be fetched.
func (self *GoAppModulesError) Unwrap() error {
	return self.Cause
}

// Builds files. One build at a time for each Go app; the builder may build several at once. Safe for concurrent use.
type GoAppBuilder interface {
	// *GoAppSourceError and *GoAppModulesError say what the person can change.
	BuildGoApp(ctx context.Context, run *GoAppBuildRun) (*GoAppBuilt, error)
	// The Go version it builds with, and how many bytes the first build has to bring before it starts: 0 for none, below
	// zero while that isn't known.
	GoAppToolchain() (goVersion string, toolsByteCount int64)
}

// Why a builder can't build on this device.
const (
	// the browser, or the phone's web view, is too old for the compiler, and for a Go app
	GoAppCannotBuildEngine = "engine_old"
	// this app or site came without the compiler
	GoAppCannotBuildTools = "no_tools"
)

// A GoAppBuilder that finds out only on the device whether it can build there.
type GoAppBuilderLimit interface {
	// Why it can't, empty while it can or before it knows. Known before anything of the compiler is downloaded. A change
	// is told as GoAppToolchain's is (GoApps.BuilderChanged).
	GoAppCannotBuild() string
}

// A GoAppBuilder whose download of the compiler doesn't come through the store that the app came from, and which that
// store hasn't checked: the person is told so before they say yes to it.
type GoAppBuilderOutsideStore interface {
	GoAppToolsOutsideStore() bool
}

// A folder's files in memory, by path, as fs.FS.
type goAppFiles map[string][]byte

var _ fs.ReadFileFS = goAppFiles{}
var _ fs.ReadDirFS = goAppFiles{}

// A file or folder of a goAppFiles, as fs shows one.
type goAppFileInfo struct {
	name      string
	byteCount int64
	folder    bool
}

// See fs.FileInfo.
func (self *goAppFileInfo) Name() string { return self.name }

// See fs.FileInfo.
func (self *goAppFileInfo) Size() int64 { return self.byteCount }

// None: a source in memory has no times.
func (self *goAppFileInfo) ModTime() time.Time { return time.Time{} }

// See fs.FileInfo.
func (self *goAppFileInfo) IsDir() bool { return self.folder }

// See fs.FileInfo.
func (self *goAppFileInfo) Sys() any { return nil }

// See fs.DirEntry.
func (self *goAppFileInfo) Type() fs.FileMode { return self.Mode().Type() }

// See fs.DirEntry.
func (self *goAppFileInfo) Info() (fs.FileInfo, error) { return self, nil }

// See fs.FileInfo: readable, and nothing more.
func (self *goAppFileInfo) Mode() fs.FileMode {
	if self.folder {
		return fs.ModeDir | 0o555
	}
	return 0o444
}

// The file, or the folder that some file is in, at name.
func (self goAppFiles) stat(name string) (*goAppFileInfo, error) {
	if content, ok := self[name]; ok {
		return &goAppFileInfo{name: path.Base(name), byteCount: int64(len(content))}, nil
	}
	if name == "." {
		return &goAppFileInfo{name: ".", folder: true}, nil
	}
	for held := range self {
		if strings.HasPrefix(held, name+"/") {
			return &goAppFileInfo{name: path.Base(name), folder: true}, nil
		}
	}
	return nil, fs.ErrNotExist
}

// See fs.ReadFileFS.
func (self goAppFiles) ReadFile(name string) ([]byte, error) {
	if content, ok := self[name]; ok && fs.ValidPath(name) {
		return slices.Clone(content), nil
	}
	return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
}

// See fs.ReadDirFS.
func (self goAppFiles) ReadDir(name string) ([]fs.DirEntry, error) {
	info, err := self.stat(name)
	if !fs.ValidPath(name) || err != nil || !info.folder {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	prefix := name + "/"
	if name == "." {
		prefix = ""
	}
	names := map[string]*goAppFileInfo{}
	for held, content := range self {
		if rest, ok := strings.CutPrefix(held, prefix); ok {
			child, _, folder := strings.Cut(rest, "/")
			names[child] = &goAppFileInfo{name: child, folder: folder}
			if !folder {
				names[child].byteCount = int64(len(content))
			}
		}
	}
	entries := []fs.DirEntry{}
	for _, entry := range names {
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(a fs.DirEntry, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

// See fs.FS.
func (self goAppFiles) Open(name string) (fs.File, error) {
	info, err := self.stat(name)
	if !fs.ValidPath(name) || err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	opened := &goAppOpenFile{info: info}
	if info.folder {
		opened.entries, err = self.ReadDir(name)
	} else {
		opened.content = strings.NewReader(string(self[name]))
	}
	return opened, err
}

// An open file or folder of a goAppFiles.
type goAppOpenFile struct {
	info    *goAppFileInfo
	content *strings.Reader
	entries []fs.DirEntry
}

// See fs.File.
func (self *goAppOpenFile) Stat() (fs.FileInfo, error) { return self.info, nil }

// See fs.File.
func (self *goAppOpenFile) Close() error { return nil }

// See fs.File.
func (self *goAppOpenFile) Read(into []byte) (int, error) {
	if self.info.folder {
		return 0, &fs.PathError{Op: "read", Path: self.info.name, Err: fs.ErrInvalid}
	}
	return self.content.Read(into)
}

// See fs.ReadDirFile.
func (self *goAppOpenFile) ReadDir(count int) ([]fs.DirEntry, error) {
	if !self.info.folder {
		return nil, &fs.PathError{Op: "readdir", Path: self.info.name, Err: fs.ErrInvalid}
	}
	if count <= 0 {
		entries := self.entries
		self.entries = nil
		return entries, nil
	}
	if len(self.entries) == 0 {
		return nil, io.EOF
	}
	entries := self.entries[:min(count, len(self.entries))]
	self.entries = self.entries[len(entries):]
	return entries, nil
}
