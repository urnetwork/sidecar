//go:build (darwin && (!ios || macos)) || (linux && !android) || windows

// The builder of a desktop. ur has the native compiler and the library inside itself, and starts itself again for each call
// of the compiler (§58.3, Q-WASM-9); an app that runs the sidecar in its own process starts no other program and runs the wasm compiler
// inside itself (folder.go). What the builds of a network keep lies in the sidecar's own state folder,
//
//	<state>/goapps/<network_id>/compiled, modules
//
// and not in the person's cache, where a program that may write there could plant a compiled package for the person's
// next build. An erased account's folder goes with it (the core's networkEraseTreeNames).

package goappbuilder

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

// The name of the toolchain's description in the library's zip.
const desktopManifestName = "manifest.json"

const stateTreeName = "goapps"

// The folder lacks the compiler or the library: a program that was built from source, not from a release.
var ErrNoDesktopToolchain = errors.New("this program came without the Go compiler")

// Whoever opens it closes it. Safe for concurrent use.
type DesktopToolchain struct {
	Toolchain *goapp.Toolchain
	// what Toolchain was read from
	Manifest []byte
	Runner   goapp.ToolRunner
	// nil for a native compiler
	Prepared *PreparedCompiler
	// this toolchain's part in a compiler that runs in this process; nil for ur's, which stays with its program
	library io.Closer
}

type LinkedToolchainArgs struct {
	// the program with the native compiler, which is the one that runs, and what it takes before a call's own arguments
	ToolPath        string
	ToolArguments   []string
	ChangedExitCode int
	// the library's zip, with its manifest
	Library string
}

// The compiler and the library that are linked into this program. Reads the library's list of files and its manifest, and
// nothing else.
func OpenLinkedToolchain(args *LinkedToolchainArgs) (*DesktopToolchain, error) {
	library, err := zip.NewReader(strings.NewReader(args.Library), int64(len(args.Library)))
	if err != nil {
		return nil, err
	}
	manifest, err := fs.ReadFile(library, desktopManifestName)
	if err != nil {
		return nil, err
	}
	toolchain, err := goapp.ReadToolchain(manifest)
	if err != nil {
		return nil, err
	}
	runner := goapp.NewProcessToolRunner(&goapp.ProcessToolRunnerArgs{
		ToolPath: args.ToolPath, ToolArguments: args.ToolArguments, ChangedExitCode: args.ChangedExitCode, Files: library,
	})
	return &DesktopToolchain{Toolchain: toolchain, Manifest: manifest, Runner: runner}, nil
}

func (self *DesktopToolchain) Close() error {
	if self.library == nil {
		return nil
	}
	return self.library.Close()
}

type DesktopSettings struct {
	Build *goapp.BuildSettings
	// bytes of compiled packages kept for one network
	CompiledMaxByteCount int64
}

func DefaultDesktopSettings() *DesktopSettings {
	settings := goapp.DefaultBuildSettings()
	// each compile is a process that itself uses several threads, or takes a few hundred megabytes of this one
	settings.CompileMaxCount = min(4, runtime.NumCPU())
	return &DesktopSettings{Build: settings, CompiledMaxByteCount: 512 * 1024 * 1024}
}

type DesktopGoAppBuilderArgs struct {
	// nil for the defaults
	Settings  *DesktopSettings
	Toolchain *DesktopToolchain
	// the network that the Sidecar is in, nil before it is in one (Sidecar.NetworkId)
	NetworkId func() *sidecar.Id
	// the sidecar's own state folder
	StateDirectory string
	// See GoAppBuilderArgs (Sidecar.OpenGoModuleSession)
	OpenModuleSession func(ctx context.Context) (sidecar.FetchSession, error)
}

// The builder for a desktop's GoAppsHost.Builder. It closes the toolchain once ctx ends.
func NewDesktopGoAppBuilder(ctx context.Context, args *DesktopGoAppBuilderArgs) *GoAppBuilder {
	settings := args.Settings
	if settings == nil {
		settings = DefaultDesktopSettings()
	}
	kept := &networkFiles{
		networkId: args.NetworkId, directory: filepath.Join(args.StateDirectory, stateTreeName), compiledMaxByteCount: settings.CompiledMaxByteCount,
	}
	context.AfterFunc(ctx, func() { args.Toolchain.Close() })
	return NewGoAppBuilder(&GoAppBuilderArgs{
		Settings:          settings.Build,
		ReadManifest:      func(ctx context.Context) ([]byte, error) { return args.Toolchain.Manifest, nil },
		Runner:            args.Toolchain.Runner,
		Prepared:          args.Toolchain.Prepared,
		OpenModuleSession: args.OpenModuleSession,
		Store:             kept,
		Cache:             kept,
	})
}

// A network's compiled packages and modules, by the network that the Sidecar is in as a build asks: none before it is in
// one. Safe for concurrent use.
type networkFiles struct {
	networkId            func() *sidecar.Id
	directory            string
	compiledMaxByteCount int64

	stateLock sync.Mutex
	openedId  sidecar.Id
	cache     *goapp.DirectoryCompileCache
	store     *goapp.DirectoryModuleStore
}

var _ goapp.CompileCache = (*networkFiles)(nil)
var _ goapp.ModuleStore = (*networkFiles)(nil)

func (self *networkFiles) open() (*goapp.DirectoryCompileCache, *goapp.DirectoryModuleStore) {
	networkId := self.networkId()
	if networkId == nil {
		return nil, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.cache == nil || self.openedId != *networkId {
		directory := filepath.Join(self.directory, networkId.String())
		self.openedId = *networkId
		self.cache = goapp.NewDirectoryCompileCache(filepath.Join(directory, "compiled"), self.compiledMaxByteCount)
		self.store = goapp.NewDirectoryModuleStore(filepath.Join(directory, "modules"))
	}
	return self.cache, self.store
}

func (self *networkFiles) GetCompiled(key string) ([]byte, bool) {
	if cache, _ := self.open(); cache != nil {
		return cache.GetCompiled(key)
	}
	return nil, false
}

func (self *networkFiles) PutCompiled(key string, archive []byte) {
	if cache, _ := self.open(); cache != nil {
		cache.PutCompiled(key, archive)
	}
}

func (self *networkFiles) ReadModuleFile(ctx context.Context, name string) ([]byte, error) {
	if _, store := self.open(); store != nil {
		return store.ReadModuleFile(ctx, name)
	}
	return nil, fs.ErrNotExist
}

func (self *networkFiles) WriteModuleFile(ctx context.Context, name string, content []byte) error {
	if _, store := self.open(); store != nil {
		return store.WriteModuleFile(ctx, name, content)
	}
	return nil
}
