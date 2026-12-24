// Package goappbuilder gives a Sidecar's Go apps (GoAppsHost.Builder) the driver of package goapp (DESIGN-COMPUTE.md
// §58.3; CO-193, CO-194), for the hosts that build: ur's daemon with the native compiler, and the apps with the wasm one
// in their web engine. It is a package of its own since the root, which ur.io's page Worker and the network extension
// link, may link nothing that builds Go apps, and goapp knows nothing of a Sidecar.
package goappbuilder

import (
	"context"
	"errors"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

type GoAppBuilderArgs struct {
	// nil for goapp's defaults
	Settings *goapp.BuildSettings
	// the toolchain's manifest.json. Read once, at the first build
	ReadManifest func(ctx context.Context) ([]byte, error)
	Runner       goapp.ToolRunner
	// how many bytes of the toolchain are still to be downloaded, and their download, where the app doesn't carry it:
	// in a browser. Both nil where it does
	ToolsByteCount func() int64
	LoadTools      func(ctx context.Context, progress func(doneByteCount int64, byteCount int64)) error
	// makes the compiler ready for this computer, where that takes longer than a build. Nil where it doesn't
	Prepared *PreparedCompiler
	// a session for a build's module downloads, opened at the first of them (Sidecar.OpenGoModuleSession). Nil where
	// nothing is downloaded: a build that needs a module it hasn't got says which
	OpenModuleSession func(ctx context.Context) (sidecar.FetchSession, error)
	// each nil for none
	Store goapp.ModuleStore
	Cache goapp.CompileCache
}

// A compiler that is turned into this computer's own code once after an update of the app, and kept on the disk.
type PreparedCompiler struct {
	// progress hears the thousandths, and nothing where the compiler was ready but for its reading
	Prepare func(ctx context.Context, progress func(thousandths int64)) error
	// how many bytes of the disk that takes, and what frees them
	KeptByteCount func() int64
	RemoveKept    func() error
}

// GoAppPhasePrepare is a build's phase while the compiler is made ready for this computer, once after an update of the app,
// by thousandths.
const GoAppPhasePrepare = "prepare"

// ErrTooLittleMemory is what a person reads when this computer has less memory free than a build needs.
var ErrTooLittleMemory = errors.New("This computer has too little free memory to build a Go app now. Close something else and try again.")

// Safe for concurrent use.
type GoAppBuilder struct {
	args *GoAppBuilderArgs

	stateLock sync.Mutex
	toolchain *goapp.Toolchain
}

var _ sidecar.GoAppBuilder = (*GoAppBuilder)(nil)

func NewGoAppBuilder(args *GoAppBuilderArgs) *GoAppBuilder {
	return &GoAppBuilder{args: args}
}

// See sidecar.GoAppBuilder.
func (self *GoAppBuilder) GoAppToolchain() (goVersion string, toolsByteCount int64) {
	if self.args.ToolsByteCount != nil {
		toolsByteCount = self.args.ToolsByteCount()
	}
	return goapp.ToolchainGoVersion, toolsByteCount
}

// Makes the compiler ready before somebody waits for a build, which does so itself otherwise. Ending ctx ends it, and the
// next one starts over.
func (self *GoAppBuilder) PrepareGoApps(ctx context.Context, progress func(progress *sidecar.GoAppBuildProgress)) error {
	if self.args.Prepared == nil {
		return nil
	}
	return self.args.Prepared.Prepare(ctx, func(thousandths int64) {
		if progress != nil {
			progress(&sidecar.GoAppBuildProgress{Phase: GoAppPhasePrepare, DoneCount: thousandths, TotalCount: 1000})
		}
	})
}

// How many bytes of this computer's disk the ready compiler takes, for the list of what takes space: 0 for none.
func (self *GoAppBuilder) GoAppsKeptByteCount() int64 {
	if self.args.Prepared == nil {
		return 0
	}
	return self.args.Prepared.KeptByteCount()
}

// Frees them. The next build makes the compiler ready again.
func (self *GoAppBuilder) RemoveGoAppsKept() error {
	if self.args.Prepared == nil {
		return nil
	}
	return self.args.Prepared.RemoveKept()
}

// See sidecar.GoAppBuilder.
func (self *GoAppBuilder) BuildGoApp(ctx context.Context, run *sidecar.GoAppBuildRun) (*sidecar.GoAppBuilt, error) {
	progress := run.Progress
	if progress == nil {
		progress = func(*sidecar.GoAppBuildProgress) {}
	}
	if self.args.LoadTools != nil {
		if err := self.args.LoadTools(ctx, func(doneByteCount int64, byteCount int64) {
			progress(&sidecar.GoAppBuildProgress{Phase: sidecar.GoAppPhaseTools, DoneCount: doneByteCount, TotalCount: byteCount})
		}); err != nil {
			return nil, err
		}
	}
	if err := self.PrepareGoApps(ctx, progress); err != nil {
		return nil, err
	}
	toolchain, err := self.readToolchain(ctx)
	if err != nil {
		return nil, err
	}
	args := &goapp.BuildArgs{
		Settings: self.args.Settings, Toolchain: toolchain, Runner: self.args.Runner, Source: run.Source, Store: self.args.Store,
		AddModules: run.AddModules, Cache: self.args.Cache, Progress: func(built goapp.BuildProgress) {
			switch built.Phase {
			case goapp.BuildPhaseModules:
				progress(&sidecar.GoAppBuildProgress{Phase: sidecar.GoAppPhaseModules, DoneCount: int64(built.DoneCount), TotalCount: int64(built.TotalCount)})
			case goapp.BuildPhaseCompile:
				// the count stays at its end while the linker runs
				progress(&sidecar.GoAppBuildProgress{Phase: sidecar.GoAppPhaseCompile, DoneCount: int64(built.DoneCount), TotalCount: int64(built.TotalCount)})
			}
		},
	}
	if self.args.OpenModuleSession != nil {
		fetcher := goapp.NewSessionModuleFetcher(&goapp.SessionModuleFetcherArgs{
			Settings: self.args.Settings,
			Open:     func(ctx context.Context) (goapp.ModuleSession, error) { return self.args.OpenModuleSession(ctx) },
		})
		defer fetcher.Close()
		args.Fetcher = fetcher
	}
	result, err := goapp.Build(ctx, args)
	if err != nil {
		return nil, buildError(err)
	}
	areas, err := goapp.AppAreas(result.File)
	if err != nil {
		return nil, err
	}
	return &sidecar.GoAppBuilt{File: result.File, GoVersion: result.GoVersion, Modules: areas, ChangedFiles: result.ChangedFiles}, nil
}

func (self *GoAppBuilder) readToolchain(ctx context.Context) (*goapp.Toolchain, error) {
	self.stateLock.Lock()
	toolchain := self.toolchain
	self.stateLock.Unlock()
	if toolchain != nil {
		return toolchain, nil
	}
	// two first builds may both read it, which gives the same
	manifest, err := self.args.ReadManifest(ctx)
	if err != nil {
		return nil, err
	}
	if toolchain, err = goapp.ReadToolchain(manifest); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.toolchain = toolchain
	return toolchain, nil
}

// goapp's errors that a person can do something about, as the core's.
func buildError(err error) error {
	sourceErr, fetchErr := (*goapp.SourceError)(nil), (*goapp.ModuleFetchError)(nil)
	switch {
	case errors.As(err, &sourceErr):
		faults := []*sidecar.GoAppFault{}
		for _, diagnostic := range sourceErr.Diagnostics {
			faults = append(faults, &sidecar.GoAppFault{
				Path: diagnostic.File, InModule: diagnostic.InModule, Line: int64(diagnostic.Line), Column: int64(diagnostic.Column),
				Message: diagnostic.Message, MissingImport: diagnostic.MissingImport,
			})
		}
		return &sidecar.GoAppSourceError{Faults: faults}
	case errors.As(err, &fetchErr):
		return &sidecar.GoAppModulesError{Modules: fetchErr.Modules, Cause: fetchErr.Err}
	}
	return err
}
