// Which version of each module a build uses: Go's minimal version selection over the go.mod files, with the pruning of
// Go 1.17 (https://go.dev/ref/mod#graph-pruning), so a Go app builds against what `go build` would.

package goapp

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// The Go version of a go.mod that names none.
const unnamedGoVersion = "1.16"

// From this minor version on, a go.mod lists every module its packages need, so the go.mod files of the modules it
// lists aren't followed further.
const prunedGoMinor = 17

// The module path and the version a folder without a go.mod gets.
const implicitModulePath = "app"

// The modules of one build. Its methods are for one goroutine; the module cache under it is shared.
type moduleGraph struct {
	settings  *BuildSettings
	toolchain *Toolchain
	cache     *moduleCache
	mainFile  *modfile.File
	main      *sourceModule
	// true once go.mod differs from the folder's
	mainChanged bool

	// the version each module path is built at
	pathVersions map[string]string
	pathModules  map[string]*sourceModule
}

// Reads the source folder's go.mod, or makes one for a folder without, and selects the versions.
func newModuleGraph(ctx context.Context, source fs.FS, toolchain *Toolchain, cache *moduleCache, settings *BuildSettings) (*moduleGraph, error) {
	graph := &moduleGraph{settings: settings, toolchain: toolchain, cache: cache, pathModules: map[string]*sourceModule{}}
	content, err := fs.ReadFile(source, "go.mod")
	if errors.Is(err, fs.ErrNotExist) {
		content = []byte(fmt.Sprintf("module %s\n\ngo 1.%d\n", implicitModulePath, toolchain.goMinor))
		graph.mainChanged = true
	} else if err != nil {
		return nil, err
	}
	if graph.mainFile, err = modfile.Parse("go.mod", content, nil); err != nil {
		list := modfile.ErrorList{}
		if !errors.As(err, &list) {
			return nil, err
		}
		sourceErr := &SourceError{}
		for _, modErr := range list {
			sourceErr.Diagnostics = append(sourceErr.Diagnostics, &Diagnostic{File: "go.mod", Line: modErr.Pos.Line, Column: modErr.Pos.LineRune, Message: modErr.Err.Error()})
		}
		return nil, sourceErr
	}
	if graph.mainFile.Module == nil {
		return nil, sourceErrorf("go.mod", "it names no module")
	}
	graph.main = &sourceModule{path: graph.mainFile.Module.Mod.Path, goVersion: goVersionOf(graph.mainFile), files: source}
	if err := graph.checkGoVersion("go.mod", graph.main.goVersion); err != nil {
		return nil, err
	}
	return graph, graph.selectVersions(ctx)
}

func goVersionOf(file *modfile.File) string {
	if file.Go == nil {
		return unnamedGoVersion
	}
	return file.Go.Version
}

// Refuses source for a newer Go than the toolchain's.
func (self *moduleGraph) checkGoVersion(file string, goVersion string) error {
	minor, ok := goMinorVersion(goVersion)
	if !ok {
		return sourceErrorf(file, "%q is no Go version", goVersion)
	}
	if self.toolchain.goMinor < minor {
		return sourceErrorf(file, "it needs Go %s, and this app has %s: update the app", goVersion, strings.TrimPrefix(self.toolchain.Manifest.GoVersion, "go"))
	}
	return nil
}

func isPruned(goVersion string) bool {
	minor, _ := goMinorVersion(goVersion)
	return prunedGoMinor <= minor
}

// The replacement that go.mod names for a version, or the version itself.
func (self *moduleGraph) replaced(version module.Version) module.Version {
	replacement := version
	for _, replace := range self.mainFile.Replace {
		if replace.Old == version {
			return replace.New
		}
		if replace.Old.Path == version.Path && replace.Old.Version == "" {
			replacement = replace.New
		}
	}
	return replacement
}

// The files of a replacement in the source folder, which is the only place besides the proxy that a module comes from.
func (self *moduleGraph) localFiles(replacement module.Version) (fs.FS, error) {
	directory := path.Clean(replacement.Path)
	if !fs.ValidPath(directory) || directory == "." {
		return nil, sourceErrorf("go.mod", "the replacement %s is outside the app's folder", replacement.Path)
	}
	return fs.Sub(self.main.files, directory)
}

func (self *moduleGraph) requirements(ctx context.Context, version module.Version) (*modfile.File, error) {
	replacement := self.replaced(version)
	if replacement.Version != "" {
		return self.cache.goMod(ctx, replacement)
	}
	files, err := self.localFiles(replacement)
	if err != nil {
		return nil, err
	}
	content, err := fs.ReadFile(files, "go.mod")
	if err != nil {
		return nil, sourceErrorf("go.mod", "the replacement %s has no go.mod", replacement.Path)
	}
	return modfile.ParseLax(path.Join(replacement.Path, "go.mod"), content, nil)
}

// Walks the requirements and keeps the highest version that anything asks for of each module.
func (self *moduleGraph) selectVersions(ctx context.Context) error {
	excludedVersions := map[module.Version]bool{}
	for _, exclude := range self.mainFile.Exclude {
		excludedVersions[exclude.Mod] = true
	}
	type visit struct {
		version module.Version
		// false for one that a pruned go.mod asks for, whose own go.mod isn't followed
		follow bool
	}
	pathVersions := map[string]string{}
	followedVersions := map[module.Version]bool{}
	visits := []visit{}
	for _, require := range self.mainFile.Require {
		visits = append(visits, visit{version: require.Mod, follow: true})
	}
	for 0 < len(visits) {
		// a level at a time, so its go.mod files come together
		followed := []module.Version{}
		for _, visit := range visits {
			if excludedVersions[visit.version] || visit.version.Path == self.main.path {
				continue
			}
			if selected, ok := pathVersions[visit.version.Path]; !ok || semver.Compare(selected, visit.version.Version) < 0 {
				pathVersions[visit.version.Path] = visit.version.Version
			}
			if visit.follow && !followedVersions[visit.version] {
				followedVersions[visit.version] = true
				followed = append(followed, visit.version)
			}
		}
		// one that can't be downloaded doesn't end the others, so the person hears of all
		unfetched := &unfetchedModules{}
		files, err := inParallel(ctx, self.settings.ModuleFetchMaxCount, followed, func(ctx context.Context, version module.Version) (*modfile.File, error) {
			file, err := self.requirements(ctx, version)
			if unfetched.note(err) {
				return nil, nil
			}
			return file, err
		})
		if err != nil {
			return err
		}
		if err := unfetched.err(); err != nil {
			return err
		}
		visits = visits[:0]
		for _, file := range files {
			for _, require := range file.Require {
				visits = append(visits, visit{version: require.Mod, follow: !isPruned(goVersionOf(file))})
			}
		}
	}
	self.pathVersions = pathVersions
	// a version may have moved
	self.pathModules = map[string]*sourceModule{}
	return nil
}

// Gathers what couldn't be downloaded. Safe for concurrent use.
type unfetchedModules struct {
	stateLock sync.Mutex
	modules   []string
	firstErr  error
}

// True for an error that is a failed download, which it keeps.
func (self *unfetchedModules) note(err error) bool {
	fetchErr := (*ModuleFetchError)(nil)
	if !errors.As(err, &fetchErr) {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.modules = append(self.modules, fetchErr.Modules...)
	if self.firstErr == nil {
		self.firstErr = fetchErr.Err
	}
	return true
}

func (self *unfetchedModules) err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.modules) == 0 {
		return nil
	}
	modules := slices.Clone(self.modules)
	slices.Sort(modules)
	return &ModuleFetchError{Modules: slices.Compact(modules), Err: self.firstErr}
}

// The module at its selected version, with its files.
func (self *moduleGraph) module(ctx context.Context, modulePath string) (*sourceModule, error) {
	if module, ok := self.pathModules[modulePath]; ok {
		return module, nil
	}
	version := module.Version{Path: modulePath, Version: self.pathVersions[modulePath]}
	file, err := self.requirements(ctx, version)
	if err != nil {
		return nil, err
	}
	goVersion := goVersionOf(file)
	if err := self.checkGoVersion("go.mod", goVersion); err != nil {
		return nil, sourceErrorf("go.mod", "%s@%s needs Go %s, and this app has %s: update the app", modulePath, version.Version, goVersion, strings.TrimPrefix(self.toolchain.Manifest.GoVersion, "go"))
	}
	sourceModule := &sourceModule{path: modulePath, version: version.Version, goVersion: goVersion}
	if replacement := self.replaced(version); replacement.Version == "" {
		sourceModule.files, err = self.localFiles(replacement)
	} else {
		sourceModule.files, err = self.cache.files(ctx, replacement)
	}
	if err != nil {
		return nil, err
	}
	self.pathModules[modulePath] = sourceModule
	return sourceModule, nil
}

// The module and the folder in it that hold an import path, or nil when no module of the build does.
func (self *moduleGraph) find(ctx context.Context, importPath string) (*sourceModule, string, error) {
	if directory, ok := directoryIn(self.main.path, importPath); ok && hasGoFiles(self.main.files, directory) {
		return self.main, directory, nil
	}
	var found *sourceModule
	foundDirectory := ""
	for prefix := importPath; prefix != "."; prefix = path.Dir(prefix) {
		if _, ok := self.pathVersions[prefix]; !ok {
			continue
		}
		module, err := self.module(ctx, prefix)
		if err != nil {
			return nil, "", err
		}
		directory, _ := directoryIn(prefix, importPath)
		if !hasGoFiles(module.files, directory) {
			continue
		}
		if found != nil {
			return nil, "", sourceErrorf("go.mod", "two modules have the package %s: %s and %s", importPath, found.path, module.path)
		}
		found, foundDirectory = module, directory
	}
	return found, foundDirectory, nil
}

// The import path's folder in the module, "." for the module's own path.
func directoryIn(modulePath string, importPath string) (string, bool) {
	if importPath == modulePath {
		return ".", true
	}
	return strings.CutPrefix(importPath, modulePath+"/")
}

func hasGoFiles(files fs.FS, directory string) bool {
	entries, err := fs.ReadDir(files, directory)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(entries, func(entry fs.DirEntry) bool { return !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") })
}

// Adds the module that has a package to go.mod, at its newest release, as `go get` does: of the paths that begin the
// import path, the longest whose module has the package. False when there is none.
func (self *moduleGraph) add(ctx context.Context, importPath string) (bool, error) {
	for prefix := importPath; prefix != "." && !isLibraryPath(prefix); prefix = path.Dir(prefix) {
		if _, ok := self.pathVersions[prefix]; ok || module.CheckPath(prefix) != nil {
			continue
		}
		version, err := self.cache.latest(ctx, prefix)
		if errors.Is(err, ErrModuleNotFound) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("looking for the module of %s: %w", importPath, err)
		}
		files, err := self.cache.files(ctx, module.Version{Path: prefix, Version: version})
		if err != nil {
			return false, err
		}
		if directory, _ := directoryIn(prefix, importPath); !hasGoFiles(files, directory) {
			continue
		}
		self.mainFile.AddNewRequire(prefix, version, false)
		self.mainChanged = true
		return true, self.selectVersions(ctx)
	}
	return false, nil
}

// go.mod with what the build added, or nil when it added nothing. usedPaths are the modules the build read packages of:
// each belongs in go.mod at the version it was built at, as `go mod tidy` would have it.
func (self *moduleGraph) changedGoMod(usedPaths []string) ([]byte, error) {
	if !self.mainChanged {
		return nil, nil
	}
	requiredPaths := map[string]bool{}
	for _, require := range self.mainFile.Require {
		requiredPaths[require.Mod.Path] = true
	}
	for _, modulePath := range slices.Sorted(slices.Values(usedPaths)) {
		if !requiredPaths[modulePath] {
			self.mainFile.AddNewRequire(modulePath, self.pathVersions[modulePath], true)
		}
	}
	self.mainFile.SetRequireSeparateIndirect(slices.Clone(self.mainFile.Require))
	self.mainFile.Cleanup()
	return self.mainFile.Format()
}

// The modules' versions for the file's build information, by path.
func (self *moduleGraph) selected(usedPaths []string) []module.Version {
	versions := []module.Version{}
	for _, modulePath := range slices.Sorted(maps.Keys(self.pathVersions)) {
		if slices.Contains(usedPaths, modulePath) {
			versions = append(versions, module.Version{Path: modulePath, Version: self.pathVersions[modulePath]})
		}
	}
	return versions
}
