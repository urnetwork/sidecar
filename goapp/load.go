// The packages of a build in the order they compile: each after the ones it imports.

package goapp

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
)

// The package that Go apps call sidecar with, and that the toolchain's net dials by (cmd/gotoolchain/library/net). It is
// put together here because a release rewrites quoted paths of the root module, and the toolchain's keeps this one.
const bridgeImportPath = "github.com/urnetwork/" + "sidecar/ur"

type packageLoader struct {
	settings  *BuildSettings
	toolchain *Toolchain
	graph     *moduleGraph
	// adds the module of an import that go.mod has none for
	addModules bool

	importPathPackages map[string]*sourcePackage
	// the packages being read, from the main package down to this one
	openImportPaths []string
	// every package, each after its imports
	ordered []*sourcePackage
	// library packages the source imports
	libraryImportPaths map[string]bool
	usedModulePaths    map[string]bool
	// faults of the source found so far. Reading goes on after one, so a person sees them together
	diagnostics []*Diagnostic
	unfetched   unfetchedModules
}

// Reads the main package in directory and everything it imports.
func loadPackages(ctx context.Context, graph *moduleGraph, directory string, toolchain *Toolchain, addModules bool, settings *BuildSettings) (*packageLoader, error) {
	loader := &packageLoader{
		settings: settings, toolchain: toolchain, graph: graph, addModules: addModules, importPathPackages: map[string]*sourcePackage{},
		libraryImportPaths: map[string]bool{}, usedModulePaths: map[string]bool{},
	}
	importPath := graph.main.path
	if directory != "." {
		importPath += "/" + directory
	}
	main, err := loader.read(ctx, graph.main, directory, importPath)
	if err != nil {
		return nil, err
	}
	if err := loader.unfetched.err(); err != nil {
		return nil, err
	}
	if 0 < len(loader.diagnostics) {
		return nil, &SourceError{Diagnostics: loader.diagnostics}
	}
	if main.name != "main" {
		return nil, sourceErrorf("", "%s is package %s, and a Go app is package main", importPath, main.name)
	}
	if err := loader.linkBridge(main); err != nil {
		return nil, err
	}
	return loader, nil
}

// Has main import the bridge where the program has net, whose dials end there. The linker keeps of it what the program can
// reach.
func (self *packageLoader) linkBridge(main *sourcePackage) error {
	if self.toolchain.importPathPackages[bridgeImportPath] == nil {
		return nil
	}
	closure, err := self.toolchain.closure(slices.Collect(maps.Keys(self.libraryImportPaths)))
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(closure, func(libraryPackage *LibraryPackage) bool { return libraryPackage.ImportPath == "net" }) {
		return nil
	}
	self.libraryImportPaths[bridgeImportPath] = true
	main.linksBridge = true
	if !slices.Contains(main.imports, bridgeImportPath) {
		main.imports = append(main.imports, bridgeImportPath)
	}
	return nil
}

// Notes a fault of the source or a failed download and reports true, or false for an error that ends the build.
func (self *packageLoader) note(err error) bool {
	if self.unfetched.note(err) {
		return true
	}
	sourceErr := (*SourceError)(nil)
	if !errors.As(err, &sourceErr) {
		return false
	}
	self.diagnostics = append(self.diagnostics, sourceErr.Diagnostics...)
	return true
}

// Reads one package and, first, what it imports. A package with faults is returned nil with them noted.
func (self *packageLoader) read(ctx context.Context, module *sourceModule, directory string, importPath string) (*sourcePackage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sourcePackage, err := readSourcePackage(module, directory, importPath, self.toolchain, self.settings)
	if err != nil {
		if len(self.openImportPaths) == 0 || !self.note(err) {
			return nil, err
		}
		self.importPathPackages[importPath] = nil
		return nil, nil
	}
	self.openImportPaths = append(self.openImportPaths, importPath)
	defer func() { self.openImportPaths = self.openImportPaths[:len(self.openImportPaths)-1] }()
	for _, imported := range sourcePackage.imports {
		if err := self.readImport(ctx, sourcePackage, imported); err != nil && !self.note(err) {
			return nil, err
		}
	}
	self.importPathPackages[importPath] = sourcePackage
	self.usedModulePaths[module.path] = true
	self.ordered = append(self.ordered, sourcePackage)
	return sourcePackage, nil
}

func (self *packageLoader) readImport(ctx context.Context, importer *sourcePackage, imported string) error {
	position := importer.importPositions[imported]
	fault := func(format string, args ...any) *SourceError {
		sourceErr := sourceErrorAt(position, format, args...)
		if importer.module.version != "" {
			sourceErr.Diagnostics[0].InModule = true
			sourceErr.Diagnostics[0].File = importer.module.recordedPath(position.Filename)
		}
		return sourceErr
	}
	if imported == "unsafe" {
		return nil
	}
	if strings.HasPrefix(imported, "./") || strings.HasPrefix(imported, "../") || imported == "." || imported == ".." {
		return fault("import %q: a Go app imports by full path, not by a relative one", imported)
	}
	if !mayImportInternal(importer.importPath, imported) {
		return fault("use of internal package %s not allowed", imported)
	}
	// the toolchain's own come first, sidecar's ur package among them, whatever go.mod names
	if self.toolchain.importPathPackages[imported] != nil {
		if strings.HasPrefix(imported, "vendor/") {
			return fault("package %s is not in the Go library", imported)
		}
		self.libraryImportPaths[imported] = true
		return nil
	}
	if slices.Contains(self.openImportPaths, imported) {
		cycle := append(slices.Clone(self.openImportPaths[slices.Index(self.openImportPaths, imported):]), imported)
		return fault("import cycle not allowed: %s", strings.Join(cycle, " imports "))
	}
	if known, ok := self.importPathPackages[imported]; ok {
		return self.checkImported(known, imported, fault)
	}
	module, directory, err := self.graph.find(ctx, imported)
	if err != nil {
		return err
	}
	if module == nil {
		if _, ok := directoryIn(self.graph.main.path, imported); ok {
			return fault("the app's folder has no package %s", imported)
		}
		if isLibraryPath(imported) {
			return fault("package %s is not in the Go library", imported)
		}
		if !self.addModules {
			err := fault("no module in go.mod has the package %s", imported)
			err.Diagnostics[0].MissingImport = imported
			return err
		}
		added, err := self.graph.add(ctx, imported)
		if err != nil {
			return err
		}
		if !added {
			return fault("no public Go module has the package %s", imported)
		}
		if module, directory, err = self.graph.find(ctx, imported); err != nil {
			return err
		}
		if module == nil {
			return fault("no module in go.mod has the package %s", imported)
		}
	}
	known, err := self.read(ctx, module, directory, imported)
	if err != nil {
		return err
	}
	return self.checkImported(known, imported, fault)
}

func (self *packageLoader) checkImported(known *sourcePackage, imported string, fault func(format string, args ...any) *SourceError) error {
	if known != nil && known.name == "main" {
		return fault("import %q is a program, not an importable package", imported)
	}
	return nil
}

// Go's rule for a path with an element internal: only code under the folder that holds it may import it. The library's
// own are for the library.
func mayImportInternal(importer string, imported string) bool {
	parent := ""
	switch {
	case imported == "internal" || strings.HasPrefix(imported, "internal/"):
	case strings.HasSuffix(imported, "/internal"):
		parent = strings.TrimSuffix(imported, "/internal")
	default:
		i := strings.LastIndex(imported, "/internal/")
		if i < 0 {
			return true
		}
		parent = imported[:i]
	}
	return parent != "" && (importer == parent || strings.HasPrefix(importer, parent+"/"))
}
