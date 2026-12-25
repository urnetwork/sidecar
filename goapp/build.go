// Package goapp builds a Go app: a folder of Go source to one .wasm file (DESIGN-COMPUTE.md §58.2, §58.3; CO-193,
// CO-194). It is the part of the go command that a phone and a browser need, and starts no process: it reads the source
// with go/build, reads go.mod with golang.org/x/mod, orders the packages, and calls Go's own compiler and linker through
// a ToolRunner, which each app has its own of. One source and one toolchain give the same file on every app (WASM-3).
//
// It is a package of its own and not of the root's, which ur.io's page Worker links: the page Worker, the network
// extension and the VPN service carry none of it (D-WASM-8, §58.3), and an app that builds imports this package beside
// the root. It imports the standard library and golang.org/x/mod alone.
package goapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/mod/module"
)

type BuildArgs struct {
	// nil for the defaults
	Settings  *BuildSettings
	Toolchain *Toolchain
	Runner    ToolRunner
	// the app's folder, whose top holds go.mod. Build only reads it
	Source fs.FS
	// the main package's folder in it; empty for the top
	Directory string
	// nil builds only what needs no download
	Fetcher ModuleFetcher
	// nil keeps downloads for this build alone
	Store ModuleStore
	// adds the module of a package that go.mod has no module for, at its newest release. Without it such an import is a
	// diagnostic with MissingImport
	AddModules bool
	// nil compiles every package anew
	Cache CompileCache
	// told as the build goes on, from any goroutine; may be nil
	Progress func(progress BuildProgress)
}

type BuildPhase string

const (
	// reads the source, and downloads the modules it needs
	BuildPhaseModules BuildPhase = "modules"
	BuildPhaseCompile BuildPhase = "compile"
	BuildPhaseLink    BuildPhase = "link"
)

type BuildProgress struct {
	Phase BuildPhase
	// downloads or compiles that are done, and that are known of so far. A module's go.mod can name more modules, so the
	// total of the downloads grows
	DoneCount  int
	TotalCount int
	// the module@version that downloads or the package that compiles, as the count changes; empty for the linker
	Name string
}

// A finished Go app.
type BuildResult struct {
	// the .wasm file
	File []byte
	// the file's SHA-256 in hexadecimal, which its permissions belong to (§58.6)
	Sha256 string
	// the toolchain's manifest id, and its Go version
	ToolchainId string
	GoVersion   string
	// go.mod and go.sum with what this build added, by name. The app writes them into the source folder, so that the
	// next build uses the same modules; empty when nothing was added
	ChangedFiles map[string][]byte
	// the modules it was built with, the app's own left out
	Modules []module.Version
}

// Compiled packages, kept between builds by a key that covers everything the compiler reads. The bytes of a package
// with one key are always the same, so a cache may drop any of them. Safe for concurrent use.
type CompileCache interface {
	// the archive, or false
	GetCompiled(key string) ([]byte, bool)
	PutCompiled(key string, archive []byte)
}

// The modules a build needs that couldn't be downloaded, as module@version, all that it knew of: what a module needs in
// turn isn't known before its go.mod is there.
type ModuleFetchError struct {
	Modules []string
	// the first download's error
	Err error
}

func (self *ModuleFetchError) Error() string {
	return fmt.Sprintf("these modules couldn't be downloaded: %s: %v", strings.Join(self.Modules, ", "), self.Err)
}

func (self *ModuleFetchError) Unwrap() error {
	return self.Err
}

// A tool's failure that isn't about the source: a fault of the toolchain or of the runner.
type ToolError struct {
	Arguments []string
	ExitCode  int
	Output    string
}

func (self *ToolError) Error() string {
	return fmt.Sprintf("Go's %s ended with %d: %s", self.Arguments[0], self.ExitCode, self.Output)
}

// Builds one Go app. Faults of the source are a *SourceError with a diagnostic for each, from every package that doesn't
// import a faulty one. Modules that couldn't be downloaded are a *ModuleFetchError.
func Build(ctx context.Context, args *BuildArgs) (*BuildResult, error) {
	settings := args.Settings
	if settings == nil {
		settings = DefaultBuildSettings()
	}
	directory := path.Clean(args.Directory)
	if !fs.ValidPath(directory) {
		return nil, fmt.Errorf("no folder in the source: %q", args.Directory)
	}
	fetcher := args.Fetcher
	if fetcher == nil {
		fetcher = noModuleFetcher{}
	}
	store := args.Store
	if store == nil {
		store = NewMemoryModuleStore()
	}
	goSum, err := fs.ReadFile(args.Source, "go.sum")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	cache, err := newModuleCache(settings, fetcher, store, goSum, args.Progress)
	if err != nil {
		return nil, err
	}
	graph, err := newModuleGraph(ctx, args.Source, args.Toolchain, cache, settings)
	if err != nil {
		return nil, err
	}
	loader, err := loadPackages(ctx, graph, directory, args.Toolchain, args.AddModules, settings)
	if err != nil {
		return nil, err
	}
	builder := &appBuilder{
		args: args, settings: settings, loader: loader, importPathArchives: map[string][]byte{}, importPathDiagnostics: map[string][]*Diagnostic{},
	}
	if err := builder.compileAll(ctx); err != nil {
		return nil, err
	}
	file, err := builder.link(ctx)
	if err != nil {
		return nil, err
	}

	usedPaths := []string{}
	for modulePath := range loader.usedModulePaths {
		if modulePath != graph.main.path {
			usedPaths = append(usedPaths, modulePath)
		}
	}
	changedFiles := map[string][]byte{}
	goMod, err := graph.changedGoMod(usedPaths)
	if err != nil {
		return nil, err
	}
	if goMod != nil {
		changedFiles["go.mod"] = goMod
	}
	if goSum := cache.changedGoSum(); goSum != nil {
		changedFiles["go.sum"] = goSum
	}
	hash := sha256.Sum256(file)
	return &BuildResult{
		File: file, Sha256: hex.EncodeToString(hash[:]), ToolchainId: args.Toolchain.Manifest.Id, GoVersion: args.Toolchain.Manifest.GoVersion,
		ChangedFiles: changedFiles, Modules: graph.selected(usedPaths),
	}, nil
}

type noModuleFetcher struct{}

func (noModuleFetcher) FetchModuleUrl(ctx context.Context, url string, maxByteCount int64) ([]byte, error) {
	return nil, errors.New("this build may not download modules")
}

// Compiles and links the packages of one build.
type appBuilder struct {
	args     *BuildArgs
	settings *BuildSettings
	loader   *packageLoader

	stateLock          sync.Mutex
	importPathArchives map[string][]byte
	doneCount          int
	// what the compiler found in each package
	importPathDiagnostics map[string][]*Diagnostic
}

// Tells the caller that a compile of importPath starts, or, with done, that it ended.
func (self *appBuilder) progress(importPath string, done bool) {
	doneCount := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if done {
			self.doneCount += 1
		}
		return self.doneCount
	}()
	if self.args.Progress != nil {
		self.args.Progress(BuildProgress{Phase: BuildPhaseCompile, DoneCount: doneCount, TotalCount: len(self.loader.ordered), Name: importPath})
	}
}

// Compiles every package, each once the ones it imports are done, and leaves out those that import a faulty one.
func (self *appBuilder) compileAll(ctx context.Context) error {
	importPathDone := map[string]chan struct{}{}
	for _, sourcePackage := range self.loader.ordered {
		importPathDone[sourcePackage.importPath] = make(chan struct{})
	}
	// the packages are in order, so whoever holds a slot waits only for packages that have one or are done
	_, err := inParallel(ctx, self.settings.CompileMaxCount, self.loader.ordered, func(ctx context.Context, sourcePackage *sourcePackage) (struct{}, error) {
		defer close(importPathDone[sourcePackage.importPath])
		for _, imported := range sourcePackage.imports {
			done, ok := importPathDone[imported]
			if !ok {
				continue
			}
			select {
			case <-done:
			case <-ctx.Done():
				return struct{}{}, ctx.Err()
			}
			if self.archive(imported) == nil {
				return struct{}{}, nil
			}
		}
		archive, err := self.compile(ctx, sourcePackage)
		sourceErr := (*SourceError)(nil)
		if errors.As(err, &sourceErr) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.importPathDiagnostics[sourcePackage.importPath] = sourceErr.Diagnostics
			return struct{}{}, nil
		}
		if err != nil {
			return struct{}{}, err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.importPathArchives[sourcePackage.importPath] = archive
		return struct{}{}, nil
	})
	if err != nil {
		return err
	}
	diagnostics := []*Diagnostic{}
	for _, sourcePackage := range self.loader.ordered {
		diagnostics = append(diagnostics, self.importPathDiagnostics[sourcePackage.importPath]...)
	}
	if 0 < len(diagnostics) {
		return &SourceError{Diagnostics: diagnostics}
	}
	return nil
}

func (self *appBuilder) archive(importPath string) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.importPathArchives[importPath]
}

// Paths in a tool's folder. Source files lie under src/, by the names that a stack trace shows, which the compiler
// records as given: src/ is cut off by -trimpath.
const (
	toolSourceFolder  = "src/"
	toolLibraryFolder = "lib/"
	toolPackageFolder = "pkg/"
	toolConfigPath    = "importcfg"
	toolEmbedPath     = "embedcfg"
	toolCompiledPath  = "out/package.a"
	toolLinkedPath    = "out/app.wasm"
)

func (self *appBuilder) compile(ctx context.Context, sourcePackage *sourcePackage) ([]byte, error) {
	self.progress(sourcePackage.importPath, false)
	module := sourcePackage.module
	pathFiles := map[string]*ToolFile{}
	config := strings.Builder{}
	for _, imported := range slices.Sorted(slices.Values(sourcePackage.imports)) {
		if imported == "unsafe" {
			continue
		}
		toolPath := toolPackageFolder + imported + ".a"
		if archive := self.archive(imported); archive != nil {
			pathFiles[toolPath] = &ToolFile{Content: archive}
		} else {
			libraryPackage := self.args.Toolchain.importPathPackages[imported]
			toolPath = toolLibraryFolder + imported + ".a"
			pathFiles[toolPath] = &ToolFile{ToolchainFile: libraryPackage.File, Size: libraryPackage.ExportSize}
		}
		fmt.Fprintf(&config, "packagefile %s=%s\n", imported, toolPath)
	}
	pathFiles[toolConfigPath] = &ToolFile{Content: []byte(config.String())}

	compiledImportPath := sourcePackage.importPath
	if sourcePackage.name == "main" {
		compiledImportPath = "main"
	}
	minor, _ := goMinorVersion(module.goVersion)
	if module.goVersion == "" {
		minor, _ = goMinorVersion(unnamedGoVersion)
	}
	arguments := []string{
		"compile", "-o", toolCompiledPath, "-p", compiledImportPath, "-lang=go1." + strconv.Itoa(minor), "-pack", "-nolocalimports",
		// -e: every fault and not the first ten
		"-e", "-dwarf=false", "-trimpath=" + strings.TrimSuffix(toolSourceFolder, "/") + "=>", "-importcfg", toolConfigPath,
	}
	if sourcePackage.isComplete {
		arguments = append(arguments, "-complete")
	}

	// file names as the compiler records them, to the person's names
	recordedPath := func(name string) string { return module.recordedPath(path.Join(sourcePackage.directory, name)) }
	addSource := func(name string) (string, error) {
		content, err := readSourceFile(module.files, path.Join(sourcePackage.directory, name), self.settings)
		if err != nil {
			return "", err
		}
		toolPath := toolSourceFolder + recordedPath(name)
		pathFiles[toolPath] = &ToolFile{Content: content}
		return toolPath, nil
	}
	if 0 < len(sourcePackage.embedPatternFiles) {
		embedConfig := struct {
			Patterns map[string][]string
			Files    map[string]string
		}{Patterns: sourcePackage.embedPatternFiles, Files: map[string]string{}}
		for _, files := range sourcePackage.embedPatternFiles {
			for _, file := range files {
				toolPath, err := addSource(file)
				if err != nil {
					return nil, err
				}
				embedConfig.Files[file] = toolPath
			}
		}
		content, err := json.Marshal(embedConfig)
		if err != nil {
			return nil, err
		}
		pathFiles[toolEmbedPath] = &ToolFile{Content: content}
		arguments = append(arguments, "-embedcfg", toolEmbedPath)
	}
	for _, name := range sourcePackage.goFiles {
		toolPath, err := addSource(name)
		if err != nil {
			return nil, err
		}
		arguments = append(arguments, toolPath)
	}
	if sourcePackage.linksBridge {
		toolPath := toolSourceFolder + bridgeImportPath + "/linked.go"
		pathFiles[toolPath] = &ToolFile{Content: fmt.Appendf(nil, "package main\n\nimport _ %q\n", bridgeImportPath)}
		arguments = append(arguments, toolPath)
	}

	call := &ToolCall{Arguments: arguments, PathFiles: pathFiles, OutputPaths: []string{toolCompiledPath}}
	key := ""
	if self.args.Cache != nil {
		key = self.cacheKey(call)
		if archive, ok := self.args.Cache.GetCompiled(key); ok {
			self.progress(sourcePackage.importPath, true)
			return archive, nil
		}
	}
	result, err := self.args.Runner.RunTool(ctx, call)
	if err != nil {
		return nil, err
	}
	archive, err := self.output(call, result, toolCompiledPath, sourcePackage)
	if err != nil {
		return nil, err
	}
	if self.args.Cache != nil {
		self.args.Cache.PutCompiled(key, archive)
	}
	self.progress(sourcePackage.importPath, true)
	return archive, nil
}

// The hash of the toolchain, the arguments and every file the call gives the compiler.
func (self *appBuilder) cacheKey(call *ToolCall) string {
	hash := sha256.New()
	fmt.Fprintf(hash, "%s\n%q\n", self.args.Toolchain.Manifest.Id, call.Arguments)
	paths := []string{}
	for toolPath := range call.PathFiles {
		paths = append(paths, toolPath)
	}
	slices.Sort(paths)
	for _, toolPath := range paths {
		file := call.PathFiles[toolPath]
		if file.Content == nil {
			// the toolchain's id covers it
			fmt.Fprintf(hash, "%q %q\n", toolPath, file.ToolchainFile)
			continue
		}
		contentHash := sha256.Sum256(file.Content)
		fmt.Fprintf(hash, "%q %x\n", toolPath, contentHash)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

// The file a tool was to write, or what it said instead. sourcePackage is nil for the linker.
func (self *appBuilder) output(call *ToolCall, result *ToolResult, outputPath string, sourcePackage *sourcePackage) ([]byte, error) {
	if result.ExitCode == 0 {
		output, ok := result.PathOutputs[outputPath]
		if !ok {
			return nil, &ToolError{Arguments: call.Arguments, Output: "it wrote no " + outputPath}
		}
		return output, nil
	}
	text := string(result.Stdout) + string(result.Stderr)
	diagnostics := parseToolOutput(text)
	isPlaced := slices.ContainsFunc(diagnostics, func(diagnostic *Diagnostic) bool { return diagnostic.File != "" })
	if sourcePackage == nil || !isPlaced {
		return nil, &ToolError{Arguments: call.Arguments, ExitCode: result.ExitCode, Output: strings.TrimSpace(text)}
	}
	for _, diagnostic := range diagnostics {
		// a source file by the name it was given or the one it is recorded under
		diagnostic.File = strings.TrimPrefix(diagnostic.File, toolSourceFolder)
		if sourcePackage.module.version == "" {
			diagnostic.File = strings.TrimPrefix(diagnostic.File, sourcePackage.module.path+"/")
		} else if diagnostic.File != "" {
			diagnostic.InModule = true
		}
	}
	return nil, &SourceError{Diagnostics: diagnostics}
}

func (self *appBuilder) link(ctx context.Context) ([]byte, error) {
	if self.args.Progress != nil {
		self.args.Progress(BuildProgress{Phase: BuildPhaseLink, TotalCount: 1})
	}
	// the main package comes last, and the linker finds the others through the config
	main := self.loader.ordered[len(self.loader.ordered)-1]
	mainPath := toolPackageFolder + "main.a"
	pathFiles := map[string]*ToolFile{mainPath: {Content: self.archive(main.importPath)}}
	config := strings.Builder{}
	for _, sourcePackage := range self.loader.ordered[:len(self.loader.ordered)-1] {
		toolPath := toolPackageFolder + sourcePackage.importPath + ".a"
		pathFiles[toolPath] = &ToolFile{Content: self.archive(sourcePackage.importPath)}
		fmt.Fprintf(&config, "packagefile %s=%s\n", sourcePackage.importPath, toolPath)
	}
	// every program needs the runtime, whatever it imports
	libraryImportPaths := []string{"runtime"}
	for importPath := range self.loader.libraryImportPaths {
		libraryImportPaths = append(libraryImportPaths, importPath)
	}
	closure, err := self.args.Toolchain.closure(libraryImportPaths)
	if err != nil {
		return nil, err
	}
	for _, libraryPackage := range closure {
		toolPath := toolLibraryFolder + libraryPackage.ImportPath + ".a"
		pathFiles[toolPath] = &ToolFile{ToolchainFile: libraryPackage.File}
		fmt.Fprintf(&config, "packagefile %s=%s\n", libraryPackage.ImportPath, toolPath)
	}
	godebug, err := self.godebugDefault(main)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(&config, "modinfo %q\n", buildInfoLine(self.buildInfo(main, godebug)))
	pathFiles[toolConfigPath] = &ToolFile{Content: []byte(config.String())}

	arguments := []string{"link", "-o", toolLinkedPath, "-importcfg", toolConfigPath, "-buildmode=c-shared", "-buildid="}
	if self.settings.StripSymbols {
		arguments = append(arguments, "-s", "-w")
	}
	if godebug != "" {
		arguments = append(arguments, "-X=runtime.godebugDefault="+godebug)
	}
	arguments = append(arguments, mainPath)
	call := &ToolCall{Arguments: arguments, PathFiles: pathFiles, OutputPaths: []string{toolLinkedPath}}
	result, err := self.args.Runner.RunTool(ctx, call)
	if err != nil {
		return nil, err
	}
	file, err := self.output(call, result, toolLinkedPath, nil)
	if err != nil {
		return nil, err
	}
	if self.args.Progress != nil {
		self.args.Progress(BuildProgress{Phase: BuildPhaseLink, DoneCount: 1, TotalCount: 1})
	}
	return file, nil
}

// What runtime/debug.ReadBuildInfo gives a running Go app, in the go command's form: the app's module and the modules
// it was built with.
func (self *appBuilder) buildInfo(main *sourcePackage, godebug string) string {
	graph := self.loader.graph
	usedPaths := []string{}
	for modulePath := range self.loader.usedModulePaths {
		usedPaths = append(usedPaths, modulePath)
	}
	text := strings.Builder{}
	fmt.Fprintf(&text, "path\t%s\nmod\t%s\t(devel)\t\n", main.importPath, graph.main.path)
	for _, version := range graph.selected(usedPaths) {
		replacement := graph.replaced(version)
		if replacement == version {
			fmt.Fprintf(&text, "dep\t%s\t%s\t%s\n", version.Path, version.Version, graph.cache.moduleSum(version))
			continue
		}
		replacementVersion := replacement.Version
		if replacementVersion == "" {
			replacementVersion = "(devel)"
		}
		fmt.Fprintf(&text, "dep\t%s\t%s\n=>\t%s\t%s\t%s\n", version.Path, version.Version, replacement.Path, replacementVersion, graph.cache.moduleSum(replacement))
	}
	fmt.Fprintf(&text, "build\t-buildmode=c-shared\nbuild\t-compiler=gc\n")
	if godebug != "" {
		fmt.Fprintf(&text, "build\tDefaultGODEBUG=%s\n", godebug)
	}
	fmt.Fprintf(&text, "build\tCGO_ENABLED=0\nbuild\tGOARCH=wasm\nbuild\tGOOS=wasip1\n")
	return text.String()
}

// The marks that runtime/debug finds the information by (cmd/go/internal/modload, infoStart and infoEnd).
func buildInfoLine(info string) string {
	start, _ := hex.DecodeString("3077af0c9274080241e1c107e6d618e6")
	end, _ := hex.DecodeString("f932433186182072008242104116d8f2")
	return string(start) + info + string(end)
}

// The GODEBUG settings of the app, as the go command works them out: the old value of each setting whose default
// changed after the Go version of go.mod, then go.mod's own godebug lines, then the //go:debug lines of package main.
func (self *appBuilder) godebugDefault(main *sourcePackage) (string, error) {
	nameValues := map[string]string{}
	for _, godebug := range self.loader.graph.mainFile.Godebug {
		nameValues[godebug.Key] = godebug.Value
	}
	for _, directive := range main.debugDirectives {
		name, value, ok := strings.Cut(directive, "=")
		if !ok || strings.ContainsAny(directive, " \t,\"'`") {
			return "", sourceErrorf("", "//go:debug %s: not a name and a value", directive)
		}
		nameValues[name] = value
	}
	goVersion := self.loader.graph.main.goVersion
	if version, ok := nameValues["default"]; ok {
		delete(nameValues, "default")
		goVersion = strings.TrimPrefix(version, "go")
	}
	if minor, ok := goMinorVersion(goVersion); ok {
		for _, godebug := range self.args.Toolchain.Manifest.Godebugs {
			if _, ok := nameValues[godebug.Name]; !ok && minor < godebug.Changed {
				nameValues[godebug.Name] = godebug.Old
			}
		}
	}
	settings := []string{}
	for name, value := range nameValues {
		settings = append(settings, name+"="+value)
	}
	slices.Sort(settings)
	return strings.Join(settings, ","), nil
}

// The areas of sidecar a file can use, which its import list says and nothing else can (§58.5): ur.evs, ur.tls and so
// on, sorted, without what every Go app has, the runtime's ur.rt and the pipe's ur.pipe. Read from the file's bytes, so it
// holds for a file from anywhere.
func AppAreas(file []byte) ([]string, error) {
	imports, err := wasmImports(file)
	if err != nil {
		return nil, err
	}
	areas := []string{}
	for _, wasmImport := range imports {
		if strings.HasPrefix(wasmImport.Module, "ur.") && wasmImport.Module != "ur.rt" && wasmImport.Module != "ur.pipe" {
			areas = append(areas, wasmImport.Module)
		}
	}
	slices.Sort(areas)
	return slices.Compact(areas), nil
}

var errNoWasm = errors.New("not a wasm file")

type wasmImport struct {
	Module string
	Name   string
}

// The function imports of a wasm file, in its order.
func wasmImports(file []byte) ([]wasmImport, error) {
	const importSection = 2
	reader := &wasmReader{rest: file}
	if !bytes.Equal(reader.bytes(8), []byte("\x00asm\x01\x00\x00\x00")) {
		return nil, errNoWasm
	}
	imports := []wasmImport{}
	for 0 < len(reader.rest) && !reader.failed {
		id := reader.bytes(1)
		content := reader.bytes(int(reader.uint32()))
		if reader.failed {
			break
		}
		if id[0] != importSection {
			continue
		}
		section := &wasmReader{rest: content}
		for count := section.uint32(); 0 < count && !section.failed; count -= 1 {
			item := wasmImport{Module: string(section.bytes(int(section.uint32()))), Name: string(section.bytes(int(section.uint32())))}
			kind := section.bytes(1)
			// Go's linker imports functions alone, and a file that wants anything else of its host isn't one of ours
			if section.failed || kind[0] != 0 {
				return nil, errNoWasm
			}
			section.uint32()
			imports = append(imports, item)
		}
		if section.failed || 0 < len(section.rest) {
			return nil, errNoWasm
		}
	}
	if reader.failed {
		return nil, errNoWasm
	}
	return imports, nil
}

// Reads the binary format's lengths and names. After a fault it gives zeros and says failed.
type wasmReader struct {
	rest   []byte
	failed bool
}

func (self *wasmReader) bytes(count int) []byte {
	if count < 0 || len(self.rest) < count {
		self.failed = true
		self.rest = nil
		return make([]byte, min(max(0, count), 8))
	}
	taken := self.rest[:count]
	self.rest = self.rest[count:]
	return taken
}

// An unsigned LEB128 number.
func (self *wasmReader) uint32() uint32 {
	value := uint64(0)
	for shift := 0; shift < 35; shift += 7 {
		b := self.bytes(1)[0]
		value |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			if 0xffffffff < value {
				self.failed = true
			}
			return uint32(value)
		}
	}
	self.failed = true
	return 0
}
