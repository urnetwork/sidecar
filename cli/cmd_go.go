// ur go (DESIGN-COMPUTE.md §58.2 to §58.4, §58.6; CO-193, CO-194, CO-198; Q-WASM-2, Q-WASM-9): a Go app built on this
// computer with no Go installed, and run in ur's sandbox:
//
//	ur go build [<folder>] [--output=<file>] [--add-modules] [--offline] [--json]
//	    the folder's package main as one .wasm file, beside its source as <folder>.wasm. go.mod and go.sum are written
//	    where the build added to them. --add-modules adds the module of a package that go.mod has none for. A fault of
//	    the source is a line with its file, line and column, and ur exits 1
//	ur go run [<folder>] [--add-modules] [--offline]
//	    builds, then runs the file with only what the person allowed it (§58.6); a .wasm file runs as it is
//	ur go ls [--json]
//	    the Go apps of this network, and which of them run where
//	ur go stop <app>
//	    ends one that runs
//	ur go permissions [<app>] [--json]
//	    what the person allowed each file
//
// The compiler is ur-go-tool beside ur, and the library ur-go-library.zip, both of the same signed release. The build
// runs in this process and starts that one program, so it reads no more of the disk than its caller may; only downloads
// of modules go through the daemon, by the network's way out (cmd_go_modules.go).

package main

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

// ur go's forms.
const urGoUsage = "  ur go build [<folder>] [--output=<file>] [--add-modules] [--offline] [--json] [--network=<net>]\n" +
	"  ur go run [<folder>] [--add-modules] [--offline] [--network=<net>]\n" +
	"  ur go ls [--json] [--network=<net>]\n" +
	"  ur go stop <app> [--network=<net>]\n" +
	"  ur go permissions [<app>] [--json] [--network=<net>]"

func init() {
	registerUrCommand(&urCommand{
		name:    "go",
		usage:   urGoUsage,
		summary: "build Go apps, with no Go installed, and run them in ur's sandbox",
		run:     runUrGo,
	})
}

// The files of ur's release that build Go apps, beside ur itself. The tool ends with .exe on Windows.
const (
	urGoToolName    = "ur-go-tool"
	urGoLibraryName = "ur-go-library.zip"
)

// The name of the toolchain's description in the library's zip.
const urGoManifestName = "manifest.json"

var errUrGoNoToolchain = errors.New("this ur came without the Go compiler: install ur again from a release")

// Runs Go apps, by the bridge and its permissions (§58.4 to §58.6).
type urGoAppHost interface {
	run(ctx context.Context, cli *urCli, args *urGoRunArgs) error
	ls(ctx context.Context, cli *urCli, network string, jsonOut bool) error
	stop(ctx context.Context, cli *urCli, network string, app string) error
	permissions(ctx context.Context, cli *urCli, network string, app string, jsonOut bool) error
}

type urGoRunArgs struct {
	network string
	// the file, and the folder of its source, which is empty for a file run by itself
	filePath     string
	sourceFolder string
}

// Set at init by what runs Go apps; nil in a ur that only builds them.
var urGoApps urGoAppHost

var errUrGoCannotRun = errors.New("this ur builds Go apps and can't run them yet")

func runUrGo(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	jsonOut := urOptionBool(options, "--json")
	app := urOptionString(options, "<app>")
	folder := urOptionString(options, "<folder>")
	if folder == "" {
		folder = "."
	}
	if urOptionBool(options, "build") {
		_, err := buildUrGoApp(ctx, cli, &urGoBuildArgs{
			network: network, folder: folder, outputPath: urOptionString(options, "--output"), addModules: urOptionBool(options, "--add-modules"),
			offline: urOptionBool(options, "--offline"), jsonOut: jsonOut,
		})
		return err
	}
	if urGoApps == nil {
		return errUrGoCannotRun
	}
	switch {
	case urOptionBool(options, "run"):
		if info, err := os.Stat(folder); err != nil {
			return err
		} else if !info.IsDir() {
			return urGoApps.run(ctx, cli, &urGoRunArgs{network: network, filePath: folder})
		}
		built, err := buildUrGoApp(ctx, cli, &urGoBuildArgs{
			network: network, folder: folder, addModules: urOptionBool(options, "--add-modules"), offline: urOptionBool(options, "--offline"), quiet: true,
		})
		if err != nil {
			return err
		}
		return urGoApps.run(ctx, cli, &urGoRunArgs{network: network, filePath: built.File, sourceFolder: folder})
	case urOptionBool(options, "stop"):
		return urGoApps.stop(ctx, cli, network, app)
	case urOptionBool(options, "permissions"):
		return urGoApps.permissions(ctx, cli, network, app, jsonOut)
	}
	return urGoApps.ls(ctx, cli, network, jsonOut)
}

type urGoBuildArgs struct {
	network string
	folder  string
	// empty for <folder>.wasm in the folder
	outputPath string
	addModules bool
	offline    bool
	jsonOut    bool
	// says nothing of a build that worked
	quiet bool
}

// What ur go build --json prints. A build with faults has only those.
type urGoBuilt struct {
	File      string `json:"file,omitempty"`
	ByteCount int    `json:"byteCount,omitempty"`
	Sha256    string `json:"sha256,omitempty"`
	GoVersion string `json:"goVersion,omitempty"`
	// the toolchain's id, which every app with the same compiler and library shares
	Toolchain string `json:"toolchain,omitempty"`
	// the areas of sidecar that the file can use
	Areas   []string `json:"areas,omitempty"`
	Modules []string `json:"modules,omitempty"`
	// the source files that the build wrote, go.mod and go.sum
	Changed []string            `json:"changed,omitempty"`
	Faults  []*goapp.Diagnostic `json:"faults,omitempty"`
}

// The faults were printed, and ur exits 1 with this after them.
var errUrGoFaults = errors.New("the Go app wasn't built")

type urGoToolchain struct {
	toolchain *goapp.Toolchain
	// what toolchain was read from
	manifest []byte
	runner   goapp.ToolRunner
	// closes the library's zip
	close func() error
}

// The toolchain beside ur. A test names its own.
var openUrGoToolchain = func() (*urGoToolchain, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// ur is often a link into its release's folder
	if executable, err = filepath.EvalSymlinks(executable); err != nil {
		return nil, err
	}
	return readUrGoToolchain(filepath.Dir(executable))
}

func readUrGoToolchain(folder string) (*urGoToolchain, error) {
	toolPath := filepath.Join(folder, urGoToolName)
	if runtime.GOOS == "windows" {
		toolPath += ".exe"
	}
	if _, err := os.Stat(toolPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errUrGoNoToolchain
		}
		return nil, err
	}
	library, err := zip.OpenReader(filepath.Join(folder, urGoLibraryName))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errUrGoNoToolchain
		}
		return nil, err
	}
	manifest, err := fs.ReadFile(library, urGoManifestName)
	if err != nil {
		return nil, errors.Join(err, library.Close())
	}
	toolchain, err := goapp.ReadToolchain(manifest)
	if err != nil {
		return nil, errors.Join(err, library.Close())
	}
	runner := goapp.NewProcessToolRunner(&goapp.ProcessToolRunnerArgs{ToolPath: toolPath, Files: library})
	return &urGoToolchain{toolchain: toolchain, manifest: manifest, runner: runner, close: library.Close}, nil
}

// ur's limits for a build on this computer.
type urGoSettings struct {
	// bytes of compiled packages kept in the person's cache folder
	CompiledMaxByteCount int64
	// compiles at once: each is a process that itself uses several threads
	CompileMaxCount int
	// bytes of one module, which comes in one answer of the daemon's
	ModuleMaxByteCount int64
}

func defaultUrGoSettings() *urGoSettings {
	return &urGoSettings{
		CompiledMaxByteCount: 512 * 1024 * 1024,
		CompileMaxCount:      min(4, runtime.NumCPU()),
		// in base64 inside one line of at most DaemonClientSettings.AnswerByteCount, 64 MiB
		ModuleMaxByteCount: 40 * 1024 * 1024,
	}
}

// The driver's settings for a build on this computer.
func (self *urGoSettings) buildSettings() *goapp.BuildSettings {
	settings := goapp.DefaultBuildSettings()
	settings.CompileMaxCount = self.CompileMaxCount
	settings.ModuleMaxByteCount = self.ModuleMaxByteCount
	return settings
}

// Where compiled packages and downloaded modules stay between builds, the person's own cache as for go build. The
// daemon's builds have a place of their own (daemon_go_build.go). A test names its own.
var urGoCacheFolder = func() (string, error) {
	folder, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(folder, "ur", "go"), nil
}

func buildUrGoApp(ctx context.Context, cli *urCli, args *urGoBuildArgs) (*urGoBuilt, error) {
	toolchain, err := openUrGoToolchain()
	if err != nil {
		return nil, err
	}
	defer toolchain.close()
	folder, err := filepath.Abs(args.folder)
	if err != nil {
		return nil, err
	}
	// a link in the folder that leads out of it isn't followed
	source, err := os.OpenRoot(folder)
	if err != nil {
		return nil, err
	}
	defer source.Close()

	urSettings := defaultUrGoSettings()
	buildArgs := &goapp.BuildArgs{
		Settings: urSettings.buildSettings(), Toolchain: toolchain.toolchain, Runner: toolchain.runner, Source: source.FS(), AddModules: args.addModules,
	}
	if cacheFolder, err := urGoCacheFolder(); err == nil {
		buildArgs.Cache = goapp.NewDirectoryCompileCache(filepath.Join(cacheFolder, "compiled"), urSettings.CompiledMaxByteCount)
		buildArgs.Store = goapp.NewDirectoryModuleStore(filepath.Join(cacheFolder, "modules"))
	}
	if !args.offline {
		buildArgs.Fetcher = &urGoModuleFetcher{cli: cli, network: args.network}
	}
	progress := &urGoProgress{stderr: cli.stderr}
	if !args.jsonOut && cli.stdoutIsTerminal != nil && cli.stdoutIsTerminal() {
		buildArgs.Progress = progress.show
	}
	result, err := goapp.Build(ctx, buildArgs)
	progress.clear()
	sourceErr := (*goapp.SourceError)(nil)
	if errors.As(err, &sourceErr) {
		return nil, printUrGoFaults(cli, args, sourceErr)
	}
	if err != nil {
		return nil, err
	}

	outputPath := args.outputPath
	if outputPath == "" {
		outputPath = filepath.Join(args.folder, urGoFileName(folder))
	}
	if err := writeUrGoFile(outputPath, result.File); err != nil {
		return nil, err
	}
	built := &urGoBuilt{File: outputPath, ByteCount: len(result.File), Sha256: result.Sha256, GoVersion: result.GoVersion, Toolchain: result.ToolchainId}
	for name, content := range result.ChangedFiles {
		if err := writeUrGoFile(filepath.Join(folder, name), content); err != nil {
			return nil, err
		}
		built.Changed = append(built.Changed, name)
	}
	slices.Sort(built.Changed)
	for _, module := range result.Modules {
		built.Modules = append(built.Modules, module.Path+"@"+module.Version)
	}
	if built.Areas, err = goapp.AppAreas(result.File); err != nil {
		return nil, err
	}
	if args.jsonOut {
		return built, printUrComputeJson(cli, built)
	}
	if args.quiet {
		return built, nil
	}
	cli.printf("%s  %.1f MB, %s\n", sidecar.HarnessSanitizeLine(built.File), float64(built.ByteCount)/1000/1000, built.GoVersion)
	if len(built.Areas) != 0 {
		cli.printf("uses    %s\n", sidecar.HarnessSanitizeLine(strings.Join(built.Areas, ", ")))
	}
	if len(built.Changed) != 0 {
		cli.printf("wrote   %s\n", strings.Join(built.Changed, ", "))
	}
	return built, nil
}

// The file's name for a source folder: the folder's own, as go build names a program.
func urGoFileName(folder string) string {
	name := filepath.Base(folder)
	if name == "" || name == "." || strings.ContainsRune(name, filepath.Separator) {
		// the top of a disk has no name
		name = "app"
	}
	return name + ".wasm"
}

// Each fault on a line that starts with its file, as every editor reads them, then how to add what is missing.
func printUrGoFaults(cli *urCli, args *urGoBuildArgs, sourceErr *goapp.SourceError) error {
	if args.jsonOut {
		if err := printUrComputeJson(cli, &urGoBuilt{Faults: sourceErr.Diagnostics}); err != nil {
			return err
		}
		return errUrGoFaults
	}
	missing := false
	for _, diagnostic := range sourceErr.Diagnostics {
		for _, line := range strings.Split(diagnostic.String(), "\n") {
			fmt.Fprintln(cli.stderr, sidecar.HarnessSanitizeLine(line))
		}
		missing = missing || diagnostic.MissingImport != ""
	}
	if missing && !args.addModules {
		fmt.Fprintln(cli.stderr, "ur go build --add-modules adds the modules that are missing.")
	}
	return errUrGoFaults
}

// Writes the file beside its place and moves it there, so a build that is interrupted leaves the old one.
func writeUrGoFile(path string, content []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".ur-go-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(content)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	// CreateTemp's own is for the person alone, and these are ordinary files of a project
	if err := os.Chmod(file.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
