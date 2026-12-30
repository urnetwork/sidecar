// ur go (DESIGN-COMPUTE.md §58.2 to §58.4, §58.6; CO-193, CO-194, CO-198; Q-WASM-2, Q-WASM-9): a Go app built on this
// computer with no Go installed, and run in ur's sandbox:
//
//	ur go build [<folder>] [--output=<file>] [--add-modules] [--offline] [--json]
//	    the folder's package main as one .wasm file, beside its source as <folder>.wasm. go.mod and go.sum are written
//	    where the build added to them. --add-modules adds the module of a package that go.mod has none for. A fault of
//	    the source is a line with its file, line and column, and ur exits 1
//	ur go run [<folder>] [--add-modules] [--offline]
//	    builds, then runs the file with only what the person allowed it (§58.6). The folder is one of a clone of the
//	    network's repositories, with its source pushed (cmd_go_run.go); of a .wasm file, the folder that it lies in
//	ur go ls [--json]
//	    the Go apps of this network, and which of them run where
//	ur go stop <app>
//	    ends one that runs
//	ur go permissions [<app>] [--json]
//	    what the person allowed each file
//	ur go log <app> [--device=<device>] [--search=<text>] [--lines=<n>] [--follow]
//	    what it printed, here or on another of the person's devices (cmd_go_elsewhere.go)
//	ur go run-on <app> [<device>]
//	    runs its last file on another device, one that ur is installed on; without a device, which there are
//
// The compiler and the library are inside a release's ur, which starts itself again for each call of the compiler
// (cli/gotool). The build runs in this process and starts that one program, so it reads no more of the disk than its caller may; only downloads
// of modules go through the daemon, by the network's way out (cmd_go_modules.go).

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
	"github.com/urnetwork/sidecar/goappbuilder"
)

// ur go's forms.
const urGoUsage = "  ur go build [<folder>] [--output=<file>] [--add-modules] [--offline] [--json] [--network=<net>]\n" +
	"  ur go run [<folder>] [--add-modules] [--offline] [--network=<net>]\n" +
	"  ur go ls [--json] [--network=<net>]\n" +
	"  ur go stop <app> [--network=<net>]\n" +
	"  ur go permissions [<app>] [--json] [--network=<net>]\n" +
	urGoElsewhereUsage

// ur go --help's examples, and how the source gets at files and the network.
const urGoExamples = `  ur go build notes        notes/notes.wasm, from the folder's package main
  ur go run notes          builds it and runs it; it asks before it uses a folder, a name or a host
  ur go log notes          what it printed

In the source, import "github.com/urnetwork/` + `sidecar/ur":
  in, err := ur.Open("/evs/family/visits.csv", "r")       a file of the network, as ur bash names it
  out, err := ur.Open("notes/today.txt", "w")             one in the app's own folder; out.Close() saves it
  listener, err := ur.ListenTls("tls/443/notes")          a web address, for http.Serve`

func init() {
	registerUrCommand(&urCommand{
		name:     "go",
		usage:    urGoUsage,
		examples: urGoExamples,
		summary:  "build Go apps, with no Go installed, and run them in ur's sandbox",
		run:      runUrGo,
	})
}

var errUrGoNoToolchain = errors.New("this ur came without the Go compiler: install ur again from a release")

// An enclave's ur is built without the compiler and the library. It runs what was built elsewhere.
var errUrGoNotInEnclave = errors.New("no Go app is built in an enclave: build it on one of your computers, and run the file here")

// Runs Go apps, by the bridge and its permissions (§58.4 to §58.6).
type urGoAppHost interface {
	run(ctx context.Context, cli *urCli, args *urGoRunArgs) error
	ls(ctx context.Context, cli *urCli, network string, jsonOut bool) error
	stop(ctx context.Context, cli *urCli, network string, app string) error
	permissions(ctx context.Context, cli *urCli, network string, app string, jsonOut bool) error
	log(ctx context.Context, cli *urCli, args *urGoLogArgs) error
	runOn(ctx context.Context, cli *urCli, network string, app string, device string) error
}

type urGoRunArgs struct {
	network string
	// the file, and the folder of its source, which is empty where only the file was named
	filePath     string
	sourceFolder string
}

// Set at init by what runs Go apps; nil in a ur that only builds them.
var urGoApps urGoAppHost

var errUrGoCannotRun = errors.New("this ur was built without what runs Go apps: it can only build them")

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
		if ctx.Err() != nil {
			return errUrGoInterrupted
		}
		if err != nil {
			return err
		}
		return urGoApps.run(ctx, cli, &urGoRunArgs{network: network, filePath: built.File, sourceFolder: folder})
	case urOptionBool(options, "stop"):
		return urGoApps.stop(ctx, cli, network, app)
	case urOptionBool(options, "log"):
		return urGoApps.log(ctx, cli, urGoLogArgsOf(network, app, options))
	case urOptionBool(options, "run-on"):
		return urGoApps.runOn(ctx, cli, network, app, urOptionString(options, "<device>"))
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

// Go's compiler inside this program. Only the program ur links it, never an app that links this package.
type LinkedGoToolchain struct {
	// what ur takes before a call's own arguments, and how it ends where it is another ur by now
	Arguments       []string
	ChangedExitCode int
	// a zip
	Library string
}

// nil in a ur that was built without the compiler, and in an app
var urLinkedGoToolchain *LinkedGoToolchain

// The program ur calls it before Main.
func LinkGoToolchain(linked *LinkedGoToolchain) {
	urLinkedGoToolchain = linked
}

// The toolchain inside ur. A test names its own.
var openUrGoToolchain = func() (*goappbuilder.DesktopToolchain, error) {
	linked := urLinkedGoToolchain
	if linked == nil {
		if urContainerSocketPath != "" {
			return nil, errUrGoNotInEnclave
		}
		return nil, errUrGoNoToolchain
	}
	program, err := urItsOwnProgram()
	if err != nil {
		return nil, err
	}
	return goappbuilder.OpenLinkedToolchain(&goappbuilder.LinkedToolchainArgs{
		ToolPath: program, ToolArguments: linked.Arguments, ChangedExitCode: linked.ChangedExitCode, Library: linked.Library,
	})
}

// What starts this same ur again. A daemon can outlive an update that puts another ur in its place: on Linux it still
// starts the one that it is, and elsewhere the new one says so (goapp.ErrToolChanged), until the daemon has started anew.
func urItsOwnProgram() (string, error) {
	const running = "/proc/self/exe"
	if runtime.GOOS == "linux" {
		if _, err := os.Stat(running); err == nil {
			return running, nil
		}
	}
	return urRunningExecutable()
}

// A desktop's settings, with ur's own limit of one module: it comes in one answer of the daemon's, in base64 inside one
// line of at most DaemonClientSettings.AnswerByteCount, 64 MiB.
func defaultUrGoSettings() *goappbuilder.DesktopSettings {
	settings := goappbuilder.DefaultDesktopSettings()
	settings.Build.ModuleMaxByteCount = 40 * 1024 * 1024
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
	defer toolchain.Close()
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

	settings := defaultUrGoSettings()
	buildArgs := &goapp.BuildArgs{
		Settings: settings.Build, Toolchain: toolchain.Toolchain, Runner: toolchain.Runner, Source: source.FS(), AddModules: args.addModules,
	}
	if cacheFolder, err := urGoCacheFolder(); err == nil {
		buildArgs.Cache = goapp.NewDirectoryCompileCache(filepath.Join(cacheFolder, "compiled"), settings.CompiledMaxByteCount)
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
