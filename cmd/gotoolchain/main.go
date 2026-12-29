// gotoolchain makes what every app needs to build Go apps (DESIGN-COMPUTE.md §58.3, D-WASM-1, D-WASM-3; CO-193, CO-194)
// from the pinned Go release alone:
//
//	go run ./cmd/gotoolchain copy -out <folder>    the source of go-tool: Go's compiler and linker, the wasm backend alone
//	go run ./cmd/gotoolchain build -out <folder>   that source built natively and as wasm, the standard library with the
//	                                               ur package, manifest.json and Go's license
//	go run ./cmd/gotoolchain embed -toolchain <folder> -into cli/gotool -out <folder>
//	                                               the overlay that a release's ur is built with, which puts that source
//	                                               and the library inside it (embed.go)
//	go run ./cmd/gotoolchain sum -out <file>       writes toolchain.sum anew, for a new Go release or a changed patch
//
// The copied source is a module of its own in a temporary folder, so no build of this repository sees it. The output is
// unsigned and the same on every machine; the apps' releases sign what they pack.

package main

import (
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/goapp"
)

// The release the copy is made from. go.mod names it too, so the go command that runs this fetches it.
const goVersion = goapp.ToolchainGoVersion

const sumsFile = "toolchain.sum"

// The changes to Go's source (changes.go) and the hashes to hold.
//
//go:embed tool library toolchain.sum
var ownFiles embed.FS

// The license of what Go took from Inferno, which stands in those source files alone.
//
//go:embed inferno.txt
var infernoLicense string

// One file of the output.
type manifestFile struct {
	// the path in the output directory, with forward slashes
	File   string `json:"file"`
	Sha256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type manifestNativeTool struct {
	Goos   string `json:"goos"`
	Goarch string `json:"goarch"`
	manifestFile
}

type manifestPackage struct {
	ImportPath string `json:"importPath"`
	manifestFile
	// the archive's first bytes that a compile of an importing package reads, which are an archive of their own
	ExportSize int64 `json:"exportSize"`
	// import paths in the library, sorted, without unsafe
	Imports []string `json:"imports,omitempty"`
}

// The contents of manifest.json, which the driver reads (goapp/toolchain.go).
type toolchainManifest struct {
	FormatVersion int    `json:"formatVersion"`
	GoVersion     string `json:"goVersion"`
	// the hash of everything that decides what a build gives: the wasm tool and the library. The native tools, and the one
	// inside ur, are the same source and give the same files (WASM-3), so they aren't in it
	Id          string               `json:"id"`
	WasmTool    manifestFile         `json:"wasmTool"`
	NativeTools []manifestNativeTool `json:"nativeTools"`
	// the driver as a program of the web engine, for ur.io, whose own Workers may not link it. Absent where it wasn't asked
	// for. It isn't in the id: what it asks of the compiler is in each call
	BuildTool *manifestFile     `json:"buildTool,omitempty"`
	Packages  []manifestPackage `json:"packages"`
	// the hash of the source that ur was compiled from, for cmd/gotoolchainpack to tell a toolchain that is behind it. Its
	// archive is in the id already
	BridgeSum string            `json:"bridgeSum,omitempty"`
	Godebugs  []manifestGodebug `json:"godebugs"`
	// the build tags of the release's experiments for wasip1/wasm
	ToolTags []string `json:"toolTags"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gotoolchain:", err)
		os.Exit(1)
	}
}

func run(arguments []string) error {
	if len(arguments) == 0 {
		return errors.New("usage: go run ./cmd/gotoolchain copy|build|embed|sum -out <path>")
	}
	flags := flag.NewFlagSet(arguments[0], flag.ContinueOnError)
	outputPath := flags.String("out", "", "an empty or absent folder for the output, or sum's file")
	nativeTargets := flags.String("native", "", "the desktops to build go-tool for, as goos/goarch, separated by commas; no release needs one")
	bridgeDirectory := flags.String("bridge", "", "the folder of the ur package, which Go apps call sidecar with; empty leaves it out")
	driverDirectory := flags.String("driver", "", "the folder of the driver's program for ur.io; empty leaves it out")
	toolchainPath := flags.String("toolchain", "", "the folder that build made, for embed")
	embedDirectory := flags.String("into", "", "the folder of ur's package gotool, for embed")
	goRoot := flags.String("goroot", "", "the pinned Go release, by default the one that go.mod selects")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if *goRoot == "" {
		selected, err := selectedGoRoot()
		if err != nil {
			return err
		}
		*goRoot = selected
	}
	if err := checkGoVersion(*goRoot); err != nil {
		return err
	}
	if *outputPath == "" {
		return errors.New("-out is missing")
	}
	switch arguments[0] {
	case "copy", "build", "embed":
		absoluteDirectory, err := filepath.Abs(*outputPath)
		if err != nil {
			return err
		}
		sums, err := readSums(ownFiles)
		if err != nil {
			return err
		}
		if arguments[0] == "embed" {
			return embedInUr(*goRoot, &embedFolders{toolchain: *toolchainPath, into: *embedDirectory, output: absoluteDirectory}, sums)
		}
		if arguments[0] == "copy" {
			copyFiles, nameHashes, err := makeCopy(*goRoot)
			if err != nil {
				return err
			}
			if err := compareSums(sums, nameHashes); err != nil {
				return err
			}
			return writeTree(absoluteDirectory, copyFiles)
		}
		_, err = build(*goRoot, &buildFolders{bridge: *bridgeDirectory, driver: *driverDirectory, output: absoluteDirectory}, splitTargets(*nativeTargets), sums)
		return err
	case "sum":
		temporaryDirectory, err := os.MkdirTemp("", "gotoolchain-sum-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(temporaryDirectory)
		nameHashes, err := build(*goRoot, &buildFolders{output: filepath.Join(temporaryDirectory, "out")}, nil, nil)
		if err != nil {
			return err
		}
		return writeSums(*outputPath, nameHashes)
	default:
		return fmt.Errorf("no command %q", arguments[0])
	}
}

func splitTargets(targets string) []string {
	if targets == "" {
		return nil
	}
	return strings.Split(targets, ",")
}

// The release that the go command selects for this repository, which is the one that built this program.
func selectedGoRoot() (string, error) {
	command := pathGoCommand("env", "GOROOT")
	output, err := command.Output()
	if err != nil {
		return "", commandError(command, err)
	}
	return strings.TrimSpace(string(output)), nil
}

func checkGoVersion(goRoot string) error {
	content, err := os.ReadFile(filepath.Join(goRoot, "VERSION"))
	if err != nil {
		return err
	}
	version, _, _ := strings.Cut(string(content), "\n")
	if version != goVersion {
		return fmt.Errorf("%s holds %s, and the copy is made from %s", goRoot, version, goVersion)
	}
	return nil
}

// The changes in one of this program's own folders.
func changesOf(folder string) fs.FS {
	changes, err := fs.Sub(ownFiles, folder)
	if err != nil {
		// the folder's name is a constant of this file
		panic(err)
	}
	return changes
}

// The copy's files, and the hashes of the release it was made from and of the copy.
func makeCopy(goRoot string) (map[string][]byte, map[string]string, error) {
	source := os.DirFS(filepath.Join(goRoot, "src"))
	sourceHash, err := hashSource(source)
	if err != nil {
		return nil, nil, err
	}
	copyFiles, err := copyTools(source, changesOf("tool"))
	if err != nil {
		return nil, nil, err
	}
	copyHash, err := hashTree(copyFiles)
	if err != nil {
		return nil, nil, err
	}
	return copyFiles, map[string]string{"source": sourceHash, "copy": copyHash}, nil
}

// Fails on any name whose hash isn't the committed one.
func compareSums(sums map[string]string, nameHashes map[string]string) error {
	differences := []error{}
	for _, name := range slices.Sorted(maps.Keys(nameHashes)) {
		if sums[name] != nameHashes[name] {
			differences = append(differences, fmt.Errorf("%s: %s is %s here and %s in the file", sumsFile, name, nameHashes[name], sums[name]))
		}
	}
	return errors.Join(differences...)
}

type buildFolders struct {
	// sidecar's own two, each empty to leave it out
	bridge string
	driver string
	output string
}

// Builds everything into the output folder and returns the hashes for toolchain.sum. With sums it stops at the first stage
// that gives something else than they say; without, it is making them.
func build(goRoot string, folders *buildFolders, nativeTargets []string, sums map[string]string) (map[string]string, error) {
	outputDirectory := folders.output
	copyFiles, nameHashes, err := makeCopy(goRoot)
	if err != nil {
		return nil, err
	}
	if sums != nil {
		if err := compareSums(sums, nameHashes); err != nil {
			return nil, err
		}
	}
	workDirectory, err := os.MkdirTemp("", "gotoolchain-build-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(workDirectory)
	copyDirectory := filepath.Join(workDirectory, "tool")
	if err := writeTree(copyDirectory, copyFiles); err != nil {
		return nil, err
	}
	changedFiles, err := changedLibraryFiles(goRoot, changesOf("library"))
	if err != nil {
		return nil, err
	}
	if nameHashes["library-changes"], err = hashTree(changedFiles); err != nil {
		return nil, err
	}
	libraryRoot := filepath.Join(workDirectory, "goroot")
	if err := writeLibraryRoot(goRoot, changedFiles, libraryRoot); err != nil {
		return nil, err
	}

	manifest := toolchainManifest{FormatVersion: 1, GoVersion: goVersion}
	if manifest.WasmTool, err = buildTool(goRoot, copyDirectory, "wasip1", "wasm", outputDirectory, "go-tool.wasm"); err != nil {
		return nil, err
	}
	nameHashes["go-tool.wasm"] = manifest.WasmTool.Sha256
	for _, target := range nativeTargets {
		goos, goarch, ok := strings.Cut(target, "/")
		if !ok {
			return nil, fmt.Errorf("no target %q", target)
		}
		name := "go-tool"
		if goos == "windows" {
			name += ".exe"
		}
		file, err := buildTool(goRoot, copyDirectory, goos, goarch, outputDirectory, "native/"+goos+"-"+goarch+"/"+name)
		if err != nil {
			return nil, err
		}
		manifest.NativeTools = append(manifest.NativeTools, manifestNativeTool{Goos: goos, Goarch: goarch, manifestFile: file})
	}
	if manifest.Packages, err = buildLibrary(libraryRoot, "", "std", outputDirectory); err != nil {
		return nil, err
	}
	// the standard library alone has a committed hash: the bridge's package changes with sidecar's own source
	nameHashes["library"] = hashPackages(manifest.Packages)
	if folders.bridge != "" {
		files, err := bridgeFiles(folders.bridge)
		if err != nil {
			return nil, err
		}
		if manifest.BridgeSum, err = hashTree(files); err != nil {
			return nil, err
		}
		bridge, err := buildBridge(libraryRoot, files, workDirectory, outputDirectory, manifest.Packages)
		if err != nil {
			return nil, err
		}
		manifest.Packages = append(manifest.Packages, bridge...)
	}
	if folders.driver != "" {
		driver, err := buildDriver(libraryRoot, folders.driver, outputDirectory)
		if err != nil {
			return nil, err
		}
		manifest.BuildTool = &driver
	}
	manifest.Id = hashBytes([]byte(manifest.WasmTool.Sha256 + "  " + hashPackages(manifest.Packages) + "\n"))
	if manifest.Godebugs, err = readGodebugs(os.DirFS(filepath.Join(goRoot, "src"))); err != nil {
		return nil, err
	}
	if manifest.ToolTags, err = readToolTags(goRoot); err != nil {
		return nil, err
	}
	if sums != nil {
		if err := compareSums(sums, nameHashes); err != nil {
			return nil, err
		}
	}
	// both licenses ask that every copy in binary form carry them
	license, err := os.ReadFile(filepath.Join(goRoot, "LICENSE"))
	if err != nil {
		return nil, err
	}
	if _, err := writeOutput(outputDirectory, "LICENSE", append(license, "\n"+infernoLicense...), 0o644); err != nil {
		return nil, err
	}
	content, err := json.MarshalIndent(manifest, "", "\t")
	if err != nil {
		return nil, err
	}
	_, err = writeOutput(outputDirectory, "manifest.json", append(content, '\n'), 0o644)
	return nameHashes, err
}

// One hash for a list of packages: that of their archives' hashes and names, a line for each.
func hashPackages(packages []manifestPackage) string {
	lines := strings.Builder{}
	for _, manifestPackage := range packages {
		fmt.Fprintf(&lines, "%s  %s\n", manifestPackage.Sha256, manifestPackage.File)
	}
	return hashBytes([]byte(lines.String()))
}

// Builds the copy for one target into the output directory.
func buildTool(goRoot string, copyDirectory string, goos string, goarch string, outputDirectory string, file string) (manifestFile, error) {
	outputPath := filepath.Join(outputDirectory, filepath.FromSlash(file))
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return manifestFile{}, err
	}
	command := goCommand(goRoot, copyDirectory, goos, goarch, "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", outputPath, ".")
	if err := command.Run(); err != nil {
		return manifestFile{}, commandError(command, err)
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		return manifestFile{}, err
	}
	return manifestFile{File: file, Sha256: hashBytes(content), Size: int64(len(content))}, nil
}

// Builds the driver's program for ur.io as Go apps are built: for wasip1 with the runtime we ship, which gives the web
// engine back while it waits. It is a package of the repository that this is run in.
func buildDriver(libraryRoot string, driverDirectory string, outputDirectory string) (manifestFile, error) {
	const file = "go-build.wasm"
	outputPath := filepath.Join(outputDirectory, file)
	command := goCommand(libraryRoot, driverDirectory, "wasip1", "wasm", "build", "-trimpath", "-buildvcs=false",
		"-buildmode=c-shared", "-ldflags=-s -w -buildid=", "-o", outputPath, ".")
	if err := command.Run(); err != nil {
		return manifestFile{}, commandError(command, err)
	}
	content, err := os.ReadFile(outputPath)
	if err != nil {
		return manifestFile{}, err
	}
	return manifestFile{File: file, Sha256: hashBytes(content), Size: int64(len(content))}, nil
}

func writeOutput(outputDirectory string, file string, content []byte, mode fs.FileMode) (manifestFile, error) {
	outputPath := filepath.Join(outputDirectory, filepath.FromSlash(file))
	if err := os.MkdirAll(filepath.Dir(outputPath), 0o755); err != nil {
		return manifestFile{}, err
	}
	if err := os.WriteFile(outputPath, content, mode); err != nil {
		return manifestFile{}, err
	}
	return manifestFile{File: file, Sha256: hashBytes(content), Size: int64(len(content))}, nil
}
