// The prebuilt standard library of Go apps (DESIGN-COMPUTE.md §58.3, Q-WASM-8): one archive for each package, for
// wasip1/wasm, from the pinned release with the changes in library/ made to it. The release's own go command
// builds it, since the library has assembly and the copied tools have no assembler. An app opens only the archives a
// build needs.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What go list says about one package of the library.
type listedPackage struct {
	ImportPath string
	Export     string
	Imports    []string
	// the source's import path to the package's, for the library's own copies under vendor/
	ImportMap map[string]string
}

// The GODEBUG settings whose default a Go release changed. A module that names an older Go keeps the old value, which
// the driver hands the linker as the go command does (cmd/go/internal/load/godebug.go).
type manifestGodebug struct {
	Name string `json:"name"`
	// the minor version of Go 1 that changed it
	Changed int    `json:"changed"`
	Old     string `json:"old"`
}

// The packages that the changes touch: the runtime gives control back to a host that can't wait, net dials through the app
// around the file, and crypto/x509 brings the public certificates.
var changedLibraryFolders = []string{"runtime", "net", "crypto/x509"}

// The library's files that the changes touch, by their path in the source, changed.
func changedLibraryFiles(goRoot string, changes fs.FS) (map[string][]byte, error) {
	source := os.DirFS(filepath.Join(goRoot, "src"))
	files := map[string][]byte{}
	for _, folder := range changedLibraryFolders {
		entries, err := fs.ReadDir(source, folder)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			filePath := path.Join(folder, entry.Name())
			if files[filePath], err = fs.ReadFile(source, filePath); err != nil {
				return nil, err
			}
		}
	}
	changedPaths, err := applyChanges(files, changes)
	if err != nil {
		return nil, err
	}
	changedFiles := map[string][]byte{}
	for _, filePath := range changedPaths {
		changedFiles[filePath] = files[filePath]
	}
	return changedFiles, nil
}

// Makes directory a GOROOT whose library has the changed files: a copy of the release's source without its tests and
// commands, beside links to the release's own tools. The go command's -overlay would do without the copy, but it refuses
// files in the module cache, which is where a release that Go downloaded for itself lies.
func writeLibraryRoot(goRoot string, changedFiles map[string][]byte, directory string) error {
	entries, err := os.ReadDir(goRoot)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == "src" {
			continue
		}
		if err := os.Symlink(filepath.Join(goRoot, entry.Name()), filepath.Join(directory, entry.Name())); err != nil {
			return err
		}
	}
	source := os.DirFS(filepath.Join(goRoot, "src"))
	files := map[string][]byte{}
	err = fs.WalkDir(source, ".", func(filePath string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if filePath == "cmd" || entry.Name() == "testdata" {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || strings.HasSuffix(filePath, "_test.go") {
			return nil
		}
		files[filePath], err = fs.ReadFile(source, filePath)
		return err
	})
	if err != nil {
		return err
	}
	maps.Copy(files, changedFiles)
	return writeTree(filepath.Join(directory, "src"), files)
}

// Builds the packages that the pattern names, in the module of moduleDirectory (empty for none), with the library of
// libraryRoot, and copies their archives to lib/ in the output directory.
func buildLibrary(libraryRoot string, moduleDirectory string, pattern string, outputDirectory string) ([]manifestPackage, error) {
	// DWARF would be two fifths of the archives, and the linker is told to leave it out of a Go app. A panic's file and
	// line don't come from it
	command := goCommand(libraryRoot, moduleDirectory, "wasip1", "wasm", "list", "-export", "-trimpath", "-buildvcs=false",
		"-gcflags=all=-dwarf=false", "-json=ImportPath,Export,Imports,ImportMap", pattern)
	listed, err := command.Output()
	if err != nil {
		return nil, commandError(command, err)
	}
	packages := []manifestPackage{}
	decoder := json.NewDecoder(bytes.NewReader(listed))
	for {
		listed := listedPackage{}
		if err := decoder.Decode(&listed); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, err
		}
		if listed.Export == "" {
			// unsafe has no archive
			continue
		}
		archive, err := os.ReadFile(listed.Export)
		if err != nil {
			return nil, err
		}
		file, err := writeOutput(outputDirectory, "lib/"+listed.ImportPath+".a", archive, 0o644)
		if err != nil {
			return nil, err
		}
		exportSize, err := archiveExportSize(archive)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", listed.ImportPath, err)
		}
		imports := []string{}
		for _, importPath := range listed.Imports {
			if mapped, ok := listed.ImportMap[importPath]; ok {
				importPath = mapped
			}
			if importPath != "unsafe" && importPath != "C" {
				imports = append(imports, importPath)
			}
		}
		slices.Sort(imports)
		packages = append(packages, manifestPackage{ImportPath: listed.ImportPath, manifestFile: file, ExportSize: exportSize, Imports: slices.Compact(imports)})
	}
	slices.SortFunc(packages, func(a manifestPackage, b manifestPackage) int { return strings.Compare(a.ImportPath, b.ImportPath) })
	return packages, nil
}

// The import path of the package that Go apps call sidecar with (§58.5). It is put together here because a release
// rewrites quoted paths of the root module to its versioned one, and a Go app's source keeps this one.
const bridgeImportPath = "github.com/urnetwork/" + "sidecar/ur"

// The package that it imports in turn, by whichever path a release gave it.
var bridgeWirePath = regexp.MustCompile(`"github\.com/urnetwork/sidecar(/v[0-9]+)?/protocol/wire"`)

// The source of the bridge's two packages as the library has them: ur, and what it speaks to its app with, which is
// protocol/wire in the release's source and ur/wire in the library.
func bridgeFiles(bridgeDirectory string) (map[string][]byte, error) {
	files := map[string][]byte{}
	folderSources := map[string]string{"": bridgeDirectory, "wire": filepath.Join(bridgeDirectory, "..", "protocol", "wire")}
	for _, folder := range []string{"", "wire"} {
		entries, err := os.ReadDir(folderSources[folder])
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			content, err := os.ReadFile(filepath.Join(folderSources[folder], entry.Name()))
			if err != nil {
				return nil, err
			}
			files[path.Join(folder, entry.Name())] = bridgeWirePath.ReplaceAll(content, []byte(`"`+bridgeImportPath+`/wire"`))
		}
	}
	return files, nil
}

// Adds the bridge's two packages to the library. They import the standard library alone, so they are built as a module of
// their own, and the root's requirements stay out of it.
func buildBridge(libraryRoot string, files map[string][]byte, workDirectory string, outputDirectory string, library []manifestPackage) ([]manifestPackage, error) {
	module := maps.Clone(files)
	module["go.mod"] = []byte("module " + bridgeImportPath + "\n\ngo " + strings.TrimPrefix(goVersion, "go") + "\n")
	moduleDirectory := filepath.Join(workDirectory, "bridge")
	if err := writeTree(moduleDirectory, module); err != nil {
		return nil, err
	}
	packages, err := buildLibrary(libraryRoot, moduleDirectory, "./...", outputDirectory)
	if err != nil {
		return nil, err
	}
	if len(packages) != 2 {
		return nil, fmt.Errorf("the ur package's source holds %d packages", len(packages))
	}
	known := slices.Concat(library, packages)
	for _, bridgePackage := range packages {
		for _, importPath := range bridgePackage.Imports {
			if !slices.ContainsFunc(known, func(manifestPackage manifestPackage) bool { return manifestPackage.ImportPath == importPath }) {
				return nil, fmt.Errorf("%s imports %s, which is not in the standard library", bridgePackage.ImportPath, importPath)
			}
		}
	}
	return packages, nil
}

// The length of an archive up to the end of its first member, the export data, which is all that a compile of an
// importing package reads. The object code after it is the linker's.
func archiveExportSize(archive []byte) (int64, error) {
	const magic = "!<arch>\n"
	const headerByteCount = 60
	if len(archive) < len(magic)+headerByteCount || string(archive[:len(magic)]) != magic {
		return 0, errors.New("not an archive")
	}
	// name[16] date[12] uid[6] gid[6] mode[8] size[10] end[2]
	header := string(archive[len(magic) : len(magic)+headerByteCount])
	if strings.TrimSpace(header[:16]) != "__.PKGDEF" {
		return 0, errors.New("the archive doesn't begin with export data")
	}
	memberSize, err := strconv.ParseInt(strings.TrimSpace(header[48:58]), 10, 64)
	if err != nil {
		return 0, err
	}
	// members begin at even places
	exportSize := int64(len(magic)+headerByteCount) + memberSize + memberSize%2
	if int64(len(archive)) < exportSize {
		return 0, errors.New("the archive ends early")
	}
	return exportSize, nil
}

func readToolTags(goRoot string) ([]string, error) {
	command := goCommand(goRoot, "", "wasip1", "wasm", "list", "-f", `{{range context.ToolTags}}{{.}} {{end}}`, "unsafe")
	output, err := command.Output()
	if err != nil {
		return nil, commandError(command, err)
	}
	return strings.Fields(string(output)), nil
}

// Reads the table in internal/godebugs from its source, as another module may not import it.
func readGodebugs(source fs.FS) ([]manifestGodebug, error) {
	const tablePath = "internal/godebugs/table.go"
	content, err := fs.ReadFile(source, tablePath)
	if err != nil {
		return nil, err
	}
	file, err := parser.ParseFile(token.NewFileSet(), tablePath, content, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	godebugs := []manifestGodebug{}
	var inspectErr error
	ast.Inspect(file, func(node ast.Node) bool {
		literal, ok := node.(*ast.CompositeLit)
		if !ok || literal.Type != nil {
			return true
		}
		godebug := manifestGodebug{}
		for _, element := range literal.Elts {
			pair, ok := element.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			value, ok := pair.Value.(*ast.BasicLit)
			if !ok {
				continue
			}
			switch pair.Key.(*ast.Ident).Name {
			case "Name":
				godebug.Name, inspectErr = strconv.Unquote(value.Value)
			case "Changed":
				godebug.Changed, inspectErr = strconv.Atoi(value.Value)
			case "Old":
				godebug.Old, inspectErr = strconv.Unquote(value.Value)
			}
		}
		if godebug.Changed != 0 {
			godebugs = append(godebugs, godebug)
		}
		return true
	})
	if inspectErr == nil && len(godebugs) == 0 {
		inspectErr = fmt.Errorf("%s: no setting with a changed default", tablePath)
	}
	return godebugs, inspectErr
}

// The pinned release's go command for one target, with nothing of the caller's Go settings in its environment. The
// caller's caches and temporary folders stay, since they don't reach the output.
func goCommand(goRoot string, directory string, goos string, goarch string, arguments ...string) *exec.Cmd {
	command := exec.Command(filepath.Join(goRoot, "bin", "go"), arguments...)
	command.Dir = directory
	command.Stderr = &bytes.Buffer{}
	for _, name := range []string{"PATH", "HOME", "USERPROFILE", "SystemRoot", "LOCALAPPDATA", "GOCACHE", "GOMODCACHE", "GOPATH", "TMPDIR", "TEMP", "TMP", "GOTMPDIR", "GOMAXPROCS"} {
		if value, ok := os.LookupEnv(name); ok {
			command.Env = append(command.Env, name+"="+value)
		}
	}
	command.Env = append(command.Env, "GOROOT="+goRoot, "GOOS="+goos, "GOARCH="+goarch, "GOENV=off", "GOTOOLCHAIN=local",
		"GOWORK=off", "GOFLAGS=", "GOEXPERIMENT=", "GOFIPS140=off", "GOWASM=", "GOAMD64=v1", "GOARM64=v8.0", "CGO_ENABLED=0")
	return command
}

// The go command that this program was started with, in the caller's folder.
func pathGoCommand(arguments ...string) *exec.Cmd {
	command := exec.Command("go", arguments...)
	command.Stderr = &bytes.Buffer{}
	return command
}

func commandError(command *exec.Cmd, err error) error {
	stderr, _ := command.Stderr.(*bytes.Buffer)
	return fmt.Errorf("%s: %w\n%s", strings.Join(command.Args, " "), err, stderr)
}
