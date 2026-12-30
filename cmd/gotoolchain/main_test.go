package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/urnetwork/sidecar"
)

const testOriginal = "one\ntwo\nthree\nfour\nfive\nsix\nseven\n"

const testPatch = `--- a/cmd/x/x.go
+++ b/cmd/x/x.go
@@ -1,3 +1,4 @@
 one
-two
+2
+and a half
 three
@@ -6,2 +7 @@
 six
-seven
`

func TestChangesApplyWhereTheySay(t *testing.T) {
	files := map[string][]byte{"cmd/x/x.go": []byte(testOriginal)}
	changedPaths, err := applyChanges(files, fstest.MapFS{"x.patch": {Data: []byte(testPatch)}, "cmd/x/ours.go.txt": {Data: []byte("ours\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(files["cmd/x/x.go"]); got != "one\n2\nand a half\nthree\nfour\nfive\nsix\n" {
		t.Errorf("patched %q", got)
	}
	slices.Sort(changedPaths)
	if string(files["cmd/x/ours.go"]) != "ours\n" || !slices.Equal(changedPaths, []string{"cmd/x/ours.go", "cmd/x/x.go"}) {
		t.Errorf("changed %v", changedPaths)
	}
}

// A release that moved or changed the code stops the build.
func TestChangesThatDontFitAreRefused(t *testing.T) {
	for _, c := range []struct {
		name     string
		original string
		changes  fstest.MapFS
		want     string
	}{
		{"moved by a line", "zero\n" + testOriginal, fstest.MapFS{"x.patch": {Data: []byte(testPatch)}}, `cmd/x/x.go:1: the patch expects "one\n" and the release has "zero\n"`},
		{"changed", strings.Replace(testOriginal, "seven", "7", 1), fstest.MapFS{"x.patch": {Data: []byte(testPatch)}}, `cmd/x/x.go:7: the patch expects "seven\n" and the release has "7\n"`},
		{"cut", "one\n", fstest.MapFS{"x.patch": {Data: []byte(testPatch)}}, "cmd/x/x.go: no line 1"},
		{"no such file", testOriginal, fstest.MapFS{"x.patch": {Data: []byte(strings.ReplaceAll(testPatch, "x.go", "y.go"))}}, "x.patch: the release has no cmd/x/y.go"},
		{"a file the release has", testOriginal, fstest.MapFS{"cmd/x/x.go.txt": {Data: []byte("ours\n")}}, "cmd/x/x.go: the release has this file already"},
		{"a rename", testOriginal, fstest.MapFS{"x.patch": {Data: []byte("--- a/cmd/x/x.go\n+++ b/cmd/x/y.go\n@@ -1 +1 @@\n-one\n+1\n")}}, "x.patch:1: expected"},
		{"a cut diff", testOriginal, fstest.MapFS{"x.patch": {Data: []byte(testPatch[:len(testPatch)-len("-seven\n")])}}, "x.patch:11: the block ends early"},
		{"something else", testOriginal, fstest.MapFS{"x.go": {Data: []byte("ours\n")}}, "x.go is neither a diff nor an added file"},
	} {
		_, err := applyChanges(map[string][]byte{"cmd/x/x.go": []byte(c.original)}, c.changes)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %s", c.name, err, c.want)
		}
	}
}

func TestImportsMoveUnderTheCopy(t *testing.T) {
	isCopied := func(packagePath string) bool {
		return slices.Contains([]string{"cmd/internal/obj", "internal/abi", "flag"}, packagePath)
	}
	source := "package x\n\nimport (\n\t\"cmd/internal/obj\"\n\tabi \"internal/abi\" // kept\n\t\"internal/reflectlite\"\n\t\"flag\"\n\t\"fmt\"\n)\n\nconst path = \"cmd/internal/obj\"\n"
	rewritten, err := rewriteImports("x.go", []byte(source), isCopied)
	want := "package x\n\nimport (\n\t\"urgotool/cmd/internal/obj\"\n\tabi \"urgotool/internal/abi\" // kept\n\treflectlite \"reflect\"\n\t\"urgotool/flag\"\n\t\"fmt\"\n)\n\nconst path = \"cmd/internal/obj\"\n"
	if err != nil || string(rewritten) != want {
		t.Errorf("%v\n%s", err, rewritten)
	}
	for _, importPath := range []string{"cmd/go/internal/work", "internal/testenv"} {
		if _, err := rewriteImports("x.go", []byte("package x\n\nimport \""+importPath+"\"\n"), isCopied); err == nil {
			t.Errorf("%s was taken", importPath)
		}
	}
}

var infernoHolder = regexp.MustCompile(`(?:Portions |Revisions )?Copyright (?:© )?([0-9][0-9, -]*) (.*?)\.?(?: All rights reserved\.)?$`)

// inferno.txt names every holder that the release's own files with that license name, with all of the years.
func TestInfernoLicenseNamesEveryHolder(t *testing.T) {
	goRoot, err := selectedGoRoot()
	if err != nil {
		t.Fatal(err)
	}
	years := func(text string, addTo map[string]map[int]bool) {
		for line := range strings.Lines(text) {
			// some files have two spaces before the last sentence
			line = strings.Join(strings.Fields(strings.TrimLeft(strings.TrimSpace(line), "/*")), " ")
			found := infernoHolder.FindStringSubmatch(line)
			if found == nil {
				continue
			}
			if addTo[found[2]] == nil {
				addTo[found[2]] = map[int]bool{}
			}
			for span := range strings.SplitSeq(found[1], ",") {
				first, last, isSpan := strings.Cut(strings.TrimSpace(span), "-")
				if !isSpan {
					last = first
				}
				from, fromErr := strconv.Atoi(first)
				to, toErr := strconv.Atoi(last)
				if fromErr != nil || toErr != nil {
					t.Fatalf("years in %q", line)
				}
				for year := from; year <= to; year += 1 {
					addTo[found[2]][year] = true
				}
			}
		}
	}
	named, wanted, fileCount := map[string]map[int]bool{}, map[string]map[int]bool{}, 0
	years(infernoLicense, named)
	// what the toolchain has of the release: not the back ends of other processors, which the copy leaves out
	for _, folder := range []string{"cmd/compile", "cmd/link", "cmd/internal/obj", "runtime", "internal"} {
		if err := filepath.WalkDir(filepath.Join(goRoot, "src", filepath.FromSlash(folder)), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if entry.Name() == "testdata" || entry.Name() == "riscv" {
					return filepath.SkipDir
				}
				return nil
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			head := string(content[:min(len(content), 6000)])
			if !strings.Contains(head, "Lucent Technologies") && !strings.Contains(head, "Vita Nuova") {
				return nil
			}
			fileCount += 1
			head, _, _ = strings.Cut(head, "Permission is hereby granted")
			years(head, wanted)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if fileCount < 50 || len(wanted) < 5 {
		t.Fatalf("%d files name %d holders", fileCount, len(wanted))
	}
	for holder, holderYears := range wanted {
		for year := range holderYears {
			if !named[holder][year] {
				t.Errorf("inferno.txt lacks %s for %d", holder, year)
			}
		}
	}
}

// The copy from the pinned release, against toolchain.sum: a changed patch without a new sum fails here first.
func TestCopyIsTheCommittedOne(t *testing.T) {
	goRoot, err := selectedGoRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkGoVersion(goRoot); err != nil {
		t.Fatal(err)
	}
	copyFiles, nameHashes, err := makeCopy(goRoot)
	if err != nil {
		t.Fatal(err)
	}
	changedFiles, err := changedLibraryFiles(goRoot, changesOf("library"))
	if err != nil {
		t.Fatal(err)
	}
	if nameHashes["library-changes"], err = hashTree(changedFiles); err != nil {
		t.Fatal(err)
	}
	sums, err := readSums(ownFiles)
	if err != nil {
		t.Fatal(err)
	}
	if err := compareSums(sums, nameHashes); err != nil {
		t.Error(err)
	}
	// the wasm backend alone, and neither the assembler nor cgo
	for filePath := range maps.Keys(copyFiles) {
		for _, directory := range []string{"cmd/asm", "cmd/cgo", "cmd/go", "cmd/compile/internal/amd64", "cmd/compile/internal/arm64", "cmd/link/internal/amd64", "cmd/link/internal/arm64"} {
			if isUnder(filePath, directory) {
				t.Errorf("the copy has %s", filePath)
			}
		}
	}
	// tool imports the two commands, so nothing in their folders may be of package main any more
	for command, name := range map[string]string{"cmd/compile": "compile", "cmd/link": "link"} {
		for filePath, content := range copyFiles {
			if path.Dir(filePath) != command || !strings.HasSuffix(filePath, ".go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filePath, content, parser.PackageClauseOnly)
			if err != nil || file.Name.Name != name {
				t.Errorf("%s isn't of package %s: %v", filePath, name, err)
			}
		}
	}
	for _, filePath := range []string{"main.go", "go.mod", "tool/tool.go", "flag/flag.go", "cmd/compile/main.go", "cmd/link/main.go", "cmd/compile/internal/wasm/ssa.go", "cmd/link/internal/wasm/asm.go"} {
		if copyFiles[filePath] == nil {
			t.Errorf("the copy has no %s", filePath)
		}
	}
}

// Linked into ur, the tools leave the standard library's flag set alone.
func TestCopyHasFlagsOfItsOwn(t *testing.T) {
	goRoot, err := selectedGoRoot()
	if err != nil {
		t.Fatal(err)
	}
	copyFiles, _, err := makeCopy(goRoot)
	if err != nil {
		t.Fatal(err)
	}
	userCount := 0
	for filePath, content := range copyFiles {
		if !strings.HasSuffix(filePath, ".go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filePath, content, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, importSpec := range file.Imports {
			switch importSpec.Path.Value {
			case `"flag"`:
				t.Errorf("%s has the standard library's flags", filePath)
			case `"urgotool/flag"`:
				userCount += 1
			}
		}
	}
	if userCount < 4 {
		t.Errorf("only %d files have flags", userCount)
	}
}

// The library is built from a copy of the release with our changes, wherever the release lies, the module cache included.
func TestLibraryRootIsTheReleaseWithTheChanges(t *testing.T) {
	goRoot, err := selectedGoRoot()
	if err != nil {
		t.Fatal(err)
	}
	changedFiles, err := changedLibraryFiles(goRoot, changesOf("library"))
	if err != nil {
		t.Fatal(err)
	}
	libraryRoot := filepath.Join(t.TempDir(), "goroot")
	if err := writeLibraryRoot(goRoot, changedFiles, libraryRoot); err != nil {
		t.Fatal(err)
	}
	listed := func(root string, format string, pattern string) string {
		command := goCommand(root, "", "wasip1", "wasm", "list", "-f", format, pattern)
		output, err := command.Output()
		if err != nil {
			t.Fatal(commandError(command, err))
		}
		return string(output)
	}
	// a folder of the release with tests alone is no package of the library
	const packageFiles = `{{if .GoFiles}}{{.ImportPath}} {{len .GoFiles}} {{len .SFiles}} {{.Imports}}{{end}}`
	release, library := listed(goRoot, packageFiles, "std"), listed(libraryRoot, packageFiles, "std")
	releaseLines, libraryLines := strings.Split(release, "\n"), strings.Split(library, "\n")
	for i, line := range libraryLines {
		// a changed package has one file more
		importPath, _, _ := strings.Cut(line, " ")
		if len(releaseLines) != len(libraryLines) || (line != releaseLines[i] && !slices.Contains(changedLibraryFolders, importPath)) {
			t.Fatalf("the library lists %d packages and the release %d, the first other one %q", len(libraryLines), len(releaseLines), line)
		}
	}
	if len(libraryLines) < 100 {
		t.Errorf("only %d packages", len(libraryLines))
	}
	for _, importPath := range changedLibraryFolders {
		if files := listed(libraryRoot, `{{.Dir}} {{.GoFiles}}`, importPath); !strings.HasPrefix(files, libraryRoot) || !strings.Contains(files, " host_wasip1.go ") {
			t.Errorf("%s is %s", importPath, files)
		}
	}
}

// The public certificates read, and each one that the added file gives an end is among them.
func TestLibraryHasThePublicCertificates(t *testing.T) {
	changes := changesOf("library")
	content, err := fs.ReadFile(changes, "crypto/x509/host_roots.der.txt")
	if err != nil {
		t.Fatal(err)
	}
	certificates, err := x509.ParseCertificates(content)
	if err != nil || len(certificates) < 100 {
		t.Fatalf("%d certificates, %v", len(certificates), err)
	}
	hashes := map[string]bool{}
	for _, certificate := range certificates {
		if !certificate.IsCA {
			t.Errorf("%s is no authority", certificate.Subject)
		}
		sum := sha256.Sum256(certificate.Raw)
		hashes[hex.EncodeToString(sum[:])] = true
	}
	source, err := fs.ReadFile(changes, "crypto/x509/host_wasip1.go.txt")
	if err != nil {
		t.Fatal(err)
	}
	ends := regexp.MustCompile(`case "([0-9a-f]*)":`).FindAllStringSubmatch(string(source), -1)
	if len(ends) == 0 {
		t.Error("no certificate has an end")
	}
	for _, end := range ends {
		if !hashes[end[1]] {
			t.Errorf("no certificate is %s", end[1])
		}
	}
}

// What a toolchain's list says of the ur package's source is what cmd/gotoolchainpack holds it to, and a release's own
// import path, which the library doesn't have, changes nothing of it.
func TestBridgeSumIsTheOneThatThePackIsHeldTo(t *testing.T) {
	bridge, wire := filepath.Join("..", "..", "ur"), filepath.Join("..", "..", "protocol", "wire")
	files, err := bridgeFiles(bridge)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := hashTree(files)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := sidecar.GoToolchainBridgeSum(os.DirFS(bridge), os.DirFS(wire)); err != nil || held != sum {
		t.Errorf("the list says %s, and the pack is held to %s: %v", sum, held, err)
	}
	released, count := fstest.MapFS{}, 0
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if strings.HasPrefix(name, "wire/") {
			continue
		}
		content := bytes.ReplaceAll(files[name], []byte(`"`+bridgeImportPath+`/wire"`), []byte(`"github.com/urnetwork/`+`sidecar/v2026/protocol/wire"`))
		if !bytes.Equal(content, files[name]) {
			count += 1
		}
		released[name] = &fstest.MapFile{Data: content}
	}
	if held, err := sidecar.GoToolchainBridgeSum(released, os.DirFS(wire)); err != nil || held != sum || count == 0 {
		t.Errorf("a release's ur package, with %d files that name the other, gives %s, not %s: %v", count, held, sum, err)
	}
}

func TestArchiveExportSize(t *testing.T) {
	archive := "!<arch>\n" + "__.PKGDEF       0           0     0     644     5         `\n" + "12345\x00" + "_go_.o          0           0     0     644     2         `\n" + "xy"
	if size, err := archiveExportSize([]byte(archive)); err != nil || size != 8+60+6 {
		t.Errorf("%d, %v", size, err)
	}
	for _, other := range []string{"", "!<arch>\n", "!<arch>\n" + strings.Replace(archive[8:], "__.PKGDEF", "_go_.o   ", 1), archive[:70], strings.Replace(archive, " 5 ", " x ", 1)} {
		if _, err := archiveExportSize([]byte(other)); err == nil {
			t.Errorf("%q was read", other)
		}
	}
}

func TestGodebugsAreRead(t *testing.T) {
	godebugs, err := readGodebugs(fstest.MapFS{"internal/godebugs/table.go": {Data: []byte(`package godebugs

type Info struct {
	Name string
	Package string
	Changed int
	Old string
	Opaque bool
}

var All = []Info{
	{Name: "always", Package: "x"},
	{Name: "since25", Package: "x", Changed: 25, Old: "1", Opaque: true},
}
`)}})
	if err != nil || !slices.Equal(godebugs, []manifestGodebug{{Name: "since25", Changed: 25, Old: "1"}}) {
		t.Errorf("%v, %v", godebugs, err)
	}
}

// What build leaves, with stand-ins for the programs and archives.
func testToolchainFiles(t *testing.T) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{
		"LICENSE": {Data: []byte("license")}, "go-tool.wasm": {Data: []byte("wasm")},
		"native/linux-amd64/go-tool": {Data: []byte("linux tool")}, "native/windows-arm64/go-tool.exe": {Data: []byte("windows tool")},
		"lib/fmt.a": {Data: []byte("fmt archive")}, "lib/net/http.a": {Data: []byte("http archive")},
	}
	file := func(name string) manifestFile {
		return manifestFile{File: name, Sha256: hashBytes(files[name].Data), Size: int64(len(files[name].Data))}
	}
	content, err := json.Marshal(toolchainManifest{
		FormatVersion: 1, WasmTool: file("go-tool.wasm"),
		NativeTools: []manifestNativeTool{
			{Goos: "linux", Goarch: "amd64", manifestFile: file("native/linux-amd64/go-tool")},
			{Goos: "windows", Goarch: "arm64", manifestFile: file("native/windows-arm64/go-tool.exe")},
		},
		Packages: []manifestPackage{{ImportPath: "net/http", manifestFile: file("lib/net/http.a")}, {ImportPath: "fmt", manifestFile: file("lib/fmt.a")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	files["manifest.json"] = &fstest.MapFile{Data: content}
	return files
}

// A module with ur's package in it, and a toolchain's folder.
func writeTestEmbed(t *testing.T, toolchain fstest.MapFS) *embedFolders {
	t.Helper()
	directory := t.TempDir()
	folders := &embedFolders{toolchain: filepath.Join(directory, "go-apps"), into: filepath.Join(directory, "cli", "gotool"), output: filepath.Join(directory, "out")}
	files := map[string][]byte{"cli/go.mod": []byte("module sidecar.example/cli/v2026\n"), "cli/gotool/linked.go": []byte("package gotool\n")}
	for name, file := range toolchain {
		files["go-apps/"+name] = file.Data
	}
	if err := writeTree(directory, files); err != nil {
		t.Fatal(err)
	}
	return folders
}

var testCopyFiles = map[string][]byte{
	"go.mod": []byte("module urgotool\n"), "main.go": []byte("package main\n"), "cmd/link/asm.s": []byte("TEXT\n"),
	"tool/tool.go": []byte("package tool\n\nimport (\n\t\"os\"\n\t\"urgotool/cmd/link\" // kept\n\tflags \"urgotool/flag\"\n)\n\nconst name = \"urgotool/flag\"\n"),
}

// The overlay puts the copy under ur's package, whatever its module is called, and the library beside it.
func TestEmbedPutsTheToolchainInsideUr(t *testing.T) {
	toolchain := testToolchainFiles(t)
	folders, again := writeTestEmbed(t, toolchain), writeTestEmbed(t, toolchain)
	for _, each := range []*embedFolders{folders, again} {
		if err := writeEmbed(testCopyFiles, "h1:copy", each, hashBytes([]byte("wasm"))); err != nil {
			t.Fatal(err)
		}
	}
	content, err := os.ReadFile(filepath.Join(folders.output, embedOverlayName))
	if err != nil {
		t.Fatal(err)
	}
	overlay := buildOverlay{}
	if err := json.Unmarshal(content, &overlay); err != nil {
		t.Fatal(err)
	}
	pathContents := map[string]string{}
	for place, source := range overlay.Replace {
		relativePath, err := filepath.Rel(folders.into, place)
		if err != nil {
			t.Fatal(err)
		}
		content, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		pathContents[filepath.ToSlash(relativePath)] = string(content)
	}
	if names := slices.Sorted(maps.Keys(pathContents)); !slices.Equal(names, []string{"cmd/link/asm.s", "linked.go", "tool/tool.go", "ur-go-library.zip"}) {
		t.Fatalf("the overlay has %q", names)
	}
	if entries, err := os.ReadDir(filepath.Join(folders.into, "cmd", "link")); err != nil || len(entries) != 0 {
		t.Errorf("the assembler's folder: %v, %v", entries, err)
	}
	const packagePath = "sidecar.example/cli/v2026/gotool"
	if want := strings.ReplaceAll(strings.Replace(string(testCopyFiles["tool/tool.go"]), "\"urgotool/cmd/link\"", "\""+packagePath+"/cmd/link\"", 1), "flags \"urgotool/flag\"", "flags \""+packagePath+"/flag\""); pathContents["tool/tool.go"] != want {
		t.Errorf("moved\n%s", pathContents["tool/tool.go"])
	}
	if linked := pathContents["linked.go"]; !strings.Contains(linked, "\""+packagePath+"/tool\"") || !strings.Contains(linked, "const id = \"h1:copy\"") || !strings.Contains(linked, "//go:embed ur-go-library.zip\n") {
		t.Errorf("linked.go is\n%s", linked)
	}
	library := pathContents["ur-go-library.zip"]
	if other, err := os.ReadFile(filepath.Join(again.output, embedLibraryName)); err != nil || library != string(other) {
		t.Errorf("a second run gave another library, %v", err)
	}
	reader, err := zip.NewReader(strings.NewReader(library), int64(len(library)))
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, file := range reader.File {
		names = append(names, file.Name)
		content, err := fs.ReadFile(reader, file.Name)
		if err != nil || !bytes.Equal(content, toolchain[file.Name].Data) {
			t.Errorf("%s holds %q, %v", file.Name, content, err)
		}
	}
	if !slices.Equal(names, []string{"LICENSE", "manifest.json", "lib/fmt.a", "lib/net/http.a"}) {
		t.Errorf("the library holds %q", names)
	}
}

func TestEmbedRefusesAnotherToolchain(t *testing.T) {
	changed := testToolchainFiles(t)
	changed["lib/fmt.a"] = &fstest.MapFile{Data: []byte("another")}
	if err := writeEmbed(testCopyFiles, "h1:copy", writeTestEmbed(t, changed), hashBytes([]byte("wasm"))); err == nil || !strings.Contains(err.Error(), "lib/fmt.a") {
		t.Errorf("a changed archive: %v", err)
	}
	if err := writeEmbed(testCopyFiles, "h1:copy", writeTestEmbed(t, testToolchainFiles(t)), hashBytes([]byte("newer"))); err == nil || !strings.Contains(err.Error(), "another toolchain") {
		t.Errorf("another compiler: %v", err)
	}
	folders := writeTestEmbed(t, testToolchainFiles(t))
	folders.into = filepath.Dir(folders.into)
	if err := writeEmbed(testCopyFiles, "h1:copy", folders, hashBytes([]byte("wasm"))); err == nil || !strings.Contains(err.Error(), "gotool") {
		t.Errorf("another folder: %v", err)
	}
}

// The committed package is the one that the overlay changes: its linked.go declares the same names.
func TestLinkedFileFitsUrsPackage(t *testing.T) {
	committed, err := os.ReadFile("../../cli/gotool/linked.go")
	if err != nil {
		t.Fatal(err)
	}
	names := func(content []byte) []string {
		file, err := parser.ParseFile(token.NewFileSet(), "linked.go", content, 0)
		if err != nil {
			t.Fatal(err)
		}
		return append(slices.Sorted(maps.Keys(file.Scope.Objects)), file.Name.Name)
	}
	if want, got := names(committed), names(linkedSource("a.example/gotool", "h1:copy")); !slices.Equal(want, got) || len(want) != 4 {
		t.Errorf("%q and %q", want, got)
	}
}

// Go's own copy is built with a tag, which ours has settled.
func TestBootstrapTagIsSettled(t *testing.T) {
	for _, c := range []struct {
		name    string
		content string
		want    string
		kept    bool
		refused bool
	}{
		{"with it", "// a comment\n\n//go:build compiler_bootstrap\n\npackage x\n", "// a comment\n\n\npackage x\n", true, false},
		{"without it", "//go:build !compiler_bootstrap\n\npackage x\n", "", false, false},
		{"with either", "//go:build cmd_go_bootstrap || compiler_bootstrap\n\npackage x\n", "\npackage x\n", true, false},
		{"without both", "//go:build !cmd_go_bootstrap && !compiler_bootstrap\n\npackage x\n", "", false, false},
		{"another", "//go:build linux\n\npackage x\n", "//go:build linux\n\npackage x\n", true, false},
		{"none", "package x\n\n//go:build compiler_bootstrap\n", "package x\n\n//go:build compiler_bootstrap\n", true, false},
		{"both", "//go:build linux && !compiler_bootstrap\n\npackage x\n", "", false, true},
	} {
		settled, kept, err := settleBootstrapTag("x.go", []byte(c.content))
		if string(settled) != c.want || kept != c.kept || (err != nil) != c.refused {
			t.Errorf("%s: %q, %t, %v", c.name, settled, kept, err)
		}
	}
}
