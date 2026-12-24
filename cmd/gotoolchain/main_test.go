package main

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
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
		return slices.Contains([]string{"cmd/internal/obj", "internal/abi"}, packagePath)
	}
	source := "package x\n\nimport (\n\t\"cmd/internal/obj\"\n\tabi \"internal/abi\" // kept\n\t\"internal/reflectlite\"\n\t\"fmt\"\n)\n\nconst path = \"cmd/internal/obj\"\n"
	rewritten, err := rewriteImports("x.go", []byte(source), isCopied)
	want := "package x\n\nimport (\n\t\"urgotool/cmd/internal/obj\"\n\tabi \"urgotool/internal/abi\" // kept\n\treflectlite \"reflect\"\n\t\"fmt\"\n)\n\nconst path = \"cmd/internal/obj\"\n"
	if err != nil || string(rewritten) != want {
		t.Errorf("%v\n%s", err, rewritten)
	}
	for _, importPath := range []string{"cmd/go/internal/work", "internal/testenv"} {
		if _, err := rewriteImports("x.go", []byte("package x\n\nimport \""+importPath+"\"\n"), isCopied); err == nil {
			t.Errorf("%s was taken", importPath)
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
	_, changedFiles, err := writeLibraryOverlay(goRoot, changesOf("library"), filepath.Join(t.TempDir(), "library"))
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
	for _, filePath := range []string{"main.go", "go.mod", "cmd/compile/main.go", "cmd/link/main.go", "cmd/compile/internal/wasm/ssa.go", "cmd/link/internal/wasm/asm.go"} {
		if copyFiles[filePath] == nil {
			t.Errorf("the copy has no %s", filePath)
		}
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
