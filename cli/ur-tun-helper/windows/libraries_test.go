// Which libraries the program runs: Windows' own from Windows' folder, whatever lies beside it. Its first act says so to
// Windows, and the manifest inside it does before that. Any system can see both.

package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	testManifestPath = "ur-tun-helper.manifest"
	// winuser.h's RT_MANIFEST, and the number under which Windows looks for a program's own
	manifestKind   = 24
	manifestNumber = 1
)

// The file that Go's linker puts into the program, for each processor.
var testManifestObjects = map[string]struct {
	path    string
	machine uint16
	// how the linker writes an address, counted from the program's start
	relocation uint16
}{
	"amd64": {path: "manifest_windows_amd64.syso", machine: pe.IMAGE_FILE_MACHINE_AMD64, relocation: 3},
	"arm64": {path: "manifest_windows_arm64.syso", machine: pe.IMAGE_FILE_MACHINE_ARM64, relocation: 2},
}

// An object file with one resource, the manifest: three directories of one entry each, by kind, number and language, then
// where the text lies, and the text.
func manifestObject(machine uint16, relocation uint16, text []byte) []byte {
	const (
		directoryByteCount = 16 + 8
		entryAt            = 3 * directoryByteCount
		textAt             = entryAt + 16
		rawAt              = 20 + 40
		isDirectory        = 1 << 31
		// of initialized data, to be read
		sectionFlags = 0x40000040
	)
	content := &bytes.Buffer{}
	put := func(values ...any) {
		for _, value := range values {
			binary.Write(content, binary.LittleEndian, value)
		}
	}
	size := textAt + (len(text)+7)&^7
	relocationsAt := rawAt + size
	put(machine, uint16(1), uint32(0), uint32(relocationsAt+10), uint32(1), uint16(0), uint16(0))
	put([8]byte{'.', 'r', 's', 'r', 'c'}, uint32(0), uint32(0), uint32(size), uint32(rawAt), uint32(relocationsAt), uint32(0), uint16(1), uint16(0), uint32(sectionFlags))
	for i, id := range []uint32{manifestKind, manifestNumber, 0} {
		next := uint32((i + 1) * directoryByteCount)
		if i < 2 {
			next |= isDirectory
		}
		put(uint32(0), uint32(0), uint32(0), uint16(0), uint16(1), id, next)
	}
	put(uint32(textAt), uint32(len(text)), uint32(0), uint32(0), text, make([]byte, size-textAt-len(text)))
	put(uint32(entryAt), uint32(0), relocation)
	put([8]byte{'.', 'r', 's', 'r', 'c'}, uint32(0), uint16(1), uint16(0), uint8(3), uint8(0), uint32(4))
	return content.Bytes()
}

// The manifest's text is the one in the files that the linker takes, which are the only ones of their kind here. With
// UR_TUN_HELPER_WRITE_MANIFEST=1 the test writes them anew.
func TestTheLinkedManifestIsItsText(t *testing.T) {
	text, err := os.ReadFile(testManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{}
	for arch, object := range testManifestObjects {
		paths = append(paths, object.path)
		want := manifestObject(object.machine, object.relocation, text)
		if os.Getenv("UR_TUN_HELPER_WRITE_MANIFEST") == "1" {
			if err := os.WriteFile(object.path, want, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if linked, err := os.ReadFile(object.path); err != nil || !bytes.Equal(linked, want) {
			t.Errorf("%s: %s isn't made of %s, %v: UR_TUN_HELPER_WRITE_MANIFEST=1 go test -run TestTheLinkedManifestIsItsText . makes it", arch, object.path, testManifestPath, err)
		}
	}
	slices.Sort(paths)
	if found, _ := filepath.Glob("*.syso"); !slices.Equal(found, paths) {
		t.Errorf("the linker takes %v, not %v", found, paths)
	}
}

// The program as it is built for each processor has the manifest in it, and no other resource.
func TestTheProgramHasItsManifest(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("there is no go to build it with")
	}
	text, err := os.ReadFile(testManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	for arch, object := range testManifestObjects {
		program := filepath.Join(t.TempDir(), arch+".exe")
		build := exec.Command("go", "build", "-trimpath", "-ldflags", "-w -s", "-o", program, ".")
		build.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+arch, "CGO_ENABLED=0")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", arch, err, output)
		}
		machine, resources, err := programResources(program)
		if err != nil {
			t.Errorf("%s: %v", arch, err)
			continue
		}
		if name := fmt.Sprintf("%d/%d/0", manifestKind, manifestNumber); machine != object.machine || len(resources) != 1 || !bytes.Equal(resources[name], text) {
			t.Errorf("%s: a program for %#x with %d resources, and as %s %q", arch, machine, len(resources), name, resources[name])
		}
	}
}

// A program's processor, and its resources by kind, number and language.
func programResources(path string) (uint16, map[string][]byte, error) {
	file, err := pe.Open(path)
	if err != nil {
		return 0, nil, err
	}
	defer file.Close()
	header, ok := file.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return 0, nil, fmt.Errorf("a program of 32 bits")
	}
	resources := map[string][]byte{}
	at := header.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
	if at.Size == 0 {
		return file.Machine, resources, nil
	}
	// what lies at an address of the running program
	read := func(address uint32, count uint32) ([]byte, error) {
		for _, section := range file.Sections {
			if section.VirtualAddress <= address && uint64(address)+uint64(count) <= uint64(section.VirtualAddress)+uint64(section.Size) {
				content := make([]byte, count)
				_, err := section.ReadAt(content, int64(address-section.VirtualAddress))
				return content, err
			}
		}
		return nil, fmt.Errorf("nothing lies at %#x", address)
	}
	tree, err := read(at.VirtualAddress, at.Size)
	if err != nil {
		return 0, nil, err
	}
	number := func(offset uint32) uint32 { return binary.LittleEndian.Uint32(tree[offset:]) }
	var walk func(offset uint32, name string, depth int) error
	walk = func(offset uint32, name string, depth int) error {
		if 3 <= depth {
			content, err := read(number(offset), number(offset+4))
			resources[name] = content
			return err
		}
		count := uint32(binary.LittleEndian.Uint16(tree[offset+12:])) + uint32(binary.LittleEndian.Uint16(tree[offset+14:]))
		for i := range count {
			entry := offset + 16 + 8*i
			if err := walk(number(entry+4)&^(1<<31), strings.TrimPrefix(fmt.Sprintf("%s/%d", name, number(entry)), "/"), depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return file.Machine, resources, walk(0, "", 0)
}

// The program's first act holds Windows to its own folder, and ends the program where Windows refuses. Nothing of ours runs
// before it: what a package variable here is made of asks Windows nothing, and there is no init.
func TestTheFirstActHoldsToWindowsLibraries(t *testing.T) {
	source := func(node ast.Node) string {
		text := &bytes.Buffer{}
		ast.Inspect(node, func(node ast.Node) bool {
			if name, ok := node.(*ast.Ident); ok {
				fmt.Fprintf(text, "%s ", name.Name)
			}
			return true
		})
		return strings.TrimSpace(text.String())
	}
	harmless := []string{
		"windows NewLazySystemDLL", "errors New", "log New", "sync OnceValue", "netip MustParsePrefix", "netip MustParseAddr", "tunhelper MustPrefixes", "tunhelper PublicRoutes",
	}
	isMainSeen, isCallSeen := false, false
	paths, _ := filepath.Glob("*.go")
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") || path == "other.go" {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declared := range file.Decls {
			switch declared := declared.(type) {
			case *ast.FuncDecl:
				if declared.Recv != nil {
					continue
				}
				switch declared.Name.Name {
				case "windowsLibrariesOnly":
					isCallSeen = len(declared.Body.List) == 1 && source(declared.Body.List[0]) == "windows SetDefaultDllDirectories windows LOAD_LIBRARY_SEARCH_SYSTEM32"
				case "init":
					t.Errorf("%s has an init", path)
				case "main":
					isMainSeen = true
					first, ok := declared.Body.List[0].(*ast.IfStmt)
					if !ok || first.Init == nil || source(first.Init) != "err windowsLibrariesOnly" ||
						source(first.Cond) != "err nil" || !strings.HasPrefix(source(first.Body.List[len(first.Body.List)-1]), "os Exit exitCode") {
						t.Errorf("%s: main begins with something else", path)
					}
				}
			case *ast.GenDecl:
				if declared.Tok != token.VAR {
					continue
				}
				for _, spec := range declared.Specs {
					for _, value := range spec.(*ast.ValueSpec).Values {
						ast.Inspect(value, func(node ast.Node) bool {
							switch node := node.(type) {
							case *ast.FuncLit:
								return false
							case *ast.CallExpr:
								called, isSelected := node.Fun.(*ast.SelectorExpr)
								// a procedure by its name is found at its first call
								if isSelected && called.Sel.Name == "NewProc" || slices.Contains(harmless, source(node.Fun)) {
									return true
								}
								t.Errorf("%s: %s is called before main", path, source(node.Fun))
							}
							return true
						})
					}
				}
			}
		}
	}
	if !isMainSeen || !isCallSeen {
		t.Errorf("main is there: %t, and its first act is the one call: %t", isMainSeen, isCallSeen)
	}
}
