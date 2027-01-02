// The program on a real Windows, with libraries beside it that have the names of Windows' own. Each is a copy of Windows'
// own file, so that a program that takes one runs as before, and where it was taken from tells them apart. No test here
// needs an administrator or changes the computer.

package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// a library by a name that Windows has none of
	testBesideName = "ur-tun-helper-beside.dll"
	testBeside     = "libraries"
)

// What a copy of the test program says about the libraries that it runs.
type besideSaid struct {
	// those of its own folder
	Beside []string
	// what Windows answered to testBesideName after the program's first act
	Errno uint32
}

// The child is this program too, and is that before any test's start.
func init() {
	if 2 < len(os.Args) && os.Args[1] == testBeside {
		runBesideProgram(os.Args[2] == "true")
		os.Exit(0)
	}
}

// Does the program's first act, or not, and then asks for a library as Windows' own ones do, by its name alone.
func runBesideProgram(acts bool) {
	if acts {
		if err := windowsLibrariesOnly(); err != nil {
			os.Exit(1)
		}
	}
	said := &besideSaid{}
	_, err := syscall.LoadLibrary(testBesideName)
	errno := syscall.Errno(0)
	errors.As(err, &errno)
	said.Errno = uint32(errno)
	modules := make([]windows.Handle, 1024)
	needed := uint32(0)
	if err := windows.EnumProcessModules(windows.CurrentProcess(), &modules[0], uint32(len(modules))*uint32(unsafe.Sizeof(modules[0])), &needed); err != nil {
		os.Exit(1)
	}
	program, _ := os.Executable()
	for _, module := range modules[:needed/uint32(unsafe.Sizeof(modules[0]))] {
		path := make([]uint16, windows.MAX_LONG_PATH)
		if _, err := windows.GetModuleFileName(module, &path[0], uint32(len(path))); err != nil {
			os.Exit(1)
		}
		text := windows.UTF16ToString(path)
		if strings.HasPrefix(strings.ToLower(text), strings.ToLower(filepath.Dir(program))) && !strings.EqualFold(text, program) {
			said.Beside = append(said.Beside, strings.ToLower(filepath.Base(text)))
		}
	}
	json.NewEncoder(os.Stdout).Encode(said)
}

// Puts a copy of the test program into a folder of its own, with its manifest or without, and libraries beside it.
func besideProgram(t *testing.T, hasManifest bool, names ...string) string {
	t.Helper()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	if !hasManifest {
		file, err := pe.NewFile(bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		// the optional header follows the one of the file, and its table of directories is its end
		optional := int(binary.LittleEndian.Uint32(content[0x3c:])) + 4 + binary.Size(file.FileHeader)
		clear(content[optional+112+8*pe.IMAGE_DIRECTORY_ENTRY_RESOURCE:][:8])
	}
	folder := t.TempDir()
	path := filepath.Join(folder, "beside.exe")
	if err := os.WriteFile(path, content, 0o755); err != nil {
		t.Fatal(err)
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		from := name
		if name == testBesideName {
			from = "version.dll"
		}
		library, err := os.ReadFile(filepath.Join(system, from))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, name), library, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func askBesideProgram(t *testing.T, program string, acts bool) *besideSaid {
	t.Helper()
	output, err := exec.Command(program, testBeside, fmt.Sprint(acts)).Output()
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	said := &besideSaid{}
	if err := json.Unmarshal(output, said); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	return said
}

// A library that lies beside the program is none that the program takes by its name. Without the program's first act, it is.
func TestLibrariesComeFromWindowsFolder(t *testing.T) {
	program := besideProgram(t, true, testBesideName)
	if said := askBesideProgram(t, program, false); said.Errno != 0 || !slices.Equal(said.Beside, []string{testBesideName}) {
		t.Fatalf("the library beside it isn't one: %+v", said)
	}
	if said := askBesideProgram(t, program, true); said.Errno != uint32(windows.ERROR_MOD_NOT_FOUND) || 0 < len(said.Beside) {
		t.Errorf("%+v", said)
	}
}

// The program goes by the manifest inside it alone. One without any goes by the file that lies beside it.
func TestOnlyTheProgramsOwnManifestCounts(t *testing.T) {
	// Go's start loads both
	names := []string{"bcryptprimitives.dll", "powrprof.dll"}
	for _, hasManifest := range []bool{false, true} {
		program := besideProgram(t, hasManifest, names...)
		manifest := `<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="win32" name="beside" version="10.0.0.0"/>`
		for _, name := range names {
			manifest += `<file name="` + name + `"/>`
		}
		if err := os.WriteFile(program+".manifest", []byte(manifest+"</assembly>"), 0o644); err != nil {
			t.Fatal(err)
		}
		if said := askBesideProgram(t, program, false); hasManifest != (len(said.Beside) == 0) {
			t.Errorf("with its own manifest %t, it runs on %q of its folder", hasManifest, said.Beside)
		}
	}
}
