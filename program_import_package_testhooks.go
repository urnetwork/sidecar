//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha512"
	"encoding/base64"
	"slices"
	"testing"
)

// Where this release has a harness's package from, and what it takes of it.
type ProgramImportPackageForTest struct {
	Harness string
	Address string
	// The folder of the package that is laid down, and the program in it.
	Folder  string
	Program string
	// What it is, as the review and the setup's log say it.
	Label string
}

// The package of each harness an import runs in, as this release names it now.
func ProgramImportPackagesForTest() []*ProgramImportPackageForTest {
	packages := []*ProgramImportPackageForTest{}
	for _, row := range programImportPackages {
		packages = append(packages, &ProgramImportPackageForTest{Harness: row.Harness, Address: row.Address, Folder: row.Folder, Program: row.Program, Label: row.label()})
	}
	return packages
}

// Pins content as harness's package, at the release's own address, for a nonparallel test whose registry has one of its
// own there. The size and the digest are what a room holds the answer to, as it does a release's.
func PinProgramImportPackageForTest(t testing.TB, harness string, content []byte) {
	t.Helper()
	if !testing.Testing() {
		panic("PinProgramImportPackageForTest runs only in a test binary")
	}
	released := programImportPackages
	index := slices.IndexFunc(released, func(row *programImportPackage) bool { return row.Harness == harness })
	if index < 0 {
		t.Fatalf("no import runs in %s", harness)
	}
	pinned, digest := *released[index], sha512.Sum512(content)
	pinned.Integrity, pinned.ByteCount = base64.StdEncoding.EncodeToString(digest[:]), int64(len(content))
	programImportPackages = slices.Clone(released)
	programImportPackages[index] = &pinned
	t.Cleanup(func() { programImportPackages = released })
}
