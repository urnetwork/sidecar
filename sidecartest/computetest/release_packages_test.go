//go:build !js

package computetest_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A tar's names, each link with its target.
func tarNames(t *testing.T, reader io.Reader) []string {
	t.Helper()
	names := []string{}
	archive := tar.NewReader(reader)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		name := header.Name
		if header.Typeflag == tar.TypeSymlink {
			name += " -> " + header.Linkname
		}
		names = append(names, name)
	}
}

func newPackage(t *testing.T, args *computetest.FakeReleasePackageArgs) []byte {
	t.Helper()
	if args.Version == "" {
		args.Version = "2026.12.10-2"
	}
	if args.Goarch == "" {
		args.Goarch = "arm64"
	}
	if args.Program == nil {
		args.Program = computetest.FakeReleaseStub(&computetest.FakeReleaseStubArgs{Version: args.Version})
	}
	made, err := computetest.NewFakeReleasePackage(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

// Each package holds what build's own does, under one version's folder with the links a person's PATH reaches, and one
// set of arguments makes one set of bytes.
func TestFakeReleasePackagesHoldTheRealLayout(t *testing.T) {
	unzip := func(body []byte) io.Reader {
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return reader
	}
	archive := newPackage(t, &computetest.FakeReleasePackageArgs{Form: computetest.FakeReleaseTarGz})
	if names := tarNames(t, unzip(archive)); !slices.Equal(names, []string{"ur", "git-remote-ur -> ur", "git-credential-ur -> ur", "ur-engine", "libengine.so", "LICENSE", "NOTICE"}) {
		t.Fatalf("the Linux archive holds %v", names)
	}
	if !bytes.Equal(archive, newPackage(t, &computetest.FakeReleasePackageArgs{Form: computetest.FakeReleaseTarGz})) {
		t.Fatal("one set of arguments makes two archives")
	}
	if names := tarNames(t, unzip(newPackage(t, &computetest.FakeReleasePackageArgs{Form: computetest.FakeReleaseTarGz, Goos: "darwin"}))); !slices.Contains(names, "ur.app/Contents/MacOS/ur") ||
		!slices.Contains(names, "ur.app/Contents/Helpers/ur-engine.app/Contents/MacOS/libengine.so") {
		t.Fatalf("the macOS archive holds %v", names)
	}
	zipped := newPackage(t, &computetest.FakeReleasePackageArgs{Form: computetest.FakeReleaseZip, Goos: "windows"})
	reader, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil || !slices.ContainsFunc(reader.File, func(file *zip.File) bool { return file.Name == "git-credential-ur.exe" }) {
		t.Fatalf("the Windows archive: %v", err)
	}

	installed := []string{"usr/bin/ur -> /usr/lib/ur/2026.12.10-2/ur", "usr/bin/git-remote-ur -> /usr/bin/ur", "usr/bin/git-credential-ur -> /usr/bin/ur",
		"usr/lib/ur/2026.12.10-2/ur", "usr/lib/ur/2026.12.10-2/ur-engine", "usr/lib/ur/2026.12.10-2/libengine.so", "usr/share/doc/ur/LICENSE"}
	deb := newPackage(t, &computetest.FakeReleasePackageArgs{Form: computetest.FakeReleaseDeb})
	if !bytes.HasPrefix(deb, []byte("!<arch>\ndebian-binary")) {
		t.Fatalf("the .deb starts %q", deb[:32])
	}
	at := bytes.LastIndex(deb, []byte("\x1f\x8b\x08"))
	names := tarNames(t, unzip(deb[at:]))
	for _, name := range installed {
		if !slices.Contains(names, "./"+name) {
			t.Fatalf("the .deb holds %v, not %s", names, name)
		}
	}
	unpacked, err := zstd.NewReader(bytes.NewReader(newPackage(t, &computetest.FakeReleasePackageArgs{Form: computetest.FakeReleasePacman})))
	if err != nil {
		t.Fatal(err)
	}
	defer unpacked.Close()
	names = tarNames(t, unpacked)
	for _, name := range append(installed, ".PKGINFO") {
		if !slices.Contains(names, name) {
			t.Fatalf("the pacman package holds %v, not %s", names, name)
		}
	}
	if _, err := exec.LookPath("rpmbuild"); err != nil {
		if _, err := computetest.NewFakeReleasePackage(t.Context(), &computetest.FakeReleasePackageArgs{Form: computetest.FakeReleaseRpm, Version: "2026.12.10-2", Goarch: "arm64",
			Program: computetest.FakeReleaseStub(&computetest.FakeReleaseStubArgs{Version: "2026.12.10-2"})}); !errors.Is(err, computetest.ErrFakeReleaseNoRpmbuild) {
			t.Fatalf("an .rpm with no rpmbuild: %v", err)
		}
	}
	if _, err := computetest.NewFakeReleasePackage(t.Context(), &computetest.FakeReleasePackageArgs{Form: computetest.FakeReleaseDeb, Version: "2026.12.10-2", Goarch: "arm64"}); !errors.Is(err, computetest.ErrFakeReleaseArgs) {
		t.Fatalf("a package with no program: %v", err)
	}
}

// The stub names its release as a release's binary does, passes or fails its self-test, or exits at start.
func TestFakeReleaseStubRuns(t *testing.T) {
	run := func(args *computetest.FakeReleaseStubArgs, words ...string) (string, error) {
		name := filepath.Join(t.TempDir(), "ur")
		if err := os.WriteFile(name, computetest.FakeReleaseStub(args).Ur, 0o755); err != nil {
			t.Fatal(err)
		}
		output, err := exec.Command(name, words...).CombinedOutput()
		return strings.TrimSpace(string(output)), err
	}
	if said, err := run(&computetest.FakeReleaseStubArgs{Version: "2026.12.10-2"}, "--version"); err != nil || said != "ur 2026.12.10+2" {
		t.Fatalf("--version: %q %v", said, err)
	}
	if said, err := run(&computetest.FakeReleaseStubArgs{Version: "2026.12.10-2"}, "update", "--self-test"); err != nil {
		t.Fatalf("a good self-test: %q %v", said, err)
	}
	if _, err := run(&computetest.FakeReleaseStubArgs{Version: "2026.12.10-2", FailsSelfTest: true}, "update", "--self-test"); err == nil {
		t.Fatal("a failing self-test passed")
	}
	if _, err := run(&computetest.FakeReleaseStubArgs{Version: "2026.12.10-2", ExitsAtStart: true}, "--version"); err == nil {
		t.Fatal("a stub that exits at start ran")
	}
}
