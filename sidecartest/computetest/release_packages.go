//go:build !js

// The archives and packages of a test release (INTEGRATION.md §10.8 item 16), laid out as build makes the real ones:
//
//	linux tar.gz    ur, git-remote-ur and git-credential-ur links to it, ur-engine and the engine's library, LICENSE and
//	                NOTICE (all/build-ur.sh)
//	darwin tar.gz   ur.app with its Info.plist and executable, ur-engine.app in it with ur-engine and the engine's
//	                library, LICENSE and NOTICE (all/build-ur-macos.sh)
//	windows zip     ur.exe, git-remote-ur.exe and git-credential-ur.exe copies of it, ur-engine.exe and the engine's
//	                library, LICENSE, NOTICE and README.txt (all/build-ur-windows.sh)
//	deb, rpm,       /usr/lib/ur/<version>/ holding ur, ur-engine and the engine's library, /usr/bin/ur a link to it with
//	pacman          git-remote-ur and git-credential-ur links to that, and /usr/share/doc/ur (all/ur/nfpm.yaml),
//	                maintained by URnetwork
//
// The .deb and the .pkg.tar.zst are written here, so they are made on any machine; the .rpm is made by rpmbuild, which
// the test worker has, and ErrFakeReleaseNoRpmbuild says so where it is missing. What each installs is the real tools'
// to say: dpkg, rpm, dnf and pacman read them as they read the release's.
//
// The program inside is the caller's: a real `ur` built to trust the test keys (release_ur.go), or FakeReleaseStub, a
// shell script that passes for one where a test is about how it is installed.
//
// Everything is a function of its arguments, its times fixed, so one set of arguments makes one set of bytes, the .rpm
// apart. Safe for concurrent use.

package computetest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// An .rpm was asked for on a machine with no rpmbuild.
var ErrFakeReleaseNoRpmbuild = errors.New("computetest: rpmbuild is not on this machine, and only it makes the test release's .rpm")

// The files' time in every archive.
var fakeReleaseFileTime = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// The local engine's library, which every release has beside ur-engine (DESIGN-COMPUTE §6.5, CO-274): a stand-in that no test
// loads, under one name on every system. A ur of the tree's manifest pins it (computetestModels), and a manifest of a test's
// own has to, or that ur says that its engine is missing.
const (
	FakeReleaseLibraryName = "libengine.so"
	FakeReleaseLibrary     = "a stand-in for the engine's library"
)

// The two programs a release holds.
type FakeReleaseProgram struct {
	Ur     []byte
	Engine []byte
}

// How a stub behaves. The zero value of each flag is a good `ur`.
type FakeReleaseStubArgs struct {
	// The release it is, 2026.4.2-1; `ur --version` prints it as a release's binary does, 2026.4.2+1. Required.
	Version string
	// It exits 1 at start whatever it is asked, as a binary that cannot run does.
	ExitsAtStart bool
	// `ur --version` is right and `ur update --self-test` fails.
	FailsSelfTest bool
}

// A release's version as its binary carries it: build writes 2026.4.2+1 into the source, and names every file 2026.4.2-1.
func FakeReleaseBinaryVersion(version string) string {
	return strings.Replace(version, "-", "+", 1)
}

// A shell script in ur's place: `--version` names its release, every other command succeeds and says nothing, and the
// marks uninstall.sh looks for in a Go build of ur's are in it, after its exit.
func FakeReleaseStub(args *FakeReleaseStubArgs) *FakeReleaseProgram {
	script := &strings.Builder{}
	script.WriteString("#!/bin/sh\n")
	if args.ExitsAtStart {
		script.WriteString("exit 1\n")
	}
	fmt.Fprintf(script, "case \"$1 $2\" in\n\"--version \") echo 'ur %s' ;;\n", FakeReleaseBinaryVersion(args.Version))
	if args.FailsSelfTest {
		script.WriteString("\"update --self-test\") echo 'the self-test failed' >&2; exit 1 ;;\n")
	}
	script.WriteString("esac\nexit 0\n\xff Go buildinf:\npath\tgithub.com/urnetwork/sidecar/cli\n")
	return &FakeReleaseProgram{Ur: []byte(script.String()), Engine: []byte("#!/bin/sh\nexit 0\n")}
}

// What NewFakeReleasePackage makes.
type FakeReleasePackageArgs struct {
	Form FakeReleaseForm
	// The release, 2026.4.2-1. Required.
	Version string
	// linux where empty; darwin and windows for their archives.
	Goos string
	// amd64 or arm64. Required.
	Goarch string
	// The programs inside. Required.
	Program *FakeReleaseProgram
	// The package's name and who made it, for a package of another vendor's that owns /usr/bin/ur; empty takes ur and
	// URnetwork.
	Name   string
	Vendor string
}

// One file, folder or link of an archive, by its path with no leading slash.
type fakeArchiveEntry struct {
	name string
	mode int64
	body []byte
	// A link's target; empty for a file or folder.
	link   string
	folder bool
}

// The artifact, as the release would serve it.
func NewFakeReleasePackage(ctx context.Context, args *FakeReleasePackageArgs) ([]byte, error) {
	kept := *args
	args = &kept
	if args.Goos == "" {
		args.Goos = "linux"
	}
	if args.Name == "" {
		args.Name = "ur"
	}
	if args.Vendor == "" {
		args.Vendor = "URnetwork"
	}
	if args.Program == nil || len(args.Program.Ur) == 0 || !fakeReleaseVersionPattern.MatchString(args.Version) ||
		FakeReleaseArtifactName(args.Version, args.Form, args.Goos, args.Goarch) == "" {
		return nil, fmt.Errorf("%w: a %s of %q for %s/%s", ErrFakeReleaseArgs, args.Form, args.Version, args.Goos, args.Goarch)
	}
	documents := []*fakeArchiveEntry{
		{name: "LICENSE", mode: 0o644, body: []byte("the test release's license\n")},
		{name: "NOTICE", mode: 0o644, body: []byte("the test release's notices\n")},
	}
	switch {
	case args.Form == FakeReleaseTarGz && args.Goos == "linux":
		return fakeTarGz(append([]*fakeArchiveEntry{
			{name: "ur", mode: 0o755, body: args.Program.Ur},
			{name: "git-remote-ur", link: "ur"},
			{name: "git-credential-ur", link: "ur"},
			{name: "ur-engine", mode: 0o755, body: args.Program.Engine},
			{name: FakeReleaseLibraryName, mode: 0o644, body: []byte(FakeReleaseLibrary)},
		}, documents...))
	case args.Form == FakeReleaseTarGz:
		return fakeTarGz(append(fakeUrApp(args.Version, args.Program), documents...))
	case args.Form == FakeReleaseZip:
		return fakeZip(append([]*fakeArchiveEntry{
			{name: "ur.exe", mode: 0o755, body: args.Program.Ur},
			{name: "git-remote-ur.exe", mode: 0o755, body: args.Program.Ur},
			{name: "git-credential-ur.exe", mode: 0o755, body: args.Program.Ur},
			{name: "ur-engine.exe", mode: 0o755, body: args.Program.Engine},
			{name: FakeReleaseLibraryName, mode: 0o644, body: []byte(FakeReleaseLibrary)},
			{name: "README.txt", mode: 0o644, body: []byte("Unpack this folder and add it to your PATH.\r\n")},
		}, documents...))
	case args.Form == FakeReleaseDeb:
		return fakeDeb(args)
	case args.Form == FakeReleasePacman:
		return fakePacmanPackage(args)
	case args.Form == FakeReleaseRpm:
		return fakeRpm(ctx, args)
	}
	return nil, fmt.Errorf("%w: no test release makes a %s", ErrFakeReleaseArgs, args.Form)
}

// ur.app as install.sh unpacks it.
func fakeUrApp(version string, program *FakeReleaseProgram) []*fakeArchiveEntry {
	base, _, _ := strings.Cut(version, "-")
	const engine = "ur.app/Contents/Helpers/ur-engine.app/Contents/MacOS"
	return []*fakeArchiveEntry{
		{name: "ur.app", mode: 0o755, folder: true},
		{name: "ur.app/Contents", mode: 0o755, folder: true},
		{name: "ur.app/Contents/Info.plist", mode: 0o644, body: []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>network.ur.cli</string>
<key>CFBundleShortVersionString</key><string>` + base + `</string>
</dict></plist>
`)},
		{name: "ur.app/Contents/MacOS", mode: 0o755, folder: true},
		{name: "ur.app/Contents/MacOS/ur", mode: 0o755, body: program.Ur},
		{name: "ur.app/Contents/Helpers", mode: 0o755, folder: true},
		{name: "ur.app/Contents/Helpers/ur-engine.app", mode: 0o755, folder: true},
		{name: "ur.app/Contents/Helpers/ur-engine.app/Contents", mode: 0o755, folder: true},
		{name: engine, mode: 0o755, folder: true},
		{name: engine + "/ur-engine", mode: 0o755, body: program.Engine},
		{name: engine + "/" + FakeReleaseLibraryName, mode: 0o644, body: []byte(FakeReleaseLibrary)},
	}
}

// What a Linux package of ur's installs, each folder before what is in it.
func fakePackageEntries(args *FakeReleasePackageArgs) []*fakeArchiveEntry {
	folder := "usr/lib/ur/" + args.Version
	return []*fakeArchiveEntry{
		{name: "usr/bin/git-credential-ur", link: "/usr/bin/ur"},
		{name: "usr/bin/git-remote-ur", link: "/usr/bin/ur"},
		{name: "usr/bin/ur", link: "/" + folder + "/ur"},
		{name: "usr/lib/ur", mode: 0o755, folder: true},
		{name: folder, mode: 0o755, folder: true},
		{name: folder + "/ur", mode: 0o755, body: args.Program.Ur},
		{name: folder + "/ur-engine", mode: 0o755, body: args.Program.Engine},
		{name: folder + "/" + FakeReleaseLibraryName, mode: 0o644, body: []byte(FakeReleaseLibrary)},
		{name: "usr/share/doc/ur", mode: 0o755, folder: true},
		{name: "usr/share/doc/ur/LICENSE", mode: 0o644, body: []byte("the test release's license\n")},
		{name: "usr/share/doc/ur/NOTICE", mode: 0o644, body: []byte("the test release's notices\n")},
	}
}

// entries with the folders above them, which dpkg and pacman list too.
func fakeWithParents(entries []*fakeArchiveEntry) []*fakeArchiveEntry {
	seen := map[string]bool{".": true}
	for _, entry := range entries {
		if entry.folder {
			seen[entry.name] = true
		}
	}
	all := []*fakeArchiveEntry{}
	for _, entry := range entries {
		parents := []*fakeArchiveEntry{}
		for parent := path.Dir(entry.name); !seen[parent]; parent = path.Dir(parent) {
			seen[parent] = true
			parents = append(parents, &fakeArchiveEntry{name: parent, mode: 0o755, folder: true})
		}
		slices.Reverse(parents)
		all = append(append(all, parents...), entry)
	}
	return all
}

// Writes entries as root's, each name after prefix.
func fakeWriteTar(output io.Writer, prefix string, entries []*fakeArchiveEntry) error {
	writer := tar.NewWriter(output)
	for _, entry := range entries {
		header := &tar.Header{
			Name: prefix + entry.name, Mode: entry.mode, Size: int64(len(entry.body)), Typeflag: tar.TypeReg,
			ModTime: fakeReleaseFileTime, Uname: "root", Gname: "root",
		}
		if entry.folder {
			header.Typeflag = tar.TypeDir
			header.Name += "/"
		} else if entry.link != "" {
			header.Typeflag = tar.TypeSymlink
			header.Linkname = entry.link
			header.Mode = 0o777
		}
		if err := writer.WriteHeader(header); err != nil {
			return err
		}
		if _, err := writer.Write(entry.body); err != nil {
			return err
		}
	}
	return writer.Close()
}

// A gzip of what write writes, at the fastest level: a real `ur` is some 80 MB.
func fakeGzip(write func(output io.Writer) error) ([]byte, error) {
	buffer := &bytes.Buffer{}
	zipped, err := gzip.NewWriterLevel(buffer, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if err := write(zipped); err != nil {
		return nil, err
	}
	if err := zipped.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func fakeTarGz(entries []*fakeArchiveEntry) ([]byte, error) {
	return fakeGzip(func(output io.Writer) error { return fakeWriteTar(output, "", entries) })
}

func fakeZip(entries []*fakeArchiveEntry) ([]byte, error) {
	buffer := &bytes.Buffer{}
	writer := zip.NewWriter(buffer)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate, Modified: fakeReleaseFileTime}
		header.SetMode(fs.FileMode(entry.mode))
		file, err := writer.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := file.Write(entry.body); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// A Debian package: an ar of its format's version, its control files and its files (deb(5)).
func fakeDeb(args *FakeReleasePackageArgs) ([]byte, error) {
	entries := fakePackageEntries(args)
	sums := &strings.Builder{}
	size := 0
	for _, entry := range entries {
		if entry.link == "" && !entry.folder {
			fmt.Fprintf(sums, "%x  %s\n", md5.Sum(entry.body), entry.name)
			size += len(entry.body)
		}
	}
	control := fmt.Sprintf(`Package: %s
Version: %s
Section: devel
Priority: optional
Architecture: %s
Maintainer: %s
Installed-Size: %d
Homepage: https://ur.io/app
Description: ur, the URnetwork sidecar
 A test release's package.
`, args.Name, args.Version, args.Goarch, fakePackageMaintainer(args), size/1024+1)
	controlArchive, err := fakeGzip(func(output io.Writer) error {
		return fakeWriteTar(output, "./", []*fakeArchiveEntry{
			{name: "control", mode: 0o644, body: []byte(control)}, {name: "md5sums", mode: 0o644, body: []byte(sums.String())},
		})
	})
	if err != nil {
		return nil, err
	}
	dataArchive, err := fakeGzip(func(output io.Writer) error { return fakeWriteTar(output, "./", fakeWithParents(entries)) })
	if err != nil {
		return nil, err
	}
	packed := bytes.NewBufferString("!<arch>\n")
	for _, member := range []struct {
		name string
		body []byte
	}{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", controlArchive}, {"data.tar.gz", dataArchive}} {
		fmt.Fprintf(packed, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", member.name, fakeReleaseFileTime.Unix(), 0, 0, "100644", len(member.body))
		packed.Write(member.body)
		if len(member.body)%2 == 1 {
			packed.WriteByte('\n')
		}
	}
	return packed.Bytes(), nil
}

// Who a package says made it: URnetwork's as nfpm.yaml spells it, and another vendor's under its own name.
func fakePackageMaintainer(args *FakeReleasePackageArgs) string {
	if args.Vendor == "URnetwork" {
		return "URnetwork <support@ur.io>"
	}
	return args.Vendor + " <packages@vendor.example>"
}

// An Arch package: a zstd tar of .PKGINFO and its files (alpm-package(7)).
func fakePacmanPackage(args *FakeReleasePackageArgs) ([]byte, error) {
	entries := fakePackageEntries(args)
	size := 0
	for _, entry := range entries {
		size += len(entry.body)
	}
	info := fmt.Sprintf(`pkgname = %s
pkgbase = %s
pkgver = %s
pkgdesc = ur, the URnetwork sidecar
url = https://ur.io/app
builddate = %d
packager = %s
size = %d
arch = %s
license = MPL-2.0
`, args.Name, args.Name, args.Version, fakeReleaseFileTime.Unix(), fakePackageMaintainer(args), size, fakePackageMachine(args.Goarch))
	buffer := &bytes.Buffer{}
	zipped, err := zstd.NewWriter(buffer, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return nil, err
	}
	all := append([]*fakeArchiveEntry{{name: ".PKGINFO", mode: 0o644, body: []byte(info)}}, fakeWithParents(entries)...)
	if err := fakeWriteTar(zipped, "", all); err != nil {
		return nil, err
	}
	if err := zipped.Close(); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// A Go architecture as rpm and pacman spell it.
func fakePackageMachine(goarch string) string {
	return map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[goarch]
}

// A Fedora package, by rpmbuild from a tree of its files in a folder of its own.
func fakeRpm(ctx context.Context, args *FakeReleasePackageArgs) ([]byte, error) {
	program, err := exec.LookPath("rpmbuild")
	if err != nil {
		return nil, ErrFakeReleaseNoRpmbuild
	}
	directory, err := os.MkdirTemp("", "ur-test-rpm-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(directory)
	tree := filepath.Join(directory, "tree")
	entries := fakePackageEntries(args)
	files := &strings.Builder{}
	for _, entry := range fakeWithParents(entries) {
		target := filepath.Join(tree, filepath.FromSlash(entry.name))
		switch {
		case entry.folder:
			err = os.MkdirAll(target, 0o755)
		case entry.link != "":
			err = os.Symlink(entry.link, target)
		default:
			err = os.WriteFile(target, entry.body, fs.FileMode(entry.mode))
		}
		if err != nil {
			return nil, err
		}
	}
	for _, entry := range entries {
		if entry.folder {
			files.WriteString("%dir ")
		}
		files.WriteString("/" + entry.name + "\n")
	}
	base, code, _ := strings.Cut(args.Version, "-")
	specification := fmt.Sprintf(`%%global debug_package %%{nil}
%%global __os_install_post %%{nil}
%%global _build_id_links none
Name: %s
Version: %s
Release: %s
Summary: ur, the URnetwork sidecar
License: MPL-2.0
Vendor: %s
URL: https://ur.io/app
AutoReqProv: no
%%description
A test release's package.
%%install
mkdir -p %%{buildroot}
cp -a %s/. %%{buildroot}/
%%files
%%defattr(-,root,root,-)
%s`, args.Name, base, code, args.Vendor, tree, files)
	specificationPath := filepath.Join(directory, "ur.spec")
	if err := os.WriteFile(specificationPath, []byte(specification), 0o600); err != nil {
		return nil, err
	}
	command := exec.CommandContext(ctx, program, "-bb", "--target", fakePackageMachine(args.Goarch)+"-linux",
		"--define", "_topdir "+directory, "--define", "_tmppath "+directory, "--define", "_binary_payload w1.gzdio", specificationPath)
	command.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + directory, "LC_ALL=C"}
	if output, err := command.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("rpmbuild: %w: %s", err, output)
	}
	made, err := filepath.Glob(filepath.Join(directory, "RPMS", "*", "*.rpm"))
	if err != nil || len(made) != 1 {
		return nil, fmt.Errorf("rpmbuild made %d packages: %w", len(made), err)
	}
	return os.ReadFile(made[0])
}
