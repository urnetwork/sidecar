//go:build !js

package computetest_test

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest/computer"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// install.sh as the site serves it, cut to what it does once its checks have passed: the server repository's tests run the
// real one. It reads the same addresses and leaves the same files.
const testInstallScript = "#!/bin/sh\nlatest=" + computetest.FakeReleaseLatestUrl + "\nartifacts=" + computetest.FakeReleaseArtifactUrl + `
set -eu
version=$(curl -fsSL $latest | sed -n 's/^  "version": "\(.*\)",$/\1/p')
work=$(mktemp -d)
curl -fsSL -o "$work/ur.tar.gz" "$artifacts/v$version/ur-$version-linux-$(uname -m | sed 's/aarch64/arm64/;s/x86_64/amd64/').tar.gz"
sudo mkdir -p /usr/local/bin "/usr/local/lib/ur/$version"
sudo tar --no-same-owner -xzf "$work/ur.tar.gz" -C "/usr/local/lib/ur/$version"
sudo ln -sfn "/usr/local/lib/ur/$version/ur" /usr/local/bin/ur
rm -rf "$work"
/usr/local/bin/ur --version
`

// A site with a release promoted whose artifacts for this machine are real packages of a stub.
func newComputerSite(t *testing.T, address string, version string) (*computetest.FakeReleaseSite, *computetest.FakeRelease) {
	t.Helper()
	site, err := computetest.NewFakeReleaseSite(&computetest.FakeFileSiteArgs{Seed: "release-computer"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	if _, err := site.Listen(address + ":443"); err != nil {
		t.Skipf("not run: port 443 of %s takes the test worker: %v", address, err)
	}
	release := newStubRelease(t, version)
	if err := site.Promote(release); err != nil {
		t.Fatal(err)
	}
	if err := site.PutScript("install.sh", []byte(testInstallScript)); err != nil {
		t.Fatal(err)
	}
	return site, release
}

func newStubRelease(t *testing.T, version string) *computetest.FakeRelease {
	t.Helper()
	files := map[string][]byte{}
	for _, form := range []computetest.FakeReleaseForm{computetest.FakeReleaseTarGz, computetest.FakeReleaseDeb, computetest.FakeReleaseRpm, computetest.FakeReleasePacman} {
		data, err := computetest.NewFakeReleasePackage(t.Context(), &computetest.FakeReleasePackageArgs{
			Form: form, Version: version, Goarch: runtime.GOARCH, Program: computetest.FakeReleaseStub(&computetest.FakeReleaseStubArgs{Version: version}),
		})
		if errors.Is(err, computetest.ErrFakeReleaseNoRpmbuild) {
			t.Skipf("not run: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		files[computetest.FakeReleaseArtifactName(version, form, "linux", runtime.GOARCH)] = data
	}
	pair, err := computetest.NewFakeReleasePair("release-computer", 1)
	if err != nil {
		t.Fatal(err)
	}
	release, err := computetest.NewFakeRelease(&computetest.FakeReleaseArgs{Version: version, Pair: pair, Signed: time.Now().Add(-time.Hour), Files: files})
	if err != nil {
		t.Fatal(err)
	}
	return release
}

// What each package manager says of the installed ur.
var testPackageOwners = map[computetest.FakeInstallMethod]string{
	computetest.FakeInstallByApt:    "dpkg -S /usr/bin/ur; dpkg-query -W -f '${Version} ${Maintainer}\\n' ur",
	computetest.FakeInstallByDpkg:   "dpkg -S /usr/bin/ur; dpkg-query -W -f '${Version} ${Maintainer}\\n' ur",
	computetest.FakeInstallByDnf:    "rpm -qf --qf '%{NAME} %{VENDOR}\\n' /usr/bin/ur; rpm -V ur",
	computetest.FakeInstallByRpm:    "rpm -qf --qf '%{NAME} %{VENDOR}\\n' /usr/bin/ur; rpm -V ur",
	computetest.FakeInstallByPacman: "pacman -Qo /usr/bin/ur; pacman -Qkk ur",
}

// Every way ur comes to a computer leaves a ur that runs, and an install of a later release replaces it.
func TestFakeReleaseComputerInstallsEveryWay(t *testing.T) {
	const first, second = "2026.4.2-1", "2026.4.3-1"
	site, release := newComputerSite(t, "127.0.0.1", first)
	computers := map[computetest.FakeInstallMethod]*computetest.FakeReleaseComputer{}
	check := func(method computetest.FakeInstallMethod, version string) {
		on := computers[method]
		result, err := on.Ur(t.Context(), "--version")
		if err != nil || result.Stdout != "ur "+computetest.FakeReleaseBinaryVersion(version)+"\n" {
			t.Fatalf("%s: got %+v and %v, want ur %s", method, result, err, version)
		}
		if words := testPackageOwners[method]; words != "" {
			owner, err := on.Run(t.Context(), &computer.Command{Argv: []string{"/bin/sh", "-c", words}})
			if err != nil || owner.Exit != 0 || !strings.Contains(owner.Stdout, "ur") {
				t.Fatalf("%s: its manager says %+v, %v", method, owner, err)
			}
			t.Logf("%s: %s", method, strings.ReplaceAll(strings.TrimSpace(owner.Stdout), "\n", " | "))
		}
	}
	for _, method := range computetest.FakeInstallMethods() {
		on, err := computetest.NewFakeReleaseComputer(&computetest.FakeReleaseComputerArgs{Site: site, Address: "127.0.0.1", Method: method, Computer: &computer.Args{Directory: t.TempDir()}})
		if errors.Is(err, computer.ErrUnsupported) {
			t.Skipf("not run: %v", err)
		}
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		t.Cleanup(func() {
			if err := on.Close(); err != nil {
				t.Errorf("%s: %v", method, err)
			}
		})
		computers[method] = on
		if result, err := on.Install(t.Context(), release); err != nil {
			t.Fatalf("%s: %+v\n%v", method, result, err)
		}
		check(method, first)
		if _, err := os.Lstat("/usr/lib/ur"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: the machine itself has a /usr/lib/ur: %v", method, err)
		}
	}
	later := newStubRelease(t, second)
	if err := site.Promote(later); err != nil {
		t.Fatal(err)
	}
	for _, method := range slices.Sorted(maps.Keys(computers)) {
		before, err := computers[method].Installed()
		if err != nil {
			t.Fatal(err)
		}
		if result, err := computers[method].Install(t.Context(), later); err != nil {
			t.Fatalf("%s: %+v\n%v", method, result, err)
		}
		after, err := computers[method].Installed()
		if err != nil {
			t.Fatal(err)
		}
		if maps.Equal(before, after) {
			t.Fatalf("%s: the later release changed nothing", method)
		}
		check(method, second)
	}
	if err := site.Err(); err != nil {
		t.Fatal(err)
	}
}

func TestFakeReleaseComputerNamesWhatRanAsRoot(t *testing.T) {
	site, release := newComputerSite(t, "127.0.0.1", "2026.4.2-1")
	on, err := computetest.NewFakeReleaseComputer(&computetest.FakeReleaseComputerArgs{Site: site, Address: "127.0.0.1", Method: computetest.FakeInstallByDpkg, Computer: &computer.Args{Directory: t.TempDir()}})
	if errors.Is(err, computer.ErrUnsupported) {
		t.Skipf("not run: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer on.Close()
	if err := on.CheckRoot(); err != nil {
		t.Fatal(err)
	}
	if _, err := on.Install(t.Context(), release); err != nil {
		t.Fatal(err)
	}
	step := fmt.Sprintf("dpkg -i ./ur_2026.4.2-1_%s.deb", runtime.GOARCH)
	if err := on.CheckRoot(step); err != nil {
		t.Fatal(err)
	}
	if err := on.CheckRoot(); !errors.Is(err, computetest.ErrFakeReleaseComputer) {
		t.Fatalf("got %v, want the step named", err)
	}
	if _, err := on.Run(t.Context(), &computer.Command{Argv: []string{"sudo", "ur", "update"}}); err != nil {
		t.Fatal(err)
	}
	if err := on.CheckRoot(step, "ur update"); err == nil || !strings.Contains(err.Error(), "ur update ran as root") {
		t.Fatalf("got %v, want ur named", err)
	}
}

func TestFakeReleaseComputerNeedsItsParts(t *testing.T) {
	for _, args := range []*computetest.FakeReleaseComputerArgs{nil, {}, {Address: "127.0.0.1", Method: "script", Computer: &computer.Args{}}} {
		if _, err := computetest.NewFakeReleaseComputer(args); !errors.Is(err, computetest.ErrFakeReleaseComputer) {
			t.Fatalf("%+v: got %v, want ErrFakeReleaseComputer", args, err)
		}
	}
}
