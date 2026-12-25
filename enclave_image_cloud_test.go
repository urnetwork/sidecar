//go:build !ios_extension && !sidecar_http

// Verify the local measured image recipe and its negative controls.
package sidecar

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// AWS's enclave image is the recipe's Ubuntu 24.04 LTS variant (DESIGN-COMPUTE.md §11.5, D-ENC-22): each
// role's mkosi.conf there differs from the Debian one in its distribution lines alone.
func TestEnclaveImageCloudUbuntuVariantDiffersOnlyInDistribution(t *testing.T) {
	debianLines := map[string]bool{"Distribution=debian": true, "Release=trixie": true}
	ubuntuLines := map[string]bool{"Distribution=ubuntu": true, "Release=noble": true, "Repositories=main,universe": true}
	for _, role := range []string{"guest", "container"} {
		debian, err := os.ReadFile(filepath.Join("enclave/image", role, "mkosi.conf"))
		if err != nil {
			t.Fatal(err)
		}
		ubuntu, err := os.ReadFile(filepath.Join("enclave/image/ubuntu", role, "mkosi.conf"))
		if err != nil {
			t.Fatal(err)
		}
		keep := func(content []byte, distribution map[string]bool) ([]string, int) {
			kept := []string{}
			found := 0
			for _, line := range strings.Split(string(content), "\n") {
				if distribution[line] {
					found++
					continue
				}
				kept = append(kept, line)
			}
			return kept, found
		}
		debianRest, debianFound := keep(debian, debianLines)
		ubuntuRest, ubuntuFound := keep(ubuntu, ubuntuLines)
		if debianFound != len(debianLines) || ubuntuFound != len(ubuntuLines) {
			t.Errorf("%s: %d of the Debian and %d of the Ubuntu distribution lines found", role, debianFound, ubuntuFound)
		}
		if strings.Join(debianRest, "\n") != strings.Join(ubuntuRest, "\n") {
			t.Errorf("%s: the Ubuntu variant differs from the Debian recipe beyond its distribution", role)
		}
		if strings.Contains(string(ubuntu), "Packages=") || strings.Contains(string(ubuntu), "Mirror=") {
			t.Errorf("%s: the Ubuntu variant bypasses the package lock or snapshot", role)
		}
	}
}

// The variant's snapshot is pinned to the same timestamp and build epoch as the Debian one.
func TestEnclaveImageCloudUbuntuSnapshotPinned(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	debian := read("enclave/image/snapshot.conf")
	ubuntu := read("enclave/image/ubuntu/snapshot.conf")
	// The Debian mirror's host is pinned by TestEnclaveImageDefinitionLint. Here each snapshot is an HTTPS
	// archive path ending in a timestamp, the two on different hosts at the same timestamp.
	mirror := regexp.MustCompile(`(?m)^Mirror=https://([a-z0-9.-]+)/[a-z/]+/([0-9]{8}T[0-9]{6}Z)/$`)
	pin, debianPin := mirror.FindStringSubmatch(ubuntu), mirror.FindStringSubmatch(debian)
	epoch := regexp.MustCompile(`(?m)^Environment=SOURCE_DATE_EPOCH=([0-9]+)$`)
	ubuntuEpoch, debianEpoch := epoch.FindStringSubmatch(ubuntu), epoch.FindStringSubmatch(debian)
	if len(pin) != 3 || len(debianPin) != 3 || len(ubuntuEpoch) != 2 || len(debianEpoch) != 2 {
		t.Fatalf("the Ubuntu snapshot and epoch must be pinned: %q", ubuntu)
	}
	if pin[1] == debianPin[1] || !strings.HasSuffix(strings.SplitN(pin[0], "/", 5)[3], "ubuntu") {
		t.Errorf("the Ubuntu snapshot %q is not an Ubuntu archive apart from the Debian one", pin[0])
	}
	if pin[2] != debianPin[2] || ubuntuEpoch[1] != debianEpoch[1] {
		t.Errorf("the Ubuntu snapshot %s (epoch %s) differs from the Debian one %s (epoch %s)", pin[2], ubuntuEpoch[1], debianPin[2], debianEpoch[1])
	}
	snapTime, err := time.Parse("20060102T150405Z", pin[2])
	if err != nil {
		t.Fatal(err)
	}
	if strconv.FormatInt(snapTime.Unix(), 10) != ubuntuEpoch[1] {
		t.Error("the build epoch differs from the snapshot")
	}
	if !strings.Contains(ubuntu, "RepositoryKeyCheck=yes") {
		t.Error("the Ubuntu snapshot does not check the archive's signature")
	}
}

// The recipe takes the distribution as its optional fourth argument: ubuntu selects the variant's
// configuration and snapshot, the Debian default runs as before, and anything else is refused before
// any work. Both images carry the marker /etc/ur/image naming their version and distribution.
func TestEnclaveImageCloudRecipeSelectsTheDistribution(t *testing.T) {
	content, err := os.ReadFile("enclave/image/build.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(content)
	for _, field := range []string{
		`snapshot="$recipe/snapshot.conf"`, `configs="$recipe"`, `distribution=${4:-debian}`, `case "$distribution" in`,
		`printf 'ur-enclave %s %s\n' "$version" "$distribution" > "$guest/etc/ur/image"`,
		`snapshot="$recipe/ubuntu/snapshot.conf"`, `configs="$recipe/ubuntu"`,
		`SOURCE_DATE_EPOCH=$(sed -n 's/^Environment=SOURCE_DATE_EPOCH=//p' "$snapshot")`,
		`cat "$configs/$role/mkosi.conf" "$snapshot" > "$profile/mkosi.conf"`,
		`for package in $(cat "$recipe/$role/packages"; cat "$recipe/$role/packages.$distribution" 2>/dev/null); do`,
	} {
		if !strings.Contains(script, field) {
			t.Errorf("build.sh needs %q", field)
		}
	}
	if runtime.GOOS == "js" {
		t.Skip("a Worker starts no process: the native legs run the recipe for its refusals")
	}
	for _, arguments := range [][]string{
		{"/nonexistent/input", "/nonexistent/output", "1", "fedora"},
		{"/nonexistent/input", "/nonexistent/output", "1", "ubuntu", "extra"},
		{"/nonexistent/input", "/nonexistent/output", "1", "debian", "cloud:aws"},
		{"/nonexistent/input", "/nonexistent/output", "1", "ubuntu", "cloud:gcp"},
		{"/nonexistent/input", "/nonexistent/output", "1", "debian", ""},
		{"/nonexistent/input", "/nonexistent/output", "1", "", "cloud:gcp"},
	} {
		command := exec.Command("sh", append([]string{"enclave/image/build.sh"}, arguments...)...)
		output, err := command.CombinedOutput()
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) || exitError.ExitCode() != 2 {
			t.Errorf("build.sh %v: %v, want usage refusal 2\n%s", arguments, err, output)
		}
	}
}

// Read the unit as the pinned recipe emits it, without invoking mkosi.
func testMeasuredCloudUnit(t *testing.T, recipe, cloud string) []byte {
	t.Helper()
	distribution := "debian"
	if cloud == "aws" {
		distribution = "ubuntu"
	}
	data, err := exec.CommandContext(t.Context(), "sh", filepath.Join(recipe, "boot-unit.sh"), distribution, "cloud:"+cloud).Output()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The default image still uses the original broker unit verbatim.
func TestEnclaveImageBootUnit(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("a Worker starts no process: the native legs run the recipe's script")
	}
	recipe := filepath.Join("enclave", "image")
	broker, err := os.ReadFile(filepath.Join(recipe, "ur-enclave-boot.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, dist := range []string{"debian", "ubuntu"} {
		rendered, err := exec.CommandContext(t.Context(), "sh", filepath.Join(recipe, "boot-unit.sh"), dist, "broker").Output()
		if err != nil || !bytes.Equal(rendered, broker) {
			t.Fatal("changed default", dist, err)
		}
	}
	for _, cloud := range []string{"gcp", "aws"} {
		content := string(testMeasuredCloudUnit(t, recipe, cloud))
		if strings.Contains(content, "/launch") || strings.Contains(content, "ExecStopPost") || strings.Count(content, "ExecStart=") != 1 ||
			!strings.Contains(content, "ExecStart=/usr/bin/ur enclave boot --launch=cloud:"+cloud+"\n") ||
			!strings.Contains(content, "RuntimeDirectoryPreserve=yes\n") {
			t.Fatal("wrong unit", cloud)
		}
	}
}
