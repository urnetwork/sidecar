//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// §22.9's jj row (DESIGN-THIRD-PASS.md 52.3, Q-JJ-3): the current jj release and the two before it, each through
// git-remote-ur on the local tier.
//
//	binaries a release's jj is the one its variable names; the current release's may be PATH's jj instead, when that
//	         answers its version. A binary is held to its version, so a leg never runs on another release than it names
//	skip     a release this host lacks is skipped with its reason
//
// At each jj release the oldest row goes, the new one is added first, and evs_local_jj.go's tested range and the
// enclave image's pin (enclave/image/jj.lock) move with it.

package sidecartest

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// One jj release the row runs.
type JjRelease struct {
	Version string
	// The variable naming its binary.
	Variable string
}

// The row's releases, the current one first.
func JjReleases() []*JjRelease {
	return []*JjRelease{
		{Version: "0.48.0", Variable: "UR_TEST_JJ_0_48"},
		{Version: "0.47.1", Variable: "UR_TEST_JJ_0_47"},
		{Version: "0.46.0", Variable: "UR_TEST_JJ_0_46"},
	}
}

// The release's jj on this host, or why there is none.
func (self *JjRelease) Find() (string, string) {
	path := os.Getenv(self.Variable)
	if path == "" {
		if self.Version != JjReleases()[0].Version {
			return "", fmt.Sprintf("%s is not set", self.Variable)
		}
		found, err := exec.LookPath("jj")
		if err != nil {
			return "", fmt.Sprintf("%s is not set, and there is no jj on PATH", self.Variable)
		}
		path = found
	}
	out, err := exec.Command(path, "--version").Output()
	if err != nil {
		return "", fmt.Sprintf("%s does not run: %v", path, err)
	}
	// "jj 0.48.0", a build off a release adding "-<commit>"
	_, version, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if version != self.Version && !strings.HasPrefix(version, self.Version+"-") {
		return "", fmt.Sprintf("%s is jj %s, not %s", path, version, self.Version)
	}
	return path, ""
}

// The current release's jj, the test skipped where this host has none.
func CurrentJj(t testing.TB) string {
	t.Helper()
	path, why := JjReleases()[0].Find()
	if path == "" {
		t.Skipf("no jj %s: %s", JjReleases()[0].Version, why)
	}
	return path
}
