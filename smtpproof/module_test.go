// What this module's go.mod may name.

package smtpproof

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The root module's go.mod, from this module's directory. In development it is the parent's. A
// release branch moves the root into v2026/ and this module into its own v2026/ (§4.9), so there it
// is two directories up, in the root's directory of the version this module's path ends in.
func testRootGoModPath(t *testing.T) string {
	t.Helper()
	goMod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`(?m)^module\s+(\S+)`).FindSubmatch(goMod)
	if match == nil {
		t.Fatal("this module's go.mod names no module")
	}
	if version := path.Base(string(match[1])); regexp.MustCompile(`^v[0-9]+$`).MatchString(version) {
		return filepath.Join("..", "..", version, "go.mod")
	}
	return filepath.Join("..", "go.mod")
}

func TestRootNeverRequiresThisModule(t *testing.T) {
	goMod, err := os.ReadFile(testRootGoModPath(t))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(goMod), "smtpproof") {
		t.Error("the root's go.mod names smtpproof (D-REPO-2)")
	}
}

// make check runs this module's tests from smtpproof/v2026/ on a release branch, where its parent
// holds no go.mod and the root's is in v2026/ at the top.
func TestRootGoModPathFollowsTheReleaseLayout(t *testing.T) {
	top := t.TempDir()
	for name, content := range map[string]string{
		"v2026/go.mod":           "module example.com/root/v2026\n",
		"smtpproof/v2026/go.mod": "module example.com/root/smtpproof/v2026\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(top, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(top, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(filepath.Join(top, "smtpproof", "v2026"))
	rootGoMod := testRootGoModPath(t)
	if want := filepath.Join("..", "..", "v2026", "go.mod"); rootGoMod != want {
		t.Fatalf("the root's go.mod is %s, want %s", rootGoMod, want)
	}
	if _, err := os.Stat(rootGoMod); err != nil {
		t.Fatal(err)
	}
}

func TestTheOldProofsLibraryIsGone(t *testing.T) {
	// the proof takes no setup and no key set (owner decision 1214), so nothing here needs a pairing library, which the
	// phone apps and ur.io would carry with the prover
	goMod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(goMod), "consensys") {
		t.Error("go.mod names the old proof's library")
	}
}
