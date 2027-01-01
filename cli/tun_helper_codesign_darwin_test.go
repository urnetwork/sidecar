//go:build darwin

// The installer's verifier sees only the chosen locale. Local build
// recognition needs the exact diagnostic or a second successful check.

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A stand-in with the three codesign operations the installer uses.
func TestTunHelperSignature(t *testing.T) {
	t.Setenv("UR_INSTALL_TEST_PARENT", "parent")
	t.Setenv("LC_ALL", "POSIX")
	tool := filepath.Join(t.TempDir(), "codesign")
	const program = `#!/bin/sh
[ "$LC_ALL" = C ] && [ -z "$UR_INSTALL_TEST_PARENT" ] || exit 10
for path do :; done
case "$1" in
  --verify)
    [ "$path" = signed ] && exit 0
    [ "$#" = 3 ] && [ "$path" = adhoc ] && exit 0
    exit 1 ;;
  --display)
    case "$path" in
      adhoc|damaged) echo Signature=adhoc; exit 0 ;;
      unsigned) echo "$path: code object is not signed at all"; exit 1 ;;
      *) echo 'unrecognized signature'; exit 1 ;;
    esac ;;
esac
exit 2
`
	if err := os.WriteFile(tool, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		path         string
		local, valid bool
	}{
		{path: "signed", valid: true}, {path: "adhoc", local: true}, {path: "unsigned", local: true},
		{path: "damaged"}, {path: "unknown"}, {path: "unavailable"},
	} {
		for _, id := range []string{"network.ur.cli", "network.ur.helper"} {
			verifier := tool
			if item.path == "unavailable" {
				verifier += ".absent"
			}
			err := verifyUrTunHelper(t.Context(), verifier, []string{"--verify", "--strict", "-R", urTunHelperRequirement(id), item.path})
			if (err == nil) != item.valid || errors.Is(err, errUrTunHelperLocalBuild) != (item.local && id == "network.ur.cli") {
				t.Errorf("case %s of %s gave %v", item.path, id, err)
			}
		}
	}
}
