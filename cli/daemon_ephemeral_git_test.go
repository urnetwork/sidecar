package cli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/docopt/docopt-go"
)

// START-3: an ephemeral daemon's git trees are in a directory of its own, which goes with it, and those a killed one left
// go when the next starts. What a lasting daemon of the instance keeps beside them stays.
func TestEphemeralDaemonGitDirectoryGoesWithTheDaemon(t *testing.T) {
	stateDirectory := t.TempDir()
	kept := filepath.Join(stateDirectory, "net", "synthetic")
	if err := os.MkdirAll(kept, 0o700); err != nil {
		t.Fatal(err)
	}
	killed, _, err := openUrEphemeralGitDirectory(stateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(killed, "tree"), []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	directory, remove, err := openUrEphemeralGitDirectory(stateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if directory == killed || filepath.Dir(directory) != stateDirectory {
		t.Fatalf("the second daemon's directory is %s after %s", directory, killed)
	}
	if _, err := os.Stat(killed); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a killed daemon's trees stayed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "tree"), []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(stateDirectory)
	if err != nil || len(entries) != 1 || entries[0].Name() != "net" {
		t.Errorf("the state directory holds %v at the daemon's end: %v", entries, err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the instance's lasting state went too: %v", err)
	}
}

// A killed daemon's trees stayed for ever where a folder above the state has a pattern's sign in its name: the whole path was taken
// for a pattern, and nothing matched it.
func TestAKilledDaemonsTreesGoBelowAFolderNamedLikeAPattern(t *testing.T) {
	stateDirectory := filepath.Join(t.TempDir(), "a[1]")
	if err := os.Mkdir(stateDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	killed, _, err := openUrEphemeralGitDirectory(stateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := openUrEphemeralGitDirectory(stateDirectory); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(killed); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a killed daemon's trees stayed: %v", err)
	}
}

// What a daemon writes on stderr, handed to a function on the goroutine that wrote it.
type testUrDaemonStderr func(text string)

func (self testUrDaemonStderr) Write(text []byte) (int, error) {
	self(string(text))
	return len(text), nil
}

// START-3: a CI job's daemon serves the job's git sessions, so an ephemeral daemon has the local git tier too, in the
// directory that goes with it. The daemon runs whole with no service it could reach, which it says once its git tier is
// set up, and that word stops it.
func TestEphemeralDaemonServesTheLocalGitTier(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("requires git")
	}
	home := shortTestDirectory(t)
	for _, name := range []string{"HOME", "LOCALAPPDATA", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "TMPDIR"} {
		t.Setenv(name, home)
	}
	held := urDaemonClients
	t.Cleanup(func() { urDaemonClients = held })
	urDaemonClients = nil
	cli, _, _ := newTestUrCli(filepath.Join(home, "none"))
	cli.instance = "ephemeral-git"
	unreachable := cli.serviceUrls(nil).Error()
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	stateDirectory, gitPath, said := "", "", false
	var statErr error
	cli.stderr = testUrDaemonStderr(func(text string) {
		if said || !strings.Contains(text, unreachable) {
			return
		}
		said = true
		stateDirectory, gitPath = urDaemonClients.StateDirectory, urDaemonClients.GitPath
		_, statErr = os.Stat(stateDirectory)
		cancel()
	})
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	options, err := parseUrCommandUsage(parser, urCommands["daemon"].usage, []string{"daemon", "--ephemeral"})
	if err != nil {
		t.Fatal(err)
	}
	if err := runUrDaemon(ctx, cli, options); err != nil {
		t.Fatal(err)
	}
	if !said {
		t.Fatal("the daemon ended before it said that it reaches no service")
	}
	if gitPath == "" || !strings.HasPrefix(filepath.Base(stateDirectory), urEphemeralGitDirectoryPrefix) || statErr != nil {
		t.Fatalf("an ephemeral daemon serves git by %q in %q: %v", gitPath, stateDirectory, statErr)
	}
	if _, err := os.Stat(stateDirectory); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("git's trees outlived their daemon: %v", err)
	}
}
