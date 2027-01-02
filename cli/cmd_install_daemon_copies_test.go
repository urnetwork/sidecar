// ur uninstall-daemon --purge on a computer where scripts left working copies of repositories in the instance's state.

package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// --purge deleted every working copy with the state, and said nothing of the commits, stashes and files that were only there. It
// names each such copy now and stops before it asks or removes anything, and once more before the state goes, for what came while it
// asked. The flag that says so lets them go. A copy that holds nothing of its own stops nothing.
func TestUrUninstallDaemonPurgeStopsForWorkingCopies(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	git := func(directory string, args ...string) {
		t.Helper()
		command := exec.Command(gitPath, append([]string{"-c", "user.name=fixture", "-c", "user.email=fixture@example.com", "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false"}, args...)...)
		command.Dir = directory
		command.Env = []string{"HOME=" + directory, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	write := func(name string, content string) {
		t.Helper()
		if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o700), os.WriteFile(name, []byte(content), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	origin := t.TempDir()
	git(origin, "init", "-q")
	write(filepath.Join(origin, "a.txt"), "one\n")
	git(origin, "add", ".")
	git(origin, "commit", "-q", "-m", "one")
	for _, c := range []struct {
		name string
		// what is changed in the working copy, nil for nothing
		change func(directory string)
		// the change comes only once the person is asked
		late  bool
		asked bool
		says  string
	}{
		{name: "a commit", change: func(directory string) {
			write(filepath.Join(directory, "a.txt"), "two\n")
			git(directory, "commit", "-q", "-am", "two")
		}, says: "commits that aren't pushed"},
		{name: "a new file", change: func(directory string) { write(filepath.Join(directory, "new.txt"), "mine\n") }, says: "changed or new files"},
		{name: "a new file while it asks", change: func(directory string) { write(filepath.Join(directory, "new.txt"), "mine\n") }, late: true, says: "changed or new files"},
		{name: "a new file that may go", change: func(directory string) { write(filepath.Join(directory, "new.txt"), "mine\n") }, asked: true},
		{name: "nothing of its own"},
	} {
		runner := &testUnitRunner{}
		target := &testStoreUrDaemonTarget{testIndexerUrDaemonTarget: testIndexerUrDaemonTarget{order: runner}}
		daemon := startTestStoreUrDaemon(t, target, &testUrMigrations{})
		cli, tty, unitPath := newTestStoreUninstallCli(t, daemon.socketPath, runner, "y")
		state := filepath.Join(t.TempDir(), "state")
		directory := filepath.Join(state, "scripts", sidecar.NewId().String(), "person", sidecar.NewId().String())
		if err := os.MkdirAll(filepath.Dir(directory), 0o700); err != nil {
			t.Fatal(err)
		}
		git(filepath.Dir(directory), "clone", "-q", origin, directory)
		if c.change != nil && !c.late {
			c.change(directory)
		}
		cli.stateDirectory = func(string) (string, error) { return state, nil }
		cli.openTty = func() (urTty, error) {
			if c.late {
				c.change(directory)
			}
			return tty, nil
		}
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		cli.stdout, cli.stderr = stdout, stderr
		args := []string{"ur", "--instance", "work", "uninstall-daemon", "--purge"}
		if c.asked {
			args = append(args, "--delete-working-copies")
		}
		code := cli.main(context.Background(), args)
		_, copyErr := os.Stat(filepath.Join(directory, "a.txt"))
		_, unitErr := os.Stat(unitPath)
		if c.says == "" {
			if code != urExitOk || !errors.Is(copyErr, fs.ErrNotExist) || !errors.Is(unitErr, fs.ErrNotExist) || strings.Contains(stdout.String(), "nowhere else") {
				t.Errorf("%s: exit %d %q %q, the copy %v, the unit %v", c.name, code, stdout.String(), stderr.String(), copyErr, unitErr)
			}
			continue
		}
		if code == urExitOk || copyErr != nil || !strings.Contains(stdout.String(), directory+" holds what is nowhere else: "+c.says+"\n") ||
			!strings.Contains(stderr.String(), "ur --instance=work uninstall-daemon --purge --delete-working-copies") {
			t.Errorf("%s: exit %d %q %q, the copy %v", c.name, code, stdout.String(), stderr.String(), copyErr)
		}
		if !c.late && (unitErr != nil || tty.written.Len() != 0) {
			t.Errorf("%s: the unit %v, asked %q", c.name, unitErr, tty.written.String())
		}
	}
}
