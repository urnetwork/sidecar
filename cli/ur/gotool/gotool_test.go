package gotool

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The command is served as the program starts, and only for an id of a compiler: another ur's is refused, and ur as
// git-remote-ur goes on, with a remote of that name.
func TestCommandIsServedAsTheProgramStarts(t *testing.T) {
	const childVariable = "UR_GOTOOL_TEST_CHILD"
	if os.Getenv(childVariable) != "" {
		// the program below, whose words before any flag keep it from being told which test to run
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		arguments []string
		exitCode  int
		output    string
	}{
		{[]string{Command, "h1:another", "compile", "-V"}, ChangedExitCode, "another version of ur"},
		{[]string{Command, "h1:another"}, ChangedExitCode, "another version of ur"},
		{[]string{Command, "ur://home/notes"}, 0, "PASS"},
		{[]string{Command}, 0, "PASS"},
		{[]string{"-test.v", Command, "h1:another"}, 0, "PASS"},
	} {
		command := exec.CommandContext(t.Context(), executable, c.arguments...)
		command.Env = append(os.Environ(), childVariable+"=1")
		output, _ := command.CombinedOutput()
		if code := command.ProcessState.ExitCode(); code != c.exitCode || !strings.Contains(string(output), c.output) {
			t.Errorf("%q ended with %d: %s", c.arguments, code, output)
		}
	}
	if Id() != "" || Library() != "" {
		t.Error("a build without the overlay has a compiler")
	}
}
