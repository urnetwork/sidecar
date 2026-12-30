//go:build darwin || linux

package cli

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/creack/pty"
)

// What the child says of itself, by the name of this variable.
const testUrTypedHereChild = "UR_TEST_TYPED_HERE"

// A shell with job control, as the one a person types into, starts each command as a job of its own. What a script
// starts is in the script's job, and a word that isn't among the command's own is of neither.
func TestUrTypedHereTellsAShellFromAScript(t *testing.T) {
	if word := os.Getenv(testUrTypedHereChild); word != "" {
		typed, foreground := urTypedHere(word)
		fmt.Printf("typed %t, foreground %t\n", typed, foreground)
		return
	}
	run := fmt.Sprintf("'%s' -test.run='^TestUrTypedHereTellsAShellFromAScript$'", os.Args[0])
	for _, c := range []struct {
		name   string
		script string
		word   string
		want   string
	}{
		{name: "typed", script: "set -m; " + run + "; exit", word: "-test.run=^TestUrTypedHereTellsAShellFromAScript$", want: "typed true, foreground true"},
		{name: "typed with &", script: "set -m; " + run + " & wait; exit", word: "-test.run=^TestUrTypedHereTellsAShellFromAScript$", want: "typed true, foreground false"},
		{name: "a word of a script's", script: "set -m; " + run + "; exit", word: "send my files", want: "typed false, foreground true"},
		{name: "a script", script: run + "; exit", word: "-test.run=^TestUrTypedHereTellsAShellFromAScript$", want: "typed false, foreground true"},
	} {
		command := exec.Command("/bin/sh", "-c", c.script)
		command.Env = append(os.Environ(), testUrTypedHereChild+"="+c.word)
		master, err := pty.Start(command)
		if err != nil {
			t.Fatal(err)
		}
		said := &strings.Builder{}
		buffer := make([]byte, 4096)
		for {
			// a pseudo-terminal whose last process ended answers an error on Linux
			count, err := master.Read(buffer)
			said.Write(buffer[:count])
			if err != nil {
				break
			}
		}
		if err := command.Wait(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		master.Close()
		if !strings.Contains(said.String(), c.want) {
			t.Errorf("%s: it said %q, not %q", c.name, said, c.want)
		}
	}

	command := exec.Command("/bin/sh", "-c", run+"; exit")
	command.Env = append(os.Environ(), testUrTypedHereChild+"=-test.run")
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if said, err := command.CombinedOutput(); err != nil || !strings.Contains(string(said), "typed false, foreground false") {
		t.Errorf("without a terminal it said %q: %v", said, err)
	}
}
