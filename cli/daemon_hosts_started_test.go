package cli

import (
	"os"
	"strings"
	"testing"
)

// The daemon starts each part that works for a network by itself. A part whose start is left out in a merge compiles and
// passes its own tests, and does nothing for anybody.
func TestTheDaemonStartsEveryHostOfANetwork(t *testing.T) {
	source, err := os.ReadFile("daemon_clients.go")
	if err != nil {
		t.Fatal(err)
	}
	for part, start := range map[string]string{
		"full copies on a second device": "running.BindMirrors(",
		"large git files are deleted":    "running.BindLfsPrunes(",
	} {
		if !strings.Contains(string(source), start) {
			t.Errorf("nothing starts this in the daemon: %s (%s)", part, start)
		}
	}
}
