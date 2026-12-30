package urbash

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/bash"
)

// A device without a network runs a script that has nothing to do with one: only a word that names /evs asks for it.
func TestAScriptNeedsNoNetworkForItsOwnFiles(t *testing.T) {
	evs := newFakeEvs()
	evs.noNetwork = errors.New("no network: enroll one with ur login")
	run := func(script string) (int, string, string) {
		out, errs := &bytes.Buffer{}, &bytes.Buffer{}
		status, err := Run(t.Context(), &Args{Evs: evs, Temporary: bash.NewMemoryFiles(bash.DefaultSettings(), time.Now), Now: time.Now, Stdout: out, Stderr: errs}, script)
		if err != nil {
			t.Fatal(err)
		}
		return status, out.String(), errs.String()
	}
	if status, out, errs := run("seq 2 | sort -r > /tmp/a; cat /tmp/a; date -u -d @0 +%F; rm /tmp/a"); status != 0 || out != "2\n1\n1970-01-01\n" || errs != "" {
		t.Errorf("%d: %q, %q", status, out, errs)
	}
	if status, _, errs := run("ls /evs"); status == 0 || !strings.Contains(errs, "no network: enroll one with ur login") {
		t.Errorf("ls /evs: %d, %q", status, errs)
	}
}
