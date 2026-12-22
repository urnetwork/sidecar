// `ur status` names the release its daemon runs, so a person sees an update has reached it (UPD-1).

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUrStatusNamesTheDaemonsRelease(t *testing.T) {
	stdout := &bytes.Buffer{}
	printUrStatus(&urCli{stdout: stdout}, &urStatusReply{Instance: "default", State: "running", Version: "0.4.3+1"})
	if text := stdout.String(); !strings.HasPrefix(text, "instance:   default\nversion:    0.4.3-1\n") {
		t.Fatalf("the status: %q", text)
	}
	// a build from source has no release to name
	stdout.Reset()
	printUrStatus(&urCli{stdout: stdout}, &urStatusReply{Instance: "default", State: "running"})
	if strings.Contains(stdout.String(), "version:") {
		t.Fatalf("the status of a build from source: %q", stdout.String())
	}
}
