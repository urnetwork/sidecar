//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"regexp"
	"testing"

	"github.com/urnetwork/sidecar"
	_ "github.com/urnetwork/sidecar/scriptevs"
)

// The calls that are offered for a file's own part, run as they stand in the answer: each leaves the file with that part to the
// byte, after a refused edit and after one that put the other file's line in.
func TestTheOfferedCallsPutTheFilesOwnPartBack(t *testing.T) {
	offered := regexp.MustCompile(`(?:came since|took out): (ur evs undo .*)`)
	for _, edit := range []map[string]string{{"oldText": "3 oars"}, {"after": "- 3 oars"}} {
		call, holds, line, back := sidecar.RunOwnOlderTextForTest(t)
		for _, name := range []string{"boat.md", "skiff.md"} {
			call("read", map[string]string{"path": "/evs/house/" + name})
		}
		edit["newText"] = line
		answer := call("edit", map[string]any{"path": "/evs/house/boat.md", "edits": []map[string]string{edit}})
		found := offered.FindStringSubmatch(answer)
		if found == nil {
			t.Errorf("%v: no call in\n%s", edit, answer)
			continue
		}
		said := call(sidecar.HarnessToolUrBash, map[string]string{"command": found[1]})
		if got := holds(); got != back {
			t.Errorf("%v: %s left\n%q\nwant\n%q\n%s", edit, found[1], got, back, said)
		}
	}
}
