//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	_ "github.com/urnetwork/sidecar/scriptevs"
)

// SKL-23. A run counts what it does by itself, whichever tool did it: each file once, a script's files with those of the
// other tools, and each call, also one that was refused.
func TestARunCountsWhatItDid(t *testing.T) {
	call, counts := sidecar.RunCountsForTest(t)
	script := func(text string) any { return map[string]string{"command": text} }
	for _, one := range []struct {
		tool string
		args any
		want string
	}{
		{tool: "read", args: map[string]string{"path": "/evs/house/note.md"}, want: `{"v":1,"files":{"read":1},"tool_calls":1}`},
		{tool: "read", args: map[string]string{"path": "/evs/house/note.md"}, want: `{"v":1,"files":{"read":1},"tool_calls":2}`},
		{tool: "write", args: map[string]string{"path": "/evs/house/new.md", "content": "one\n"}, want: `{"v":1,"files":{"read":1,"written":1},"tool_calls":3}`},
		{tool: sidecar.HarnessToolUrBash, args: script(`for f in /evs/house/many/*.md /evs/house/note.md; do cat "$f"; done > /tmp/all`), want: `{"v":1,"files":{"read":6,"written":1},"tool_calls":4}`},
		{tool: "read", args: map[string]string{"path": "/evs/house/none.md"}, want: `{"v":1,"files":{"read":6,"written":1},"tool_calls":5}`},
		{tool: "none", args: map[string]string{}, want: `{"v":1,"files":{"read":6,"written":1},"tool_calls":6}`},
		// what is added to a file is added to what the shell read of it
		{tool: sidecar.HarnessToolUrBash, args: script(`cp /evs/house/many/a.md /evs/house/copy.md; echo two >> /evs/house/new.md; rm /evs/house/many/b.md`), want: `{"v":1,"files":{"read":7,"written":2},"tool_calls":7}`},
		{tool: "write", args: map[string]string{"path": "own.md", "content": "one\n"}, want: `{"v":1,"files":{"read":7,"written":3},"tool_calls":8}`},
	} {
		answer := call(one.tool, one.args)
		if text, _ := json.Marshal(counts()); string(text) != one.want {
			t.Errorf("after %s %v the run counts %s, want %s. Its answer was:\n%s", one.tool, one.args, text, one.want, answer)
		}
	}
}

// SKL-23. The counts are for the person's eyes: what a run's model reads, from its first request on and in the answer of
// every tool, is the same to the byte whether the run counts or not.
func TestNoModelReadsTheCountsOfItsRun(t *testing.T) {
	calls := []struct {
		tool string
		args any
	}{
		{tool: "read", args: map[string]string{"path": "/evs/house/note.md"}},
		{tool: "write", args: map[string]string{"path": "/evs/house/new.md", "content": "one\n"}},
		{tool: "edit", args: map[string]any{"path": "/evs/house/new.md", "edits": []map[string]string{{"oldText": "one", "newText": "two"}}}},
		{tool: sidecar.HarnessToolUrBash, args: map[string]string{"command": "cat /evs/house/many/*.md; mv /evs/house/new.md /evs/house/two.md; echo three >> /evs/house/two.md"}},
		{tool: sidecar.HarnessToolUrBash, args: map[string]string{"command": "grep -rn lamp /evs/house; sed -i 's/none/some/' /evs/house/note.md"}},
		{tool: "ls", args: map[string]string{"path": "/evs/house"}},
		{tool: "read", args: map[string]string{"path": "/evs/house/none.md"}},
		{tool: "none", args: map[string]string{}},
	}
	run := func(isCounted bool) []string {
		call, read := sidecar.RunReadForTest(t, isCounted)
		for _, one := range calls {
			call(one.tool, one.args)
		}
		return read()
	}
	counted, uncounted := run(true), run(false)
	if len(counted) <= len(calls) {
		t.Fatalf("%d requests of %d calls", len(counted), len(calls))
	}
	if slices.Equal(counted, uncounted) {
		return
	}
	if len(counted) != len(uncounted) {
		t.Fatalf("%d requests with the counts, and %d without them", len(counted), len(uncounted))
	}
	for i := range counted {
		if counted[i] != uncounted[i] {
			at := 0
			for at < min(len(counted[i]), len(uncounted[i])) && counted[i][at] == uncounted[i][at] {
				at += 1
			}
			t.Fatalf("request %d differs at byte %d:\nwith the counts    %.300q\nwithout them       %.300q", i+1, at, counted[i][max(0, at-80):], uncounted[i][max(0, at-80):])
		}
	}
}
