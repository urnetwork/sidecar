//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A copy of the agents merge whose pushes evs refuses only over the directory above its path, which other writers
// changed, lands: the destination holds nothing at the path. It was counted as a file the destination kept, and the
// source's was left out of the merged vault with nobody told. One refused throughout is the merge's error, and a path the
// destination does hold keeps its content.
func TestAgentsMergeCopyOutlastsADirectorysConflict(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.seed(t)
	if _, err := writer.write(t, "kept/held.txt", []byte("theirs")); err != nil {
		t.Fatal(err)
	}
	parent := writer.world.tokens("kept")
	refuse := func(count int) {
		writer.server.pushRefusals = nil
		for range count {
			writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{status: http.StatusConflict, reply: &protocol.EvsRefusalReply{
				Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, Paths: []*protocol.EvsTokenPath{parent.Proto()},
			}})
		}
	}
	run := &agentsMergeRun{merge: &StorageMergeArgs{}, destination: writer.repo}
	for count, path := range []string{"kept/none.txt", "kept/once.txt", "kept/twice.txt", "kept/often.txt"} {
		writer.server.know(path)
		refuse(count)
		landed, err := run.write(t.Context(), &agentsMergeCopy{path: path, data: []byte("the source's")}, nil)
		if err != nil || !landed {
			t.Errorf("a copy refused %d times over its directory: landed %t, %v", count, landed, err)
			continue
		}
		if read, _, err := writer.read(t, path); err != nil || string(read) != "the source's" {
			t.Errorf("%s reads %q: %v", path, read, err)
		}
	}
	writer.server.know("kept/never.txt")
	refuse(1000)
	if landed, err := run.write(t.Context(), &agentsMergeCopy{path: "kept/never.txt", data: []byte("the source's")}, nil); err == nil || landed {
		t.Errorf("a copy that never landed: %t, %v", landed, err)
	}
	refuse(0)
	if landed, err := run.write(t.Context(), &agentsMergeCopy{path: "kept/held.txt", data: []byte("the source's")}, nil); err != nil || landed {
		t.Errorf("a copy over a path the destination holds: landed %t, %v", landed, err)
	}
	if read, _, err := writer.read(t, "kept/held.txt"); err != nil || string(read) != "theirs" {
		t.Errorf("the path the destination held reads %q: %v", read, err)
	}
}
