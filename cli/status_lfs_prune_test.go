// `ur status`'s git-lfs prune lines: each hosted network's as the daemon gives them, and nothing for a network with none
// or a daemon that does not answer.

package main

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A target hosting networks, for the methods that ask for them.
type testUrHostingTarget struct {
	urDaemonTarget
	networks []sidecar.DaemonNetwork
}

func (self *testUrHostingTarget) hosted() []sidecar.DaemonNetwork {
	return self.networks
}

func TestUrStatusLfsPrunePrintsTheDaemonsLines(t *testing.T) {
	if methods := urStatusLfsPruneMethods(nil); len(methods) != 0 {
		t.Fatalf("a target that hosts nothing answers %d methods", len(methods))
	}
	running := &sidecar.Sidecar{}
	methods := urStatusLfsPruneMethods(&testUrHostingTarget{networks: []sidecar.DaemonNetwork{{NetworkId: sidecar.NewId(), Sidecar: running}}})
	if len(methods) != 1 || methods[0].Name != urMethodStatusLfsPrune {
		t.Fatalf("the methods: %+v", methods)
	}
	answer, err := methods[0].Handler(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	reply := &urStatusCoverageReply{}
	if err := json.Unmarshal(encoded, reply); err != nil {
		t.Fatal(err)
	}
	if len(reply.Networks) != 1 || len(reply.Networks[0].Lines) != 0 || reply.Networks[0].Unknown == "" {
		t.Fatalf("a network whose prunes are not bound: %+v", reply.Networks[0])
	}
	cli, stdout, _ := newTestUrCli("")
	printUrLfsPruneReply(cli, reply)
	if stdout.Len() != 0 {
		t.Fatalf("a network with no prune printed %q", stdout.String())
	}
	reply.Networks[0].Lines = []string{"git-lfs prune: repo r: not run yet"}
	printUrLfsPruneReply(cli, reply)
	if stdout.String() != "git-lfs prune: repo r: not run yet\n" {
		t.Fatalf("the lines: %q", stdout.String())
	}
}
