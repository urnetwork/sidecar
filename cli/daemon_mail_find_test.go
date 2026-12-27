package cli

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// The person's app searches through the daemon, which says where only what was kept was searched.
func TestUrMailFind(t *testing.T) {
	client := &testUrMailInboxClient{}
	target := &testUrMailInboxTarget{client: client, flagCalls: make(chan testUrMailFlagCall, 32)}
	control := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	repoId := sidecar.NewId()
	reply := &urMailFindReply{}
	if err := control.Call(t.Context(), urMethodMailFind, map[string]any{
		"network": "acme", "text": "lease", "repo_ids": []sidecar.Id{repoId}, "since_ms": 5, "older": true,
	}, false, reply); err != nil {
		t.Fatal(err)
	}
	if len(reply.Hits) != 1 || reply.Hits[0].Subject != "lease" || !reply.Limited || !reply.Kept ||
		reply.LeftOut == nil || !reply.LeftOut.Text || reply.LeftOut.BeforeMillis != 7 {
		t.Errorf("it answered %+v", reply)
	}
	if args := client.found[0]; len(client.found) != 1 || len(args.RepoIds) != 1 || args.RepoIds[0] != repoId || args.SinceMillis != 5 || !args.Older {
		t.Errorf("it was asked %+v", client.found)
	}
}
