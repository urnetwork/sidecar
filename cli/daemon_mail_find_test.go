package cli

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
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
		"network": "acme", "text": "lease", "repo_ids": []sidecar.Id{repoId}, "since_ms": 5, "older": true, "trash": true, "limit": 9,
	}, false, reply); err != nil {
		t.Fatal(err)
	}
	if len(reply.Hits) != 1 || reply.Hits[0].Subject != "lease" || !reply.Limited || !reply.Kept ||
		reply.LeftOut == nil || !reply.LeftOut.Text || reply.LeftOut.BeforeMillis != 7 {
		t.Errorf("it answered %+v", reply)
	}
	if args := client.finds[0]; len(client.finds) != 1 || len(args.RepoIds) != 1 || args.RepoIds[0] != repoId || args.SinceMillis != 5 || !args.Older ||
		!args.Trash || args.Spam || args.Limit != 9 {
		t.Errorf("it was asked %+v", client.finds)
	}
}

// mail.find taints the caller before a message it found goes out, and a taint that fails answers nothing; a search that
// found none taints nobody.
func TestUrMailFindTaintsTheCallerFirst(t *testing.T) {
	client := &testUrMailInboxClient{found: &sidecar.MailFindResult{}}
	target := &testUrMailInboxTarget{client: client}
	control := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	params := map[string]any{"network": "acme", "text": "plans"}
	reply := &urMailFindReply{}
	if err := control.Call(t.Context(), urMethodMailFind, params, false, reply); err != nil || len(reply.Hits) != 0 || len(target.taints) != 0 {
		t.Fatalf("nothing found answered %+v, %v, taints %v", reply, err, target.taints)
	}
	client.found = &sidecar.MailFindResult{Hits: []*sidecar.MailFindHit{{Id: "202612/a", Subject: "a synthetic subject", State: sidecar.SearchConfirmed}}}
	if err := control.Call(t.Context(), urMethodMailFind, params, false, reply); err != nil || len(reply.Hits) != 1 || reply.Hits[0].State != sidecar.SearchConfirmed ||
		len(target.taints) != 1 || target.pids[0] != os.Getpid() {
		t.Fatalf("a message found: %+v, %v, taints %v by %v", reply, err, target.taints, target.pids)
	}
	target.taintErr = errors.New("the run store is away")
	raw := json.RawMessage{}
	if err := control.Call(t.Context(), urMethodMailFind, params, false, &raw); err == nil || strings.Contains(string(raw), "a synthetic") {
		t.Errorf("a search with its taint failing answered %s, %v", raw, err)
	}
}
