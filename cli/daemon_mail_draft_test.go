package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An app's drafts cross to the daemon whole and come back whole; one that is not kept says why, and none leaves the
// daemon once it was let go.
func TestUrMailDraftsAreTheApps(t *testing.T) {
	client := &testUrMailInboxClient{}
	target := &testUrMailInboxTarget{client: client, flagCalls: make(chan testUrMailFlagCall, 16)}
	control := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	ctx := t.Context()
	draft := &sidecar.MailDraft{
		Id: sidecar.NewId(), Kind: "reply", About: testUrMailInboxMessage(1, sidecar.MailTrustUntrusted).Id, From: "bo@acme.root.example",
		To: []string{"lee@post.example"}, Subject: "Re: Lease", Text: "Hi,\n<b> \u00e9", InReplyTo: "b@x.example", References: []string{"a@x.example"}, MaybeSent: true,
	}
	keep := func() string {
		t.Helper()
		reply := &urMailKeepDraftReply{}
		if err := control.Call(ctx, urMethodMailKeepDraft, map[string]any{"network": "acme", "draft": draft}, false, reply); err != nil {
			t.Fatal(err)
		}
		return reply.Reason
	}
	read := func() []*sidecar.MailDraft {
		t.Helper()
		reply := &urMailDraftsReply{}
		if err := control.Call(ctx, urMethodMailDrafts, map[string]any{"network": "acme"}, false, reply); err != nil {
			t.Fatal(err)
		}
		return reply.Drafts
	}
	if drafts := read(); drafts == nil || len(drafts) != 0 {
		t.Errorf("no drafts are %v", drafts)
	}
	if reason := keep(); reason != "" {
		t.Errorf("it was not kept: %s", reason)
	}
	drafts := read()
	got, _ := json.Marshal(drafts)
	want, _ := json.Marshal([]*sidecar.MailDraft{draft})
	if string(got) != string(want) {
		t.Errorf("%s came back as %s", want, got)
	}
	for want, err := range map[string]error{urMailDraftFull: sidecar.ErrMailDraftFull, urMailDraftErased: sidecar.ErrMailDraftErased} {
		client.inboxLock.Lock()
		client.draftErr = err
		client.inboxLock.Unlock()
		if reason := keep(); reason != want {
			t.Errorf("%v is %q", err, reason)
		}
	}
	if err := control.Call(ctx, urMethodMailDropDraft, map[string]any{"network": "acme", "id": draft.Id}, false, &urMailDoneReply{}); err != nil {
		t.Fatal(err)
	}
	if drafts := read(); len(drafts) != 0 {
		t.Errorf("%d drafts stay", len(drafts))
	}
	for _, params := range []map[string]any{{"network": "acme"}, {"id": "no id"}, {"id": draft.Id, "all": true}} {
		if err := control.Call(ctx, urMethodMailDropDraft, params, false, &json.RawMessage{}); err == nil {
			t.Errorf("a drop of %v answered", params)
		}
	}
}

// Long drafts come in parts, the one kept last first: each once, none hidden by a long one, and one that is longer than a
// part still alone in its own. One kept again between two parts comes as it is now, and one let go does not come.
func TestUrMailDraftsComeInParts(t *testing.T) {
	client := &testUrMailInboxClient{}
	target := &testUrMailInboxTarget{client: client, flagCalls: make(chan testUrMailFlagCall, 16)}
	control := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	for index := range 9 {
		client.drafts = append(client.drafts, &sidecar.MailDraft{Id: sidecar.Id{15: byte(index)}, Text: strings.Repeat("t", 4_000_000)})
	}
	parts := []string{}
	params := map[string]any{"network": "acme"}
	for part := 0; part < 9; part += 1 {
		reply := &urMailDraftsReply{}
		if err := control.Call(t.Context(), urMethodMailDrafts, params, false, reply); err != nil {
			t.Fatal(err)
		}
		text := ""
		for _, draft := range reply.Drafts {
			text += fmt.Sprint(draft.Id[15])
			if draft.Subject != "" {
				text += draft.Subject
			}
		}
		if parts = append(parts, text); len(reply.Rest) == 0 {
			break
		}
		params["ids"] = reply.Rest
		if part == 0 {
			client.inboxLock.Lock()
			// the last is kept again, so it is the first now, and another is let go
			again := *client.drafts[8]
			again.Subject = " again"
			client.drafts = append([]*sidecar.MailDraft{&again}, slices.Delete(client.drafts[:8], 5, 6)...)
			client.inboxLock.Unlock()
		}
	}
	if !slices.Equal(parts, []string{"0123", "8 again467"}) {
		t.Errorf("the drafts came as %q", parts)
	}
	client.drafts = client.drafts[:3]
	for _, c := range []struct{ maxByteCount, count int }{{1, 1}, {1 << 40, 3}} {
		if reply, err := urMailDraftsPart(client.drafts, nil, c.maxByteCount); err != nil || len(reply.Drafts) != c.count || len(reply.Rest) != 3-c.count {
			t.Errorf("within %d bytes: %d drafts and %d more, %v", c.maxByteCount, len(reply.Drafts), len(reply.Rest), err)
		}
	}
}
