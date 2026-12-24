package main

import (
	"encoding/json"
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

// Long drafts come in parts, the one kept last first: each draft once, none hidden by a long one, and one that is longer
// than a part still alone in its own.
func TestUrMailDraftsComeInParts(t *testing.T) {
	client := &testUrMailInboxClient{}
	target := &testUrMailInboxTarget{client: client, flagCalls: make(chan testUrMailFlagCall, 16)}
	control := dialTestUrMailDaemon(t, startTestControlDaemon(t, target, nil), sidecar.DaemonModeControl)
	want := []string{}
	for index := range 9 {
		// two kept in the same millisecond are told apart by their ids
		draft := &sidecar.MailDraft{Id: sidecar.Id{15: byte(index)}, UpdatedMillis: int64(100 - index/2), Text: strings.Repeat("t", 4_000_000)}
		client.drafts = append(client.drafts, draft)
		want = append(want, draft.Id.String())
	}
	got, parts := []string{}, []int{}
	for params := map[string]any{"network": "acme"}; ; {
		reply := &urMailDraftsReply{}
		if err := control.Call(t.Context(), urMethodMailDrafts, params, false, reply); err != nil {
			t.Fatal(err)
		}
		for _, draft := range reply.Drafts {
			got = append(got, draft.Id.String())
		}
		if parts = append(parts, len(reply.Drafts)); reply.Next == nil || len(reply.Drafts) == 0 {
			break
		}
		params["after"] = reply.Next
	}
	if !slices.Equal(got, want) || !slices.Equal(parts, []int{4, 4, 1}) {
		t.Errorf("%d drafts came in parts of %d", len(got), parts)
	}
	for _, c := range []struct {
		maxByteCount int
		count        int
	}{{1, 1}, {1 << 40, 9}} {
		if reply, err := urMailDraftsPart(client.drafts, nil, c.maxByteCount); err != nil || len(reply.Drafts) != c.count || (reply.Next == nil) != (c.count == 9) {
			t.Errorf("within %d bytes: %+v, %v", c.maxByteCount, reply, err)
		}
	}
}
