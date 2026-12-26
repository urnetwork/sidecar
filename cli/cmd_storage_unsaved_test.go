// ur storage unsaved against an in-process daemon whose methods a test scripts (cmd_storage_unsaved.go; owner decision
// 1458): the list says what each change is, when it was written, why it wasn't saved and what can be done; a copy and a try
// go with the typed command's yes; discarding asks on the terminal first; and the status line counts them.

package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrStorageUnsaved(t *testing.T) {
	noteId, mailId, agentId, leftId, ruledId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	list := &sidecar.DaemonStorageUnsavedReply{Waiting: 2, Changes: []*sidecar.DaemonStorageUnsavedChange{
		{Id: noteId, Kind: "file", Reason: "newer_version", Path: "docs/Notes.md", ByteCount: 2048, AgentId: &agentId, MadeMs: 1, CanSave: true, CanRetry: true, RetryBeside: true},
		{Id: mailId, Kind: "mail", Reason: "refused", Code: "INVALID", ByteCount: 1024, MadeMs: 1, CanSave: true, CanRetry: true},
		{Id: leftId, Kind: "deposit", Reason: "uncertain", Code: sidecar.EvsQueueCodeUncertain, ByteCount: 1024, MadeMs: 1, CanSave: true, CanRetry: true},
		{Id: ruledId, Kind: "file", Reason: "no_access", Code: "SCOPE", Path: "cases/7.md", ByteCount: 1024, MadeMs: 1, SaveRecorded: true, CanRetry: true},
	}}
	replies := map[string]*sidecar.DaemonStorageUnsavedReply{
		sidecar.DaemonMethodStorageUnsaved:        list,
		sidecar.DaemonMethodStorageUnsavedSave:    {Path: "/copies/Notes.md"},
		sidecar.DaemonMethodStorageUnsavedRetry:   {Path: "docs/Notes (2026-12-26 14.05, desk).md", Beside: true, Queued: true},
		sidecar.DaemonMethodStorageUnsavedDiscard: {},
	}
	asked := []string{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for name, reply := range replies {
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{
				Name: name, Confirm: name != sidecar.DaemonMethodStorageUnsaved,
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					params := &sidecar.DaemonStorageUnsavedParams{}
					if err := json.Unmarshal(call.Params, params); err != nil {
						return nil, err
					}
					if name != sidecar.DaemonMethodStorageUnsaved {
						asked = append(asked, name+" "+params.Id.String()+" "+params.Dir)
					}
					return reply, nil
				},
			}); err != nil {
				t.Fatal(err)
			}
		}
	})
	directory := t.TempDir()
	for _, vector := range []struct {
		words []string
		// what the person answers on the terminal, "" where nothing is asked
		answer string
		says   []string
		asks   []string
	}{
		{words: []string{}, says: []string{
			"2 still wait to be saved", noteId.String() + ": docs/Notes.md, 2 KiB", "written by an agent here on ", "not saved: the file has a newer version",
			"you can: save; retry, which saves it beside the newer version; discard",
			mailId.String() + ": a message to send, 1 KiB", "the storage doesn't take it (INVALID)", "you can: save; retry; discard",
			leftId.String() + ": something left for somebody else, 1 KiB", "you can: save; retry, and then it may arrive twice; discard",
			"not saved: you or this device may no longer write there\n  you can: retry; discard\n  no copy can be saved: opening a file of this folder is recorded",
		}},
		{words: []string{"save", noteId.String(), directory}, says: []string{"saved as /copies/Notes.md"},
			asks: []string{sidecar.DaemonMethodStorageUnsavedSave + " " + noteId.String() + " " + directory}},
		{words: []string{"retry", noteId.String()}, says: []string{"the newer version stays: this one goes beside it as docs/Notes (2026-12-26 14.05, desk).md"},
			asks: []string{sidecar.DaemonMethodStorageUnsavedRetry + " " + noteId.String() + " "}},
		{words: []string{"discard", mailId.String()}, answer: "n", says: []string{"nothing changed"}},
		{words: []string{"discard", mailId.String()}, answer: "y", says: []string{"discarded"},
			asks: []string{sidecar.DaemonMethodStorageUnsavedDiscard + " " + mailId.String() + " "}},
	} {
		asked = asked[:0]
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		opened := false
		cli.openTty = func() (urTty, error) {
			opened = true
			return &testTty{lines: []string{vector.answer}}, nil
		}
		if code := cli.main(t.Context(), append([]string{"ur", "storage", "unsaved"}, vector.words...)); code != urExitOk {
			t.Fatalf("%v: exit %d: %s", vector.words, code, stderr.String())
		}
		if opened != (vector.answer != "") || !slices.Equal(asked, vector.asks) {
			t.Errorf("%v: asked the person %v, the daemon %q", vector.words, opened, asked)
		}
		for _, words := range vector.says {
			if !strings.Contains(stdout.String(), words) {
				t.Errorf("%v says %q, without %q", vector.words, stdout.String(), words)
			}
		}
	}

	// decided meanwhile in another window
	list.Changes = nil
	cli, _, stderr := newTestUrCli(daemon.socketPath)
	if code := cli.main(t.Context(), []string{"ur", "storage", "unsaved", "discard", mailId.String()}); code == urExitOk || !strings.Contains(stderr.String(), "no such change is kept here") {
		t.Errorf("a discard of a change that is gone: exit %d, %q", code, stderr.String())
	}
}

func TestUrStorageStatusCountsWhatWasntSaved(t *testing.T) {
	lines := strings.Join(urStorageStatusLines(&sidecar.DaemonStorageState{
		Mode: "network", Holder: "nas", HolderReachable: true, Queued: 3, QueueWaits: string(sidecar.EvsQueueWaitsFull), Unsaved: 2,
	}), "\n")
	for _, want := range []string{
		"queued:     3 changes waiting for nas, whose storage is full: they go on by themselves once there is room",
		"unsaved:    2 changes made here weren't saved, and stay on this device until you decide: ur storage unsaved",
	} {
		if !strings.Contains(lines, want) {
			t.Errorf("%q isn't in %q", want, lines)
		}
	}
}
