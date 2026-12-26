//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods for the changes the store didn't take, and the acts they run (daemon_storage_unsaved.go,
// storage_unsaved.go; owner decision 1458): a list with why, a copy as a new file that writes over nothing, a try beside a
// newer version, a discard; each act only with the person's yes; and what a second window hears of a change that is gone.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestDaemonStorageUnsavedMethods(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	settings := testDefaultSettings()
	settings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, settings)
	running.leg = &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{NewEvsComponent(writer.test.client)}}
	// as the evs component's start registers it
	running.RegisterStorageStatusSource("queue", writer.test.client.fillQueueStatus)
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonStorageUnsavedMethods() {
		methods[method.Name] = method
		if method.Confirm == (method.Name == DaemonMethodStorageUnsaved) || !method.Network {
			t.Errorf("%s: confirm %v, network %v", method.Name, method.Confirm, method.Network)
		}
	}
	call := func(name string, params any, confirmed bool) (*DaemonStorageUnsavedReply, error) {
		t.Helper()
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := methods[name].Handler(t.Context(), &DaemonCall{Params: encoded, Sidecar: running, Confirmed: confirmed})
		if err != nil {
			return nil, err
		}
		return reply.(*DaemonStorageUnsavedReply), nil
	}
	must := func(name string, params any) *DaemonStorageUnsavedReply {
		t.Helper()
		reply, err := call(name, params, true)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return reply
	}

	phone := writer.otherWriter(t, "phone")
	writer.commit(t, "shared/Notes.md", []byte("one"))
	writer.holder.goAway()
	queueId := writer.queue(t, "shared/Notes.md", []byte("the laptop's"), 1, nil)
	if reply := must(DaemonMethodStorageUnsaved, struct{}{}); len(reply.Changes) != 0 || reply.Waiting != 1 {
		t.Fatalf("the list while it waits: %+v", reply)
	}
	phone.server.know("shared/Notes.md")
	if _, err := phone.write(t, "shared/Notes.md", []byte("the phone's")); err != nil {
		t.Fatal(err)
	}
	writer.holder.comeBack()
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	reply := must(DaemonMethodStorageUnsaved, struct{}{})
	if len(reply.Changes) != 1 || reply.Waiting != 0 {
		t.Fatalf("the list: %+v", reply)
	}
	if row := reply.Changes[0]; row.Id != queueId || row.Path != "shared/Notes.md" || row.Reason != string(EvsQueueReasonNewer) || row.Kind != "file" ||
		!row.CanSave || !row.CanRetry || !row.RetryBeside || row.MadeMs == 0 || row.EndedMs == 0 {
		t.Fatalf("the row: %+v", row)
	}

	// no act without the person's yes
	directory := t.TempDir()
	save := &DaemonStorageUnsavedParams{Id: queueId, Dir: directory}
	one := &DaemonStorageUnsavedParams{Id: queueId}
	for name, params := range map[string]*DaemonStorageUnsavedParams{
		DaemonMethodStorageUnsavedSave: save, DaemonMethodStorageUnsavedRetry: one, DaemonMethodStorageUnsavedDiscard: one,
	} {
		if _, err := call(name, params, false); !errors.Is(err, ErrSidecarActRefused) {
			t.Errorf("%s without a yes: %v", name, err)
		}
		if _, err := call(name, &DaemonStorageUnsavedParams{Dir: params.Dir}, true); !errors.Is(err, errDaemonStorageParams) {
			t.Errorf("%s of no change: %v", name, err)
		}
	}
	if _, err := call(DaemonMethodStorageUnsavedSave, &DaemonStorageUnsavedParams{Id: queueId, Dir: "relative"}, true); !errors.Is(err, errDaemonStorageParams) {
		t.Errorf("a copy into a relative directory: %v", err)
	}

	// a copy, beside a file of that name
	taken := filepath.Join(directory, "Notes.md")
	if err := os.WriteFile(taken, []byte("already here"), 0o600); err != nil {
		t.Fatal(err)
	}
	copied := must(DaemonMethodStorageUnsavedSave, save).Path
	if copied != filepath.Join(directory, "Notes (2).md") {
		t.Fatalf("the copy went to %s", copied)
	}
	for name, want := range map[string]string{taken: "already here", copied: "the laptop's"} {
		if content, err := os.ReadFile(name); err != nil || !bytes.Equal(content, []byte(want)) {
			t.Fatalf("%s: %q, %v", name, content, err)
		}
	}

	retried := must(DaemonMethodStorageUnsavedRetry, one)
	if !retried.Beside || !retried.Queued || retried.Path == "shared/Notes.md" {
		t.Fatalf("the try: %+v", retried)
	}
	// decided meanwhile, as in another window
	if reply := must(DaemonMethodStorageUnsavedDiscard, one); reply.Refusal == nil || reply.Refusal.Code != DaemonStorageUnsavedAbsent {
		t.Fatalf("a discard of a change that waits again: %+v", reply)
	}
	writer.server.know(retried.Path)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	writer.requireRead(t, "shared/Notes.md", []byte("the phone's"))
	writer.requireRead(t, retried.Path, []byte("the laptop's"))

	writer.holder.goAway()
	lastId := writer.queue(t, "shared/last.md", []byte("unwanted"), 1, nil)
	writer.holder.comeBack()
	writer.refuseNext(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if err := writer.test.client.DeliverQueue(t.Context()); err != nil {
		t.Fatal(err)
	}
	if reply := must(DaemonMethodStorageUnsavedDiscard, &DaemonStorageUnsavedParams{Id: lastId}); reply.Refusal != nil {
		t.Fatalf("the discard: %+v", reply.Refusal)
	}
	if reply := must(DaemonMethodStorageUnsaved, struct{}{}); len(reply.Changes) != 0 {
		t.Fatalf("the list after: %+v", reply.Changes)
	}
}

// A copy's name is one that every system takes.
func TestUnsavedChangeFileName(t *testing.T) {
	for _, each := range []struct {
		kept EvsQueueKept
		want string
	}{
		{EvsQueueKept{Kind: EvsQueueKeptFile, Path: "a/b/Notes.md"}, "Notes.md"},
		{EvsQueueKept{Kind: EvsQueueKeptFile, Path: "a/what: \"why\"?. "}, "what_ _why__"},
		{EvsQueueKept{Kind: EvsQueueKeptFile, Path: "a/..."}, "file"},
		{EvsQueueKept{Kind: EvsQueueKeptMail}, "message.eml"},
	} {
		if name := each.kept.FileName(); name != each.want {
			t.Errorf("%q: %q, want %q", each.kept.Path, name, each.want)
		}
	}
}
