//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// A late reply cannot disclose a newer file or displace an active picker.
func TestFileEditorExportTicket(t *testing.T) {
	editor := &fileOpenSession{}
	vault := newFileIdentity()
	base := &fileEditorVersion{path: "dir/empty", token: "committed"}
	packet, err := editor.prepareExport(base, "share", nil, vault)
	if err != nil || packet.Name != "empty" || packet.Ticket == "" || packet.Version != base.token || packet.Warning != FileExportWarning {
		t.Fatal("empty export", err)
	}
	wire, err := json.Marshal(packet)
	if err != nil || !bytes.Contains(wire, []byte(`"content":""`)) {
		t.Fatal("empty content changed")
	}
	if _, err := editor.prepareExport(base, "export", nil, vault); !errors.Is(err, ErrFileEditorBusy) {
		t.Fatal("two pickers", err)
	}
	recorded := []*fileExportTicket{}
	record := func(handoff *fileExportTicket) error {
		recorded = append(recorded, handoff)
		return nil
	}
	shared := &FileDestination{Kind: "share", Target: "Mail"}
	if err := editor.endExport("wrong", shared, record); !errors.Is(err, ErrFileExportCanceled) || len(recorded) != 0 {
		t.Fatal("unrelated reply", err)
	}
	if err := editor.endExport(packet.Ticket, shared, record); err != nil || len(recorded) != 1 || recorded[0].vault != vault || recorded[0].owed != shared {
		t.Fatal("reply", err, recorded)
	}
	if err := editor.endExport(packet.Ticket, shared, record); !errors.Is(err, ErrFileExportCanceled) || len(recorded) != 1 {
		t.Fatal("ticket reused", err)
	}
	base.data = []byte("mine")
	next, err := editor.prepareExport(base, "export", nil, vault)
	if err != nil || next.Ticket == packet.Ticket || !errors.Is(editor.endExport(packet.Ticket, shared, record), ErrFileExportCanceled) {
		t.Fatal("stale picker reached new version")
	}
	next.Content[0] = 'x'
	if string(base.data) != "mine" {
		t.Fatal("picker changed committed data")
	}
}

// A copy that left is owed to the person's record until the record has it, once, and no answer after the platform's
// first can take it back. A closed picker and a destination the act has none of leave nothing owed.
func TestFileEditorExportIsOwedToTheRecord(t *testing.T) {
	full := errors.New("the record is full")
	base := &fileEditorVersion{path: "notes.md", token: "committed", data: []byte("mine")}
	begin := func(action string) (*fileOpenSession, string) {
		t.Helper()
		editor := &fileOpenSession{}
		packet, err := editor.prepareExport(base, action, nil, newFileIdentity())
		if err != nil {
			t.Fatal(err)
		}
		return editor, packet.Ticket
	}
	for _, refused := range []struct {
		action      string
		destination *FileDestination
	}{{action: "share"}, {action: "export", destination: &FileDestination{Kind: "share"}}, {action: "share", destination: &FileDestination{Kind: "elsewhere"}}} {
		editor, ticket := begin(refused.action)
		err := editor.endExport(ticket, refused.destination, func(*fileExportTicket) error { t.Error("recorded"); return nil })
		if !errors.Is(err, ErrFileExportCanceled) || editor.export != nil {
			t.Fatalf("%s to %+v: %v", refused.action, refused.destination, err)
		}
	}
	editor, ticket := begin("share")
	recorded := []string{}
	record := func(failure error) func(*fileExportTicket) error {
		return func(handoff *fileExportTicket) error {
			if failure == nil {
				recorded = append(recorded, handoff.owed.Kind)
			}
			return failure
		}
	}
	if err := editor.endExport(ticket, &FileDestination{Kind: "share"}, record(full)); !errors.Is(err, full) {
		t.Fatal(err)
	}
	if _, err := editor.prepareExport(base, "export", nil, newFileIdentity()); !errors.Is(err, ErrFileEditorBusy) {
		t.Fatal("a second copy left before the first was recorded", err)
	}
	if err := editor.endExport(ticket, nil, record(nil)); err != nil || len(recorded) != 1 || recorded[0] != "share" || editor.export != nil {
		t.Fatalf("owed %v, %v", recorded, err)
	}
	if editor, ticket = begin("export"); !errors.Is(editor.endExport(ticket, &FileDestination{Kind: "folder"}, record(ErrFileExportCanceled)), ErrFileExportCanceled) || editor.export != nil {
		t.Fatal("a copy of another vault's stayed")
	}
}

// A browser's download is recorded before it starts, and one that can't be recorded doesn't start (DESIGN-COMPUTE
// §39.19): the record is owed nothing of it, neither at the next copy nor as the editor is left.
func TestFileEditorDownloadThatWasNotRecordedIsNotOwed(t *testing.T) {
	full := errors.New("the record is full")
	base := &fileEditorVersion{path: "notes.md", token: "committed", data: []byte("mine")}
	for _, action := range []string{"share", "export", "open"} {
		editor := &fileOpenSession{}
		packet, err := editor.prepareExport(base, action, nil, newFileIdentity())
		if err != nil {
			t.Fatal(err)
		}
		err = editor.endExport(packet.Ticket, &FileDestination{Kind: "download"}, func(*fileExportTicket) error { return full })
		if !errors.Is(err, full) || editor.export != nil {
			t.Fatalf("%s: %v, and the record is owed %+v", action, err, editor.export)
		}
		if _, err := editor.prepareExport(base, action, nil, newFileIdentity()); err != nil {
			t.Fatalf("%s: the next copy: %v", action, err)
		}
	}
}
