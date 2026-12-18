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
	if editor.takeExport("wrong") != nil {
		t.Fatal("unrelated reply")
	}
	prior := editor.takeExport(packet.Ticket)
	if prior == nil || prior.vault != vault || prior.action != "share" || editor.takeExport(packet.Ticket) != nil {
		t.Fatal("ticket reused")
	}
	base.data = []byte("mine")
	next, err := editor.prepareExport(base, "export", nil, vault)
	if err != nil || next.Ticket == packet.Ticket || editor.takeExport(packet.Ticket) != nil {
		t.Fatal("stale picker reached new version")
	}
	next.Content[0] = 'x'
	if string(base.data) != "mine" {
		t.Fatal("picker changed committed data")
	}
}
