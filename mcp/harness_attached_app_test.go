//go:build !js && !ios && !android && !sdk_mobile_bind

// Test the daemon and the installed companion independently. The only
// release adapter here supplies private synthetic process evidence.

package mcp

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Even a trusted MCP hello cannot substitute for an explicit install
// and a matched release. A successful poll stays on its own connection.
func TestAttachedAppRegistration(t *testing.T) {
	ctx := t.Context()
	commands, relay, installation := testAttachedSessionOwner(t, "agy", "1.5.24", "sidecar", "agentapi")
	settings := NewMcpServerSettings(sidecar.DefaultSidecarSettings(), "synthetic")
	settings.Processes = commands.processes
	server := NewMcpServer(nil, settings)
	bindings := &server.attached
	local := bindings.commands
	if local == nil || local.binder != server.Binder() || local.processes != settings.Processes || len(local.releases) != 0 {
		t.Fatal("missing daemon process verifier or unexpected production release")
	}
	done := make(chan struct{})
	defer close(done)
	request := &HookTaskRequest{Version: 2, Sidecar: true}
	if _, err := bindings.claimWatch(done, relay, request); err == nil {
		t.Fatal("unconfirmed App")
	}
	local.pin, local.releases = commands.pin, commands.releases
	if _, err := bindings.claimWatch(done, relay, request); err == nil {
		t.Fatal("absent installation")
	}
	settings.Ingest = commands.binder.server.settings.Ingest
	server.Binder().SetConfigCheck(commands.binder.configCheck)
	for _, bad := range []*HookTaskRequest{
		{Version: 2, Sidecar: true, Session: installation.id.session},
		{Version: 2, Sidecar: true, Wait: true},
		{Version: 1, Sidecar: true},
		{Version: 2, Wait: true},
	} {
		if _, err := bindings.claimWatch(done, relay, bad); err == nil || installation.inspections != 0 {
			t.Fatal("selected or mixed request reached the App")
		}
	}
	connection, err := bindings.claimWatch(done, relay, request)
	if err != nil {
		t.Fatal(err)
	}
	installation.ambiguous = true
	if _, err := bindings.appOwner(ctx, relay); err == nil {
		t.Fatal("ambiguous session")
	}
	installation.ambiguous = false
	app, err := bindings.appOwner(ctx, relay)
	if err != nil || app.Session() != installation.id.session || app.Directory() != installation.id.directory {
		t.Fatal("lost verified host scope", err)
	}
	reply := &HookTaskReply{Version: 2, Kind: "timeout", Session: app.Session()}
	bindings.finishWatch(connection, &sidecar.AttachedHarnessWatch{}, reply)
	request.Session = app.Session()
	local.releases = nil
	if _, err := bindings.claimWatch(done, relay, request); err == nil {
		t.Fatal("renewed after release withdrawal")
	}
	local.releases = commands.releases
	next, err := bindings.claimWatch(done, relay, request)
	if err != nil || next != connection {
		t.Fatal("did not renew on original connection", err)
	}
	installation.id.directory += "/other"
	if _, err := app.VerifiedPath(ctx, relay.Process, "agentapi"); err == nil {
		t.Fatal("changed project")
	}
	bindings.finishWatch(next, nil, nil)
	if _, err := bindings.claimWatch(done, relay, request); err == nil || len(installation.messages) != 0 {
		t.Fatal("repeated uncertain attempt")
	}
}

// The single and grouped installation previews use the same description.
// Even the conformance build must leave the unconfirmed entry inactive.
func TestAttachedAppInstallDisclosure(t *testing.T) {
	note := HarnessInstallNote(agyHookHarness)
	for _, expected := range []string{"CLI, App and IDE", "optional App companion", "background process", "approved tasks", "current conversation", "leaves it off"} {
		if !strings.Contains(note, expected) {
			t.Fatalf("missing %q in %q", expected, note)
		}
	}
	if HarnessReleased(agyHookHarness, sidecar.DefaultSidecarSettings().Ingest) == nil ||
		sidecar.AttachedDeliveryEnabled(agyHookHarness, "1.5.24", "sidecar") {
		t.Fatal("unconfirmed App released")
	}
}
