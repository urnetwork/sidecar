//go:build !js && !ios && !android && !sdk_mobile_bind

// Test the daemon and the installed companion independently. The only
// release adapter here supplies private synthetic process evidence.

package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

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

// A canceled observation cannot wait forever behind a stalled lookup.
// A late return from the old driver cannot remove a replacement relay.
func TestAttachedObservationCancellation(t *testing.T) {
	ctx, end := context.WithCancel(t.Context())
	defer end()
	network := sidecar.NewId()
	host := &sidecar.AttachedHarnessHost{}
	relay := &sidecar.AttachedHarnessRelay{NetworkId: network, Current: func() bool { return ctx.Err() == nil }}
	session := &McpSession{attachedEnd: end}
	bindings := &mcpAttachedBindings{
		hosts:  map[sidecar.Id]*sidecar.AttachedHarnessHost{network: host},
		relays: map[*McpSession]*sidecar.AttachedHarnessRelay{session: relay},
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	prior := bindings.observe(host, relay, &sidecar.AttachedHarnessHook{}, ingest)
	waiter := bindings.observe(host, relay, &sidecar.AttachedHarnessHook{}, ingest)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	waiter.run(canceled)
	if relay.Current() || !session.attachedClosed || prior.queue.ctx.Err() == nil || len(bindings.observations) != 0 || len(bindings.relays) != 0 {
		t.Fatal("canceled chain retained a registration")
	}
	fresh := &McpSession{}
	replacement := &sidecar.AttachedHarnessRelay{NetworkId: network}
	bindings.relays[fresh] = replacement
	prior.run(t.Context())
	prior.abort()
	if bindings.relays[fresh] != replacement || fresh.attachedClosed {
		t.Fatal("late callback touched a different registration")
	}
}

// An adapter that panics ends no more than its own session, which is
// withdrawn before the relay's next observation runs.
func TestAttachedObservationThatPanicsWithdrawsItsSession(t *testing.T) {
	network := sidecar.NewId()
	host := &sidecar.AttachedHarnessHost{}
	calls := 0
	relay := &sidecar.AttachedHarnessRelay{NetworkId: network, Current: func() bool {
		calls += 1
		panic("a session file the adapter did not expect")
	}}
	session, other := &McpSession{}, &McpSession{}
	bindings := &mcpAttachedBindings{
		hosts:  map[sidecar.Id]*sidecar.AttachedHarnessHost{network: host},
		relays: map[*McpSession]*sidecar.AttachedHarnessRelay{session: relay, other: {NetworkId: network}},
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	observation := bindings.observe(host, relay, &sidecar.AttachedHarnessHook{}, ingest)
	next := bindings.observe(host, relay, &sidecar.AttachedHarnessHook{}, ingest)
	observation.start(t.Context(), ingest.AttachedObserveTimeout)
	<-observation.done
	if !session.attachedClosed || bindings.relays[session] != nil || len(bindings.observations) != 0 {
		t.Fatal("a session whose observation panicked was kept")
	}
	next.start(t.Context(), ingest.AttachedObserveTimeout)
	<-next.done
	if calls != 1 {
		t.Fatalf("%d observations reported through a withdrawn relay", calls)
	}
	if other.attachedClosed || bindings.relays[other] == nil {
		t.Fatal("another session was withdrawn too")
	}
}

// `ur hook` exits, and a handshake is answered, before a session's lease,
// card and offer are on the network. The registration goes on without its
// caller, and only its own bound withdraws the session.
func TestAttachedObservationOutlivesItsCaller(t *testing.T) {
	open := func(ingest *sidecar.SidecarIngestSettings) (*mcpAttachedBindings, *attachedObservation, *McpSession, chan struct{}) {
		network := sidecar.NewId()
		release := make(chan struct{})
		relay := &sidecar.AttachedHarnessRelay{NetworkId: network, Current: func() bool { <-release; return true }}
		session := &McpSession{}
		host := &sidecar.AttachedHarnessHost{}
		bindings := &mcpAttachedBindings{
			hosts:  map[sidecar.Id]*sidecar.AttachedHarnessHost{network: host},
			relays: map[*McpSession]*sidecar.AttachedHarnessRelay{session: relay},
		}
		return bindings, bindings.observe(host, relay, &sidecar.AttachedHarnessHook{}, ingest), session, release
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	left := *sidecar.DefaultSidecarSettings().Ingest
	bindings, observation, session, release := open(&left)
	observation.start(gone, left.HookExitTimeout)
	select {
	case <-observation.done:
		t.Fatal("the registration ended with the hook that reported it")
	default:
	}
	// the hook's own bound passes with its caller still there
	next := bindings.observe(observation.host, observation.relay, &sidecar.AttachedHarnessHook{}, &left)
	next.start(t.Context(), time.Nanosecond)
	close(release)
	<-next.done
	if session.attachedClosed || bindings.relays[session] != observation.relay || observation.queue.ctx.Err() != nil {
		t.Fatal("a session was withdrawn because its hook did not wait")
	}
	// a registration past its own bound withdraws the session
	late := left
	late.AttachedObserveTimeout = time.Nanosecond
	bindings, observation, session, release = open(&late)
	close(release)
	observation.start(t.Context(), late.HookExitTimeout)
	<-observation.done
	if !session.attachedClosed || len(bindings.relays) != 0 || len(bindings.observations) != 0 {
		t.Fatal("a registration past its bound kept its session")
	}
}
