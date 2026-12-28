//go:build !ios_extension && !sidecar_http && !js

// A person's text for a paired device's agent (DESIGN-COMPUTE §7.10, §12.5; HOME-2, BOT-5): it reaches the agent over
// the management link, signed for that link, operation, agent, run, place and text, and nothing else is taken for it.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Gives the paired laptop's agent a run of its own, as a launched one has.
func (self *testSshPaired) running(t *testing.T) {
	t.Helper()
	h := self.harness
	h.stamper = newHarnessEventStamper()
	h.subscribers = newHarnessSubscribers(h.settings, h.log)
	id := NewId()
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, &HarnessRunArgs{AgentId: id})
	self.agent = testHarnessManageAgent(h, id, run.Id(), "editor", "fixture/example")
	self.agent.run = run
	self.agent.subscribers = newHarnessSubscribers(h.settings, h.log)
	h.agents = map[Id]*harnessAgent{id: self.agent}
}

// The queued texts, steering first, each with whose it is.
func (self *testSshPaired) queued() (texts []string, origins []*HarnessOrigin) {
	self.agent.stateLock.Lock()
	defer self.agent.stateLock.Unlock()
	for _, queue := range [][]*harnessQueued{self.agent.steering, self.agent.followUps} {
		for _, queued := range queue {
			texts = append(texts, queued.text)
			origins = append(origins, queued.origin)
		}
	}
	return texts, origins
}

// A person's text reaches an agent of a paired device as the person's own. A prompt for an agent at work is refused and
// queued nowhere, and the link takes the next text.
func TestHarnessPersonTextReachesAPairedDevicesAgent(t *testing.T) {
	paired := newTestSshPaired(t)
	paired.running(t)
	// the config here is this device's own, so it is the laptop that sends and this device that holds it to its pairing
	local, ctx, conn, _ := paired.connect(t, paired.laptop, "laptop ssh", paired.net.owner, "own ssh")
	args, err := local.openSession(ctx, conn, paired.net.owner.sidecarId, Id{}, testSshPairedSign(paired.laptop))
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, text := range []struct{ operation, text string }{
		{operation: HarnessRpcSteer, text: "read the lease first"}, {operation: HarnessRpcFollowUp, text: "then file it"},
	} {
		if _, err := session.ManageAgent(ctx, paired.agent.id, text.operation, text.text); err != nil {
			t.Fatalf("%s: %v", text.operation, err)
		}
	}
	texts, origins := paired.queued()
	if len(texts) != 2 || texts[0] != "read the lease first" || texts[1] != "then file it" {
		t.Fatalf("the paired device's agent holds %q", texts)
	}
	for _, origin := range origins {
		if origin == nil || origin.Kind != HarnessOriginPerson || !origin.away {
			t.Fatalf("a text arrived as %+v", origin)
		}
	}
	// a prompt for an agent at work is refused and joins no queue, and the link takes the next text
	working := func(running bool) {
		paired.agent.stateLock.Lock()
		defer paired.agent.stateLock.Unlock()
		paired.agent.running = running
	}
	working(true)
	if _, err := session.ManageAgent(ctx, paired.agent.id, HarnessRpcPrompt, "while it works"); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a prompt for an agent at work: %v", err)
	}
	if texts, _ := paired.queued(); len(texts) != 2 {
		t.Fatalf("after the refused prompt the agent holds %q", texts)
	}
	if _, err := session.ManageAgent(ctx, paired.agent.id, HarnessRpcSteer, "one day more"); err != nil {
		t.Fatalf("a steer after the refused prompt: %v", err)
	}
	working(false)
	// the pairing's end is the texts' end, on the open link too
	paired.net.mustPost(paired.net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, paired.net.revocation(paired.laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED))
	if _, err := session.ManageAgent(ctx, paired.agent.id, HarnessRpcSteer, "after the unpairing"); err == nil {
		t.Fatal("an unpaired device's agent took a text")
	}
	if texts, _ := paired.queued(); len(texts) != 3 {
		t.Fatalf("after the unpairing the agent holds %q", texts)
	}
}

// Each text is taken once, at its place, for what it was signed over, and only from the paired device itself.
func TestHarnessPairedTextIsTakenOnceForWhatItWasSignedOver(t *testing.T) {
	paired := newTestSshPaired(t)
	caller, host := paired.laptop, paired.net.owner
	row := HarnessManageAgent{Id: Id{2}, Run: Id{11}}
	exchange := []byte("this link's exchange")
	link := func(source testConfigDevice) *sshDeviceLink {
		return &sshDeviceLink{
			exchange: exchange,
			header:   HarnessAttachHeader{SidecarId: source.sidecarId, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
			grant: &sshDeviceGrant{
				local: paired.identity(t, host, "own ssh"), source: AclSidecarSubject(source.sidecarId), target: host.sidecarId,
				identity: source.publicKey(),
			},
		}
	}
	command := func(source testConfigDevice, operation string, seq uint64, text string, run Id, on []byte) *HarnessRpcCommand {
		t.Helper()
		statement, err := NewHarnessAttachOrigin(&HarnessAttachOriginArgs{
			NetworkId: paired.net.networkId, SidecarId: source.sidecarId, DeviceSidecarId: host.sidecarId,
			ExchangeHash: harnessPairedTextExchange(on, operation, row.Id, run, seq, text), Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin(),
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := testSshPairedSign(source)(statement)
		if err != nil {
			t.Fatal(err)
		}
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		cmd := NewHarnessRpcCommand("text", operation)
		cmd.Origin = HarnessPersonOrigin()
		for name, value := range map[string]any{"agent": row.Id.String(), "message": text, "text_seq": seq, "text_signed": data} {
			if err := cmd.SetField(name, value); err != nil {
				t.Fatal(err)
			}
		}
		return cmd
	}
	with := func(cmd *HarnessRpcCommand, name string, value any) *HarnessRpcCommand {
		t.Helper()
		if err := cmd.SetField(name, value); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	good := func(seq uint64) *HarnessRpcCommand {
		return command(caller, HarnessRpcSteer, seq, "exact", row.Run, exchange)
	}

	open := link(caller)
	if text, ok := open.takePairedText(good(1), row); !ok || text != "exact" {
		t.Fatalf("the first text: %q, %t", text, ok)
	}
	if _, ok := open.takePairedText(good(1), row); ok {
		t.Error("the same text was taken twice")
	}
	if _, ok := open.takePairedText(good(3), row); !ok {
		t.Error("a later text was refused")
	}
	if _, ok := open.takePairedText(good(2), row); ok {
		t.Error("a text before the last one taken was taken")
	}

	another := command(caller, HarnessRpcFollowUp, 1, "exact", row.Run, exchange)
	another.Type = HarnessRpcSteer
	for what, cmd := range map[string]*HarnessRpcCommand{
		"another text":              with(good(1), "message", "changed"),
		"another place":             with(good(1), "text_seq", 2),
		"no place":                  with(good(1), "text_seq", 0),
		"another operation":         another,
		"another run":               command(caller, HarnessRpcSteer, 1, "exact", Id{12}, exchange),
		"another link":              command(caller, HarnessRpcSteer, 1, "exact", row.Run, []byte("another exchange")),
		"another device's key":      command(paired.net.sponsorDevice, HarnessRpcSteer, 1, "exact", row.Run, exchange),
		"an empty signature":        with(good(1), "text_signed", []byte{}),
		"bytes after the statement": with(good(1), "text_signed", []byte("not a statement")),
		"a further field":           with(good(1), "text_sha256", harnessManagementDigest("exact")),
	} {
		if _, ok := link(caller).takePairedText(cmd, row); ok {
			t.Errorf("%s was taken", what)
		}
	}

	// a member's own device has the stored message alone, its signature here as good as the paired one's
	sponsor := paired.net.sponsorDevice
	if _, ok := link(sponsor).takePairedText(command(sponsor, HarnessRpcSteer, 1, "exact", row.Run, exchange), row); ok {
		t.Error("a device that is not paired sent a text without a stored message")
	}
	for what, change := range map[string]func(*sshDeviceLink){
		"a requested grant":  func(l *sshDeviceLink) { l.grant.requested = []byte{1} },
		"a joined session":   func(l *sshDeviceLink) { l.joinOnly = Id{11} },
		"a command's login":  func(l *sshDeviceLink) { l.grant.login = "dana" },
		"an agent's session": func(l *sshDeviceLink) { l.header.Origin = HarnessUnknownOrigin("agent") },
	} {
		changed := link(caller)
		change(changed)
		if _, ok := changed.takePairedText(good(1), row); ok {
			t.Errorf("%s took a person's text", what)
		}
	}
}

// A text reaches the run it was signed for alone: one the agent took up while the signature was checked gets none of
// it, and neither does the agent once the caller's rights ended meanwhile.
func TestHarnessPairedTextReachesNoOtherRun(t *testing.T) {
	for what, during := range map[string]func(paired *testSshPaired) error{
		"": func(*testSshPaired) error { return nil },
		"another run": func(paired *testSshPaired) error {
			_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
			run := newHarnessTestRun(t, runs, &HarnessRunArgs{AgentId: paired.agent.id})
			paired.agent.stateLock.Lock()
			defer paired.agent.stateLock.Unlock()
			paired.agent.run = run
			return nil
		},
		"rights that ended": func(*testSshPaired) error { return ErrHarnessRpcRefused },
	} {
		paired := newTestSshPaired(t)
		paired.running(t)
		// at work, so that its run takes the text and no new one starts for it
		paired.agent.running = true
		caller, host := paired.laptop, paired.net.owner
		row, _ := paired.agent.manageListRow()
		link := &sshDeviceLink{
			exchange: []byte("this link's exchange"),
			header:   HarnessAttachHeader{SidecarId: caller.sidecarId, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
			grant: &sshDeviceGrant{
				local: paired.identity(t, host, "own ssh"), source: AclSidecarSubject(caller.sidecarId), target: host.sidecarId, identity: caller.publicKey(),
			},
		}
		statement, err := NewHarnessAttachOrigin(&HarnessAttachOriginArgs{
			NetworkId: paired.net.networkId, SidecarId: caller.sidecarId, DeviceSidecarId: host.sidecarId,
			ExchangeHash: harnessPairedTextExchange(link.exchange, HarnessRpcSteer, row.Id, row.Run, 1, "exact"), Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin(),
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := testSshPairedSign(caller)(statement)
		if err != nil {
			t.Fatal(err)
		}
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		cmd := NewHarnessRpcCommand("text", HarnessRpcSteer)
		cmd.Origin = HarnessPersonOrigin()
		for name, value := range map[string]any{"agent": row.Id.String(), "message": "exact", "text_seq": 1, "text_signed": data} {
			if err := cmd.SetField(name, value); err != nil {
				t.Fatal(err)
			}
		}
		server, err := NewHarnessRpcServer(paired.harness, func(context.Context, HarnessAttachLink, Id, *Harness) error {
			if link.textSeq == 0 {
				return nil
			}
			// the text's signature was checked and its place taken
			return during(paired)
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = server.manageExisting(t.Context(), link, caller.sidecarId, cmd, nil)
		if texts, _ := paired.queued(); (what == "") != (err == nil) || (what == "") != (len(texts) == 1) {
			t.Errorf("with %q meanwhile the agent holds %q, %v", what, texts, err)
		}
	}
}

// Between devices of one store a text goes as a stored message alone: the endpoint refuses one signed for the link.
func TestHarnessManagementRefusesALinkTextBetweenOwnDevices(t *testing.T) {
	world := newTestSshDevices(t)
	_, _, target, registration := testHarnessManagementHost(t, world, false)
	link := &sshDeviceLink{
		grant:    &sshDeviceGrant{source: AclSidecarSubject(world.local.device), target: world.server.local.device, local: world.server.local},
		header:   HarnessAttachHeader{SidecarId: world.local.device, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
		exchange: []byte("original exchange"),
	}
	server, err := NewHarnessRpcServer(world.server.target, func(context.Context, HarnessAttachLink, Id, *Harness) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	cmd := NewHarnessRpcCommand("one", HarnessRpcSteer)
	cmd.Origin = HarnessPersonOrigin()
	for name, value := range map[string]any{"agent": registration.AgentId.String(), "message": "exact", "text_seq": 1, "text_signed": []byte{1}} {
		if err := cmd.SetField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	receiver := &harnessThreadReceiver{server: server, link: link, peer: world.local.device, client: target}
	if _, err := server.manageExisting(t.Context(), link, world.local.device, cmd, receiver); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a text signed for the link: %v", err)
	}
	if len(world.agent.steering) != 0 {
		t.Fatal("the agent took it")
	}
}
