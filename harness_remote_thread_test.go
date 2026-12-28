//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// An old reader rejects the version before attempting inbox delivery.
// A new reader reserves only well-formed, individually addressed messages.
func TestHarnessManagementMessageVersion(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	subject := harnessManagementSubject(HarnessRpcFollowUp, env.fix.AgentId, NewId(), []byte("session"))
	args := &AgentSendArgs{Person: true, To: "fix", Body: "resume", Subject: subject}
	if _, err := env.phone.Send(t.Context(), args); !errors.Is(err, ErrAgentMessageInvalid) {
		t.Fatalf("ordinary send: %v", err)
	}
	args.management = true
	sent, err := env.phone.Send(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	data, err := EncodeAgentMessage(sent.Message, env.world.settings)
	if err != nil || !bytes.Contains(data, []byte(`"v":2`)) {
		t.Fatalf("management version: %v", err)
	}
	for _, replace := range [][2]string{
		{`"v":2`, `"v":1`}, {"ur:manage:1:", "other:"}, {"ur:manage:1:", "ur:manage:2:"},
		{"follow_up:", "abort:"}, {"follow_up:", "follow_up:0"}, {`"kind":"message"`, `"kind":"reply"`},
		{subject, strings.ToUpper(subject)},
	} {
		changed := bytes.Replace(data, []byte(replace[0]), []byte(replace[1]), 1)
		if _, err := ParseAgentMessage(changed, env.world.settings); !errors.Is(err, ErrAgentMessageInvalid) {
			t.Fatalf("accepted %q: %v", replace, err)
		}
	}
	broadcast := *sent.Message
	broadcast.To = nil
	if _, err := EncodeAgentMessage(&broadcast, env.world.settings); !errors.Is(err, ErrAgentMessageInvalid) {
		t.Fatalf("accepted broadcast: %v", err)
	}
	normal := *sent.Message
	normal.Subject = "ordinary"
	encoded, err := EncodeAgentMessage(&normal, env.world.settings)
	if err != nil || !bytes.Contains(encoded, []byte(`"v":1`)) {
		t.Fatalf("ordinary changed: %v", err)
	}
}

// Neither watch order nor a reopened run makes a reserved message an
// ordinary inbox prompt. Only the link intake sees the message, and the
// same durable claim gates repeated deliveries and restart.
func TestHarnessManagementWatchAndUntaken(t *testing.T) {
	env := newTestAgentDeliverEnv(t)
	delivery := newTestAgentsDelivery("fix")
	ordinary := newTestAgentsWatch(t, env.laptop, &AgentWatchArgs{Agents: []AgentName{"fix"}, Delivery: delivery})
	subject := harnessManagementSubject(HarnessRpcPrompt, env.fix.AgentId, NewId(), []byte("live"))
	sent, err := env.phone.Send(t.Context(), &AgentSendArgs{Person: true, To: "fix", Body: "only once", Subject: subject, management: true})
	if err != nil {
		t.Fatal(err)
	}
	ordinary.pass(t)
	if len(delivery.drain()) != 0 {
		t.Fatal("ordinary watcher consumed management message")
	}
	assertAbsent := func(client *AgentsClient) {
		t.Helper()
		messages, err := client.Untaken(t.Context(), &AgentUntakenArgs{Agent: "fix"})
		if err != nil || len(messages) != 0 {
			t.Fatalf("ordinary replay: %d, %v", len(messages), err)
		}
	}
	assertAbsent(env.laptop)
	seen := make(chan AgentMessageId, 1)
	observe := func(ctx context.Context, read *AgentMessageRead) {
		taken := &agentsStoreTaken{client: env.laptop}
		if taken.claimManagement("fix", read.Message.Thread, read.Message.Id) {
			seen <- read.Message.Id
		}
	}
	manage := newTestAgentsWatch(t, env.laptop, &AgentWatchArgs{Agents: []AgentName{"fix"}, management: observe})
	if len(seen) != 1 || <-seen != sent.Message.Id {
		t.Fatal("no management delivery")
	}
	manage.watch.Poke()
	manage.pass(t)
	if len(seen) != 0 {
		t.Fatal("second delivery on replay")
	}
	restarted := env.world.client(env.world.laptop)
	assertAbsent(restarted)
	if (&agentsStoreTaken{client: restarted}).claimManagement("fix", sent.Message.Thread, sent.Message.Id) {
		t.Fatal("restart lost durable take")
	}
	if _, err := env.phone.Send(t.Context(), &AgentSendArgs{Person: true, To: "fix", Body: "ordinary"}); err != nil {
		t.Fatal(err)
	}
	ordinary.pass(t)
	if len(delivery.drain()) != 1 {
		t.Fatal("ordinary message did not reach ordinary watcher")
	}
}

// Connect the SSH device fixtures to the same simulated repository and
// durable run store. Both devices independently authenticate each other.
func testHarnessManagementHost(t *testing.T, world *testSshDevices, requested bool) (*testAgentCardsWorld, *AgentsClient, *AgentsClient, *AgentRegistration) {
	t.Helper()
	cards := newTestAgentCardsWorld(t)
	cards.settings.WatchPassMinInterval = 0
	caller, host := world.local.device, world.server.local.device
	cards.members[caller], cards.members[host] = cards.member, cards.member
	if requested {
		cards.members[caller] = cards.otherMember
	}
	cards.consented[caller], cards.consented[host] = true, true
	source, target := cards.client(caller), cards.client(host)
	for _, client := range []*AgentsClient{source, target} {
		if _, err := client.RegisterMe(t.Context(), &AgentRegisterMeArgs{Harness: "ur 1.0"}); err != nil {
			t.Fatal(err)
		}
	}
	registration, err := target.Register(t.Context(), &AgentRegisterArgs{Name: "fix", Harness: "ur 1.0", Model: "local-gemma"})
	if err != nil {
		t.Fatal(err)
	}
	h := world.server.target
	h.stamper = newHarnessEventStamper()
	h.subscribers = newHarnessSubscribers(h.settings, h.log)
	// a running agent's id is not its card's, and it has no status before its first turn
	registration.AgentId = NewId()
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run := newHarnessTestRun(t, runs, &HarnessRunArgs{AgentId: registration.AgentId})
	world.agent = testHarnessManageAgent(h, registration.AgentId, run.Id(), "fix", "local-gemma")
	world.agent.run = run
	world.agent.subscribers = newHarnessSubscribers(h.settings, h.log)
	h.agents = map[Id]*harnessAgent{registration.AgentId: world.agent}
	attach := func(identity *sshDeviceIdentity, client *AgentsClient) {
		identity.core = &Sidecar{}
		identity.core.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
			{registration: &sidecarComputeRegistration{name: agentsComponentName}, component: client},
			{registration: &sidecarComputeRegistration{name: harnessGuestAnswersName}, component: newTestGuestAnswers(t).harnessGuestAnswers},
		}})
	}
	attach(world.local, source)
	attach(world.server.local, target)
	return cards, source, target, registration
}

// The agent is in a turn, so what a person writes to it waits in its queue. At rest it would begin a turn of its own.
func testHarnessAtWork(agent *harnessAgent) {
	agent.stateLock.Lock()
	defer agent.stateLock.Unlock()
	agent.running = true
}

// The actual encrypted connection uses a device-authenticated management
// link and a separate signed push. A busy prompt never becomes a follow-up.
func TestHarnessManagementThreadOverSsh(t *testing.T) {
	world := newTestSshDevices(t)
	_, _, target, registration := testHarnessManagementHost(t, world, false)
	ctx, conn, done := world.connect(t)
	args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	// at work, so that what comes is queued and starts no run
	world.agent.stateLock.Lock()
	world.agent.running = true
	world.agent.stateLock.Unlock()
	id := registration.AgentId
	testHarnessAtWork(world.agent)
	if _, err := session.ManageAgent(ctx, id, HarnessRpcSteer, "review the patch"); err != nil {
		t.Fatal(err)
	}
	if _, err := session.ManageAgent(ctx, id, HarnessRpcFollowUp, "then check"); err != nil {
		t.Fatal(err)
	}
	if _, err := session.ManageAgent(ctx, id, HarnessRpcPrompt, "busy"); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("busy prompt: %v", err)
	}
	session.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(world.agent.steering) != 1 || world.agent.steering[0].text != "review the patch" || !world.agent.steering[0].origin.Trusted() ||
		len(world.agent.followUps) != 1 || world.agent.followUps[0].text != "then check" || world.agent.Run().Tainted() {
		t.Fatal("changed or repeated instructions")
	}
	threads, err := target.Threads(ctx, registration.InboxRepoId)
	if err != nil || len(threads) != 3 {
		t.Fatalf("messages: %d, %v", len(threads), err)
	}
	taken := &agentsStoreTaken{client: target}
	for _, thread := range threads {
		list, err := target.Thread(ctx, registration.InboxRepoId, thread)
		if err != nil || len(list.Messages) != 1 {
			t.Fatalf("thread: %v", err)
		}
		m := list.Messages[0].Message
		if yes, err := taken.Taken("fix", thread, m.Id); err != nil || !yes {
			t.Fatalf("missing durable claim: %v", err)
		}
	}
}

// An agent whose card names no repo, as an enclave's does while the network's log takes none from an enclave, hears its
// person over the same link: the signed message stands in the member's shared inbox, addressed to that agent.
func TestHarnessManagementThreadWithoutAnAgentRepo(t *testing.T) {
	world := newTestSshDevices(t)
	_, source, target, registration := testHarnessManagementHost(t, world, false)
	place, err := target.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	card := *registration.Card
	card.AgentRepo = Id{}
	if _, err := target.writeCard(t.Context(), place, &card, registration.CardVersion); err != nil {
		t.Fatal(err)
	}
	ctx, conn, done := world.connect(t)
	args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	testHarnessAtWork(world.agent)
	if _, err := session.ManageAgent(ctx, registration.AgentId, HarnessRpcSteer, "review the patch"); err != nil {
		t.Fatal(err)
	}
	session.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(world.agent.steering) != 1 || world.agent.steering[0].text != "review the patch" || !world.agent.steering[0].origin.Trusted() ||
		world.agent.Run().Tainted() {
		t.Fatal("the instruction did not reach the agent as its person's")
	}
	threads, err := source.Threads(t.Context(), place.agentsRepoId)
	if err != nil || len(threads) != 1 {
		t.Fatalf("the shared inbox holds %d threads, %v", len(threads), err)
	}
}

// A requested grantee cannot learn the address through the grant.
// An independently verified exact deposit stays untrusted at the target.
func TestHarnessManagementThreadDeposited(t *testing.T) {
	world, _, sign := testSshRequested(t)
	cards, _, target, registration := testHarnessManagementHost(t, world, true)
	ctx, conn, done := world.connect(t)
	args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	address := AgentAddress{MemberId: cards.member, Name: "fix", RepoId: registration.InboxRepoId}
	id, run := registration.AgentId, world.agent.Run().Id()
	if _, err := session.ManageAgent(ctx, id, HarnessRpcSteer, "missing address"); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("grant supplied address")
	}
	if err := session.ManageAddressedAgent(ctx, id, run, address, HarnessRpcFollowUp, "forbidden"); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("cross-member follow up")
	}
	if err := session.ManageAddressedAgent(ctx, id, run, address, HarnessRpcSteer, "check this"); err != nil {
		t.Fatal(err)
	}
	session.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(world.agent.steering) != 1 || world.agent.steering[0].origin.Trusted() || !world.agent.Run().Tainted() {
		t.Fatal("deposited instruction reached a trusted run")
	}
	target.stateLock.Lock()
	live := len(target.managementDeposits)
	target.stateLock.Unlock()
	if live != 0 {
		t.Fatal("closed link retained deposit evidence")
	}
}

// Exercise each ordering explicitly. A disagreement after Watch has
// delivered taints the run and alarms. A second take cannot queue text.
func TestHarnessManagementThreadOrdering(t *testing.T) {
	for _, order := range []string{"command", "watch", "changed", "revoked", "reconnected", "stale run", "missing"} {
		world := newTestSshDevices(t)
		cards, source, target, registration := testHarnessManagementHost(t, world, false)
		testHarnessAtWork(world.agent)
		approved := true
		link := &sshDeviceLink{
			grant:    &sshDeviceGrant{source: AclSidecarSubject(world.local.device), target: world.server.local.device, local: world.server.local},
			header:   HarnessAttachHeader{SidecarId: world.local.device, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
			exchange: []byte("original exchange"),
		}
		server, err := NewHarnessRpcServer(world.server.target, func(_ context.Context, candidate HarnessAttachLink, peer Id, h *Harness) error {
			if !approved || candidate != link || peer != world.local.device || h != world.server.target {
				return ErrHarnessRpcRefused
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		receiver := &harnessThreadReceiver{server: server, link: link, peer: world.local.device, client: target}
		subject := harnessManagementSubject(HarnessRpcSteer, registration.AgentId, world.agent.Run().Id(), link.exchange)
		ctx := t.Context()
		sent, err := source.Send(ctx, &AgentSendArgs{management: true, Person: true, To: "fix", Subject: subject, Body: "exact"})
		if err != nil {
			t.Fatal(err)
		}
		thread, err := target.Thread(ctx, sent.RepoId, sent.Message.Thread)
		if err != nil || len(thread.Messages) != 1 {
			t.Fatalf("%s: read %v", order, err)
		}
		command := NewHarnessRpcCommand("one", HarnessRpcSteer)
		command.Origin = HarnessPersonOrigin()
		for name, value := range map[string]string{"agent": registration.AgentId.String(), "message": "exact", "text_sha256": harnessManagementDigest("exact"), "message_repo_id": agentCardIdText(sent.RepoId), "message_path": sent.Path} {
			if err := command.SetField(name, value); err != nil {
				t.Fatal(err)
			}
		}
		dispatch := func() bool {
			reply, err := server.manageExisting(ctx, link, world.local.device, command, receiver)
			return err == nil && reply != nil && reply.Success
		}
		observe := func() { receiver.observe(ctx, thread.Messages[0]) }
		switch order {
		case "watch", "changed":
			observe()
			if len(world.agent.steering) != 1 {
				t.Fatalf("%s: no first delivery", order)
			}
			if order == "changed" {
				if err := command.SetField("text_sha256", harnessManagementDigest("different")); err != nil {
					t.Fatal(err)
				}
			}
		case "revoked":
			approved = false
		case "reconnected":
			link.exchange = []byte("new exchange")
		case "stale run":
			world.agent.run = &HarnessRun{agentId: registration.AgentId, runId: NewId()}
		case "missing":
			if err := command.SetField("message_path", AgentMessagePath(sent.Message.Thread, AgentMessageId(NewId()))); err != nil {
				t.Fatal(err)
			}
		}
		want := order == "watch" || order == "command"
		if dispatch() != want || dispatch() {
			t.Fatalf("%s: wrong approval or repeated dispatch", order)
		}
		observe()
		if (len(world.agent.steering) == 1) != (want || order == "changed") || len(world.agent.steering) > 1 {
			t.Fatalf("%s: deliveries %d", order, len(world.agent.steering))
		}
		if order == "changed" && (!world.agent.Run().Tainted() || len(cards.alarms) == 0) {
			t.Fatal("changed command did not taint and alarm")
		}
	}
}
