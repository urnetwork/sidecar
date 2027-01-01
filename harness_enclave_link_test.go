//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A person's links to a session in their own cloud computer from a computer that runs ur (owner decision 1681;
// DESIGN-COMPUTE §7.10), over a real daemon socket and to an enclave that proves itself: followed, answered and its files
// opened with no unlock asked. Nobody else's enclave, no agent and no other device gets one by it. An agent that runs in a
// real enclave, and a file saved there, are the end-to-end journeys' (FILE-9, OPEN-4, HIMP-12).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A daemon that hosts the member's device with no member replica, and the member's enclave studio.
type testEnclaveLinkWorld struct {
	core    *Sidecar
	devices *testSshDevices
	host    *sshEnclaveInstance
	started *testDaemon
	person  *testLinkPerson
	record  *testLinkRecord
	// Count only accepted links. A flow check can run repeatedly per link.
	dials atomic.Int32
	last  atomic.Pointer[testSshDeviceConn]
}

func newTestEnclaveLinkWorld(t *testing.T) *testEnclaveLinkWorld {
	t.Helper()
	world := &testEnclaveLinkWorld{person: &testLinkPerson{}, record: &testLinkRecord{}}
	world.core, world.devices, world.host = newTestSshCommandCore(t)
	testHarnessManagementHost(t, world.devices, false)
	world.devices.accepted = func(conn *testSshDeviceConn) {
		world.last.Store(conn)
		world.dials.Add(1)
	}
	requireTestDaemonMemberScope(t, world.core, world.devices.net.member)
	clock := newHarnessTestClock()
	clock.now = time.UnixMilli(world.devices.net.timeMs)
	world.core.clock = clock
	world.started = startTestDaemon(t, nil)
	source := harnessDaemonSourceOver(world.started.daemon.Sidecars)
	source.linkRecord = world.record.writer
	source.askLink = func() harnessLinkAsk { return world.person.ask }
	for _, method := range slices.Concat(harnessDaemonMethods(source), DaemonFileEditorMethods(world.started.daemon.Sidecars)) {
		if err := world.started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if err := world.started.daemon.AddSidecar(world.devices.net.networkId, world.core); err != nil {
		t.Fatal(err)
	}
	return world
}

// One operation on harness, view "" to open one.
func (self *testEnclaveLinkWorld) call(t *testing.T, client *DaemonClient, harness string, operation string, view string, args any) (*HarnessRemoteReply, error) {
	t.Helper()
	params := testJoinParams(t, harness, view, operation, args)
	params.Network = self.devices.net.networkId.String()
	reply := &HarnessRemoteReply{}
	err := client.Call(t.Context(), HarnessDaemonMethodRemote, params, true, reply)
	return reply, err
}

// Opens the agent's session in the enclave, which is refused to nobody here.
func (self *testEnclaveLinkWorld) attach(t *testing.T, client *DaemonClient) string {
	t.Helper()
	reply, err := self.call(t, client, "enclave:studio", "attach", "", map[string]string{"session": self.devices.agent.run.Id().String()})
	if err != nil || reply.View == "" || reply.Agent != self.devices.agent.id.String() {
		t.Fatalf("the attached session: %+v, %v", reply, err)
	}
	return reply.View
}

// The card of the file at path in the enclave, as the person's app or terminal asks for it.
func (self *testEnclaveLinkWorld) card(t *testing.T, client *DaemonClient, path string) *FileCard {
	t.Helper()
	answer := &FileEditorAnswer{}
	if err := client.Call(t.Context(), "files.card", map[string]string{
		"network": self.devices.net.networkId.String(), "host": "enclave:studio", "path": path,
	}, true, answer); err != nil || answer.Card == nil || len(answer.Card.Cards) != 1 {
		t.Fatalf("the card of %s: %+v, %v", path, answer.Card, err)
	}
	return answer.Card.Cards[0]
}

// Waits until view shows an event of the agent's.
func (self *testEnclaveLinkWorld) awaitEvent(t *testing.T, client *DaemonClient, harness string, view string) {
	t.Helper()
	awaitTestState(t, "an event of the agent in the enclave", func() bool {
		reply, err := self.call(t, client, harness, "events", view, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(reply.Events) == 0 {
			return false
		}
		event := &HarnessEvent{}
		if err := json.Unmarshal(reply.Events[0], event); err != nil || event.Agent != self.devices.agent.id.String() || event.Enclave != harness {
			t.Fatalf("the event: %+v, %v", event, err)
		}
		return true
	})
}

// The files of a real workspace under the agent that the enclave's Harness runs.
type testEnclaveLinkFiles struct {
	core    *Sidecar
	agentId Id
}

func (self *testEnclaveLinkFiles) FileSessionHandler(Id) func(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	return self.core.FileSessionHandler(self.agentId)
}

// While the policy of the log's newest statement isn't installed, as where this release can't install it, the person's own
// enclave opens at once, on a clock that stands still, and shows no word on its tier. A new task there waits for the policy.
func TestDaemonOpensTheMembersEnclaveBeforeItsPolicyStands(t *testing.T) {
	world := newTestEnclaveLinkWorld(t)
	network := world.devices.net
	network.consentedMember("newcomer")
	world.core.ConfigFollower().Client().position.Set(network.n)
	if !world.core.computePolicyInstalling() {
		t.Fatal("the newest statement's policy stands")
	}
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	if _, err := world.call(t, client, "enclave:studio", "manage", "", nil); err != nil {
		t.Fatalf("its management: %v", err)
	}
	world.attach(t, client)
	if list, err := world.listLive(t, client, "studio"); err != nil || len(list.Harnesses) != 1 || !list.Harnesses[0].Live || list.Harnesses[0].TierOff {
		t.Fatalf("its list: %+v, %v", list, err)
	}
	provider, label := world.host.result.GetProvider(), ComputeLabel(world.host.result.GetLabel())
	left, leave := context.WithCancel(t.Context())
	leave()
	if _, err := world.core.enclaveTierAllowed(left, provider, label); !errors.Is(err, ErrComputePolicyUnread) {
		t.Errorf("a new task that nobody waits for any more: %v", err)
	}
	testFollowStatements(t, world.core, network)
	if _, err := world.core.enclaveTierAllowed(t.Context(), provider, label); err != nil {
		t.Errorf("a new task once the policy stands: %v", err)
	}
}

// The person follows and answers a session in their enclave and is asked for no unlock. The link is in this computer's
// record, and another connection has no use of its view.
func TestDaemonOpensASessionInTheMembersEnclave(t *testing.T) {
	world := newTestEnclaveLinkWorld(t)
	testJoinLease(t, world.devices)
	world.devices.agent.running = true
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	managed, err := world.call(t, client, "enclave:studio", "manage", "", nil)
	if err != nil || managed.View == "" || len(managed.Agents) != 1 || managed.Agents[0].Id != world.devices.agent.id {
		t.Fatalf("the enclave's agents: %+v, %v", managed, err)
	}
	receipt := world.record.receipts[0]
	if !slices.Equal(receipt.GetOwner(), world.host.device.Bytes()) || len(receipt.GetPeers()) != 1 ||
		!slices.Equal(receipt.GetPeers()[0], world.devices.net.sponsorDevice.sidecarId.Bytes()) || receipt.GetSshUser() != "agent" {
		t.Errorf("the link in the record: %v", receipt)
	}

	attached := world.attach(t, client)
	agent := world.devices.agent.id.String()
	if _, err := world.call(t, client, "enclave:studio", "watch", attached, &HarnessWatchOptions{Agents: []string{agent}, Level: "all"}); err != nil {
		t.Fatal(err)
	}
	if err := world.devices.server.target.Emit(world.devices.agent.id, NewHarnessEvent(HarnessEventMessageUpdate)); err != nil {
		t.Fatal(err)
	}
	world.awaitEvent(t, client, "enclave:studio", attached)

	// a session names its holder by the enclave's own sidecar, and an app joins it by that name
	holder := "device:" + world.host.device.String()
	joined, err := world.call(t, client, holder, "join", "", map[string]string{"session": world.devices.agent.run.Id().String()})
	if err != nil || !joined.Joined || joined.Agent != agent {
		t.Fatalf("the joined session: %+v, %v", joined, err)
	}
	if _, err := world.call(t, client, holder, "command", joined.View, &HarnessRemoteCommand{Agent: agent, Mode: HarnessRpcPrompt, Text: "review when ready"}); err != nil {
		t.Fatalf("an answer to the agent: %v", err)
	}
	if steering, follow := world.devices.agent.queues(); len(steering) != 0 || !slices.Equal(follow, []string{"review when ready"}) {
		t.Errorf("the agent has %q and %q", steering, follow)
	}

	if _, err := world.call(t, dialTestDaemon(t, world.started, DaemonModeControl), "enclave:studio", "events", attached, nil); err == nil {
		t.Error("another connection reads the first one's view")
	}
	if count := world.person.askedCount(); count != 0 {
		t.Errorf("the person was asked %d times", count)
	}
}

// The enclave's Harness serves the files of its sessions, here those of a workspace with notes.md.
func (self *testEnclaveLinkWorld) serveFiles(t *testing.T) {
	t.Helper()
	files, _, agentId := testFileEditorHost(t)
	self.devices.server.editor = &testEnclaveLinkFiles{core: files, agentId: agentId}
	self.devices.server.target.container = struct{ HarnessContainer }{}
}

// The files of a session in the enclave are open while the person has it attached, in its workspace alone, and to their
// other calls of the daemon too. A session that is only listed or joined opens none.
func TestDaemonOpensTheFilesOfAnAttachedEnclaveSession(t *testing.T) {
	world := newTestEnclaveLinkWorld(t)
	world.serveFiles(t)
	testJoinLease(t, world.devices)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	shut := func(when string) {
		t.Helper()
		if card := world.card(t, client, "notes.md"); card.ReadOnly != "studio is offline" || card.Preview != "" {
			t.Errorf("%s the card says %+v", when, card)
		}
		if _, err := world.core.fileSession("enclave:studio"); !errors.Is(err, ErrFileHostAway) {
			t.Errorf("%s the enclave's files are open: %v", when, err)
		}
	}
	shut("before any session")
	if _, err := world.call(t, client, "enclave:studio", "manage", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := world.call(t, client, "device:"+world.host.device.String(), "join", "", map[string]string{"session": world.devices.agent.run.Id().String()}); err != nil {
		t.Fatal(err)
	}
	shut("with its agents listed and a session joined")

	view := world.attach(t, client)
	other := dialTestDaemon(t, world.started, DaemonModeControl)
	for _, caller := range []*DaemonClient{client, other} {
		if card := world.card(t, caller, "notes.md"); card.Preview != "before" || card.Location != "enclave:studio" || card.ReadOnly != "" {
			t.Errorf("the attached session's card says %+v", card)
		}
	}
	for _, path := range []string{"/etc/passwd", "../private"} {
		if err := client.Call(t.Context(), "files.card", map[string]string{
			"network": world.devices.net.networkId.String(), "host": "enclave:studio", "path": path,
		}, true, nil); err == nil {
			t.Errorf("%s outside the session's workspace has a card", path)
		}
	}
	// the terminal beside the app has the session too, and leaves it first
	second := world.attach(t, other)
	if _, err := world.call(t, other, "enclave:studio", "unmanage", second, nil); err != nil {
		t.Fatal(err)
	}
	if card := world.card(t, client, "notes.md"); card.Preview != "before" {
		t.Errorf("the app's session has no files once the terminal's ended: %+v", card)
	}
	if _, err := world.call(t, client, "enclave:studio", "unmanage", view, nil); err != nil {
		t.Fatal(err)
	}
	shut("once the session is left")
	if count := world.person.askedCount(); count != 0 {
		t.Errorf("the person was asked %d times", count)
	}
}

// The settings of a running agents' enclave theirs with an id of its own, which name this member's network and device as
// those of the person's own enclaves do.
func testEnclaveSettingsOfTheirs(t *testing.T, network *testEnclaveNet) *EnclaveSettingsFile {
	t.Helper()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	_, provision := testEnclaveBootstrap(t)
	provision.EnclaveId, provision.NetworkId, provision.SidecarId = NewEnclaveId(), network.networkId, network.sponsorDevice.sidecarId
	bootstrap, err := NewEnclaveBootstrap(provision, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	file.Name, file.EnclaveId, file.Incarnations[0].Bootstrap = "theirs", provision.EnclaveId, bootstrap
	return file
}

// Another member's enclave and one of another network open to nobody through the daemon: by their own name, by one that
// the person's vault gives them, and by their sidecar. Nobody is asked, and nothing is dialed.
func TestDaemonOpensNoOtherEnclave(t *testing.T) {
	for what, admit := range map[string]func(net *testEnclaveNet, enclaveId Id) Id{
		"a teammate's enclave": func(net *testEnclaveNet, enclaveId Id) Id {
			teammate, device := net.consentedMember("teammate")
			incarnation := net.incarnation("teammate's agents")
			net.mustPost(device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, teammate, enclaveId))
			return incarnation.sidecarId
		},
		"another network's enclave": func(*testEnclaveNet, Id) Id { return NewId() },
	} {
		t.Log(what)
		func() {
			world := newTestEnclaveLinkWorld(t)
			network := world.devices.net
			file := testEnclaveSettingsOfTheirs(t, network)
			sidecarId := admit(network, file.EnclaveId)
			testFollowStatements(t, world.core, network)
			client := dialTestDaemon(t, world.started, DaemonModeControl)
			planner, threads := world.newPlanner(t), &harnessSidecarThreads{sidecar: world.core}
			refused := func(when string) {
				t.Helper()
				if list, err := world.core.DaemonHarnessSnapshot(t.Context(), "theirs", true); err == nil && (len(list.Harnesses) != 1 ||
					list.Harnesses[0].Live || len(list.Harnesses[0].Agents) != 0) {
					t.Errorf("%s: its agents are listed: %+v", when, list.Harnesses)
				}
				if err := planner.launch(t, "enclave:theirs"); err == nil || len(planner.came) != 0 {
					t.Errorf("%s: an agent started one there: %v, %v", when, planner.came, err)
				}
				if link, err := world.core.openProgramEnclave(t.Context(), &ProgramRunArgs{Enclave: "theirs", Confirmed: true, enclaveHost: world.core}); err == nil {
					link.Close()
					t.Errorf("%s: a program's start has a link", when)
				}
				if answer, err := threads.threadAct(t.Context(), sidecarId, NewId(), &HarnessRemoteThread{Run: NewId()}); err == nil {
					t.Errorf("%s: a thread there was decided: %s", when, answer)
				}
				session := map[string]string{"session": world.devices.agent.run.Id().String()}
				for _, open := range []struct {
					harness   string
					operation string
					args      any
				}{
					{harness: "enclave:theirs", operation: "manage"},
					{harness: "enclave:theirs", operation: "attach", args: session},
					{harness: "device:" + sidecarId.String(), operation: "manage"},
					{harness: "device:" + sidecarId.String(), operation: "attach", args: session},
					{harness: "device:" + sidecarId.String(), operation: "join", args: session},
				} {
					if reply, err := world.call(t, client, open.harness, open.operation, "", open.args); err == nil {
						t.Errorf("%s: %s of %s opened %+v", when, open.operation, open.harness, reply)
					}
				}
				if world.core.isOwnAgentsEnclave(sidecarId) {
					t.Errorf("%s: it counts as the person's own", when)
				}
			}
			refused(what + " named nowhere")
			store, err := world.core.EnclaveSettingsStore()
			if err != nil {
				t.Fatal(err)
			}
			place, err := store.place()
			if err != nil {
				t.Fatal(err)
			}
			file.Incarnations[0].SidecarId = &sidecarId
			data, err := MarshalEnclaveSettingsFile(file, DefaultEnclaveSettings())
			if err != nil {
				t.Fatal(err)
			}
			directory := store.args.Vault(place.vaultId).(*testEnclaveDirectory)
			directory.save(t, network.sponsorDevice.sidecarId, file.EnclaveId, file.Name)
			directory.put(EnclaveSettingsPath(file.EnclaveId), network.sponsorDevice.sidecarId, data)
			refused(what + " named in the person's vault")
			if world.person.askedCount() != 0 || world.dials.Load() != 0 {
				t.Errorf("%s: asked %d times, and gave the enclave %d links", what, world.person.askedCount(), world.dials.Load())
			}
			// the person's own still opens beside it
			if _, err := world.call(t, client, "enclave:studio", "manage", "", nil); err != nil {
				t.Errorf("the person's own enclave beside %s: %v", what, err)
			}
		}()
	}
}

// An agent's program opens none, whatever it says that a person confirmed, and has none of the files that the person has
// open.
func TestDaemonOpensNoEnclaveForAnAgent(t *testing.T) {
	world := newTestEnclaveLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	if err := client.Call(t.Context(), HarnessDaemonMethodRemote, &HarnessRemoteParams{
		Network: world.devices.net.networkId.String(), Operation: "manage", Harness: "enclave:studio",
	}, false, nil); err == nil {
		t.Error("an unconfirmed call opened the enclave")
	}
	world.attach(t, client)
	if list, err := world.listLive(t, client, "studio"); err != nil || len(list.Harnesses) != 1 || !list.Harnesses[0].Live {
		t.Fatalf("the person's own list: %+v, %v", list, err)
	}
	dials := world.dials.Load()
	peer := world.last.Load()
	if dials < 1 || peer == nil {
		t.Fatal("the person's attachment made no link")
	}
	// Force the periodic recheck in the interval under observation.
	if _, _, err := world.devices.server.flow(t.Context(), peer); err != nil {
		t.Fatalf("checking the attached flow, %v", err)
	}
	process, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	runs, err := world.core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(t.Context(), &RunFile{RunId: NewId(), Harness: "fixture", ProcessId: os.Getpid(), ProcessStartMillis: process.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	_, err = world.call(t, client, "enclave:studio", "manage", "", nil)
	requireTestDaemonRefusal(t, err, ErrDaemonMethodPersonOnly)
	_, err = world.listLive(t, client, "studio")
	requireTestDaemonRefusal(t, err, ErrDaemonMethodPersonOnly)
	if err := client.Call(t.Context(), "files.card", map[string]string{
		"network": world.devices.net.networkId.String(), "host": "enclave:studio", "path": "notes.md",
	}, true, nil); err == nil {
		t.Error("an agent's program has the card of a file in the enclave")
	}
	if count := world.dials.Load(); count != dials {
		t.Errorf("an agent's program gave the enclave %d links", count-dials)
	}
}

// Its links end with a lock and once this computer is no longer the person's, and the files of its sessions with them.
func TestDaemonEnclaveLinksEndWithTheSignIn(t *testing.T) {
	for what, end := range map[string]func(t *testing.T, world *testEnclaveLinkWorld){
		"a lock": func(t *testing.T, world *testEnclaveLinkWorld) {
			world.core.instance.Lock()
			awaitTestState(t, "the end of the management link and of the session's", func() bool {
				_, closed := world.record.counts()
				return closed == 2
			})
		},
		"this computer's removal": func(t *testing.T, world *testEnclaveLinkWorld) {
			network := world.devices.net
			network.mustPost(network.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				network.revocation(network.sponsorDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			testFollowStatements(t, world.core, network)
		},
	} {
		t.Log(what)
		func() {
			world := newTestEnclaveLinkWorld(t)
			world.serveFiles(t)
			client := dialTestDaemon(t, world.started, DaemonModeControl)
			view := world.attach(t, client)
			if card := world.card(t, client, "notes.md"); card.Preview != "before" {
				t.Fatalf("before %s: the session's card says %+v", what, card)
			}
			end(t, world)
			if _, err := world.call(t, client, "enclave:studio", "events", view, nil); err == nil {
				t.Errorf("after %s: the view is read still", what)
			}
			answer := &FileEditorAnswer{}
			if err := client.Call(t.Context(), "files.card", map[string]string{
				"network": world.devices.net.networkId.String(), "host": "enclave:studio", "path": "notes.md",
			}, true, answer); err == nil && answer.Card != nil && slices.ContainsFunc(answer.Card.Cards, func(card *FileCard) bool { return card.Preview != "" }) {
				t.Errorf("after %s: the session's files are read still: %+v", what, answer.Card.Cards)
			}
			if _, err := world.call(t, client, "enclave:studio", "attach", "", map[string]string{"session": world.devices.agent.run.Id().String()}); err == nil {
				t.Errorf("after %s: the session opens again", what)
			}
		}()
	}
}

// A permission for the person's own enclaves opens no device, and one for a device no enclave, whatever name is asked for.
// Neither is even asked whether it answers.
func TestLinkPermitsOpenTheirOwnKindAlone(t *testing.T) {
	enclaves := newTestEnclaveLinkWorld(t)
	devices := newTestDaemonLinkWorld(t)
	remote, err := sidecarComputeComponent[remoteHarnessComponent](devices.core, remoteHarnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	asked, observe := 0, remote.current().Observe
	remote.current().Observe = func(ctx context.Context, target RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
		asked++
		return observe(ctx, target)
	}
	permit := func(core *Sidecar, ownEnclaves bool) *harnessLinkPermit {
		return &harnessLinkPermit{life: t.Context(), capture: core.captureEnclaveCommandScope, current: func() bool { return true },
			opened: func(*HarnessRemoteSession) error { return nil }, ownEnclaves: ownEnclaves}
	}
	if _, err := devices.core.openRemoteHarnessAs(t.Context(), permit(devices.core, true), devices.name, Id{}); !errors.Is(err, ErrRemoteHarnessUnavailable) {
		t.Errorf("a device by a permission for enclaves: %v", err)
	}
	if _, err := enclaves.core.openRemoteHarnessAs(t.Context(), permit(enclaves.core, false), "enclave:studio", Id{}); !errors.Is(err, ErrRemoteHarnessUnavailable) {
		t.Errorf("an enclave by a permission for a device: %v", err)
	}
	if _, err := enclaves.core.importTalkTarget(t.Context(), permit(enclaves.core, false), ProgramImportTalk{}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Errorf("an import's agent by a permission for a device: %v", err)
	}
	if asked != 0 || devices.dials.Load() != 0 || enclaves.dials.Load() != 0 {
		t.Errorf("the device was asked %d times and dialed %d times, and the enclave checked %d connections",
			asked, devices.dials.Load(), enclaves.dials.Load())
	}
}

// An enclave that the person has a session in shows its free capacity to this computer's own agents, as in an app and as
// their other device does (harness_device_link_hosts_test.go), and to no connected harness's. Managing it shows none, and
// it ends with the session. That a step of a plan goes there isn't said here: stepTargets leaves cloud computers out.
func TestDaemonEnclaveSessionShowsItsCapacityToOwnAgents(t *testing.T) {
	world := newTestEnclaveLinkWorld(t)
	local := testHarnessHostSample(world.core.clock, world.devices.local.device)
	harness := testHarnessHostPool(t, world.core.clock, &local)
	component := &sidecarHarness{sidecar: world.core, harness: harness}
	component.addOnce.Do(func() {})
	testAddComputeEntries(world.core, testAreasEntry(harnessComponentName, component))
	remote, err := sidecarComputeComponent[remoteHarnessComponent](world.core, remoteHarnessComponentName)
	if err != nil || remote.current().scheduler == nil {
		t.Fatalf("no host could show its capacity here: %v", err)
	}
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	capacity := func() (HarnessHostSource, bool) {
		source, ok := harness.hosts.sourceSnapshot()[world.host.device]
		return source, ok
	}
	if _, err := world.call(t, client, "enclave:studio", "manage", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := capacity(); ok {
		t.Error("the managed enclave shows its capacity")
	}
	view := world.attach(t, client)
	source, ok := capacity()
	if !ok || !source.Enclave || !source.Allowed(t.Context()) || !source.takesStepsOf(&harnessAgent{}) {
		t.Fatalf("the enclave's capacity: %t, %+v", ok, source)
	}
	if source.takesStepsOf(&harnessAgent{sessionElsewhere: true}) || source.takesStepsOf(&harnessAgent{driver: &testDaemonLinkDriver{}}) {
		t.Error("a connected harness's agent sees the capacity")
	}
	if _, err := world.call(t, client, "enclave:studio", "unmanage", view, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := capacity(); ok || source.Allowed(t.Context()) {
		t.Error("the enclave's capacity outlived the session")
	}
}
