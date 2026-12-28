//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A real pair of native SSH endpoints backed by the same synthetic
// signed roster. No operating system socket or external provider.
func testHarnessRemoteControl(t *testing.T) (*Sidecar, *testSshDevices, string, *atomic.Int32, func()) {
	t.Helper()
	core, devices, name, count, detach, _ := testHarnessRemoteControlNet(t)
	return core, devices, name, count, detach
}

// testHarnessRemoteControl with the network that the calling device reads its own config of.
func testHarnessRemoteControlNet(t *testing.T) (*Sidecar, *testSshDevices, string, *atomic.Int32, func(), *testEnclaveNet) {
	t.Helper()
	core, network := testRemoteHarnessController(t)
	devices := newTestSshDevices(t)
	testHarnessManagementHost(t, devices, false)
	core.settings = testDefaultSettings()
	core.networkId = &network.networkId
	devices.roster = network
	desktop := network.admitRemoteHarnessDevice("desktop")
	network.registerRemoteHarnessKey(desktop, "desktop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	if devices.local.device != network.sponsorDevice.sidecarId || desktop.sidecarId != devices.desktop.sidecarId {
		t.Fatal("roster mismatch")
	}
	count := &atomic.Int32{}
	open := func(ctx context.Context, target RemoteHarnessTarget, id Id) (*HarnessRemoteSessionArgs, error) {
		if target.DeviceId != desktop.sidecarId || target.CallerId != devices.local.device || target.NetworkId != devices.local.network {
			return nil, ErrHarnessRpcRefused
		}
		count.Add(1)
		_, conn, done := devices.connect(t)
		t.Cleanup(func() {
			conn.Close()
			select {
			case <-done:
			case <-ctx.Done():
			}
		})
		return devices.local.openSession(ctx, conn, desktop.sidecarId, id, devices.sign)
	}
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{shared: true, Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
		return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
	}, Open: open, Manage: func(ctx context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
		return open(ctx, target, Id{})
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	return core, devices, "device:" + desktop.sidecarId.String(), count, detach, network
}

// Two verified callers each get an independent lease. Closing one
// releases only its own view, and a stale host can no longer be used.
func TestHarnessRemoteControlOwnership(t *testing.T) {
	core, devices, name, count, detach := testHarnessRemoteControl(t)
	a, b := core.NewHarnessRemoteControl(t.Context()), core.NewHarnessRemoteControl(t.Context())
	defer a.Close()
	defer b.Close()
	manage := &HarnessRemoteParams{Operation: "manage", Harness: name}
	views := []*HarnessRemoteReply{}
	for _, client := range []*HarnessRemoteControl{a, b} {
		view, err := client.Call(t.Context(), manage)
		if err != nil || view.View == "" || len(view.Agents) != 1 || view.Agents[0].Id != devices.agent.id {
			t.Fatalf("management: %+v %v", view, err)
		}
		views = append(views, view)
	}
	if views[0].View == views[1].View || count.Load() != 1 {
		t.Fatalf("views or dials: %v %d", views, count.Load())
	}
	list, err := core.RemoteHarnessSnapshot(t.Context(), "", true)
	if err != nil || len(list.Harnesses) != 1 || !list.Harnesses[0].Live || count.Load() != 1 {
		t.Fatalf("live list: %+v %v", list, err)
	}
	release := &HarnessRemoteParams{Operation: "unmanage", Harness: name, View: views[0].View}
	if _, err := b.Call(t.Context(), release); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("foreign release", err)
	}
	if _, err := a.Call(t.Context(), release); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Call(t.Context(), release); err == nil {
		t.Fatal("replayed release")
	}
	check := &HarnessRemoteParams{Operation: "manage", Harness: name, View: views[1].View}
	if _, err := b.Call(t.Context(), check); err != nil || count.Load() != 1 {
		t.Fatal("sibling close affected live view", err)
	}
	for _, invalid := range []*HarnessRemoteParams{
		{View: check.View, Harness: name, Operation: "command", Body: json.RawMessage(`{"agent":"` + devices.agent.id.String() + `","mode":"prompt","text":"wrong","origin":"person"}`)},
		{View: check.View, Harness: name, Operation: "launch", Body: json.RawMessage(`{"name":"child","parent":"other"}`)},
		{View: check.View, Harness: name, Operation: "respond_ui", Body: json.RawMessage(`{"id":"x","acknowledged":true}`)},
		{View: check.View, Harness: name, Operation: "watch", Body: json.RawMessage(`{"level":"admin"}`)},
		{View: check.View, Harness: name, Operation: "events", Body: json.RawMessage(`null`)},
		{View: check.View, Harness: name, Operation: "get_secret"},
		{View: check.View, Harness: name + "x", Operation: "events"},
	} {
		if _, err := b.Call(t.Context(), invalid); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("accepted %+v %v", invalid, err)
		}
	}
	detach()
	if _, err := b.Call(t.Context(), check); err == nil {
		t.Fatal("detached host returned agents")
	}
	b.Close()
	if _, err := b.Call(t.Context(), manage); err == nil || count.Load() != 1 {
		t.Fatal("closed view reopened")
	}
}

// DUE-19 to DUE-25. A device that watches everything on another starts an agent
// there. The link it watches by stays up, and brings the new agent's events.
func TestHarnessRemoteControlLaunchWatched(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	host := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: testHarnessOpenRuns(t)})
	devices.server.target = host.harness
	host.router.script(harnessTextCall("Standing by."))
	view, err := core.OpenHarnessManagement(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	events := make(chan *HarnessEvent, 256)
	if err := view.Watch(t.Context(), &HarnessWatchOptions{Level: "all"}, func(event *HarnessEvent) { events <- event }); err != nil {
		t.Fatal(err)
	}
	link := view.host.link
	id, err := view.Launch(t.Context(), &HarnessAgentSpec{Name: "watched", Model: harnessTestModel, Instructions: "Stand by."})
	if err != nil {
		t.Fatalf("launch: %v, the link: %v", err, link.codec.endedErr())
	}
	agent, ok := host.harness.agentOf(id)
	if !ok {
		t.Fatal("the launched agent is not on its host")
	}
	harnessPromptIdle(t, agent, "Say so.")
	for settled := false; !settled; {
		select {
		case event := <-events:
			if event.Agent != id.String() || event.Enclave != name {
				t.Fatalf("an event of %s on %s", event.Agent, event.Enclave)
			}
			settled = event.Type == HarnessEventAgentSettled
		case <-link.closed:
			t.Fatalf("the link ended: %v", link.codec.endedErr())
		}
	}
	rows, err := view.Agents(t.Context())
	if err != nil || len(rows) != 1 || rows[0].Id != id || count.Load() != 1 {
		t.Fatalf("after the launch: %+v, %v, %d dials", rows, err, count.Load())
	}
}

// Gives core the settings of the person's running enclave name, which no provider attests, with its disclosure's registry
// and an installed policy that has every tier on. The answer sets the network's tiers, nil for every one.
func testHarnessRemoteEnclaveSettings(t *testing.T, core *Sidecar, network *testEnclaveNet, name string) (setTiers func(tiers []ModelTier)) {
	t.Helper()
	deviceId := core.Identity().SidecarId
	member := newTestEnclaveStoreWorld()
	member.authority.members[deviceId], member.authority.consented[deviceId] = network.member, true
	member.authority.vaults[network.member] = member.vaultId
	enclaves, directory := testEnclaveDirectoryStore(t, member, deviceId)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Name, file.Provider, file.Label = name, EnclaveProviderCathedral, ""
	data, err := MarshalEnclaveSettingsFile(file, enclaves.settings)
	if err != nil {
		t.Fatal(err)
	}
	directory.save(t, deviceId, file.EnclaveId, name)
	directory.put(EnclaveSettingsPath(file.EnclaveId), deviceId, data)
	entries, setTiers := testHarnessRemoteEnclaveTiers(t, core, network, file.Provider, enclaves)
	testAddComputeEntries(core, entries...)
	return setTiers
}

// What core judges the tier of an enclave of provider by: the settings files in enclaves, the person's models key and the
// disclosures, provider's in cathedral's words where they name none of it. setTiers installs the network's compute policy
// with tiers on, nil for all, at the newest statement of network's log; they are all on until then.
func testHarnessRemoteEnclaveTiers(t *testing.T, core *Sidecar, network *testEnclaveNet, provider string, enclaves *EnclaveSettingsStore) (entries []*sidecarComputeEntry, setTiers func(tiers []ModelTier)) {
	t.Helper()
	disclosures := newTestDisclosureAckWorld(t)
	policy, id := disclosures.source.policy, string(ComputeDisclosureFamilyEnclave)+":"
	named := func(name string) int {
		return slices.IndexFunc(policy.Disclosures, func(disclosure *ComputePolicyDisclosure) bool { return disclosure.Id == id+name })
	}
	if named(provider) == -1 {
		words := *policy.Disclosures[named(EnclaveProviderCathedral)]
		words.Id = id + provider
		policy.Disclosures = append(policy.Disclosures, &words)
		policy.Providers = append(policy.Providers, &ComputePolicyProvider{Id: provider, Label: ComputeLabelAp})
	}
	engine := NewAclEngine(core.Identity().SidecarId, nil, nil, nil)
	core.ConfigFollower().aclEngine = engine
	setTiers = func(tiers []ModelTier) {
		t.Helper()
		if err := engine.Install(testConsentReplayAcl(t, network.log.State()), &AclLocalPolicy{Compute: &AclComputeBlock{Tiers: tiers}}); err != nil {
			t.Fatal(err)
		}
	}
	setTiers(nil)
	return []*sidecarComputeEntry{
		testAreasEntry(sidecarModelsComponentName, &sidecarModels{
			sidecar: core, settings: DefaultModelsKeySettings(), infer: DefaultInferSettings(), store: disclosures.config.store, enclaves: enclaves,
		}),
		testAreasEntry(computeDisclosureComponentName, &computeDisclosureComponent{
			registry: disclosures.registry, acks: disclosures.acks, check: disclosures.check,
		}),
	}, setTiers
}

// A clock that stands still, whose every wait is over at once: until then what the test does while someone waits.
type testWaitClock struct {
	fixedClock

	until func()
}

func (self *testWaitClock) After(timeout time.Duration) <-chan time.Time {
	self.until()
	over := make(chan time.Time, 1)
	over <- self.at
	return over
}

// A person's launch on an enclave makes the member's agents repo first, which no enclave makes: with the repo refused
// nothing is launched, and on their own device, which makes the repo itself, nothing is made here. An enclave whose tier
// is off takes no launch, and no repo is made for it.
func TestHarnessRemoteControlLaunchOpensTheRepoForAnEnclave(t *testing.T) {
	core, devices, name, _, _, network := testHarnessRemoteControlNet(t)
	setTiers := testHarnessRemoteEnclaveSettings(t, core, network, "build")
	host := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: testHarnessOpenRuns(t)})
	devices.server.target = host.harness
	cards := newTestAgentCardsWorld(t)
	testAddComputeEntries(core, testAreasEntry(agentsComponentName, cards.client(cards.laptop)))
	view, err := core.OpenHarnessManagement(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	launch := func() error {
		_, err := view.Launch(t.Context(), &HarnessAgentSpec{Name: "builder", Model: harnessTestModel, Instructions: "Stand by."})
		return err
	}
	if err := launch(); err != nil || len(cards.created) != 0 {
		t.Fatalf("a launch on a device: %v, %d repos made", err, len(cards.created))
	}
	view.host.name = "enclave:build"
	setTiers([]ModelTier{ModelTierLight})
	tierOff := (*ComputeModelRefusedError)(nil)
	if err := launch(); !errors.As(err, &tierOff) || tierOff.Rule != ComputeModelRuleTier || len(cards.created) != 0 || len(host.harness.Agents()) != 1 {
		t.Fatalf("a launch on an enclave whose tier is off: %v, %d repos made, %d agents on the host", err, len(cards.created), len(host.harness.Agents()))
	}
	setTiers(nil)
	refused := errors.New("no room for a repo")
	cards.createRefusals = map[Id]error{cards.laptop: refused}
	if err := launch(); !errors.Is(err, refused) || len(host.harness.Agents()) != 1 {
		t.Fatalf("a launch with no agents repo: %v, %d agents on the host", err, len(host.harness.Agents()))
	}
	cards.createRefusals = nil
	if err := launch(); err != nil || len(host.harness.Agents()) != 2 || !slices.Equal(cards.created, []protocol.RepoKind{protocol.RepoKind_REPO_KIND_AGENTS}) {
		t.Fatalf("a launch on an enclave: %v, repos made %v", err, cards.created)
	}
}

// DUE-21 and DUE-24. A surface that manages a host launches an agent there and
// attaches to its session once the agent has answered its first prompt.
func TestHarnessRemoteControlAttachLaunched(t *testing.T) {
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	host := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: testHarnessOpenRuns(t)})
	devices.server.target = host.harness
	host.router.script(harnessTextCall("Standing by."))
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	call := func(operation, view string, body any) *HarnessRemoteReply {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: operation, Harness: name, View: view, Body: data})
		if err != nil {
			t.Fatalf("%s: %v", operation, err)
		}
		return reply
	}
	managed := call("manage", "", struct{}{}).View
	call("watch", managed, &HarnessWatchOptions{Level: "all"})
	launched := call("launch", managed, &HarnessRemoteLaunch{Name: "stand-by", Model: harnessTestModel, Instructions: "You work for Dana."}).Agent
	id, err := ParseId(launched)
	if err != nil {
		t.Fatal(err)
	}
	agent, ok := host.harness.agentOf(id)
	if !ok {
		t.Fatal("the launched agent is not on its host")
	}
	// A prompt from another device arrives through EVS, which this pair has not.
	if err := agent.Prompt(t.Context(), "Stand by.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	session := map[string]string{"session": agent.Run().Id().String()}
	attached := call("attach", "", session)
	if attached.Agent != launched || len(attached.Agents) != 1 || attached.Agents[0].Run != agent.Run().Id() {
		t.Fatalf("attached to %+v, want agent %s", attached, launched)
	}
	if again := call("attach", attached.View, session); again.Agent != launched {
		t.Fatalf("attached again to %+v", again)
	}
}

// DUE-19 to DUE-25. A link to a host, and a child placed there, stay up while
// another device joins, and end once the host is no longer one of the person's
// devices with a live key.
func TestHarnessRemoteControlLinkFollowsConfig(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	view, err := core.OpenHarnessManagement(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	if err := view.Watch(t.Context(), &HarnessWatchOptions{Level: "all"}, func(*HarnessEvent) {}); err != nil {
		t.Fatal(err)
	}
	link := view.host.link
	// A child the Harness placed on the host is asked about under the target it
	// was placed with.
	_, targets, _, err := core.remoteHarnessTargets(t.Context(), name)
	if err != nil || len(targets) != 1 {
		t.Fatalf("the host's targets are %+v, %v", targets, err)
	}
	placed := &harnessChildGrant{owner: core, parent: &harnessAgent{}}
	for _, placed.target = range targets {
	}
	if !placed.current(t.Context()) {
		t.Fatal("a child on the host was refused as it was placed")
	}
	devices.roster.admitRemoteHarnessDevice("tablet")
	if !placed.current(t.Context()) {
		t.Fatal("a child on the host ended as a tablet joined")
	}
	rows, err := view.Agents(t.Context())
	if err != nil || len(rows) != 1 || view.host.link != link || link.down() || count.Load() != 1 {
		t.Fatalf("while a tablet joined: %+v, %v, the link: %v, %d dials", rows, err, link.codec.endedErr(), count.Load())
	}
	devices.roster.mustPost(devices.desktop, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{
		Header: devices.roster.header(), KeyId: testConfigId("desktop ssh").Bytes(),
	})
	if rows, err := view.Agents(t.Context()); err == nil {
		t.Fatalf("a host with no live key answered %+v", rows)
	}
	if placed.current(t.Context()) {
		t.Fatal("a child goes on on a host with no live key")
	}
}

// A configuration that arrives while a host's list is read refuses that list, though it takes no host away. The host
// that was asked for is then found under the new one.
func TestHarnessRemoteTargetsFollowAConfigMidRead(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	core.settings, core.networkId = DefaultSidecarSettings(), &net.networkId
	desktop := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(desktop, "desktop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	probes := 0
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			probes += 1
			if probes == 1 {
				net.admitRemoteHarnessDevice("tablet")
			}
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	name := "device:" + desktop.sidecarId.String()
	_, targets, _, err := core.remoteHarnessTargets(t.Context(), name)
	if err != nil || probes != 2 || targets[name].DeviceId != desktop.sidecarId || !targets[name].currentScope() {
		t.Fatalf("a tablet that joined during the read left %d targets after %d probes: %v", len(targets), probes, err)
	}
}

// Ends a link as something is written to it.
type testRemoteControlCut struct {
	cut func() error
}

// Cuts the link instead of writing.
func (self *testRemoteControlCut) write(*enclaveStreamWrite) (int, error) {
	self.cut()
	return 0, ErrHarnessRpcClosed
}

// Nothing is left to finish.
func (self *testRemoteControlCut) finish() error {
	return nil
}

// DUE-19 to DUE-25. What a person does on a host whose link is down dials it
// first, or says that the host can't be reached and nothing was sent, and an
// answer the host gave stands when the link ends after it. A lost right
// refuses both.
func TestHarnessRemoteControlActsOnEndedLink(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	host := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: testHarnessOpenRuns(t)})
	devices.server.target = host.harness
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	opened, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "manage", Harness: name})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := harnessWatchId(opened.View)
	view := control.views[id]
	end := func() *HarnessRemoteSession {
		view.link.host.lock.Lock()
		link := view.link.host.link
		view.link.host.lock.Unlock()
		link.Close()
		return link
	}
	act := func(operation, body string) (*HarnessRemoteReply, error) {
		return control.Call(t.Context(), &HarnessRemoteParams{Operation: operation, Harness: name, View: opened.View, Body: json.RawMessage(body)})
	}
	launch := `{"name":"again","model":"` + harnessTestModel + `","instructions":"Stand by."}`
	end()
	reply, err := act("launch", launch)
	if err != nil || count.Load() != 2 || len(host.harness.Agents()) != 1 {
		t.Fatalf("a launch on a host whose link had ended: %v after %d dials", err, count.Load())
	}
	end()
	if listed, err := act("manage", `{}`); err != nil || count.Load() != 3 || len(listed.Agents) != 1 || listed.Agents[0].Id.String() != reply.Agent {
		t.Fatalf("a list from a host whose link had ended: %+v, %v after %d dials", listed, err, count.Load())
	}

	ended := end()
	if reading, err := act("events", `{}`); err != nil || !reading.Reconnecting || count.Load() != 3 {
		t.Fatalf("a view that only reads: %+v, %v after %d dials", reading, err, count.Load())
	}
	if !view.answered(t.Context()) {
		t.Fatal("an answer was taken back because the link ended after it")
	}

	// While the host can't be dialed an act says so, and that nothing was sent; once it can, the act goes there.
	view.link.host.lock.Lock()
	open := view.link.host.open
	view.link.host.open = func(context.Context, string) (*HarnessRemoteSession, error) { return nil, errors.New("no route to it") }
	view.link.host.lock.Unlock()
	command := `{"agent":"` + reply.Agent + `","mode":"` + HarnessRpcPrompt + `","text":"Go on."}`
	for operation, body := range map[string]string{"launch": launch, "command": command, "manage": `{}`} {
		if _, err := act(operation, body); !errors.Is(err, ErrHarnessRemoteReconnecting) || len(host.harness.Agents()) != 1 {
			t.Fatalf("%s on a host that can't be dialed: %v", operation, err)
		}
	}
	// so does one whose link ended after the view found it up, which dials it itself, while an act that failed any other
	// way may have reached the host
	agentId, _ := harnessWatchId(reply.Agent)
	if err := view.link.Command(t.Context(), agentId, HarnessRpcPrompt, "Go on."); err == nil || errors.Is(err, ErrHarnessRemoteReconnecting) ||
		!errors.Is(view.unsent(t.Context(), err), ErrHarnessRemoteReconnecting) {
		t.Fatalf("an act whose own dial failed: %v", err)
	}
	var unsent *harnessRemoteUnsent
	if _, err := ended.ManageAgent(t.Context(), agentId, HarnessRpcPrompt, "Go on."); !errors.As(err, &unsent) {
		t.Fatalf("an act on a link that had ended: %v", err)
	}
	// with its one slot taken by another act, the link's end is all that this one can meet
	ended.busy <- struct{}{}
	_, err = ended.ManageAgent(t.Context(), agentId, HarnessRpcPrompt, "Go on.")
	<-ended.busy
	if !errors.As(err, &unsent) || !errors.Is(err, ErrHarnessRpcClosed) || !errors.Is(view.unsent(t.Context(), err), ErrHarnessRemoteReconnecting) {
		t.Fatalf("an act that waited for an ended link: %v", err)
	}
	if lost := errors.New("the link ended before its answer"); view.unsent(t.Context(), lost) != lost {
		t.Fatal("an act that may have been sent reads as unsent")
	}
	view.link.host.lock.Lock()
	view.link.host.open = open
	view.link.host.lock.Unlock()
	if _, err := act("manage", `{}`); err != nil || count.Load() != 4 {
		t.Fatalf("an act once the host is back: %v after %d dials", err, count.Load())
	}

	// A link that ends as a prompt begins, or while it asks the host which run its agent has, carried none of it either.
	live := func() *HarnessRemoteSession {
		view.link.host.lock.Lock()
		defer view.link.host.lock.Unlock()
		return view.link.host.link
	}
	began := live()
	began.codec.Close()
	if _, err := began.ManageAgent(t.Context(), agentId, HarnessRpcPrompt, "Go on."); !errors.Is(err, ErrHarnessRpcRefused) ||
		!errors.Is(view.unsent(t.Context(), err), ErrHarnessRemoteReconnecting) {
		t.Fatalf("a prompt whose link had just ended: %v", err)
	}
	if _, err := act("manage", `{}`); err != nil || count.Load() != 5 {
		t.Fatalf("an act after that: %v after %d dials", err, count.Load())
	}
	asked := live().codec
	asked.link.(*sshDeviceLink).transmit = &testRemoteControlCut{cut: asked.Close}
	if _, err := act("command", command); !errors.Is(err, ErrHarnessRemoteReconnecting) || count.Load() != 5 {
		t.Fatalf("a prompt whose link ended as it asked for the agent's run: %v after %d dials", err, count.Load())
	}
	if _, err := act("manage", `{}`); err != nil || count.Load() != 6 {
		t.Fatalf("an act after that: %v after %d dials", err, count.Load())
	}

	// So did one that ended between the act's look at it, which found it up and dialed none, and its use (ENC-2).
	checked := live()
	authorize := checked.authorize
	checked.authorize = func(ctx context.Context, link HarnessAttachLink, peer Id) error {
		checked.codec.Close()
		return authorize(ctx, link, peer)
	}
	if err := view.link.Command(t.Context(), agentId, HarnessRpcPrompt, "Go on."); !errors.Is(err, ErrHarnessRpcRefused) ||
		!errors.Is(view.unsent(t.Context(), err), ErrHarnessRemoteReconnecting) || count.Load() != 6 {
		t.Fatalf("a prompt whose link ended as its use was checked: %v after %d dials", err, count.Load())
	}
	if _, err := act("manage", `{}`); err != nil || count.Load() != 7 {
		t.Fatalf("an act after that: %v after %d dials", err, count.Load())
	}

	end()
	devices.local.active = func() bool { return false }
	if view.answered(t.Context()) {
		t.Fatal("an answer was given after the right to it ended")
	}
	if _, err := act("launch", launch); !errors.Is(err, ErrHarnessRpcRefused) || count.Load() != 7 || len(host.harness.Agents()) != 1 {
		t.Fatalf("a launch without the right to it: %v after %d dials", err, count.Load())
	}
}

// DUE-24. A person who opens a host again just as its link breaks reads the
// host's agents over a new link. The list or the models are only read, so
// where the host can't be dialed the view is told so, not that it may not ask.
func TestHarnessRemoteControlListsAgainAsItsLinkEnds(t *testing.T) {
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	control := core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	opened, err := control.Call(t.Context(), &HarnessRemoteParams{Operation: "manage", Harness: name})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := harnessWatchId(opened.View)
	host := control.views[id].link.host
	act := func(operation, body string) (*HarnessRemoteReply, error) {
		return control.Call(t.Context(), &HarnessRemoteParams{Operation: operation, Harness: name, View: opened.View, Body: json.RawMessage(body)})
	}
	// The view finds the link up, and it ends as the request is written to it.
	cut := func() {
		host.lock.Lock()
		defer host.lock.Unlock()
		codec := host.link.codec
		codec.link.(*sshDeviceLink).transmit = &testRemoteControlCut{cut: codec.Close}
	}
	cut()
	listed, err := act("manage", `{}`)
	if err != nil || count.Load() != 2 || listed.View != opened.View || len(listed.Agents) != 1 || listed.Agents[0].Id != devices.agent.id {
		t.Fatalf("a list whose link ended as it was asked for: %+v, %v after %d dials", listed, err, count.Load())
	}

	host.lock.Lock()
	open := host.open
	host.lock.Unlock()
	dials := func(open func(context.Context, string) (*HarnessRemoteSession, error)) {
		host.lock.Lock()
		defer host.lock.Unlock()
		host.open = open
	}
	for operation, body := range map[string]string{"manage": `{}`, "models": `{"task":"chat"}`} {
		cut()
		dials(func(context.Context, string) (*HarnessRemoteSession, error) { return nil, errors.New("no route to it") })
		if _, err := act(operation, body); !errors.Is(err, ErrHarnessRemoteReconnecting) {
			t.Fatalf("%s whose link ended as it was asked for, on a host that can't be dialed: %v", operation, err)
		}
		dials(open)
		if _, err := act("manage", `{}`); err != nil {
			t.Fatalf("a list once the host is back: %v", err)
		}
	}
}

// A registry of launches in memory.
func testHarnessOpenRuns(t *testing.T) *harnessStoreOpenRuns {
	t.Helper()
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	return &harnessStoreOpenRuns{store: func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory(harnessComponentName, harnessComponentName)
	}}
}

// A watch can expose only the chosen agent. Declining a disclosure
// consumes only the local alias, never the remote's original id.
func TestHarnessRemoteControlDialog(t *testing.T) {
	agent := NewId()
	channel := &HarnessRemoteSession{}
	view := &harnessRemoteControlView{control: &HarnessRemoteControl{settings: DefaultHarnessSettings()}, name: "enclave:studio", attached: agent, dialogs: map[string]*harnessRemoteDialog{}}
	request := &HarnessUiRequest{Id: "remote", Method: HarnessUiDisclosure, DisclosureId: "policy", DisclosureVersion: 2}
	event := NewHarnessUiRequestEvent(request)
	event.Enclave, event.Seq, event.Agent = view.name, 1, NewId().String()
	view.deliver(channel, event)
	event.Agent = agent.String()
	view.deliver(channel, event)
	raw, _, err := view.read()
	if err != nil || len(raw) != 1 {
		t.Fatalf("%v %v", raw, err)
	}
	delivered := &HarnessEvent{}
	if err := json.Unmarshal(raw[0], delivered); err != nil {
		t.Fatal(err)
	}
	dialog := delivered.UiRequest()
	if dialog == nil || dialog.Id == request.Id || dialog.DisclosureId != request.DisclosureId || view.dialogs[dialog.Id].channel != channel {
		t.Fatal("bad alias")
	}
	if !errors.Is(view.answer(t.Context(), &HarnessUiResponse{Id: request.Id, Cancelled: true}), ErrHarnessRpcRefused) {
		t.Fatal("accepted original id")
	}
	if !errors.Is(view.answer(t.Context(), &HarnessUiResponse{Id: dialog.Id, Acknowledged: true}), ErrHarnessRpcRefused) || len(view.dialogs) != 0 {
		t.Fatal("accepted disclosure")
	}
	if !errors.Is(view.answer(t.Context(), &HarnessUiResponse{Id: dialog.Id, Cancelled: true}), ErrHarnessRpcRefused) {
		t.Fatal("accepted replay")
	}
}

// An ordinary root requires the confirmed person. A caller-selected
// parent must use the independent child-launch authorization instead.
func TestHarnessRemoteRootCommand(t *testing.T) {
	cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcLaunchAgent)
	cmd.Origin = HarnessPersonOrigin()
	for name, value := range map[string]string{"name": "editor", "model": "local-gemma", "instructions": "review notes"} {
		if err := cmd.SetField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	if spec, err := harnessPersonLaunch(cmd); err != nil || spec.Name != "editor" {
		t.Fatal(err)
	}
	// the person's git repositories come with it, each in its one form
	for _, repositories := range [][]string{{"code.example/acme/app"}, {}, {"git@code.example:acme/app.git"}} {
		chosen := NewHarnessRpcCommand(cmd.Id, HarnessRpcLaunchAgent)
		chosen.Origin = HarnessPersonOrigin()
		for name, value := range map[string]any{"name": "editor", "model": "local-gemma", "instructions": "review notes", "git_repositories": repositories} {
			if err := chosen.SetField(name, value); err != nil {
				t.Fatal(err)
			}
		}
		spec, err := harnessPersonLaunch(chosen)
		if held := len(repositories) == 1 && repositories[0] == "code.example/acme/app"; held != (err == nil) || held && !slices.Equal(spec.GitHostRepositories, repositories) {
			t.Errorf("%q: %+v, %v", repositories, spec, err)
		}
	}
	cmd.Origin = HarnessRunOrigin(NewId(), NewId(), false)
	if _, err := harnessPersonLaunch(cmd); err == nil {
		t.Fatal("admitted parentless run")
	}
	cmd.Origin = HarnessPersonOrigin()
	if err := cmd.SetField("parent", NewId().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := harnessPersonLaunch(cmd); err == nil {
		t.Fatal("accepted caller-selected parent")
	}
}

// A restart preserves the spend. No absent store, identity or key is
// an alternate way to claim the same request.
func TestHarnessRemoteRootClaimSurvivesRestart(t *testing.T) {
	store := newTestAgentsStore()
	open := func() *harnessStoreOpenRuns {
		return &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}
	}
	caller, dest, request := NewId(), NewId(), NewId()
	if !open().claimRemoteRoot(caller, dest, request) || open().claimRemoteRoot(caller, dest, request) {
		t.Fatal("launch key was not single use")
	}
	if open().claimRemoteRoot(Id{}, dest, request) || open().claimRemoteRoot(caller, dest, Id{}) || open().claimRemoteRoot(caller, caller, request) || (&harnessStoreOpenRuns{}).claimRemoteRoot(caller, dest, request) {
		t.Fatal("incomplete launch proof")
	}
}
