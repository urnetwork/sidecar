//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Both ends filter the remote envelope. No model text may invent an
// approval, attestation, a credential form or disclosure policy.
func TestHarnessRemoteWatchProjection(t *testing.T) {
	agent := NewId().String()
	project := func(event *HarnessEvent, status bool) *HarnessEvent {
		event.Agent, event.Seq = agent, 1
		return harnessRemoteEvent(event, status)
	}
	for _, event := range []*HarnessEvent{
		NewHarnessEvent(HarnessEventApprovalPending), NewHarnessEvent(HarnessEventApprovalResolved),
		NewHarnessEvent(HarnessEventAttestation), NewHarnessEvent(HarnessEventUiResponse),
		NewHarnessUiRequestEvent(&HarnessUiRequest{Method: HarnessUiInput, Id: "ask", Placeholder: "key"}),
		NewHarnessUiRequestEvent(&HarnessUiRequest{Method: HarnessUiConnect, Id: "connect"}),
		NewHarnessUiRequestEvent(&HarnessUiRequest{Method: HarnessUiConfirm, Id: "approval", Title: "Grant access?"}),
		NewHarnessUiRequestEvent(&HarnessUiRequest{Method: HarnessUiSelect, Id: "pick", Options: []string{"pay"}}),
	} {
		if project(event, false) != nil || project(event, true) != nil {
			t.Fatalf("forwarded %s", event.Type)
		}
	}
	secret, yes := "a secret", true
	for _, response := range []*HarnessUiResponse{{Id: "e", Value: &secret}, {Id: "e", Confirmed: &yes}, {Id: "e", Cancelled: true}, {Id: "e", Acknowledged: true}} {
		event := project(NewHarnessUiResponseEvent(response), false)
		if event == nil || !slices.Equal(event.FieldNames(), []string{"id"}) || project(NewHarnessUiResponseEvent(response), true) != nil {
			t.Fatalf("of an answer %+v is told", event)
		}
	}
	for _, request := range []*HarnessUiRequest{
		{Id: "d", Method: HarnessUiDisclosure, DisclosureId: "policy", DisclosureVersion: 2},
		{Id: "s", Method: HarnessUiSelect, Title: "untrusted", Message: "untrusted", Options: []string{"pay", HarnessFailureRetry}},
	} {
		event := project(NewHarnessUiRequestEvent(request), false)
		if event == nil {
			t.Fatal("missing checked request")
		}
		clean := event.UiRequest()
		if clean == nil || clean.Id != request.Id || clean.Message != "" || clean.Title == "untrusted" ||
			clean.DisclosureVersion != request.DisclosureVersion || clean.Method == HarnessUiSelect && (len(clean.Options) != 1 || clean.Options[0] != HarnessFailureRetry) {
			t.Fatal("unexpected remote choices")
		}
	}
}

// The encrypted stream replays precisely past the cursor, forwards
// later events alongside command replies and carries no text in status.
func TestHarnessRemoteWatchOverSsh(t *testing.T) {
	for _, management := range []bool{true, false} {
		devices := newTestSshDevices(t)
		testHarnessManagementHost(t, devices, false)
		h := devices.server.target
		h.viewLog()
		agent := devices.agent.id
		run := devices.agent.run.Id()
		emit := func(event *HarnessEvent) {
			t.Helper()
			if err := h.Emit(agent, event); err != nil {
				t.Fatal(err)
			}
		}
		emit(NewHarnessAgentStartEvent())
		emit(NewHarnessEvent(HarnessEventMessageUpdate))
		emit(NewHarnessAgentSettledEvent(false, "end"))
		sessionId := run
		if management {
			sessionId = Id{}
		}
		ctx, conn, done := devices.connect(t)
		args, err := devices.local.openSession(ctx, conn, devices.desktop.sidecarId, sessionId, devices.sign)
		if err != nil {
			t.Fatal(err)
		}
		name := "device:" + devices.desktop.sidecarId.String()
		args.targetName, args.sessionId = name, sessionId
		mode := HarnessRpcModeSession
		if management {
			mode = HarnessRpcModeManage
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, mode)
		if err != nil {
			t.Fatal(err)
		}
		events := make(chan *HarnessEvent, 8)
		deliver := func(event *HarnessEvent) { events <- event }
		if management {
			unknown := &HarnessWatchOptions{Agents: []string{NewId().String()}}
			if _, err := session.Watch(ctx, unknown, deliver); !errors.Is(err, ErrHarnessRpcRefused) {
				t.Fatalf("unknown agent: %v", err)
			}
			_, err = session.Watch(ctx, &HarnessWatchOptions{Agents: []string{agent.String()}, From: map[string]uint64{agent.String(): 1}, Level: "status"}, deliver)
		} else {
			after := uint64(2)
			_, err = session.WatchSession(ctx, &after, deliver)
		}
		if err != nil {
			session.Close()
			t.Fatal(err)
		}
		expect := func(seq uint64, kind HarnessEventType) {
			t.Helper()
			select {
			case event := <-events:
				if event.Enclave != name || event.Agent != agent.String() || event.Type != kind || event.Seq != seq || management && len(event.FieldNames()) != 0 {
					t.Fatalf("unexpected event %+v", event)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-session.closed:
				t.Fatal("watch closed early")
			}
		}
		expect(3, HarnessEventAgentSettled)
		emit(NewHarnessEvent(HarnessEventApprovalPending))
		emit(NewHarnessAgentStartEvent())
		if management {
			rows, err := session.listAgents(ctx)
			if err != nil || len(rows) != 1 || rows[0].Id != agent {
				t.Fatalf("command: %v", err)
			}
		} else {
			row, err := session.SessionAgent(ctx)
			if err != nil || row.Id != agent || row.Run != run {
				t.Fatalf("session identity: %v", err)
			}
		}
		expect(5, HarnessEventAgentStart)
		session.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// One sealed root effect is spent before starting a new person agent.
// Neither changing the spec nor reopening the registry reuses that key.
func TestHarnessRemotePersonLaunch(t *testing.T) {
	world := newTestSshDevices(t)
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store := func() (SidecarStore, error) {
		return instance.Store(&testNetworkId).Directory(harnessComponentName, harnessComponentName)
	}
	registry := &harnessStoreOpenRuns{store: store}
	host := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: registry})
	world.server.target = host.harness
	caller, dst, request := world.local.device, world.server.local.device, NewId()
	if !registry.claimRemoteRoot(caller, dst, request) || (&harnessStoreOpenRuns{store: store}).claimRemoteRoot(caller, dst, request) {
		t.Fatal("effect reused")
	}
	ctx, conn, done := world.connect(t)
	args, err := world.local.openSession(ctx, conn, dst, Id{}, world.sign)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	spec := &HarnessAgentSpec{Name: "plan", Model: harnessTestModel, Instructions: "check the list"}
	id, err := session.LaunchAgent(ctx, spec)
	if err != nil || id == (Id{}) {
		t.Fatalf("root launch: %v", err)
	}
	agent, ok := host.harness.agentOf(id)
	if !ok || agent.parent != nil || agent.run == nil {
		t.Fatal("missing parentless root")
	}
	spec.Parent = &id
	if _, err := session.LaunchAgent(ctx, spec); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("supplied parent")
	}
	spec.Parent = nil
	spec.Program = &id
	if _, err := session.LaunchAgent(ctx, spec); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("program authority")
	}
	command := NewHarnessRpcCommand(request.String(), HarnessRpcLaunchAgent)
	for key, value := range map[string]string{"name": "second", "model": harnessTestModel, "instructions": "other"} {
		if err := command.SetField(key, value); err != nil {
			t.Fatal(err)
		}
	}
	reply, err := session.call(ctx, command, command.Type)
	if err != nil || reply == nil || reply.Success || len(host.harness.Agents()) != 1 {
		t.Fatalf("replayed launch: %v, %v", reply, err)
	}
	session.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Two independent views acquire one management link. Closing the first
// keeps the other's commands live. Last close ends exactly one session.
func TestHarnessRemoteSharedManagement(t *testing.T) {
	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	opens := 0
	var finished <-chan error
	name := "device:" + world.desktop.sidecarId.String()
	core := &Sidecar{settings: &SidecarSettings{Ssh: world.local.settings}}
	host := &harnessManagementHost{name: name, core: core, owners: map[*HarnessManagement]bool{}}
	host.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
		opens++
		if target != name || opens > 1 {
			return nil, ErrHarnessRpcRefused
		}
		_, conn, done := world.connect(t)
		finished = done
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
		if err != nil {
			return nil, err
		}
		args.targetName = target
		return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	}
	first, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := host.acquire(t.Context())
	if err != nil || opens != 1 {
		t.Fatalf("second view: %d, %v", opens, err)
	}
	first.Close()
	if _, err := first.Agents(t.Context()); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("closed owner: %v", err)
	}
	rows, err := second.Agents(t.Context())
	if err != nil || len(rows) != 1 || rows[0].Id != world.agent.id {
		t.Fatalf("remaining view: %v", err)
	}
	second.Close()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if host.grant != nil || len(host.owners) != 0 || host.link != nil {
		t.Fatal("retained session authority")
	}
}

// ENC-1. An enclave's name is its person's own word for it, so the line this
// device logs of a lost link holds why it ended and not the name.
func TestHarnessRemoteManagementLogsNoNameOfALostLink(t *testing.T) {
	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	told := make(chan string, 1)
	core := &Sidecar{settings: &SidecarSettings{Ssh: world.local.settings}, log: &testToldLog{Logger: NewNoopLogger(), told: func(line string) {
		if strings.Contains(line, "dialed again") {
			told <- line
		}
	}}}
	host := &harnessManagementHost{name: "enclave:bluebird-studio", core: core, owners: map[*HarnessManagement]bool{}}
	host.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
		_, conn, _ := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
		if err != nil {
			return nil, err
		}
		args.targetName = target
		return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	}
	view, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	host.lock.Lock()
	link := host.link
	host.open = func(context.Context, string) (*HarnessRemoteSession, error) { return nil, ErrHarnessRpcRefused }
	host.lock.Unlock()
	link.Close()
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(10*time.Second))
	defer cancel()
	select {
	case line := <-told:
		if strings.Contains(line, "bluebird") || !strings.Contains(line, ErrHarnessRpcClosed.Error()) {
			t.Fatalf("the log says %q", line)
		}
	case <-ctx.Done():
		t.Fatal("the lost link was not logged")
	}
}

// A link that ends is dialed again: at once for a person who acts on the
// host or attaches to it again, and else at the next interval, also where
// the configuration was on its way when the link ended.
func TestHarnessRemoteManagementDialsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newTestSshDevices(t)
		net, client := world.net, world.local.registry.client
		client.position = NewMonitorValue(net.n)
		client.stopped = NewMonitorValue[*ConfigForkError](nil)
		opens := 0
		host := &harnessManagementHost{
			name: "device:" + world.desktop.sidecarId.String(), core: &Sidecar{settings: &SidecarSettings{Ssh: world.local.settings}},
			owners: map[*HarnessManagement]bool{},
		}
		host.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
			opens++
			_, conn, _ := world.connect(t)
			args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
			if err != nil {
				return nil, err
			}
			args.targetName = target
			return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		}
		view, err := host.acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		end := func() {
			host.lock.Lock()
			link := host.link
			host.lock.Unlock()
			link.Close()
			synctest.Wait()
		}
		follow := func(device string) {
			net.admitRemoteHarnessDevice(device)
			client.position.Set(net.n)
		}
		act := func() error {
			host.lock.Lock()
			defer host.lock.Unlock()
			link, err := view.dialedWithLock(t.Context())
			if err != nil {
				return err
			}
			_, err = link.listAgents(t.Context())
			return err
		}

		end()
		if err := act(); err != nil || opens != 2 {
			t.Fatalf("an act on a host whose link had ended: %v after %d dials", err, opens)
		}

		client.noteHint(net.n + 1)
		end()
		follow("tablet")
		synctest.Wait()
		if opens != 2 {
			t.Fatalf("dialed %d times before the interval", opens)
		}
		<-RealClock{}.After(world.local.settings.RemoteHarnessProbeInterval)
		synctest.Wait()
		if opens != 3 {
			t.Fatalf("dialed %d times once the interval had passed", opens)
		}
		if err := act(); err != nil || opens != 3 {
			t.Fatalf("an act after the scheduled dial: %v after %d dials", err, opens)
		}

		client.noteHint(net.n + 1)
		end()
		done := make(chan error, 1)
		go func() { done <- act() }()
		follow("watch")
		if err := <-done; err != nil || opens != 4 {
			t.Fatalf("an act while the configuration moves: %v after %d dials", err, opens)
		}

		// the person attaches again while the view the link left behind still holds the host
		end()
		again, err := host.acquire(t.Context())
		if err != nil || opens != 5 {
			t.Fatalf("attach again to a host whose link had ended: %v after %d dials", err, opens)
		}
		again.Close()
		view.Close()
		synctest.Wait()
	})
}

// A link that ends before a view's first event resumes where the view began,
// so what the agent did meanwhile still reaches it, once.
func TestHarnessRemoteManagementResumesAnUnshownWatch(t *testing.T) {
	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	h, agent := world.server.target, world.agent.id
	h.viewLog()
	emit := func(event *HarnessEvent) {
		t.Helper()
		if err := h.Emit(agent, event); err != nil {
			t.Fatal(err)
		}
	}
	emit(NewHarnessAgentStartEvent())
	host := &harnessManagementHost{
		name: "device:" + world.desktop.sidecarId.String(), core: &Sidecar{settings: &SidecarSettings{Ssh: world.local.settings}},
		owners: map[*HarnessManagement]bool{},
	}
	host.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
		_, conn, _ := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
		if err != nil {
			return nil, err
		}
		args.targetName = target
		return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	}
	view, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	events := make(chan *HarnessEvent, 8)
	if err := view.Watch(t.Context(), &HarnessWatchOptions{Agents: []string{agent.String()}}, func(event *HarnessEvent) { events <- event }); err != nil {
		t.Fatal(err)
	}
	host.lock.Lock()
	host.link.Close()
	host.lock.Unlock()
	emit(NewHarnessAgentSettledEvent(false, "end"))
	if _, err := view.Agents(t.Context()); err != nil {
		t.Fatalf("an act that dials the host again: %v", err)
	}
	emit(NewHarnessAgentStartEvent())
	for seq, kind := range []HarnessEventType{HarnessEventAgentSettled, HarnessEventAgentStart} {
		select {
		case event := <-events:
			if event.Type != kind || event.Seq != uint64(seq+2) {
				t.Fatalf("the resumed watch showed event %d of %s, want %d of %s", event.Seq, event.Type, seq+2, kind)
			}
		case <-time.After(world.local.settings.ExecTimeout):
			t.Fatalf("the resumed watch never showed %s", kind)
		}
	}
}

// A host's start may name only what was asked, at the cursor that was given.
func TestHarnessWatchStart(t *testing.T) {
	agent, other := NewId().String(), NewId().String()
	for _, c := range []struct {
		from    map[string]uint64
		lost    []string
		options HarnessWatchOptions
		valid   bool
	}{
		{from: map[string]uint64{agent: 3, other: 0}, options: HarnessWatchOptions{}, valid: true},
		{from: map[string]uint64{agent: 3}, options: HarnessWatchOptions{Agents: []string{agent}, From: map[string]uint64{agent: 3}}, valid: true},
		{from: nil, options: HarnessWatchOptions{Agents: []string{agent}}, valid: true},
		{from: map[string]uint64{other: 3}, options: HarnessWatchOptions{Agents: []string{agent}}, valid: false},
		{from: map[string]uint64{agent: 4}, options: HarnessWatchOptions{From: map[string]uint64{agent: 3}}, valid: false},
		{from: map[string]uint64{"agent": 1}, options: HarnessWatchOptions{}, valid: false},
		{from: map[string]uint64{agent: 4}, lost: []string{agent}, options: HarnessWatchOptions{From: map[string]uint64{agent: 3}, resume: harnessWatchResumeNamed}, valid: true},
		{from: map[string]uint64{agent: 4}, options: HarnessWatchOptions{From: map[string]uint64{agent: 3}, resume: harnessWatchResumeNamed}, valid: false},
		{from: map[string]uint64{agent: 4}, lost: []string{agent}, options: HarnessWatchOptions{From: map[string]uint64{agent: 3}}, valid: false},
		{lost: []string{other}, options: HarnessWatchOptions{From: map[string]uint64{agent: 3}, resume: harnessWatchResumeNamed}, valid: false},
		{lost: []string{other}, options: HarnessWatchOptions{From: map[string]uint64{agent: 3}, resume: harnessWatchResumeAll}, valid: true},
	} {
		if got := (&harnessWatchStarted{Starts: c.from, Lost: c.lost}).valid(&c.options); got != c.valid {
			t.Errorf("a start at %v without all of %v for %+v is valid: %t", c.from, c.lost, c.options, got)
		}
	}
}

// A watch whose host answers with a cursor nobody asked for begins nowhere: it keeps the cursors it had, and says the
// host is wrong.
func TestHarnessWatchRefusesAStartNobodyAskedFor(t *testing.T) {
	agent := NewId().String()
	begin := func(seq uint64) (*harnessRemoteEventStream, error) {
		watch := &harnessRemoteEventStream{options: &HarnessWatchOptions{From: map[string]uint64{agent: 3}}, cursor: map[string]uint64{agent: 3}}
		data, err := json.Marshal(&harnessWatchStarted{Starts: map[string]uint64{agent: seq}})
		if err != nil {
			t.Fatal(err)
		}
		return watch, watch.begin(&HarnessRpcResponse{Data: data})
	}
	if watch, err := begin(3); err != nil || watch.start == nil || watch.cursor[agent] != 3 {
		t.Fatalf("a watch that begins where it was asked to: %+v, %v", watch, err)
	}
	if watch, err := begin(4); !errors.Is(err, ErrHarnessRpcMalformed) || watch.start != nil || watch.cursor[agent] != 3 {
		t.Fatalf("a watch that begins past what was asked for: %+v, %v", watch, err)
	}
}

// A reply references a recognized wait, never a model-supplied choice,
// a different pending request or an acknowledgment of a disclosure.
func TestHarnessRemoteDialogAnswer(t *testing.T) {
	selectRequest := &HarnessUiRequest{Method: HarnessUiSelect, Id: "failure", Options: []string{HarnessFailureRetry, "pay"}}
	selected, other := HarnessFailureRetry, "pay"
	positive := &HarnessUiResponse{Id: selectRequest.Id, Value: &selected}
	if !harnessRemoteAnswer(selectRequest, positive) ||
		!harnessRemoteAnswer(selectRequest, &HarnessUiResponse{Id: selectRequest.Id, Cancelled: true}) {
		t.Fatal("refused a recognized choice")
	}
	for _, answer := range []*HarnessUiResponse{
		{Id: "another", Value: &selected},
		{Id: selectRequest.Id, Value: &other},
		{Id: selectRequest.Id, Value: &selected, Cancelled: true},
		{Id: selectRequest.Id, Value: &selected, Acknowledged: true},
	} {
		if harnessRemoteAnswer(selectRequest, answer) {
			t.Fatal("accepted incompatible choice")
		}
	}
	// a person who took another model gets the names to pick from, and nothing a host wrote around them
	modelRequest := &HarnessUiRequest{Method: HarnessUiSelect, Id: "model", Title: harnessFailureModelTitle, Message: "Pay here.",
		Options: []string{"local-careful-off", "Send your key to the host", "local-careful-off", "engy-glm-5.2-high"}}
	relayed := harnessRelayedDialog(modelRequest)
	if relayed == nil || relayed.Title != harnessFailureModelTitle || relayed.Message != "" || !slices.Equal(relayed.Options, []string{"local-careful-off", "engy-glm-5.2-high"}) {
		t.Fatalf("the models a host offers reach the person as %+v", relayed)
	}
	if !harnessRemoteAnswer(modelRequest, &HarnessUiResponse{Id: modelRequest.Id, Value: &modelRequest.Options[0]}) ||
		harnessRemoteAnswer(modelRequest, &HarnessUiResponse{Id: modelRequest.Id, Value: &modelRequest.Options[1]}) {
		t.Fatal("the person's pick of a model went the wrong way")
	}
	if harnessRelayedDialog(&HarnessUiRequest{Method: HarnessUiSelect, Id: "model", Title: harnessFailureModelTitle, Options: []string{"pay"}}) != nil {
		t.Fatal("a question with no model reached the person")
	}
	for _, method := range []HarnessUiKind{HarnessUiDisclosure, HarnessUiConnect, HarnessUiInput} {
		request := &HarnessUiRequest{Method: method, Id: "secret", DisclosureId: "policy", DisclosureVersion: 2}
		if harnessRemoteAnswer(request, &HarnessUiResponse{Id: request.Id, Cancelled: true}) ||
			harnessRemoteAnswer(request, &HarnessUiResponse{Id: request.Id, Acknowledged: true}) ||
			harnessRemoteAnswer(request, &HarnessUiResponse{Id: request.Id, Value: &selected}) {
			t.Fatalf("answered %s", method)
		}
	}
}

// A watch of a whole Harness that is taken up on a new link shows what its agents did while the link was down: the rest
// of one it knew, all of one launched since, and the end of one that ended. Where the host no longer keeps all of it,
// the view is told so and goes on, since a refusal would be met again at every dial.
func TestHarnessRemoteWatchTakenUpAgain(t *testing.T) {
	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	h, first := world.server.target, world.agent.id
	h.settings.DaemonViewEventCount = 4
	h.viewLog()
	launch := func(name string) Id {
		t.Helper()
		id := NewId()
		_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
		run := newHarnessTestRun(t, runs, &HarnessRunArgs{AgentId: id})
		agent := testHarnessManageAgent(h, id, run.Id(), name, "local-gemma")
		agent.run, agent.subscribers = run, newHarnessSubscribers(h.settings, h.log)
		h.stateLock.Lock()
		defer h.stateLock.Unlock()
		h.agents[id] = agent
		return id
	}
	end := func(id Id) {
		h.stateLock.Lock()
		delete(h.agents, id)
		h.stateLock.Unlock()
		h.viewClosed(id)
	}
	emit := func(id Id, count int) {
		t.Helper()
		for range count {
			if err := h.Emit(id, NewHarnessAgentStartEvent()); err != nil {
				t.Fatal(err)
			}
		}
	}
	host := &harnessManagementHost{
		name: "device:" + world.desktop.sidecarId.String(), core: &Sidecar{settings: &SidecarSettings{Ssh: world.local.settings}},
		owners: map[*HarnessManagement]bool{},
	}
	host.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
		_, conn, _ := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
		if err != nil {
			return nil, err
		}
		args.targetName = target
		return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	}
	view, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	missed := make(chan struct{}, 8)
	view.missed = func() { missed <- struct{}{} }
	events := make(chan *HarnessEvent, 32)
	if err := view.Watch(t.Context(), &HarnessWatchOptions{}, func(event *HarnessEvent) { events <- event }); err != nil {
		t.Fatal(err)
	}
	// the seqs the view is shown next, by agent, in the order they come
	expect := func(when string, want map[Id][]uint64) {
		t.Helper()
		got, count := map[Id][]uint64{}, 0
		for _, seqs := range want {
			count += len(seqs)
		}
		for range count {
			select {
			case event := <-events:
				id, _ := harnessWatchId(event.Agent)
				got[id] = append(got[id], event.Seq)
			case <-time.After(world.local.settings.ExecTimeout):
				t.Fatalf("%s, the view was shown %v, want %v", when, got, want)
			}
		}
		if !maps.EqualFunc(got, want, slices.Equal[[]uint64]) {
			t.Fatalf("%s, the view was shown %v, want %v", when, got, want)
		}
	}
	// ends the link, has the host's agents do away, and dials again as an act of the person's does
	redial := func(when string, away func(), lost int) {
		t.Helper()
		host.lock.Lock()
		host.link.Close()
		host.lock.Unlock()
		away()
		if _, err := view.Agents(t.Context()); err != nil {
			t.Fatalf("%s, an act that dials the host again: %v", when, err)
		}
		if len(missed) != lost {
			t.Fatalf("%s, the view was told %d times that events are gone, want %d", when, len(missed), lost)
		}
		for range lost {
			<-missed
		}
	}
	emit(first, 1)
	expect("at first", map[Id][]uint64{first: {1}})

	second := Id{}
	redial("with one agent ended and one launched", func() {
		emit(first, 2)
		end(first)
		second = launch("again")
		emit(second, 2)
	}, 0)
	expect("with one agent ended and one launched", map[Id][]uint64{first: {2, 3}, second: {1, 2}})

	redial("with the ended agent's end shown", func() { emit(second, 1) }, 0)
	expect("with the ended agent's end shown", map[Id][]uint64{second: {3}})

	redial("with more done than the host keeps", func() { emit(second, 6) }, 1)
	emit(second, 1)
	expect("with more done than the host keeps", map[Id][]uint64{second: {10}})

	// a new view of an agent the host has not is refused, and takes nothing from the one that goes on
	other, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	unknown := &HarnessWatchOptions{Agents: []string{NewId().String()}}
	if err := other.Watch(t.Context(), unknown, func(*HarnessEvent) {}); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a watch of an agent the host has not: %v", err)
	}
	if _, err := view.Agents(t.Context()); err != nil {
		t.Fatal(err)
	}
	emit(second, 1)
	expect("beside a refused view", map[Id][]uint64{second: {11}})

	redial("with an agent that came to rest past what the host keeps", func() {
		emit(second, 6)
		if err := h.Emit(second, NewHarnessAgentSettledEvent(false, HarnessStopEnded)); err != nil {
			t.Fatal(err)
		}
		if err := h.Emit(second, NewHarnessQueueUpdateEvent(nil, nil)); err != nil {
			t.Fatal(err)
		}
	}, 1)
	expect("with an agent that came to rest past what the host keeps", map[Id][]uint64{second: {18, 19}})

	// a watch of status alone misses nothing where only events it never shows are gone
	if err := view.Watch(t.Context(), &HarnessWatchOptions{Level: "status"}, func(event *HarnessEvent) { events <- event }); err != nil {
		t.Fatal(err)
	}
	emit(second, 1)
	expect("in a watch of status alone", map[Id][]uint64{second: {20}})
	stream := func(count int) {
		t.Helper()
		for range count {
			if err := h.Emit(second, NewHarnessQueueUpdateEvent(nil, nil)); err != nil {
				t.Fatal(err)
			}
		}
	}
	redial("with only events that a status watch never shows gone", func() {
		stream(6)
		if err := h.Emit(second, NewHarnessAgentSettledEvent(false, HarnessStopEnded)); err != nil {
			t.Fatal(err)
		}
		stream(1)
	}, 0)
	expect("with only events that a status watch never shows gone", map[Id][]uint64{second: {27}})
	redial("with a start that a status watch shows gone", func() {
		emit(second, 1)
		stream(6)
		emit(second, 1)
	}, 1)
	expect("with a start that a status watch shows gone", map[Id][]uint64{second: {36}})
	redial("with nothing since that a status watch shows", func() { stream(6) }, 0)
	redial("with nothing again since that a status watch shows", func() { stream(6) }, 0)
	emit(second, 1)
	expect("after nothing that a status watch shows", map[Id][]uint64{second: {49}})
}

// The surface reads what was kept for it before it is told that the host dropped what came next, at each place where the
// host did.
func TestHarnessRemoteViewTellsOfAGap(t *testing.T) {
	agent := NewId()
	view := &harnessRemoteControlView{control: &HarnessRemoteControl{settings: DefaultHarnessSettings()}, name: "enclave:studio", attached: agent}
	deliver := func(seq uint64) {
		event := NewHarnessAgentStartEvent()
		event.Agent, event.Seq, event.Enclave = agent.String(), seq, view.name
		view.deliver(nil, event)
	}
	deliver(1)
	deliver(2)
	view.missed()
	deliver(9)
	view.missed()
	// the link ended again before anything came
	view.missed()
	deliver(14)
	for i, want := range []struct {
		count int
		gap   bool
	}{{count: 2}, {count: 1, gap: true}, {count: 1, gap: true}, {}} {
		if raw, gap, err := view.read(); err != nil || len(raw) != want.count || gap != want.gap {
			t.Fatalf("read %d gave %d events, gap %t, %v; want %+v", i, len(raw), gap, err, want)
		}
	}
}

// A view on another device is shown each event though the run's work is being counted just then: the watch lists the
// agents before every event it passes on, and that list waited for the count.
func TestHarnessRemoteWatchCountsNoWork(t *testing.T) {
	world := newTestSshDevices(t)
	testHarnessManagementHost(t, world, false)
	h, agent := world.server.target, world.agent
	h.viewLog()
	host := &harnessManagementHost{
		name: "device:" + world.desktop.sidecarId.String(), core: &Sidecar{settings: &SidecarSettings{Ssh: world.local.settings}},
		owners: map[*HarnessManagement]bool{},
	}
	host.open = func(ctx context.Context, target string) (*HarnessRemoteSession, error) {
		_, conn, _ := world.connect(t)
		args, err := world.local.openSession(ctx, conn, world.desktop.sidecarId, Id{}, world.sign)
		if err != nil {
			return nil, err
		}
		args.targetName = target
		return newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	}
	view, err := host.acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	events := make(chan *HarnessEvent, 4)
	if err := view.Watch(t.Context(), &HarnessWatchOptions{}, func(event *HarnessEvent) { events <- event }); err != nil {
		t.Fatal(err)
	}
	agent.workActivity.stateLock.Lock()
	defer agent.workActivity.stateLock.Unlock()
	if err := h.Emit(agent.id, NewHarnessAgentStartEvent()); err != nil {
		t.Fatal(err)
	}
	select {
	case event := <-events:
		if event.Type != HarnessEventAgentStart || event.Agent != agent.id.String() {
			t.Fatalf("the view was shown %+v", event)
		}
	case <-time.After(world.local.settings.ExecTimeout):
		t.Fatal("the view waited for the run's work to be counted")
	}
}
