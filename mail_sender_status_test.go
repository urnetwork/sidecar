//go:build !sidecar_http && !ios_extension && !js

// The sender's part of MailClient.Status (MailClientSenderStatus), from inside: the mail component's pass keeps why no
// sender runs on this device where none does, as it keeps the receiver's Problem, so a sender the test binary's guard
// refuses, or whose composition fails for any other reason, shows in Status, and through it in `ur mail status`,
// `ur status` and the e2e world's status, where it showed only in a V(1) log. A running sender says nothing is wrong;
// each gate a device does not pass says which, a pass with nothing bound among them; a refusal clears at the pass that
// composes the sender; and a generation another has replaced says nothing over the one that runs, while one Close
// ended has the last word, its stop's. The senders here ask resolvers the tests name (mail_sender_doh_seam_test.go's),
// and nothing dials.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The sender part of client's status, as Status answers it.
func testMailSenderStatus(t *testing.T, client *MailClient) MailClientSenderStatus {
	t.Helper()
	status, err := client.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return status.Sender
}

// In a test binary, a prover host whose send settings name no resolver runs no sender, and its status says why: the
// guard's refusal, which the pass logged at V(1) alone before.
func TestMailSenderStatusReportsTheGuardsRefusal(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	sender := newTestMailSenderRun(t, prover, nil)
	sender.client.enabledLocally = true
	sender.client.passSmtp(sender.run, sender.binding)
	if sender.run.smtp != nil {
		t.Fatal("a prover host on the default resolvers composed a sender in a test")
	}
	if status := testMailSenderStatus(t, sender.client); status.Running || status.Problem != ErrMailSenderPublicResolver.Error() {
		t.Fatalf("the refused sender's status %+v", status)
	}
}

// Every other failure of the composition says why as well: the resolver its settings name answering an error, and a
// part built after the resolver refusing, here the sender over settings out of range.
func TestMailSenderStatusReportsEveryCompositionFailure(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	refused := errors.New("the test's DNS is not up")
	sender := newTestMailSenderRun(t, prover, func() (*MailSenderResolver, error) {
		return nil, refused
	})
	sender.client.enabledLocally = true
	sender.client.passSmtp(sender.run, sender.binding)
	if status := testMailSenderStatus(t, sender.client); sender.run.smtp != nil || status.Running || status.Problem != refused.Error() {
		t.Fatalf("with its resolver refused, a sender %t and the status %+v", sender.run.smtp != nil, status)
	}
	resolvers := &testMailSenderResolvers{}
	sender.client.settings.Send.ResolverFactory = resolvers.factory
	sender.client.sidecar.settings.Connect.SmtpSender = &SmtpSenderSettings{}
	outOfRange := (&SmtpSenderSettings{}).validate()
	if outOfRange == nil {
		t.Fatal("empty sender settings validate")
	}
	sender.client.passSmtp(sender.run, sender.binding)
	if status := testMailSenderStatus(t, sender.client); sender.run.smtp != nil || status.Running || status.Problem != outOfRange.Error() {
		t.Fatalf("with settings out of range, a sender %t and the status %+v, not %q", sender.run.smtp != nil, status, outOfRange)
	}
	if built, releases := resolvers.snapshot(); len(built) != 1 || releases[0] != 1 {
		t.Errorf("the failed composition built %d resolvers, released %v", len(built), releases)
	}
}

// A refused sender's problem clears at the pass that composes it, once the device names its own DNS, and a running
// sender says nothing is wrong, at that pass and at each later one that keeps it.
func TestMailSenderStatusReportsNoProblemWhileRunning(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	sender := newTestMailSenderRun(t, prover, nil)
	sender.client.enabledLocally = true
	sender.client.passSmtp(sender.run, sender.binding)
	if status := testMailSenderStatus(t, sender.client); status.Problem != ErrMailSenderPublicResolver.Error() {
		t.Fatalf("the refused sender's status %+v", status)
	}
	resolvers := &testMailSenderResolvers{}
	sender.client.settings.Send.ResolverFactory = resolvers.factory
	sender.client.passSmtp(sender.run, sender.binding)
	smtp := sender.run.smtp
	if smtp == nil {
		t.Fatalf("no sender on a named resolver: %v", sender.world.log.snapshot())
	}
	if status := testMailSenderStatus(t, sender.client); status != (MailClientSenderStatus{Running: true}) {
		t.Fatalf("the running sender's status %+v", status)
	}
	sender.client.passSmtp(sender.run, sender.binding)
	if status := testMailSenderStatus(t, sender.client); sender.run.smtp != smtp || status != (MailClientSenderStatus{Running: true}) {
		t.Fatalf("at a later pass the same sender %t, the status %+v", sender.run.smtp == smtp, status)
	}
}

// An app sends its member's mail whichever of the network's devices turned mail on: a phone whose person ran ur mail
// enable on their computer proves and sends what they write on it (D-SMTP-18; owner decisions 1197, 1214). Its prover
// host stands ready with the sender. Mail turned off on the device itself ends both there, and there alone.
func TestMailSenderRunsWhereAnotherDeviceTurnedMailOn(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	resolvers := &testMailSenderResolvers{}
	sender := newTestMailSenderRun(t, prover, resolvers.factory)
	client, run := sender.client, sender.run
	client.settings.Profile = MailHostProfileAndroid
	if client.EnabledHere() || !client.Enabled() {
		t.Fatalf("turned on here %t, on for the network %t", client.EnabledHere(), client.Enabled())
	}
	client.passSmtp(run, sender.binding)
	if status := testMailSenderStatus(t, client); run.smtp == nil || status != (MailClientSenderStatus{Running: true}) {
		t.Fatalf("with mail turned on by another device, a sender %t and the status %+v", run.smtp != nil, status)
	}
	if who, err := client.OutsideSender(t.Context()); err != nil || who != MailOutsideSenderHere {
		t.Errorf("who sends mail outside: %q, %v", who, err)
	}
	// the host measures the prover, which it does for a device that sends alone
	select {
	case <-prover.entered:
	case <-t.Context().Done():
		t.Fatal("the prover host never measured")
	}
	func() {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.disabledLocally = true
	}()
	client.passSmtp(run, sender.binding)
	if status := testMailSenderStatus(t, client); run.smtp != nil || status.Running || status.Problem != "mail is off" {
		t.Fatalf("with mail turned off here, a sender %t and the status %+v", run.smtp != nil, status)
	}
}

// Each gate this device does not pass says which, and a sender a gate closes stops, its status saying why: mail off,
// then a host with no prover, whose internet mail waits in the member's outbox for one.
func TestMailSenderStatusNamesTheGateNotPassed(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	resolvers := &testMailSenderResolvers{}
	sender := newTestMailSenderRun(t, prover, resolvers.factory)
	client, run := sender.client, sender.run
	client.enabledLocally = true
	client.passSmtp(run, sender.binding)
	if status := testMailSenderStatus(t, client); run.smtp == nil || !status.Running {
		t.Fatalf("enabled here, a sender %t and the status %+v", run.smtp != nil, status)
	}
	// mail off for the network, as GET /mail/status reads it, over this device's own enable
	func() {
		sender.world.api.stateLock.Lock()
		defer sender.world.api.stateLock.Unlock()
		sender.world.api.status = &MailNetworkStatus{}
	}()
	setTestMailNetworkEnabled(client, false)
	client.passSmtp(run, sender.binding)
	if status := testMailSenderStatus(t, client); run.smtp != nil || status.Running || status.NoProver || status.Problem != "mail is off" {
		t.Fatalf("with mail off, a sender %t and the status %+v", run.smtp != nil, status)
	}
	if built, releases := resolvers.snapshot(); len(built) != 1 || releases[0] != 1 {
		t.Errorf("the stopped sender built %d resolvers, released %v", len(built), releases)
	}
	setTestMailNetworkEnabled(client, true)
	client.sidecar.settings.Connect.SmtpProver = nil
	client.passSmtp(run, sender.binding)
	if status := testMailSenderStatus(t, client); run.smtp != nil || status.Running || !status.NoProver ||
		status.Problem != "this device is no prover host: its internet mail waits in the member's outbox for one" {
		t.Fatalf("with no prover, a sender %t and the status %+v", run.smtp != nil, status)
	}
}

// A generation another has replaced says nothing over the one that runs: the new generation's first pass composes its
// sender, and the old generation's stop, which joins its own sender's workers and so can end after that pass, leaves
// the new generation's status standing.
func TestMailSenderStatusOfAReplacedGenerationDoesNotStand(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	resolvers := &testMailSenderResolvers{}
	sender := newTestMailSenderRun(t, prover, resolvers.factory)
	client, previous := sender.client, sender.run
	client.enabledLocally = true
	client.passSmtp(previous, sender.binding)
	if previous.smtp == nil {
		t.Fatalf("no sender on a named resolver: %v", sender.world.log.snapshot())
	}
	// the next generation, installed as Attach installs it, and its first pass
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	next := &mailComponentRun{ctx: ctx, cancel: cancel, env: previous.env}
	func() {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.componentRun = next
	}()
	t.Cleanup(func() { client.replaceSmtp(next, nil) })
	client.passSmtp(next, sender.binding)
	if next.smtp == nil || next.smtp == previous.smtp {
		t.Fatalf("the next generation composed no sender of its own: %v", sender.world.log.snapshot())
	}
	client.stopRun(previous)
	if status := testMailSenderStatus(t, client); previous.smtp != nil || status != (MailClientSenderStatus{Running: true}) {
		t.Fatalf("after the replaced generation's stop, its sender %t and the status %+v", previous.smtp != nil, status)
	}
}

// With no generation running, as after Close, the generation that ran has the last word: the stop its goroutine runs
// as Close ends it says no sender runs.
func TestMailSenderStatusAfterCloseSaysNoSenderRuns(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	resolvers := &testMailSenderResolvers{}
	sender := newTestMailSenderRun(t, prover, resolvers.factory)
	client, run := sender.client, sender.run
	client.enabledLocally = true
	client.passSmtp(run, sender.binding)
	if status := testMailSenderStatus(t, client); run.smtp == nil || !status.Running {
		t.Fatalf("a sender %t and the status %+v", run.smtp != nil, status)
	}
	client.Close()
	// what runGeneration's deferred stop runs once Close has cancelled the generation
	client.stopRun(run)
	if status := testMailSenderStatus(t, client); run.smtp != nil || status != (MailClientSenderStatus{}) {
		t.Fatalf("after Close, a sender %t and the status %+v", run.smtp != nil, status)
	}
}

// Each gate on whom this device sends for says which, and none composes a sender: a host that composes none, as one
// bound with no Sidecar; a device the verified state does not admit, which sends for no member; a device of the member
// that no clause of §8.5 consented, admitted on a signature no consented device made; and a consented device of a
// member with no mailbox, whose status carries the mailbox lookup's error.
func TestMailSenderStatusNamesTheMemberGates(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	resolvers := &testMailSenderResolvers{}
	sender := newTestMailSenderRun(t, prover, resolvers.factory)
	world := sender.world
	unconsented := world.repos.fixture.device(world.member, NewId().Bytes())
	world.repos.rebuild()
	for _, device := range []struct {
		name      string
		sidecarId Id
		composes  bool
		problem   string
	}{
		{name: "a host that composes no sender", sidecarId: world.device, problem: "this host composes no sender"},
		{
			name: "a device the verified state does not admit", sidecarId: NewId(), composes: true,
			problem: "this device sends for no member: it is tagged, or the verified state does not admit it",
		},
		{
			name: "a device of the member no one consented", sidecarId: unconsented, composes: true,
			problem: "this device is not a consented device of its member",
		},
		{
			name: "a consented device of a member with no mailbox", sidecarId: world.stranger, composes: true,
			problem: ErrMailNoMailbox.Error(),
		},
	} {
		client := world.deviceClient(device.sidecarId)
		if device.composes {
			client.sidecar = sender.client.sidecar
		}
		client.enabledLocally = true
		binding, _, err := client.bound()
		if err != nil {
			t.Fatal(err)
		}
		run := &mailComponentRun{ctx: sender.run.ctx, env: sender.run.env}
		client.passSmtp(run, binding)
		if status := testMailSenderStatus(t, client); run.smtp != nil || status.Running || status.Problem != device.problem {
			t.Errorf("%s: a sender %t and the status %+v", device.name, run.smtp != nil, status)
		}
	}
	if built, _ := resolvers.snapshot(); len(built) != 0 {
		t.Errorf("devices that pass no gate built %d resolvers", len(built))
	}
}

// A pass with nothing bound yet says so of the sender, as it does of the receiver.
func TestMailSenderStatusOfAnUnboundPass(t *testing.T) {
	client, err := NewMailClient(&MailClientArgs{NetworkId: testNetworkId, SidecarId: NewId(), Store: newTestMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	if client.pass(&mailComponentRun{ctx: t.Context()}) {
		t.Fatal("a pass with nothing bound had work")
	}
	status, err := client.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	unbound := "mail has nothing to work on yet"
	if status.Sender != (MailClientSenderStatus{Problem: unbound}) || status.Receiver.Running || !status.Receiver.Starting || status.Receiver.Problem != unbound {
		t.Fatalf("after an unbound pass, the sender %+v and the receiver %+v", status.Sender, status.Receiver)
	}
}

// A phone's app that a wake alone lets run sends no mail, a sender that ran before among it; once the person has the app
// in front it does (§18.7, owner decision 88).
func TestAWokenPhoneSendsNoMail(t *testing.T) {
	prover := &mailComponentIdleProver{entered: make(chan struct{}, 1)}
	resolvers := &testMailSenderResolvers{}
	sender := newTestMailSenderRun(t, prover, resolvers.factory)
	client, run := sender.client, sender.run
	client.enabledLocally = true
	client.passSmtp(run, sender.binding)
	if run.smtp == nil {
		t.Fatalf("no sender in front: %v", sender.world.log.snapshot())
	}
	core := client.sidecar
	core.ctx, core.clock = t.Context(), newTestConfigClock()
	core.host = &foregroundTestHost{testSidecarHost: &testSidecarHost{}, policy: SidecarForegroundSettings{ForegroundOnly: true}}
	foreground := core.foregroundOf()
	report := func(front bool, kinds ...string) {
		foreground.stateLock.Lock()
		defer foreground.stateLock.Unlock()
		foreground.foreground, foreground.windows = front, map[*sidecarForegroundWindow]struct{}{}
		for _, kind := range kinds {
			foreground.windows[&sidecarForegroundWindow{kind: kind, until: core.clock.Now().Add(time.Minute)}] = struct{}{}
		}
	}
	for _, test := range []struct {
		front bool
		kinds []string
		sends bool
	}{
		{kinds: []string{SidecarWindowWake}},
		// the wake's time is over as a pass it began still runs
		{},
		{front: true, kinds: []string{SidecarWindowWake}, sends: true},
		// the person left with a mail on its way, and the OS gave it time
		{kinds: []string{SidecarWindowWake, SidecarWindowSend}, sends: true},
		{kinds: []string{SidecarWindowWake}},
	} {
		report(test.front, test.kinds...)
		client.passSmtp(run, sender.binding)
		if status := testMailSenderStatus(t, client); (run.smtp != nil) != test.sends || status.Running != test.sends {
			t.Fatalf("in front %t with the windows %q, a sender %t and the status %+v", test.front, test.kinds, run.smtp != nil, status)
		}
	}
}

// An app with its own core has no act of its own that enables mail where another device did, so the network's mail
// being on starts its sender, and mail off for the network stops it. ur's daemon waits for its own enable.
func TestMailSenderRunsInEveryAppWhereTheNetworkHasMail(t *testing.T) {
	for _, host := range []struct {
		name    string
		profile MailHostProfile
		app     bool
		sends   bool
	}{
		{name: "Android", profile: MailHostProfileAndroid, sends: true},
		{name: "iOS", profile: MailHostProfileIos, sends: true},
		{name: "ur.io's page", profile: MailHostProfilePage, sends: true},
		{name: "a computer's app", profile: MailHostProfileDaemon, app: true, sends: true},
		{name: "ur's daemon", profile: MailHostProfileDaemon},
	} {
		sender := newTestMailSenderRun(t, &mailComponentIdleProver{entered: make(chan struct{}, 1)}, (&testMailSenderResolvers{}).factory)
		client, run := sender.client, sender.run
		client.settings.Profile = host.profile
		if host.app {
			client.sidecar.host = &testMailAppHost{SidecarHost: client.sidecar.host}
		}
		setTestMailNetworkEnabled(client, true)
		client.passSmtp(run, sender.binding)
		if status := testMailSenderStatus(t, client); status.Running != host.sends || !host.sends && status.Problem != MailSenderNotEnabledHere {
			t.Fatalf("%s with the network's mail on: %+v", host.name, status)
		}
		setTestMailNetworkEnabled(client, false)
		client.passSmtp(run, sender.binding)
		if status := testMailSenderStatus(t, client); run.smtp != nil || status.Running {
			t.Fatalf("%s with the network's mail off: %+v", host.name, status)
		}
	}
}

// A computer's app's host: it names a foreground policy, as every app's does, and isn't held to the foreground.
type testMailAppHost struct {
	SidecarHost
}

// See SidecarForegroundHost.
func (self *testMailAppHost) SidecarForegroundSettings() SidecarForegroundSettings {
	return SidecarForegroundSettings{}
}
