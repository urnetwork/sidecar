package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A daemon that answers what an app is to a sign-in here, one state for each question, the last staying.
type testUrAppTarget struct {
	testUrFirstDeviceTarget
	stateLock sync.Mutex
	states    []string
	asked     int
	networks  []string
	invites   [][]byte
	enrolled  int
}

func (self *testUrAppTarget) loginApp(ctx context.Context, params *urLoginAppParams) (*urLoginAppReply, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked += 1
	self.networks, self.invites = append(self.networks, params.Network), append(self.invites, params.GenesisSha256)
	return &urLoginAppReply{State: testUrNext(&self.states)}, nil
}

// The network a login names is looked up before the sign-in, which must be for it. No other is asked for here.
func (self *testUrAppTarget) adminNetwork(hello *sidecar.DaemonHello, network string) (*urAdminNetworkReply, error) {
	return &urAdminNetworkReply{NetworkId: &self.networkId, Name: network}, nil
}

func (self *testUrAppTarget) enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error) {
	self.stateLock.Lock()
	self.enrolled += 1
	self.stateLock.Unlock()
	return self.testUrFirstDeviceTarget.enroll(ctx, credential, network)
}

// ur login offers the app of a computer that isn't set up, and keeps what the app set up, unless the person says
// otherwise. Each way says how many devices it counts as, and nothing signs in on its own without a word.
func TestLoginOffersTheAppSoThatBothCountAsOneDevice(t *testing.T) {
	const choice, keeps, one, more = "Choose 1 or 2", "Sign in to ur on its own instead?", "count as one device", "one more device"
	for _, test := range []struct {
		name     string
		args     []string
		states   []string
		lines    []string
		terminal bool
		wait     time.Duration
		// the system, "" for Linux
		goos string
		// whether ur signs in on its own, and whether the command succeeds
		signsIn bool
		fails   bool
		// at most this many questions to the daemon, 0 for any number
		asked int
		says  []string
		never []string
	}{
		{name: "the app", states: []string{urLoginAppLooks, urLoginAppLooks, urLoginAppEmpty, urLoginAppSetUp}, lines: []string{"1"}, terminal: true, wait: urTestTimeout,
			says: []string{choice, more, "Set up this computer", "ur is set up through the app, and both " + one}},
		{name: "an empty line is the app", states: []string{urLoginAppLooks, urLoginAppSetUp}, lines: []string{""}, terminal: true, wait: urTestTimeout,
			says: []string{"ur is set up through the app"}},
		{name: "on its own", states: []string{urLoginAppLooks}, lines: []string{"yes", "2"}, terminal: true, signsIn: true, asked: 1,
			says: []string{choice, more}, never: []string{"ur waits for that"}},
		{name: "the app never does it", states: []string{urLoginAppLooks}, lines: []string{"1"}, terminal: true, wait: 20 * time.Millisecond, fails: true,
			says: []string{"nothing changed here", "run ur login again"}},
		{name: "the question isn't answered", states: []string{urLoginAppLooks}, terminal: true, fails: true, asked: 1},
		{name: "no terminal", states: []string{urLoginAppLooks}, signsIn: true, asked: 1, says: []string{more, "Set up this computer"}},
		{name: "set up by the app, kept", states: []string{urLoginAppSetUp}, lines: []string{"n"}, terminal: true, asked: 1,
			says: []string{keeps, one, more, "nothing changed"}},
		{name: "set up by the app, an empty line keeps it", states: []string{urLoginAppSetUp}, lines: []string{""}, terminal: true, asked: 1, says: []string{"nothing changed"}},
		{name: "set up by the app, on its own", states: []string{urLoginAppSetUp}, lines: []string{"y"}, terminal: true, signsIn: true, asked: 1, says: []string{keeps}, never: []string{"nothing changed"}},
		{name: "set up by the app, no terminal", states: []string{urLoginAppSetUp}, fails: true, asked: 1, says: []string{"ur login --separate", one, more}},
		{name: "set up by the app, a host without a browser", args: []string{"--device"}, states: []string{urLoginAppSetUp}, fails: true, asked: 1, says: []string{"ur login --separate"}},
		{name: "--separate is the yes", args: []string{"--separate"}, states: []string{urLoginAppSetUp}, signsIn: true, never: []string{keeps, choice}},
		{name: "--replace is a sign-in of its own", args: []string{"--replace"}, states: []string{urLoginAppSetUp}, signsIn: true, never: []string{keeps, choice}},
		{name: "no app looks", states: []string{urLoginAppEmpty}, terminal: true, signsIn: true, asked: 1, says: []string{"Set up this computer", one, "Flatpak is always a device of its own"}, never: []string{choice, keeps}},
		{name: "no app looks, a host without a browser", args: []string{"--device"}, states: []string{urLoginAppEmpty}, terminal: true, signsIn: true, asked: 1, never: []string{"Set up this computer"}},
		{name: "no app looks, on Windows", goos: "windows", states: []string{urLoginAppEmpty}, terminal: true, signsIn: true, asked: 1, says: []string{"Set up this computer", one}, never: []string{"Flatpak"}},
		{name: "a Mac", goos: "darwin", states: []string{urLoginAppEmpty}, terminal: true, signsIn: true, asked: 1, says: []string{"two devices", "counts as one more"}, never: []string{"Set up this computer", one}},
		{name: "nothing to ask", args: []string{"--network=home"}, states: []string{""}, terminal: true, signsIn: true, asked: 1, never: []string{"Set up this computer", keeps}},
	} {
		target := &testUrAppTarget{states: test.states}
		target.networkId, target.genesisSha256 = sidecar.Id{0x11}, make([]byte, 32)
		target.standings = []*urNetworkStanding{{State: sidecar.SidecarWaitAdmitted}}
		daemon := startTestControlDaemon(t, target, nil)
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.settings.AppSetUpTimeout, cli.settings.AppSetUpInterval = test.wait, time.Millisecond
		cli.offerPresenceKey = nil
		cli.updateHost.goos = "linux"
		if test.goos != "" {
			cli.updateHost.goos = test.goos
		}
		signIns := 0
		cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
			signIns += 1
			return "ur-authkey-synthetic", nil, nil
		}
		cli.loginDevice = cli.login
		cli.stdoutIsTerminal = func() bool { return test.terminal }
		tty := &testTty{lines: test.lines}
		if test.terminal {
			cli.openTty = func() (urTty, error) { return tty, nil }
		}
		code := cli.main(t.Context(), append([]string{"ur", "login"}, test.args...))
		if (code != urExitOk) != test.fails {
			t.Errorf("%s: exit %d: %q", test.name, code, stderr)
		}
		target.stateLock.Lock()
		asked, networks, enrolled := target.asked, target.networks, target.enrolled
		target.stateLock.Unlock()
		if (signIns == 1) != test.signsIn || (enrolled == 1) != test.signsIn || 1 < signIns || 1 < enrolled {
			t.Errorf("%s: %d sign-ins, %d enrollments", test.name, signIns, enrolled)
		}
		if test.asked != 0 && asked != test.asked || len(test.args) != 0 && test.args[0] == "--separate" && asked != 0 {
			t.Errorf("%s: the daemon was asked %d times", test.name, asked)
		}
		if len(test.args) != 0 && test.args[0] == "--network=home" && (len(networks) != 1 || networks[0] != "home") {
			t.Errorf("%s: asked of %q", test.name, networks)
		}
		shown := stdout.String() + stderr.String() + tty.written.String()
		for _, want := range test.says {
			if !strings.Contains(shown, want) {
				t.Errorf("%s: lacks %q: %q", test.name, want, shown)
			}
		}
		for _, unwanted := range test.never {
			if strings.Contains(shown, unwanted) {
				t.Errorf("%s: says %q: %q", test.name, unwanted, shown)
			}
		}
	}
}

// Where the app has set the computer up, ur login --invite says what becomes of the invitation before the sign-in uses
// it: a Team is joined beside the app's network, and a link for the app's own network is not used.
func TestLoginWithAnInviteSaysWhatTheAppsNetworkIsToIt(t *testing.T) {
	link := newTestUrInviteLink(t)
	invite, err := sidecar.ParseMemberInvite(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	const beside, own = "ur joins the team beside it", "the invitation wasn't used"
	for _, test := range []struct {
		name    string
		args    []string
		state   string
		signsIn bool
		says    string
		never   []string
	}{
		{name: "a Team's link", state: urLoginAppBeside, signsIn: true, says: beside, never: []string{own}},
		{name: "a link for the app's network", state: urLoginAppNetwork, says: own, never: []string{beside}},
		{name: "a network that waits and may be the link's", state: urLoginAppWaits, says: own, never: []string{beside}},
		{name: "a computer without the app", signsIn: true, never: []string{own, beside}},
		{name: "--separate", args: []string{"--separate"}, state: urLoginAppNetwork, signsIn: true, never: []string{own, beside}},
	} {
		target := &testUrAppTarget{states: []string{test.state}}
		daemon := startTestControlDaemon(t, target, nil)
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		signIns := 0
		cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
			signIns += 1
			return "", nil, errors.New("synthetic: the browser was closed")
		}
		if code := cli.main(t.Context(), append([]string{"ur", "login", "--invite=" + link}, test.args...)); code != urExitFailed || (signIns == 1) != test.signsIn {
			t.Errorf("%s: exit %d, %d sign-ins", test.name, code, signIns)
		}
		target.stateLock.Lock()
		invites := target.invites
		target.stateLock.Unlock()
		if len(test.args) == 0 && (len(invites) != 1 || !bytes.Equal(invites[0], invite.Fragment().GenesisSha256)) || len(test.args) != 0 && len(invites) != 0 {
			t.Errorf("%s: the daemon was asked %d times, or of another log", test.name, len(invites))
		}
		shown := stdout.String() + stderr.String()
		if !strings.Contains(shown, test.says) || strings.Contains(shown, link) {
			t.Errorf("%s: lacks %q, or shows the link", test.name, test.says)
		}
		for _, unwanted := range test.never {
			if strings.Contains(shown, unwanted) {
				t.Errorf("%s: says %q", test.name, unwanted)
			}
		}
	}
}

// The daemon knows an app by its looks alone, for a while, and only where nothing is set up. What the app paired is set
// up, and stays so for a sign-in until one of ur's own takes its place.
func TestDaemonKnowsWhatTheAppIsToASignIn(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	network := world.start()
	if err := network.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	expect := func(when string, name string, want string) {
		t.Helper()
		if reply, err := network.loginApp(world.ctx, &urLoginAppParams{Network: name}); err != nil || reply.State != want {
			t.Fatalf("%s: %+v, %v, not %q", when, reply, err, want)
		}
	}
	readStatus := func(params string) {
		t.Helper()
		for _, method := range urDaemonCoreMethods("test", network, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }) {
			if method.Name != urMethodStatus {
				continue
			}
			if _, err := method.Handler(world.ctx, &sidecar.DaemonCall{Params: json.RawMessage(params)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	expect("a new daemon", "", urLoginAppEmpty)
	readStatus(`{}`)
	expect("after ur's own look", "", urLoginAppEmpty)
	readStatus(`{"app_reached":true}`)
	expect("after the app's look", "", urLoginAppLooks)
	longAgo := time.Now().Add(-urAppLooksTime)
	network.appLookTime.Store(&longAgo)
	expect("an app that was closed", "", urLoginAppEmpty)
	network.appLooked()

	networkId, appClientId := world.net.DefaultNetworkId(), sidecar.NewId()
	world.api.SetPersonalOwner(networkId, sidecar.NewId())
	if _, err := network.PairChild(world.ctx, world.api.ChildClientToken(networkId, sidecar.NewId(), sidecar.Id{}, appClientId)); err != nil {
		t.Fatal(err)
	}
	hosted := network.hosted()
	if len(hosted) != 1 || !hosted[0].Sidecar.Paired() {
		t.Fatalf("the pairing hosts %d networks", len(hosted))
	}
	awaitTestLoginOnline(t, world, hosted[0].Sidecar)
	expect("paired", "", urLoginAppSetUp)
	expect("paired, by its id", networkId.String(), urLoginAppSetUp)
	if _, err := network.loginApp(world.ctx, &urLoginAppParams{Network: "no-such-network"}); err == nil {
		t.Error("a network that isn't here was answered")
	}

	// an unlock takes it through Unenrolled, where a sign-in must not find an empty computer
	network.lock()
	if err := sidecartest.AwaitSidecarState(world.ctx, hosted[0].Sidecar, sidecar.SidecarStateLocked); err != nil {
		t.Fatal(err)
	}
	expect("locked", "", urLoginAppSetUp)
	if err := network.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	hosted[0].Sidecar.Unlock(nil)
	for hosted[0].Sidecar.Status().State != sidecar.SidecarStateOnline {
		expect("just unlocked", "", urLoginAppSetUp)
		if world.ctx.Err() != nil {
			t.Fatal("it never came back")
		}
	}

	key := world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})
	if _, err := network.enroll(world.ctx, &sidecar.SidecarEnrollCredential{AuthKey: key}, ""); err != nil {
		t.Fatal(err)
	}
	awaitTestLoginOnline(t, world, hosted[0].Sidecar)
	network.appLooked()
	expect("signed in on its own", "", "")
	expect("signed in on its own, by its id", networkId.String(), "")
}

// A Team's key enrolls beside the network that the app set up, which stays the app's child as it was. Regression
// test for ur login --invite on a computer that the app set up.
func TestDaemonJoinsATeamBesideTheAppsNetwork(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	network := world.start()
	if err := network.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	anchorOf := func(value byte) *sidecar.SidecarEnrollAnchor {
		return &sidecar.SidecarEnrollAnchor{GenesisSha256: bytes.Repeat([]byte{value}, 32), HeadVersion: 7, HeadChain: bytes.Repeat([]byte{value + 1}, 32)}
	}
	appNetworkId, teamId := world.net.DefaultNetworkId(), sidecar.NewId()
	world.api.SetPersonalOwner(appNetworkId, sidecar.NewId())
	world.api.SetTeamOwner(teamId, sidecar.NewId(), sidecar.NewId())
	enroll := func(networkId sidecar.Id, anchor *sidecar.SidecarEnrollAnchor) *urEnrollReply {
		t.Helper()
		key := world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})
		reply, err := network.enroll(world.ctx, &sidecar.SidecarEnrollCredential{AuthKey: key, Anchor: anchor}, "")
		if err != nil || reply.NetworkId == nil || *reply.NetworkId != networkId {
			t.Fatalf("%+v, %v", reply, err)
		}
		return reply
	}
	expect := func(when string, anchor *sidecar.SidecarEnrollAnchor, want string) {
		t.Helper()
		if reply, err := network.loginApp(world.ctx, &urLoginAppParams{GenesisSha256: anchor.GenesisSha256}); err != nil || reply.State != want {
			t.Fatalf("%s: %+v, %v, not %q", when, reply, err, want)
		}
	}
	own, team := anchorOf(1), anchorOf(5)
	expect("nothing set up", team, "")

	// a sign-in of ur's own first, so that the computer knows its network's log as one that has read it does
	enroll(appNetworkId, own)
	expect("ur's own network", own, "")
	if _, err := network.PairChild(world.ctx, world.api.ChildClientToken(appNetworkId, sidecar.NewId(), sidecar.Id{}, sidecar.NewId())); err != nil {
		t.Fatal(err)
	}
	running, ok := network.daemon.SidecarForNetwork(appNetworkId)
	if !ok || !running.Paired() {
		t.Fatal("the app's network isn't paired")
	}
	awaitTestLoginOnline(t, world, running)
	generation := running.BoundGeneration()
	expect("a Team's link", team, urLoginAppBeside)
	expect("a link for the app's network", own, urLoginAppNetwork)

	if reply := enroll(teamId, team); reply.Generation != 1 {
		t.Errorf("the Team's device has generation %d", reply.Generation)
	}
	joined, ok := network.daemon.SidecarForNetwork(teamId)
	if !ok || joined == running || joined.Paired() || len(network.hosted()) != 2 {
		t.Fatalf("%d networks are hosted", len(network.hosted()))
	}
	if !running.Paired() || running.BoundGeneration() != generation {
		t.Error("the app's network changed")
	}
	expect("the app's network beside the Team", own, urLoginAppNetwork)
}

// A Team's key enrolls beside a network of ur's own that waits to be signed in again, which stays as it is, and a link for
// that network signs it in, whatever else is here.
func TestDaemonJoinsATeamBesideANetworkThatWaits(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	network := world.start()
	if err := network.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	ownId, teamId := world.net.DefaultNetworkId(), sidecar.NewId()
	world.api.SetPersonalOwner(ownId, sidecar.NewId())
	world.api.SetTeamOwner(teamId, sidecar.NewId(), sidecar.NewId())
	enroll := func(when string, networkId sidecar.Id, value byte) *sidecar.Sidecar {
		t.Helper()
		anchor := &sidecar.SidecarEnrollAnchor{GenesisSha256: bytes.Repeat([]byte{value}, 32), HeadVersion: 7, HeadChain: bytes.Repeat([]byte{value + 1}, 32)}
		if reply, err := network.loginApp(world.ctx, &urLoginAppParams{GenesisSha256: anchor.GenesisSha256}); err != nil || reply.State != "" {
			t.Fatalf("%s: the sign-in hears %+v, %v", when, reply, err)
		}
		key := world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})
		reply, err := network.enroll(world.ctx, &sidecar.SidecarEnrollCredential{AuthKey: key, Anchor: anchor}, "")
		if err != nil || reply.NetworkId == nil || *reply.NetworkId != networkId {
			t.Fatalf("%s: %+v, %v", when, reply, err)
		}
		running, ok := network.daemon.SidecarForNetwork(networkId)
		if !ok {
			t.Fatalf("%s: the network isn't hosted", when)
		}
		awaitTestLoginOnline(t, world, running)
		return running
	}
	own := enroll("ur's own network", ownId, 1)
	sidecarId := own.Identity().SidecarId
	endTestLoginClient(t, world, own)

	team := enroll("a Team beside it", teamId, 5)
	if team == own || team.BoundGeneration() != 1 || len(network.hosted()) != 2 {
		t.Fatalf("the Team's device has generation %d, of %d networks", team.BoundGeneration(), len(network.hosted()))
	}
	if status := own.Status(); status.State != sidecar.SidecarStateUnenrolled || own.BoundGeneration() != 1 || own.Identity().SidecarId != sidecarId {
		t.Errorf("the network that waits is %s now, at generation %d", status.State, own.BoundGeneration())
	}

	if again := enroll("a link for the network that waits", ownId, 1); again != own || own.Identity().SidecarId != sidecarId || own.BoundGeneration() != 2 {
		t.Errorf("it was signed in as another device, or at generation %d", own.BoundGeneration())
	}
	if len(network.hosted()) != 2 || team.Status().State != sidecar.SidecarStateOnline {
		t.Errorf("the Team's device is %s, of %d networks", team.Status().State, len(network.hosted()))
	}
}

// A key of the app's own network takes the app's place in it, as ur login --separate asks.
func TestDaemonTakesTheAppsPlaceInItsOwnNetwork(t *testing.T) {
	world := newTestCloudBootWorld(t, sidecartest.FakeCloudVmGcp)
	network := world.start()
	if err := network.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	networkId := world.net.DefaultNetworkId()
	world.api.SetPersonalOwner(networkId, sidecar.NewId())
	anchor := &sidecar.SidecarEnrollAnchor{GenesisSha256: bytes.Repeat([]byte{1}, 32), HeadVersion: 7, HeadChain: bytes.Repeat([]byte{2}, 32)}
	enroll := func() {
		t.Helper()
		key := world.api.NewAuthKey(&sidecartest.FakeApiAuthKeyArgs{NetworkId: networkId})
		if _, err := network.enroll(world.ctx, &sidecar.SidecarEnrollCredential{AuthKey: key, Anchor: anchor}, ""); err != nil {
			t.Fatal(err)
		}
	}
	enroll()
	if _, err := network.PairChild(world.ctx, world.api.ChildClientToken(networkId, sidecar.NewId(), sidecar.Id{}, sidecar.NewId())); err != nil {
		t.Fatal(err)
	}
	running, ok := network.daemon.SidecarForNetwork(networkId)
	if !ok || !running.Paired() {
		t.Fatal("the app's network isn't paired")
	}
	enroll()
	if hosted := network.hosted(); len(hosted) != 1 || hosted[0].Sidecar != running || running.Paired() || running.BoundGeneration() != 3 {
		t.Errorf("%d networks, paired %t, generation %d", len(hosted), running.Paired(), running.BoundGeneration())
	}
}

// The app has no "Set up this computer" where the computer's keys are lost, so a sign-in there offers no app and says
// itself what brings them back. An invitation isn't used there, since the lost network may be the one that it is for.
func TestDaemonOffersNoAppWhereTheKeysAreLost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	instance, err := net.StartInstance("lost", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	networkId := sidecar.NewId()
	engines.Api().SetPersonalOwner(networkId, sidecar.NewId())
	if _, err := instance.AddSidecarIn(networkId, nil); err != nil {
		t.Fatal(err)
	}
	if err := instance.RestartWithoutKeys(); err != nil {
		t.Fatal(err)
	}
	network := &urDaemonNetwork{instance: instance.Instance(), log: sidecar.NewNoopLogger()}
	startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		network.daemon = daemon
		if err := daemon.AddSidecar(networkId, instance.Sidecar(networkId)); err != nil {
			t.Fatal(err)
		}
	})
	network.appLooked()
	for _, name := range []string{"", networkId.String()} {
		if reply, err := network.loginApp(ctx, &urLoginAppParams{Network: name}); err != nil || reply.State != "" {
			t.Errorf("of %q: %+v, %v", name, reply, err)
		}
	}
	if reply, err := network.loginApp(ctx, &urLoginAppParams{GenesisSha256: bytes.Repeat([]byte{1}, 32)}); err != nil || reply.State != urLoginAppWaits {
		t.Errorf("of an invite: %+v, %v", reply, err)
	}
	if status := instance.Sidecar(networkId).Status(); status.Reason != sidecar.SidecarReasonKeystoreLost {
		t.Errorf("the keys aren't lost: %s (%s)", status.State, status.Reason)
	}
}
