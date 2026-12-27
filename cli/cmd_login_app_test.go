package cli

import (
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
	enrolled  int
}

func (self *testUrAppTarget) loginApp(ctx context.Context, network string) (*urLoginAppReply, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked += 1
	self.networks = append(self.networks, network)
	return &urLoginAppReply{State: testUrNext(&self.states)}, nil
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

// An invite is another network's, so ur login --invite asks nothing of the app.
func TestLoginWithAnInviteAsksNothingOfTheApp(t *testing.T) {
	target := &testUrAppTarget{states: []string{urLoginAppSetUp}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.login = func(ctx context.Context, cli *urCli, invite *urLoginInvite) (string, func(), error) {
		return "", nil, errors.New("synthetic: the browser was closed")
	}
	if code := cli.main(t.Context(), []string{"ur", "login", "--invite=" + newTestUrInviteLink(t)}); code != urExitFailed || target.asked != 0 {
		t.Errorf("exit %d, asked %d times", code, target.asked)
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
		if reply, err := network.loginApp(world.ctx, name); err != nil || reply.State != want {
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
	if _, err := network.loginApp(world.ctx, "no-such-network"); err == nil {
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

// The app has no "Set up this computer" where the computer's keys are lost, so a sign-in there offers no app and says
// itself what brings them back.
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
		if reply, err := network.loginApp(ctx, name); err != nil || reply.State != "" {
			t.Errorf("of %q: %+v, %v", name, reply, err)
		}
	}
	if status := instance.Sidecar(networkId).Status(); status.Reason != sidecar.SidecarReasonKeystoreLost {
		t.Errorf("the keys aren't lost: %s (%s)", status.State, status.Reason)
	}
}
