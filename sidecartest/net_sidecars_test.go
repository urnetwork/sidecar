package sidecartest

// The sidecar tier seam (net_sidecars.go) on a stand-in tier: the Net's FakeApi and the exchange's fake platform behind
// NetSettings.Sidecars, so the tests read what the Net does with a tier and nothing of a real one, which server's
// sidecart3 tests run on server's api and exchange (sidecar_tier_test.go). A sidecar started on a tier takes its api
// and platform from the tier and its clock and log from the Net, its keys and its network's log go through the tier,
// a fake platform's seams are refused there as unapplied, a tier that cannot start refuses the sidecar, and the Net
// closes the tier once, after its sidecars.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A tier standing in for a real one: the Net's own FakeApi and fake platform, each call recorded in order.
type testSidecarTier struct {
	net *Net
	api *FakeApi

	stateLock sync.Mutex
	events    []string
	// the log each network's statements go to
	routes map[sidecar.Id]AdmissionApi
	// the sidecars a test watches, and how many of them were still open when Close ran
	watched     []*TestSidecar
	openAtClose int
}

func (self *testSidecarTier) record(event string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.events = append(self.events, event)
}

func (self *testSidecarTier) Events() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.events)
}

func (self *testSidecarTier) FillSidecarSettings(name string, settings *sidecar.SidecarSettings) error {
	self.record("fill " + name)
	// what fillTestSidecarSettings gives a T2 sidecar, the clock and log left as the Net set them
	clock, log := settings.Clock, settings.Log
	self.net.fillTestSidecarSettings(name, settings, self.api, newNetSidecarPlatform(self.net, name, self.api))
	settings.Clock, settings.Log = clock, log
	return nil
}

func (self *testSidecarTier) NewAuthKey(ctx context.Context, args *FakeApiAuthKeyArgs) (string, error) {
	self.record("key " + args.NetworkId.String())
	return self.api.NewAuthKey(args), nil
}

func (self *testSidecarTier) RouteConfigLog(networkId sidecar.Id, api AdmissionApi) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if api == nil {
		self.events = append(self.events, "unroute "+networkId.String())
		delete(self.routes, networkId)
		return nil
	}
	self.events = append(self.events, "route "+networkId.String())
	self.routes[networkId] = api
	return nil
}

func (self *testSidecarTier) Close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	open := 0
	for _, testSidecar := range self.watched {
		testSidecar.stateLock.Lock()
		if !testSidecar.closed {
			open += 1
		}
		testSidecar.stateLock.Unlock()
	}
	self.events = append(self.events, "close")
	self.openAtClose = open
}

// A Net whose sidecars run on a stand-in tier, which net.sidecarTier answers, closed at the test's end.
func newTestTierNet(t *testing.T) *Net {
	settings := DefaultNetSettings()
	var tier *testSidecarTier
	settings.Sidecars = func(ctx context.Context, net *Net) (NetSidecarTier, error) {
		api, err := net.Api()
		if err != nil {
			return nil, err
		}
		tier = &testSidecarTier{net: net, api: api, routes: map[sidecar.Id]AdmissionApi{}}
		tier.record("build")
		return tier, nil
	}
	net := NewNet(t.Context(), settings)
	t.Cleanup(net.Close)
	return net
}

// A sidecar on a tier enrolls from the tier's key and stands Online, its api and platform the tier's and its clock and
// log the Net's; the tier is built once, at the first sidecar, and the enrolled network is the identity's.
func TestSidecarOnATierEnrollsThroughTheTier(t *testing.T) {
	settings := DefaultNetSettings()
	var tier *testSidecarTier
	builds := 0
	settings.Sidecars = func(ctx context.Context, net *Net) (NetSidecarTier, error) {
		builds += 1
		api, err := net.Api()
		if err != nil {
			return nil, err
		}
		tier = &testSidecarTier{net: net, api: api, routes: map[sidecar.Id]AdmissionApi{}}
		return tier, nil
	}
	net := NewNet(t.Context(), settings)
	defer net.Close()
	if !net.OnSidecarTier() {
		t.Fatal("a Net given NetSettings.Sidecars is on no tier")
	}
	if builds != 0 {
		t.Fatal("the tier was built before any sidecar asked")
	}
	laptop, err := net.AddSidecar("laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	phone, err := net.AddSidecar("phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	if builds != 1 {
		t.Fatalf("the tier was built %d times", builds)
	}
	networkId := net.DefaultNetworkId()
	for _, testSidecar := range []*TestSidecar{laptop, phone} {
		if testSidecar.Api != nil || testSidecar.platform != nil {
			t.Errorf("%s holds the Net's own api or platform", testSidecar.Name)
		}
		if testSidecar.NetworkId() != networkId {
			t.Errorf("%s enrolled in %s, not %s", testSidecar.Name, testSidecar.NetworkId(), networkId)
		}
		if status := testSidecar.Sidecar().Status(); status.State != sidecar.SidecarStateOnline {
			t.Errorf("%s is %s (%s)", testSidecar.Name, status.State, status.Reason)
		}
		if testSidecar.Settings.Clock != net.Clock() {
			t.Errorf("%s runs on another clock than the Net's", testSidecar.Name)
		}
		if _, ok := testSidecar.Settings.Log.(*testSidecarLogger); !ok {
			t.Errorf("%s logs to %T, not the Net's capture", testSidecar.Name, testSidecar.Settings.Log)
		}
		if testSidecar.Client() != nil {
			t.Errorf("%s answers a client of the exchange's", testSidecar.Name)
		}
	}
	keys := 0
	for _, event := range tier.Events() {
		if event == "key "+networkId.String() {
			keys += 1
		}
	}
	if keys != 2 {
		t.Errorf("the tier minted %d keys, want one a sidecar: %v", keys, tier.Events())
	}
	requireS1Clean(t, net)
}

// A key minted through the Net goes through its tier, and a log routed through the Net reaches the tier's route and
// ends there.
func TestNetKeysAndLogRoutesGoThroughTheTier(t *testing.T) {
	net := newTestTierNet(t)
	networkId := sidecar.NewId()
	if _, err := net.NewAuthKey(t.Context(), &FakeApiAuthKeyArgs{NetworkId: networkId}); err != nil {
		t.Fatal(err)
	}
	tier, err := net.sidecarTier()
	if err != nil {
		t.Fatal(err)
	}
	stand := tier.(*testSidecarTier)
	api := &testRouteAdmissionApi{}
	if err := net.RouteConfigLog(networkId, api); err != nil {
		t.Fatal(err)
	}
	if stand.routes[networkId] != api {
		t.Error("the route did not reach the tier")
	}
	if err := net.RouteConfigLog(networkId, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"build", "key " + networkId.String(), "route " + networkId.String(), "unroute " + networkId.String()}
	if events := stand.Events(); !slices.Equal(events, want) {
		t.Errorf("the tier saw %v, want %v", events, want)
	}
}

// On T2, with no tier, a key minted through the Net is the FakeApi's, of the network asked, and a log routed through
// the Net is the FakeApi's route, which sends what a client of the network posts to the routed api, until it ends.
func TestNetKeysAndLogRoutesReachTheFakeApiOnT2(t *testing.T) {
	networkId := sidecar.NewId()
	api := &testRouteAdmissionApi{}
	t2 := newTestNet(t)
	bearer, err := t2.NewAuthKey(t.Context(), &FakeApiAuthKeyArgs{NetworkId: networkId})
	if err != nil || !strings.HasPrefix(bearer, "ur-authkey-") {
		t.Fatalf("a T2 key: %q, %v", bearer, err)
	}
	fakeApi, err := t2.Api()
	if err != nil {
		t.Fatal(err)
	}
	if keyNetworkId, ok := fakeApi.authKeyNetwork(func() string {
		parsed, err := sidecar.ParseAuthKey(bearer, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer parsed.Erase()
		return parsed.Bearer()
	}()); !ok || keyNetworkId != networkId {
		t.Errorf("the FakeApi minted a key of %s (%v)", keyNetworkId, ok)
	}
	if err := t2.RouteConfigLog(networkId, api); err != nil {
		t.Fatal(err)
	}
	route := fakeApi.configDeltaRoute(networkId)
	if route == nil {
		t.Fatal("the FakeApi holds no route for the network")
	}
	if _, err := route(t.Context(), []byte("statement")); !errors.Is(err, errTestRouteAppended) {
		t.Errorf("the FakeApi's route reached %v, not the routed api", err)
	}
	if err := t2.RouteConfigLog(networkId, nil); err != nil || fakeApi.configDeltaRoute(networkId) != nil {
		t.Errorf("the route did not end: %v", err)
	}
}

// What testRouteAdmissionApi's AppendStatement answers, so a route that reached it says so.
var errTestRouteAppended = errors.New("the routed api took the statement")

// An admission api the routes go to.
type testRouteAdmissionApi struct {
	AdmissionApi
}

func (self *testRouteAdmissionApi) AppendStatement(ctx context.Context, networkId sidecar.Id, signed []byte) (*bridge.AuthPin, error) {
	return nil, errTestRouteAppended
}

// A fake platform's seams, a platform cut and a refused credential, are refused on a tier as unapplied, so fault.Run
// fails a row that asked for them, and the sidecar stays Online, nothing cut.
func TestFakePlatformSeamsAreUnappliedOnATier(t *testing.T) {
	net := newTestTierNet(t)
	laptop, err := net.AddSidecar("laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	laptop.SetPlatformReachable(false)
	laptop.CloseAuthorization()
	unapplied := net.Unapplied()
	if len(unapplied) != 2 || !strings.Contains(unapplied[0], "laptop's platform reachability") || !strings.Contains(unapplied[1], "refused credential on laptop") {
		t.Errorf("unapplied %v", unapplied)
	}
	if status := laptop.Sidecar().Status(); status.State != sidecar.SidecarStateOnline {
		t.Errorf("laptop is %s (%s)", status.State, status.Reason)
	}
}

// A tier that cannot start refuses every sidecar and key with its reason, and is not built again; a Net that closed
// before its first sidecar builds none.
func TestATierThatCannotStartRefusesTheSidecar(t *testing.T) {
	settings := DefaultNetSettings()
	builds := 0
	settings.Sidecars = func(ctx context.Context, net *Net) (NetSidecarTier, error) {
		builds += 1
		return nil, errors.New("no api answers")
	}
	net := NewNet(t.Context(), settings)
	if _, err := net.StartSidecar("laptop", nil); err == nil || !strings.Contains(err.Error(), "no api answers") {
		t.Errorf("a sidecar on a tier that did not start: %v", err)
	}
	if _, err := net.NewAuthKey(t.Context(), &FakeApiAuthKeyArgs{NetworkId: sidecar.NewId()}); err == nil {
		t.Error("a key on a tier that did not start")
	}
	if builds != 1 {
		t.Errorf("the tier was built %d times", builds)
	}
	// one Net at a time, as the hooks require
	net.Close()

	closedSettings := DefaultNetSettings()
	closedSettings.Sidecars = func(ctx context.Context, net *Net) (NetSidecarTier, error) {
		t.Error("a closed Net built its tier")
		return nil, errors.New("closed")
	}
	closedNet := NewNet(t.Context(), closedSettings)
	closedNet.Close()
	if _, err := closedNet.StartSidecar("laptop", nil); err == nil {
		t.Error("a closed Net started a sidecar")
	}
}

// The Net closes its tier once, after every sidecar it started has closed.
func TestTheNetClosesItsTierAfterItsSidecars(t *testing.T) {
	settings := DefaultNetSettings()
	var tier *testSidecarTier
	settings.Sidecars = func(ctx context.Context, net *Net) (NetSidecarTier, error) {
		api, err := net.Api()
		if err != nil {
			return nil, err
		}
		tier = &testSidecarTier{net: net, api: api, routes: map[sidecar.Id]AdmissionApi{}}
		return tier, nil
	}
	net := NewNet(t.Context(), settings)
	laptop, err := net.AddSidecar("laptop", nil)
	if err != nil {
		net.Close()
		t.Fatal(err)
	}
	tier.stateLock.Lock()
	tier.watched = append(tier.watched, laptop)
	tier.stateLock.Unlock()
	net.Close()
	// a second close of the tier, as a Net's close after a failed one would ask, closes nothing again
	net.closeSidecarTier()
	closes := 0
	for _, event := range tier.Events() {
		if event == "close" {
			closes += 1
		}
	}
	if closes != 1 {
		t.Errorf("the tier closed %d times", closes)
	}
	if tier.openAtClose != 0 {
		t.Errorf("%d sidecars were still open when the tier closed", tier.openAtClose)
	}
}

// A stand-in tier that also runs admin commands (NetSidecarTierAdminCommands): POST /network/auth-keys mints the
// Net's FakeApi key the command's body asks for, each command recorded, and any other command is refused.
type testAdminSidecarTier struct {
	*testSidecarTier
}

func (self *testAdminSidecarTier) AdminCommands(ctx context.Context, networkId sidecar.Id) (sidecar.EnclaveAdminCommandRunner, error) {
	self.record("admin " + networkId.String())
	return &testTierAdminCommands{tier: self.testSidecarTier, networkId: networkId}, nil
}

type testTierAdminCommands struct {
	tier      *testSidecarTier
	networkId sidecar.Id
}

func (self *testTierAdminCommands) RunAdminCommand(ctx context.Context, command *sidecar.AdminCommand) ([]byte, error) {
	self.tier.record("run " + command.Method + " " + command.Path)
	if command.Method != "POST" || command.Path != "/network/auth-keys" {
		return nil, errors.New("the stand-in tier runs no other admin command")
	}
	args := struct {
		DurationSeconds int64 `json:"duration_seconds"`
		MaxUses         int   `json:"max_uses"`
	}{}
	if err := json.Unmarshal(command.Body, &args); err != nil {
		return nil, err
	}
	bearer := self.tier.api.NewAuthKey(&FakeApiAuthKeyArgs{NetworkId: self.networkId, UseCount: args.MaxUses, Timeout: time.Duration(args.DurationSeconds) * time.Second})
	return json.Marshal(map[string]string{"auth_key": bearer})
}

// A Net whose sidecars run on a stand-in tier that runs admin commands, closed at the test's end.
func newTestAdminTierNet(t *testing.T) *Net {
	settings := DefaultNetSettings()
	settings.Sidecars = func(ctx context.Context, net *Net) (NetSidecarTier, error) {
		api, err := net.Api()
		if err != nil {
			return nil, err
		}
		tier := &testAdminSidecarTier{testSidecarTier: &testSidecarTier{net: net, api: api, routes: map[sidecar.Id]AdmissionApi{}}}
		tier.record("build")
		return tier, nil
	}
	net := NewNet(t.Context(), settings)
	t.Cleanup(net.Close)
	return net
}

// An admin command run through the Net goes to a tier that runs them, and its answer or refusal comes back.
func TestNetAdminCommandsGoThroughATierThatRunsThem(t *testing.T) {
	net := newTestAdminTierNet(t)
	networkId := sidecar.NewId()
	runner, err := net.AdminCommands(t.Context(), networkId)
	if err != nil || runner == nil {
		t.Fatalf("the tier's runner: %v, %v", runner, err)
	}
	answer, err := runner.RunAdminCommand(t.Context(), &sidecar.AdminCommand{Method: "POST", Path: "/network/auth-keys", Body: []byte(`{"duration_seconds":900,"max_uses":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	result := struct {
		AuthKey string `json:"auth_key"`
	}{}
	if err := json.Unmarshal(answer, &result); err != nil || !strings.HasPrefix(result.AuthKey, "ur-authkey-") {
		t.Fatalf("the command's answer: %v", err)
	}
	if _, err := runner.RunAdminCommand(t.Context(), &sidecar.AdminCommand{Method: "POST", Path: "/network/member-remove", Body: []byte(`{}`)}); err == nil {
		t.Error("the tier's refusal did not come back")
	}
	tier, err := net.sidecarTier()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"build", "admin " + networkId.String(), "run POST /network/auth-keys", "run POST /network/member-remove"}
	if events := tier.(*testAdminSidecarTier).Events(); !slices.Equal(events, want) {
		t.Errorf("the tier saw %v, want %v", events, want)
	}
}

// A tier that runs no admin command gives no runner and no error, so a world keeps to NewAuthKey there.
func TestNetAdminCommandsAreNoneOnATierThatRunsNone(t *testing.T) {
	net := newTestTierNet(t)
	if runner, err := net.AdminCommands(t.Context(), sidecar.NewId()); runner != nil || err != nil {
		t.Errorf("a tier that runs no admin command gave %v, %v", runner, err)
	}
}

// T2's FakeApi runs no admin command: no runner and no error, so a world keeps to NewAuthKey there.
func TestNetAdminCommandsAreNoneOnT2(t *testing.T) {
	net := newTestNet(t)
	if runner, err := net.AdminCommands(t.Context(), sidecar.NewId()); runner != nil || err != nil {
		t.Errorf("T2 gave %v, %v", runner, err)
	}
}
