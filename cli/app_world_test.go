//go:build ur_app_world && sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

// A ur for trying the apps against (§18.4): the daemon's real socket and ur's real methods over a Sidecar of the test
// Net, whose evs and gkm are the real engines, in one process and with no service, host or person outside it. It is this
// package's test image under a tag of its own, so no package of ours can hold it:
//
//	go test -c -tags ur_app_world,sidecar_e2e,sidecar_testhooks -o ur-app-world ./cli
//	./ur-app-world --pages
//	./ur-app-world --home=<folder> [--state=<state>] [--version=<release>] [--clock=<RFC 3339>] [--without=<part>,...]
//	               [--session-entries=<count>]
//
//	home     everything it writes is here: a folder that does not exist yet, or one an earlier run of this program made.
//	         Any other is refused, a person's ur home above all
//	state    filled, empty, locked, another-person or too-old
//	version  the release it answers as. An app takes only its own: none for a library built by hand, which has none
//	clock    where its clock starts, now for none. From there it goes with the real one
//	without  parts of the filled state to leave out: approvals, support, sessions, agents, burner, team
//	session-entries  how long the long session is
//
// Its contents come from code, the same at every start and in the same order; ids and keys are new each time. It prints
// the environment to start an app in and the sign-in to give it, as JSON on one line, and runs until its input ends or
// it is interrupted.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The file that says a home is this program's.
const testAppWorldMarkerName = ".ur-app-world"

const (
	testAppWorldFilled        = "filled"
	testAppWorldEmpty         = "empty"
	testAppWorldLocked        = "locked"
	testAppWorldAnotherPerson = "another-person"
	testAppWorldTooOld        = "too-old"
)

var testAppWorldStates = []string{testAppWorldFilled, testAppWorldEmpty, testAppWorldLocked, testAppWorldAnotherPerson, testAppWorldTooOld}

// The release a too old daemon answers as, older than any app that has this program.
const testAppWorldOldVersion = "2026.1.1+1"

// How often its clock follows the real one.
const testAppWorldTick = 50 * time.Millisecond

// How many of those ticks until the storage services are told that the network's log may have moved.
const testAppWorldToldTicks = 10

// What the command line asks for, nil where this image runs as tests.
var testAppWorldArgs *testAppWorldOptions

type testAppWorldOptions struct {
	home           string
	state          string
	version        string
	clock          string
	without        string
	sessionEntries int
	pages          bool
}

// The parts --without names.
func (self *testAppWorldOptions) leftOut() []string {
	return strings.FieldsFunc(self.without, func(c rune) bool { return c == ',' })
}

// This image runs the world alone, unless it is given the testing package's own flags.
func init() {
	args := os.Args[1:]
	if slices.ContainsFunc(args, func(arg string) bool { return strings.HasPrefix(arg, "-test.") }) {
		return
	}
	options := &testAppWorldOptions{}
	flags := flag.NewFlagSet("ur-app-world", flag.ExitOnError)
	flags.StringVar(&options.home, "home", "", "the folder it writes everything in: a new one, or its own of before")
	flags.StringVar(&options.state, "state", testAppWorldFilled, "one of "+strings.Join(testAppWorldStates, ", "))
	flags.StringVar(&options.version, "version", "", "the release it answers as")
	flags.StringVar(&options.clock, "clock", "", "where its clock starts, RFC 3339")
	flags.StringVar(&options.without, "without", "", "parts to leave out, with commas between: "+strings.Join(testAppWorldParts, ", "))
	flags.IntVar(&options.sessionEntries, "session-entries", testAppWorldLongSessionCount, "how many entries the longest session has; 24000 take minutes to write")
	flags.BoolVar(&options.pages, "pages", false, "say which pages it fills, and end")
	flags.Parse(args)
	testAppWorldArgs = options
	os.Args = []string{os.Args[0], "-test.run=^TestAppWorld$", "-test.timeout=0"}
}

// Takes home for this world, empty but for its marker, or says why not.
func takeTestAppWorldHome(home string) error {
	if !filepath.IsAbs(home) || filepath.Clean(home) != home {
		return fmt.Errorf("--home takes a clean absolute path, not %q", home)
	}
	marker := filepath.Join(home, testAppWorldMarkerName)
	entries, err := os.ReadDir(home)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.Mkdir(home, 0o700); err != nil {
			return err
		}
	case err != nil:
		return err
	case len(entries) != 0:
		if info, err := os.Lstat(marker); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("%s holds files that are not this program's, a person's ur home it may be: name a new folder", home)
		}
		for _, entry := range entries {
			if entry.Name() == testAppWorldMarkerName {
				continue
			}
			if err := os.RemoveAll(filepath.Join(home, entry.Name())); err != nil {
				return err
			}
		}
	}
	if err := os.WriteFile(marker, []byte("ur-app-world\n"), 0o600); err != nil {
		return err
	}
	for _, name := range []string{"run", "state", "tmp"} {
		if err := os.Mkdir(filepath.Join(home, name), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// What an app is given to be this world's person.
type testAppWorldSignIn struct {
	ApiUrl      string     `json:"api_url"`
	NetworkId   sidecar.Id `json:"network_id"`
	ByClientJwt string     `json:"by_client_jwt"`
}

// One running world.
type testAppWorld struct {
	*testUrFollowWorld
	options   *testAppWorldOptions
	apiOrigin string
	engines   *enginenet.Engines
	running   *sidecar.Sidecar
	// the phone's answer to one request, a while after the start, nil where none was filed
	elsewhere func()
}

func TestAppWorld(t *testing.T) {
	options := testAppWorldArgs
	if options == nil {
		t.Skip("runs by itself, as ur-app-world")
	}
	if options.pages {
		printTestAppWorldPages(os.Stdout)
		return
	}
	if !slices.Contains(testAppWorldStates, options.state) {
		t.Fatalf("--state takes one of %s", strings.Join(testAppWorldStates, ", "))
	}
	for _, part := range options.leftOut() {
		if !slices.Contains(testAppWorldParts, part) {
			t.Fatalf("--without takes some of %s", strings.Join(testAppWorldParts, ", "))
		}
	}
	start := time.Now()
	if options.clock != "" {
		at, err := time.Parse(time.RFC3339, options.clock)
		if err != nil {
			t.Fatalf("--clock: %v", err)
		}
		start = at
	}
	if err := takeTestAppWorldHome(options.home); err != nil {
		t.Fatal(err)
	}
	environment := map[string]string{
		"HOME": options.home, "XDG_RUNTIME_DIR": filepath.Join(options.home, "run"),
		"XDG_STATE_HOME": filepath.Join(options.home, "state"), "TMPDIR": filepath.Join(options.home, "tmp"),
	}
	for name, value := range environment {
		t.Setenv(name, value)
	}
	setTestUrVersion(t, options.version)
	ctx, cancel := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ready := make(chan struct{})
	go func() {
		// nothing that fills the world watches ctx, so an end before it is ready is this one's
		select {
		case <-ctx.Done():
			os.Exit(1)
		case <-ready:
		}
	}()
	world := newTestAppWorld(t, ctx, options, start)
	signIn := world.signIn()
	socketPath := world.serve()

	for _, name := range []string{"HOME", "XDG_RUNTIME_DIR", "XDG_STATE_HOME"} {
		fmt.Printf("export %s='%s'\n", name, environment[name])
	}
	line, err := json.Marshal(signIn)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println(string(line))
	close(ready)
	fmt.Printf("ready: %s at %s\n", options.state, socketPath)
	if world.elsewhere != nil {
		timer := time.AfterFunc(testAppWorldElsewhereAfter, world.elsewhere)
		defer timer.Stop()
	}
	go func() {
		io.Copy(io.Discard, os.Stdin)
		cancel()
	}()
	<-ctx.Done()
}

// The member's device in its network, admitted, and what options' state fills it with, its clock on its way.
func newTestAppWorld(t *testing.T, ctx context.Context, options *testAppWorldOptions, start time.Time) *testAppWorld {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	netSettings := sidecartest.DefaultNetSettings()
	netSettings.ClockStart = start
	netSettings.Api = sidecartest.DefaultFakeApiSettings()
	useTestAppWorldModel(t)
	// the world outlives ctx, whose end is what asks for its close
	followed := newTestUrFollowWorldOn(t, context.WithoutCancel(ctx), netSettings, 1, testAppWorldSettings, false)
	world := &testAppWorld{testUrFollowWorld: followed, options: options, apiOrigin: "http://" + listener.Addr().String()}
	api, err := followed.net.Api()
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: api}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })

	network := followed.networks[0]
	engineSettings := testUrHostedEnginesSettings()
	engineSettings.EvsInstanceFormat = sidecar.EvsRepoFormat2
	world.engines = enginenet.NewEngines(t, followed.net, engineSettings)
	world.engines.OpenNetwork(network.NetworkId())
	id := network.NetworkId().String()
	if err := followed.net.Fakes().Gates.Set(fmt.Sprintf(
		"sidecar:\n  evs: {enabled: true, networks: [%q]}\n  gkm: {enabled: true, networks: [%q]}\n  format2: {enabled: true, networks: [%q]}\n", id, id, id)); err != nil {
		t.Fatal(err)
	}
	// its token names the owner's membership, as its admission does
	api.SetTeamOwner(network.NetworkId(), network.Id("the owner's user"), network.Owner().MemberId)
	world.running = followed.host(network, nil)
	followed.standing(world.running, network)
	world.offerPolicy()

	stopped, ticking := make(chan struct{}), make(chan struct{})
	began := time.Now()
	go func() {
		defer close(ticking)
		ticker := time.NewTicker(testAppWorldTick)
		defer ticker.Stop()
		for tick := 1; ; tick++ {
			select {
			case <-stopped:
				return
			case <-ticker.C:
				followed.net.Clock().AdvanceTo(start.Add(time.Since(began)))
				if tick%testAppWorldToldTicks == 0 {
					// as api tells evs and gkm: a device that the app admits writes again at once
					world.engines.Gate().Changed(network.NetworkId())
				}
			}
		}
	}()
	t.Cleanup(func() {
		close(stopped)
		<-ticking
	})
	if options.state != testAppWorldEmpty && options.state != testAppWorldTooOld {
		world.fill()
	}
	return world
}

// Gives the device a signed compute policy, as a release carries one: without it no disclosure can be shown and automatic
// approval can't be switched. A test key signs it, its store takes it as it takes any, and its texts say they are a test's.
func (self *testAppWorld) offerPolicy() {
	self.t.Helper()
	policies, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "app world", Clock: self.net.Clock()})
	if err != nil {
		self.t.Fatal(err)
	}
	signed, err := policies.Sign(policies.NewPolicy(1), computetest.FakePolicySignerPolicy)
	if err != nil {
		self.t.Fatal(err)
	}
	verifier, err := policies.Verifier(false)
	if err != nil {
		self.t.Fatal(err)
	}
	store, err := self.running.ComputePolicyStore()
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := store.OfferWithVerifierForTest(signed.Document, signed.Signature, verifier); err != nil {
		self.t.Fatalf("the compute policy: %v", err)
	}
}

// The app's sign-in: the person whose sidecar this is, or, for another person's, someone else of the network.
func (self *testAppWorld) signIn() *testAppWorldSignIn {
	self.t.Helper()
	api, err := self.net.Api()
	if err != nil {
		self.t.Fatal(err)
	}
	network := self.networks[0]
	userId, memberId := network.Id("the owner's user"), network.Owner().MemberId
	if self.options.state == testAppWorldAnotherPerson {
		userId, memberId = network.Id("another user"), network.Id("another member")
	}
	return &testAppWorldSignIn{
		ApiUrl: self.apiOrigin, NetworkId: network.NetworkId(),
		ByClientJwt: api.MemberDeviceToken(network.NetworkId(), network.Id("the app's client"), userId, memberId),
	}
}

// Serves the daemon at the person's own socket, every method of ur's on it, and checks what the state promises.
func (self *testAppWorld) serve() string {
	self.t.Helper()
	const instance = "default"
	socketPath, err := sidecar.DaemonSocketPath(instance)
	if err != nil {
		self.t.Fatal(err)
	}
	stateDirectory, err := sidecar.SidecarStateDirectory(instance)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, path := range []string{socketPath, stateDirectory} {
		if !strings.HasPrefix(path, self.options.home+string(filepath.Separator)) {
			self.t.Fatalf("%s is outside %s", path, self.options.home)
		}
	}
	version := sidecar.Version
	if self.options.state == testAppWorldTooOld {
		version = testAppWorldOldVersion
	}
	settings := sidecar.DefaultSidecarSettings()
	daemon, err := sidecar.NewDaemon(self.ctx, &sidecar.DaemonSettings{
		Instance: instance, StateDirectory: stateDirectory, SocketPath: socketPath, Local: settings.LocalSettings, Version: version,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	network := &urDaemonNetwork{
		log: sidecar.NewNoopLogger(), instance: self.instance.Instance(), daemon: daemon, bridges: self.bridges,
		tlsSettings: urDesktopTlsSettings(), dnsWatchSettings: sidecar.DefaultDnsWatchComponentSettings(),
	}
	if err := network.addSidecar(self.networks[0].NetworkId(), self.running); err != nil {
		self.t.Fatal(err)
	}
	daemon.Events().Attach(self.running)
	if err := registerUrDaemonMethods(daemon, instance, network, osKeyStoreKeyFile, func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
		self.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		daemon.Run()
	}()
	self.t.Cleanup(func() {
		daemon.Close()
		<-done
	})
	if self.options.state == testAppWorldLocked {
		network.lock()
	}
	if self.options.state != testAppWorldTooOld {
		self.checkPages(socketPath)
	}
	return socketPath
}
