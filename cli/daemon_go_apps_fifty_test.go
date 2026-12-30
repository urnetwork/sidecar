//go:build !ios_extension && !sidecar_http && !js

// Fifty Go apps at once on one computer, and what each leaves when it ends (DESIGN-COMPUTE.md §58.4, §58.6; WASM-16).
// The daemon, its Sidecar, evs, gkm, sockets and the desktops' engine are the real ones; api is sidecartest's.

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goappengine"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
	"github.com/urnetwork/sidecar/socketsservice"

	"google.golang.org/protobuf/proto"
)

// Listens on a name of its own and answers each note, until a note tells it to end or to compute for ever.
const testGoAppFiftyProgram = `package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	ur "github.com/urnetwork/sidecar/ur"
)

//go:wasmexport ur_start
func urStart() { ur.StandinStart(serve) }

func main() {}

func serve() {
	if _, err := ur.Listen("tcp/5000/" + os.Args[0]); err != nil {
		fmt.Println("no name:", err)
		return
	}
	fmt.Println("listening")
	watcher, err := ur.Watch("notes")
	if err != nil {
		fmt.Println("no watch:", err)
		return
	}
	fmt.Println("watching")
	for event := range watcher.Events {
		if event.Own || event.Path != "notes/in" || event.Op == ur.Removed {
			continue
		}
		text, _, err := ur.ReadFile("notes/in")
		if err != nil {
			fmt.Println("no note:", err)
			continue
		}
		switch string(text) {
		case "return":
			return
		case "compute":
			fmt.Println("computing")
			for {
			}
		}
		_, version, err := ur.ReadFile("notes/out")
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			_, err = ur.WriteFile("notes/out", []byte(os.Args[0]+" "+string(text)), version)
		}
		fmt.Printf("answered %q: %v\n", text, err)
	}
	fmt.Println("no more:", watcher.Err())
}
`

// How many Go apps the test has for each way of ending.
const testGoAppsOfEachEnd = 10

// The file with a section that no program reads: another file, with permissions of its own, for no second build.
func testGoAppFileNamed(file []byte, name string) []byte {
	section := append([]byte{4}, "test"...)
	section = append(section, name...)
	return append(append(slices.Clone(file), 0, byte(len(section))), section...)
}

// The label that every goroutine begun for a run has, by the Go app's name.
const testGoAppGoroutineLabel = "go-app"

var testGoAppGoroutineName = regexp.MustCompile(`"` + testGoAppGoroutineLabel + `":"([^"]*)"`)

// The desktops' engine, which marks what is begun for each run and crashes under one when told.
type testGoAppMarkingEngine struct {
	engine sidecar.GoAppEngine

	stateLock   sync.Mutex
	nameCrashes map[string]func()
}

var errTestGoAppEngineCrashed = errors.New("the engine crashed")

func (self *testGoAppMarkingEngine) RunGoApp(ctx context.Context, run *sidecar.GoAppEngineRun) (*sidecar.GoAppEnd, error) {
	// not undone: what the core does on this goroutine after the run is the run's too
	pprof.SetGoroutineLabels(pprof.WithLabels(ctx, pprof.Labels(testGoAppGoroutineLabel, run.Args[0])))
	crashCtx, crash := context.WithCancelCause(ctx)
	defer crash(nil)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.nameCrashes[run.Args[0]] = func() { crash(errTestGoAppEngineCrashed) }
	}()
	end, err := self.engine.RunGoApp(crashCtx, run)
	if errors.Is(context.Cause(crashCtx), errTestGoAppEngineCrashed) {
		return nil, errTestGoAppEngineCrashed
	}
	return end, err
}

func (self *testGoAppMarkingEngine) crash(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nameCrashes[name]()
}

// The stacks of the goroutines that were begun for a run, by its Go app's name.
func testGoAppGoroutines(t *testing.T) map[string][]string {
	t.Helper()
	profile := &bytes.Buffer{}
	if err := pprof.Lookup("goroutine").WriteTo(profile, 1); err != nil {
		t.Fatal(err)
	}
	nameStacks := map[string][]string{}
	for stack := range strings.SplitSeq(profile.String(), "\n\n") {
		if match := testGoAppGoroutineName.FindStringSubmatch(stack); match != nil {
			nameStacks[match[1]] = append(nameStacks[match[1]], stack)
		}
	}
	return nameStacks
}

// The files under directory, by their paths there.
func testGoAppFilesUnder(t *testing.T, directory string) []string {
	t.Helper()
	paths := []string{}
	if err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && path != directory {
			paths = append(paths, strings.TrimPrefix(path, directory))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return paths
}

// A key for the sockets engine's tickets, which never expires inside a test.
type testGoAppTicketKeys struct {
	privateKey ed25519.PrivateKey
}

func (self *testGoAppTicketKeys) SigningKey() (string, ed25519.PrivateKey, bool) {
	return "test", self.privateKey, true
}

func (self *testGoAppTicketKeys) VerifyKeys() []*sidecar.SocketTicketKey {
	return []*sidecar.SocketTicketKey{{KeyId: "test", PublicKey: self.privateKey.Public().(ed25519.PublicKey), ExpireTimeMillis: 1 << 62}}
}

// Serves the network's names behind the real gate, and gives the network the key of its names.
func serveTestGoAppSockets(t *testing.T, world *testUrFollowWorld, engines *enginenet.Engines) {
	t.Helper()
	network := world.networks[0]
	keyFileBytes, err := proto.Marshal(&protocol.SocketKeyFile{CurrentKey: bytes.Repeat([]byte{0x3c}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	network.SaveHeadIfAny(func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		if head.File(sidecar.ConfigHeadSocketKeyPath) != nil {
			return head, nil
		}
		return head.WithFile(sidecar.ConfigHeadSocketKeyPath, keyFileBytes)
	})
	world.net.Fakes().Gates.OpenService("sockets", connect.Id(network.NetworkId()))
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := socketsservice.DefaultSocketsSettings()
	store := sidecartest.NewFakeSocketStore(world.net.Clock(), nil, nil)
	engine, err := world.net.AddEngine("sockets", func(ctx context.Context, host *sidecar.ServiceHost) (sidecar.Engine, error) {
		gate, err := socketsservice.NewSocketProjectionGate(ctx, host, sidecar.NewAclGateDirectSource(nil, host.Blobs, nil), settings.Gate)
		if err != nil {
			return nil, err
		}
		service, err := socketsservice.NewSocketsService(ctx, host, store, gate, settings)
		if err != nil {
			gate.Close()
			return nil, err
		}
		service.SetTicketKeys(&testGoAppTicketKeys{privateKey: privateKey})
		return service, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	engines.Api().ServeService("sockets", engine.(*socketsservice.SocketsService).Handler())
}

// One of the fifty as its person sees it, and what the network has of it.
type testGoAppOfFifty struct {
	*testGoAppJoinWorld
	signerId sidecar.Id
	clientId sidecar.Id
}

func (self *testGoAppOfFifty) state() string {
	return self.page().App.Runs[0].State
}

// WASM-16: fifty Go apps run at once, each with an address and a sidecar of its own. Ten end in each of five ways, and
// each time nothing of the ten is left and the others go on as they were. The sixth way, by which the whole app is
// killed, is api's to clean up (TestGoAppsOfAKilledAppAreReapedWithinThirtySixMinutes in the server's model package).
func TestDaemonFiftyGoAppsLeaveNothing(t *testing.T) {
	file := buildTestGoAppFile(t, testGoAppFiftyProgram)
	// everything that this process puts among the temporary files from here on
	temporary := t.TempDir()
	t.Setenv("TMPDIR", temporary)

	world, follow, engines := openTestGoAppHostedWorld(t, 60*urTestTimeout)
	serveTestGoAppSockets(t, follow, engines)
	desktop, err := goappengine.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { desktop.Close(context.Background()) })
	engine := &testGoAppMarkingEngine{engine: desktop, nameCrashes: map[string]func(){}}
	world.builder = &testGoAppFileBuilder{}
	world.serve(engine, world.builder)
	before := testGoAppFilesUnder(t, temporary)

	type ending struct {
		what string
		// what the Go apps' page says of a run that ended so
		state string
		end   func(app *testGoAppOfFifty) error
		// what each does first, while the network's clock goes on
		prepare func(app *testGoAppOfFifty)
	}
	stop := func(app *testGoAppOfFifty) error {
		reply := &sidecar.DaemonGoAppsReply{}
		return errors.Join(app.client.Call(app.ctx, sidecar.DaemonMethodGoAppsStop, &sidecar.DaemonGoAppsDeviceParams{Key: app.key}, true, reply), reply.Err())
	}
	nameKeys := map[string]string{}
	endings := []*ending{
		{what: "main returned", state: sidecar.GoAppStateFinished, end: func(app *testGoAppOfFifty) error {
			_, err := app.evs.Repo(app.repoId).Write(app.ctx, &sidecar.EvsWriteArgs{Path: app.name + "/notes/in", Content: strings.NewReader("return"), Size: 6})
			return err
		}},
		{what: "the person stopped it", state: sidecar.GoAppStateStopped, end: stop},
		{what: "it computed for ever", state: sidecar.GoAppStateStopped, end: stop, prepare: func(app *testGoAppOfFifty) {
			app.note("compute")
			app.awaitLog("computing", 1)
		}},
		{what: "a permission was withdrawn", state: sidecar.GoAppStateStopped, end: func(app *testGoAppOfFifty) error {
			reply := &sidecar.DaemonGoAppsReply{}
			return errors.Join(app.client.Call(app.ctx, sidecar.DaemonMethodGoAppsWithdraw, &sidecar.DaemonGoAppsWithdrawParams{Key: app.key, PermissionKey: nameKeys[app.name]}, true, reply), reply.Err())
		}, prepare: func(app *testGoAppOfFifty) {
			for _, permission := range app.page().Permissions {
				if permission.Area != sidecar.GoAppPermitListen {
					nameKeys[app.name] = permission.Key
				}
			}
		}},
		{what: "the engine crashed", state: sidecar.GoAppStateFailed, end: func(app *testGoAppOfFifty) error {
			engine.crash(app.name)
			return nil
		}},
	}

	apps, began := []*testGoAppOfFifty{}, time.Now()
	for i := range len(endings) * testGoAppsOfEachEnd {
		own := *world
		app := &testGoAppOfFifty{testGoAppJoinWorld: &own}
		app.dial()
		app.add(fmt.Sprintf("app-%02d", i))
		app.buildAndRun(testGoAppFileNamed(file, app.name))
		app.answer("tcp/5000/"+app.name, sidecar.GoAppAccessAllow)
		app.awaitLog("listening", 1)
		app.answer("notes", sidecar.GoAppAccessReadWrite)
		app.awaitLog("watching", 1)
		apps = append(apps, app)
		if len(apps)%testGoAppsOfEachEnd == 0 {
			t.Logf("%d run after %s", len(apps), time.Since(began).Round(time.Millisecond))
		}
	}
	// who listens on a Go app's name, by what the network's names answer
	listeners := func(app *testGoAppOfFifty) int {
		t.Helper()
		count := 0
		app.during("the listeners of "+app.name, func() error {
			list, err := app.running.ListSocketListeners(app.ctx, &sidecar.SocketAddress{Name: "tcp/5000/" + app.name})
			if err != nil {
				return err
			}
			if !list.Complete {
				return fmt.Errorf("the list isn't whole: %v", list.Error)
			}
			count = len(list.Listeners)
			return nil
		})
		return count
	}
	device := world.running.Identity()
	sidecarIdNames, clientIdNames := map[sidecar.Id]string{device.SidecarId: "the device"}, map[sidecar.Id]string{device.ClientId: "the device"}
	for _, app := range apps {
		info := app.answered("hello", app.name+" hello")
		app.signerId, app.clientId = info.SignerSidecarId, info.ClientId
		if other := sidecarIdNames[app.signerId]; other != "" {
			t.Errorf("%s has the sidecar of %s", app.name, other)
		}
		if other := clientIdNames[app.clientId]; other != "" {
			t.Errorf("%s has the client of %s", app.name, other)
		}
		sidecarIdNames[app.signerId], clientIdNames[app.clientId] = app.name, app.name
		if count := listeners(app); count != 1 {
			t.Errorf("%s's name has %d listeners", app.name, count)
		}
	}
	if _, runs := world.rows(); len(runs) != len(apps) || slices.ContainsFunc(apps, func(app *testGoAppOfFifty) bool {
		row := testGoAppRow(runs, app.signerId)
		return row == nil || row.GetRevokedAt() != 0 || !row.GetEphemeral()
	}) {
		t.Fatalf("the log's runs: %v", runs)
	}
	if nameStacks := testGoAppGoroutines(t); len(nameStacks) != len(apps) {
		t.Fatalf("goroutines are marked for %d of %d", len(nameStacks), len(apps))
	}

	// what is there of a Go app that ended, "" for nothing
	left := func(app *testGoAppOfFifty) string {
		t.Helper()
		_, runs := world.rows()
		if row := testGoAppRow(runs, app.signerId); row != nil && row.GetRevokedAt() == 0 {
			return "its sidecar is in the network"
		}
		if !app.api.ClientRemoved(app.clientId) {
			return "api lists its client"
		}
		leases, err := engines.EvsLeases(app.ctx, app.repoId)
		if err != nil {
			t.Fatal(err)
		}
		for _, lease := range leases {
			if lease.ClientId == app.clientId {
				return "its client is subscribed to its storage"
			}
		}
		if count := listeners(app); count != 0 {
			return fmt.Sprintf("its name has %d listeners", count)
		}
		return strings.Join(testGoAppGoroutines(t)[app.name], "\n\n")
	}
	for i, ending := range endings {
		ends, others := apps[i*testGoAppsOfEachEnd:(i+1)*testGoAppsOfEachEnd], apps[(i+1)*testGoAppsOfEachEnd:]
		for _, app := range ends {
			if ending.prepare != nil {
				ending.prepare(app)
			}
		}
		began = time.Now()
		world.during(ending.what, func() error {
			errs := make([]error, len(ends))
			work := sync.WaitGroup{}
			for i, app := range ends {
				work.Go(func() { errs[i] = ending.end(app) })
			}
			work.Wait()
			return errors.Join(errs...)
		})
		for _, app := range ends {
			world.await(ending.what+": "+app.name+" ended", func() (bool, string) {
				state := app.state()
				return state == ending.state, state + "\n" + app.logText()
			})
			world.await(ending.what+": nothing of "+app.name+" is left", func() (bool, string) {
				what := left(app)
				return what == "", what
			})
		}
		t.Logf("%s: ten were gone after %s", ending.what, time.Since(began).Round(time.Millisecond))
		for _, app := range others {
			if info := app.answered("after "+ending.what, app.name+" after "+ending.what); info.SignerSidecarId != app.signerId || info.ClientId != app.clientId {
				t.Errorf("%s: %s goes on as another sidecar", ending.what, app.name)
			}
			if count := listeners(app); count != 1 {
				t.Errorf("%s: %s's name has %d listeners", ending.what, app.name, count)
			}
		}
	}
	if nameStacks := testGoAppGoroutines(t); len(nameStacks) != 0 {
		t.Errorf("goroutines are left: %v", nameStacks)
	}
	if after := testGoAppFilesUnder(t, temporary); !slices.Equal(before, after) {
		t.Errorf("among the temporary files there were %v and are %v", before, after)
	}
	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		for line := range strings.Lines(string(status)) {
			if strings.HasPrefix(line, "VmHWM:") {
				t.Logf("the most memory at once: %s", strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:")))
			}
		}
	}
}
