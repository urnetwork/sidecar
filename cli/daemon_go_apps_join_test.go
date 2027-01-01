//go:build !ios_extension && !sidecar_http && !js

// A Go app that goes into the network as itself, from its build to its last leave, with nothing of the network's side
// stood in for but api (sidecartest's): the daemon's own Sidecar and clients, evs and gkm behind the real gate, a real
// .wasm file in the desktops' engine (DESIGN-COMPUTE.md §58.5, §58.6; CO-199 to CO-201; WASM-15, WASM-17).

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goappengine"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// Answers each notes/in with a notes/out, tries another folder where the note asks for that, and ends at the note "end".
// WORD makes another file of it.
const testGoAppJoinProgram = `package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	ur "github.com/urnetwork/sidecar/ur"
)

//go:wasmexport ur_start
func urStart() { ur.StandinStart(serve) }

func main() {}

func answer(text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if folder, ok := strings.CutPrefix(text, "write to "); ok {
		_, err := ur.OpenFolder(folder).WriteFile(ctx, "a", []byte("x"), "")
		return err
	}
	_, version, err := ur.ReadFile("notes/out")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_, err = ur.WriteFile("notes/out", []byte("WORD "+text), version)
	return err
}

func serve() {
	watcher, err := ur.Watch("notes")
	if err != nil {
		fmt.Println("no watch:", err)
		return
	}
	fmt.Println("watching")
	for event := range watcher.Events {
		if event.Own {
			fmt.Println("own", event.Path)
			continue
		}
		if event.Path != "notes/in" || event.Op == ur.Removed {
			fmt.Println("passed over", event.Path, event.Op)
			continue
		}
		text, _, err := ur.ReadFile("notes/in")
		if string(text) == "end" {
			return
		}
		if err == nil {
			err = answer(string(text))
		}
		fmt.Printf("answered %q: %v\n", text, err)
	}
	fmt.Println("no more:", watcher.Err())
}
`

// Builds source with the installed Go.
func buildTestGoAppFile(t *testing.T, source string) []byte {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	// the go command knows a folder by its real path, and passes over an overlay that names another
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	written, overlayPath, built := filepath.Join(directory, "main.go"), filepath.Join(directory, "overlay.json"), filepath.Join(directory, "app.wasm")
	if err := os.WriteFile(written, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(root, "goapptestprogram", "main.go"): written}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("go", "build", "-overlay", overlayPath, "-tags", "ur_standin", "-buildmode", "c-shared", "-ldflags", "-s -w", "-o", built, "./goapptestprogram")
	command.Dir = root
	command.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("building the Go app: %v\n%s", err, output)
	}
	file, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// Hands out the file that stands in it.
type testGoAppFileBuilder struct {
	file []byte
}

func (self *testGoAppFileBuilder) BuildGoApp(ctx context.Context, run *sidecar.GoAppBuildRun) (*sidecar.GoAppBuilt, error) {
	return &sidecar.GoAppBuilt{File: self.file, GoVersion: "go1.27.1", Modules: []string{"ur.evs"}}, nil
}

func (self *testGoAppFileBuilder) GoAppToolchain() (string, int64) {
	return "go1.27.1", 0
}

// One Go app on one device of a member's, by the daemon's methods as an app and ur call them.
type testGoAppJoinWorld struct {
	t       *testing.T
	ctx     context.Context
	net     *sidecartest.Net
	api     *sidecartest.FakeApi
	running *sidecar.Sidecar
	evs     *sidecar.EvsClient
	// the daemon's, which client talks to one call at a time
	socketPath string
	client     *sidecar.DaemonClient
	builder    *testGoAppFileBuilder
	// the Go app that the methods below are about: its folder's name, its key and its repo
	name   string
	key    string
	repoId sidecar.Id
	// lets the network's time go on until done, which says what it still sees when not
	await func(what string, done func() (bool, string))
	// the generation of the repo's key, nil where the world has no key client to ask
	generation func() uint64
	// makes a storage space of the network's, as its person does
	create func(kind protocol.RepoKind, ownerMemberId *sidecar.Id) (sidecar.Id, error)
}

const testGoAppJoinName = "notes"

// The limits that the services hold a run's own subscription to.
func testGoAppLimits() map[string]int64 {
	return map[string]int64{"evs_repos_per_client": 64, "evs_subscribers_per_repo": 64, "config_admissions": 64}
}

// A computer whose ur daemon is in a network with the hosted storage.
func newTestGoAppHostedWorld(t *testing.T) *testGoAppJoinWorld {
	t.Helper()
	self, _, _ := openTestGoAppHostedWorld(t, 20*urTestTimeout)
	self.begin()
	return self
}

// The same before it has an engine and a Go app, with what it stands on. It ends at timeout.
func openTestGoAppHostedWorld(t *testing.T, timeout time.Duration) (*testGoAppJoinWorld, *testUrFollowWorld, *enginenet.Engines) {
	t.Helper()
	world := newTestUrFollowWorldWithTimeout(t, 1, nil, timeout)
	// the exchange doesn't follow the log by itself: as at api, it hears of a run's admission a moment after the run
	engines := enginenet.NewEngines(t, world.net, nil)
	network := world.networks[0]
	world.net.Fakes().Quota.SetLimits(connect.Id(network.NetworkId()), &sidecar.QuotaLimits{Tier: "pro", Limits: testGoAppLimits()})
	engines.OpenNetwork(network.NetworkId())
	running := world.host(network, nil)
	world.standing(running, network)
	if err := engines.Sync(world.ctx, network.NetworkId()); err != nil {
		t.Fatal(err)
	}
	world.awaitVault(engines, running)
	self := &testGoAppJoinWorld{t: t, ctx: world.ctx, net: world.net, api: engines.Api(), running: running, evs: running.EvsClient(),
		await: world.member(engines, 20, 20*time.Minute).await}
	self.generation = func() uint64 {
		t.Helper()
		keys, err := urDaemonGkmClient(running)
		if err != nil {
			t.Fatal(err)
		}
		key, err := keys.CurrentRepoKey(world.ctx, self.repoId)
		if err != nil {
			t.Fatal(err)
		}
		return key.Generation()
	}
	self.create = func(kind protocol.RepoKind, ownerMemberId *sidecar.Id) (sidecar.Id, error) {
		keys, err := urDaemonGkmClient(running)
		if err != nil {
			return sidecar.Id{}, err
		}
		return engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{Sidecar: running, Gkm: keys, Kind: kind, OwnerMemberId: ownerMemberId})
	}
	return self, world, engines
}

// A device that is all the network has: its storage, its keys and its log are its own.
func newTestGoAppIslandWorld(t *testing.T) *testGoAppJoinWorld {
	t.Helper()
	starting := true
	island := newTestPhoneIsland(t, func(running *sidecar.Sidecar) error {
		if starting {
			startUrConfigFollower(running, sidecar.NewNoopLogger())
		}
		return nil
	})
	hosted := false
	island.net.Fakes().Quota.SetLimits(connect.Id(island.networkId), &sidecar.QuotaLimits{Tier: "free", Limits: testGoAppLimits(), StorageHosted: &hosted})
	running, err := island.instance.AddSidecarIn(island.networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := island.passTime()
	_, err = running.ConfigFollower().WaitStanding(island.ctx)
	stop()
	if err != nil {
		t.Fatalf("the first setup: %v (%+v, %+v)", err, running.ConfigFollower().Status(), running.StorageStatus())
	}
	starting = false
	if err := island.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	running, evs := island.open()
	running.SetForeground(true)
	// as the app and the daemon do: without it the device hears of no change of its own storage
	replica, err := running.OpenMemberReplica(island.ctx)
	if err != nil {
		t.Fatal(err)
	}
	removeEvs, err := running.AddComponent(replica.EvsComponent())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(removeEvs)
	if status := running.StorageStatus(); !status.HolderThis {
		t.Fatalf("the device doesn't hold its own storage: %+v", status)
	}
	self := &testGoAppJoinWorld{t: t, ctx: island.ctx, net: island.net, api: island.api, running: running, evs: evs}
	self.await = func(what string, done func() (bool, string)) {
		t.Helper()
		stop := island.passTime()
		defer stop()
		for {
			ok, seen := done()
			if ok {
				return
			}
			select {
			case <-island.ctx.Done():
				t.Fatalf("%s: %v; %s", what, island.ctx.Err(), seen)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	self.create = func(kind protocol.RepoKind, ownerMemberId *sidecar.Id) (sidecar.Id, error) {
		created, err := evs.CreateRepo(island.ctx, &sidecar.EvsCreateRepoArgs{Kind: kind, OwnerMemberId: ownerMemberId})
		if err != nil {
			return sidecar.Id{}, err
		}
		return created.RepoId(), nil
	}
	self.begin()
	return self
}

// Gives the device an engine and a builder, serves its methods, and makes the Go app.
func (self *testGoAppJoinWorld) begin() {
	t := self.t
	t.Helper()
	engine, err := goappengine.New(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { engine.Close(context.Background()) })
	self.builder = &testGoAppFileBuilder{}
	self.serve(engine, self.builder)
	self.add(testGoAppJoinName)
}

// Has the device's daemon serve Go apps that engine runs and builder builds.
func (self *testGoAppJoinWorld) serve(engine sidecar.GoAppEngine, builder sidecar.GoAppBuilder) {
	t := self.t
	t.Helper()
	apps, err := self.running.GoApps()
	if err != nil {
		t.Fatal(err)
	}
	apps.SetHost(&sidecar.GoAppsHost{Engine: engine, Builder: builder})
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(*self.running.NetworkId(), self.running); err != nil {
			t.Fatal(err)
		}
		for _, method := range urGoAppsMethods(&urDaemonNetwork{daemon: daemon}) {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	self.socketPath = daemon.socketPath
	self.dial()
}

// Gives the world a session with the daemon of its own.
func (self *testGoAppJoinWorld) dial() {
	self.t.Helper()
	client, err := sidecar.DialDaemon(self.ctx, self.socketPath, &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version})
	if err != nil {
		self.t.Fatal(err)
	}
	self.client = client
	self.t.Cleanup(func() { client.Close() })
}

// Makes the Go app that the methods are about from here on.
func (self *testGoAppJoinWorld) add(name string) {
	self.t.Helper()
	self.name = name
	self.during("a new Go app", func() error {
		for {
			reply := &sidecar.DaemonGoAppsReply{}
			err := errors.Join(self.client.Call(self.ctx, sidecar.DaemonMethodGoAppsNew, &sidecar.DaemonGoAppsNewParams{Name: name}, true, reply), reply.Err())
			if err == nil {
				self.key = reply.Key
				return nil
			}
			// a device alone makes the person's own repo and its key in its own time
			select {
			case <-self.ctx.Done():
				return err
			case <-time.After(50 * time.Millisecond):
			}
		}
	})
	repoText, _, _ := strings.Cut(self.key, ":")
	repoId, err := sidecar.ParseId(repoText)
	if err != nil {
		self.t.Fatal(err)
	}
	self.repoId = repoId
}

// Runs act, which may wait on the network's clock, while that clock goes on.
func (self *testGoAppJoinWorld) during(what string, act func() error) {
	self.t.Helper()
	done := make(chan error, 1)
	go func() { done <- act() }()
	self.await(what, func() (bool, string) {
		select {
		case err := <-done:
			if err != nil {
				self.t.Fatalf("%s: %v", what, err)
			}
			return true, ""
		default:
			return false, "under way"
		}
	})
}

// One method's answer, while the network's clock goes on. The person confirmed it where it asks that.
func (self *testGoAppJoinWorld) call(method string, params any) *sidecar.DaemonGoAppsReply {
	self.t.Helper()
	reply := &sidecar.DaemonGoAppsReply{}
	self.during(method, func() error {
		if err := self.client.Call(self.ctx, method, params, true, reply); err != nil {
			return err
		}
		return reply.Err()
	})
	return reply
}

func (self *testGoAppJoinWorld) page() *sidecar.GoAppPage {
	self.t.Helper()
	return self.call(sidecar.DaemonMethodGoAppsPage, &sidecar.DaemonGoAppsParams{Key: self.key}).Page
}

// Builds file, looks at it and runs it, without a permission that the file before had.
func (self *testGoAppJoinWorld) buildAndRun(file []byte) *sidecar.GoAppReview {
	self.t.Helper()
	self.builder.file = file
	self.call(sidecar.DaemonMethodGoAppsBuild, &sidecar.DaemonGoAppsBuildParams{Key: self.key})
	self.await("the build", func() (bool, string) {
		page := self.page()
		if page.Build != nil && page.Build.ErrorText != "" {
			self.t.Fatal(page.Build.ErrorText)
		}
		return !page.App.Building && page.App.File != nil && page.App.File.ByteCount == int64(len(file)), "building"
	})
	return self.run()
}

func (self *testGoAppJoinWorld) run() *sidecar.GoAppReview {
	self.t.Helper()
	review := self.call(sidecar.DaemonMethodGoAppsReview, &sidecar.DaemonGoAppsParams{Key: self.key}).Review
	self.call(sidecar.DaemonMethodGoAppsRun, &sidecar.DaemonGoAppsRunParams{Key: self.key, Digest: review.Digest})
	return review
}

func (self *testGoAppJoinWorld) stop() {
	self.t.Helper()
	self.call(sidecar.DaemonMethodGoAppsStop, &sidecar.DaemonGoAppsDeviceParams{Key: self.key})
	self.await("the Go app stopped", func() (bool, string) {
		state := self.page().App.Runs[0].State
		return state == sidecar.GoAppStateStopped, state
	})
}

// Waits for the question about a thing and answers it.
func (self *testGoAppJoinWorld) answer(thing string, access string) {
	self.t.Helper()
	self.await("a question about "+thing, func() (bool, string) {
		seen := []string{}
		app := self.page().App
		for _, question := range app.Questions {
			if question.Thing == thing {
				self.call(sidecar.DaemonMethodGoAppsAnswer, &sidecar.DaemonGoAppsAnswerParams{Key: self.key, QuestionKey: question.Key, Digest: question.Digest,
					Answer: &sidecar.GoAppAnswer{Access: access}})
				return true, ""
			}
			seen = append(seen, question.Thing)
		}
		return false, fmt.Sprintf("%v %+v\n%s", seen, app.Runs, self.logText())
	})
}

// The newest of what it printed, the last line last.
func (self *testGoAppJoinWorld) logText() string {
	self.t.Helper()
	text := []string{}
	for _, line := range self.call(sidecar.DaemonMethodGoAppsLog, &sidecar.DaemonGoAppsLogParams{Key: self.key, Limit: 100}).Lines {
		text = append(text, line.Text)
	}
	return strings.Join(text, "\n")
}

func (self *testGoAppJoinWorld) awaitLog(text string, count int) {
	self.t.Helper()
	self.await(fmt.Sprintf("%q in its log", text), func() (bool, string) {
		log := self.logText()
		return count <= strings.Count(log, text), log
	})
}

// The person writes a note from their device.
func (self *testGoAppJoinWorld) note(text string) {
	self.t.Helper()
	self.during("the note "+text, func() error {
		_, err := self.evs.Repo(self.repoId).Write(self.ctx, &sidecar.EvsWriteArgs{Path: self.name + "/notes/in", Content: strings.NewReader(text), Size: int64(len(text))})
		return err
	})
}

// Writes a note and waits for its answer, which the storage's own signature says is of signerId.
func (self *testGoAppJoinWorld) answered(text string, answer string) *sidecar.EvsFileInfo {
	self.t.Helper()
	self.note(text)
	var info *sidecar.EvsFileInfo
	self.await("the answer to "+text, func() (bool, string) {
		content := &bytes.Buffer{}
		read, err := self.evs.Repo(self.repoId).ReadHead(self.ctx, &sidecar.EvsReadArgs{Path: self.name + "/notes/out", Fresh: true, Provenance: true}, content)
		if err != nil {
			return false, fmt.Sprintf("%v\n%s", err, self.logText())
		}
		info = read
		return content.String() == answer, content.String() + "\n" + self.logText()
	})
	return info
}

// The log's rows of the member's Go apps: the ephemeral sidecars that a Delegation of a Go app admitted.
func (self *testGoAppJoinWorld) rows() (delegations []*bridge.DelegationRow, runs []*bridge.SidecarRow) {
	self.t.Helper()
	// no hint of a new entry reaches a device of this world
	client := self.running.ConfigFollower().Client()
	if err := client.CatchUp(self.ctx); err != nil {
		self.t.Fatal(err)
	}
	state := client.VerifiedState()
	rows := state.Rows()
	for _, row := range rows.GetDelegations() {
		if 0 < len(row.GetGoApp()) {
			delegations = append(delegations, row)
		}
	}
	for _, row := range rows.GetSidecars() {
		if state.GoAppAdmitted(sidecar.Id(row.GetSidecarId())) {
			runs = append(runs, row)
		}
	}
	return delegations, runs
}

// The row of a sidecar among them.
func testGoAppRow(rows []*bridge.SidecarRow, sidecarId sidecar.Id) *bridge.SidecarRow {
	for _, row := range rows {
		if sidecar.Id(row.GetSidecarId()) == sidecarId {
			return row
		}
	}
	return nil
}

// CO-200, CO-201: the whole way of a run in the network, on real services. It joins with a sidecar and a client of its own
// by its file's Delegation, hears of the person's changes, reads and writes as itself, and leaves. The next run goes on by
// the same Delegation with the same keys. A rebuilt file has nothing of it, and a permission that the person takes back
// ends the run and what stood on it.
func TestDaemonGoAppSignsForItselfInTheNetwork(t *testing.T) {
	testGoAppSignsForItself(t, newTestGoAppHostedWorld)
}

// The same where the network's storage and log are on the very device that runs it, which let the device itself do all.
func TestDaemonGoAppSignsForItselfInItsDevicesStorage(t *testing.T) {
	testGoAppSignsForItself(t, newTestGoAppIslandWorld)
}

func testGoAppSignsForItself(t *testing.T, newWorld func(t *testing.T) *testGoAppJoinWorld) {
	files := map[string][]byte{}
	for _, word := range []string{"first", "second"} {
		files[word] = buildTestGoAppFile(t, strings.ReplaceAll(testGoAppJoinProgram, "WORD", word))
	}
	world := newWorld(t)
	deviceId, api := world.running.Identity().SidecarId, world.api
	generation := func() uint64 {
		if world.generation == nil {
			return 0
		}
		return world.generation()
	}

	if review := world.buildAndRun(files["first"]); review.Seen || review.Rebuilt || !slices.Equal(review.Areas, []string{"evs"}) {
		t.Errorf("the first review: %+v", review)
	}
	world.answer("notes", sidecar.GoAppAccessReadWrite)
	world.awaitLog("watching", 1)
	first := world.answered("hello", "first hello")
	delegations, runs := world.rows()
	if len(delegations) != 1 || len(runs) != 1 {
		t.Fatalf("the log has %d Delegations of Go apps and %d runs", len(delegations), len(runs))
	}
	row := testGoAppRow(runs, first.SignerSidecarId)
	if first.SignerSidecarId == deviceId || row == nil || !row.GetEphemeral() || row.GetRevokedAt() != 0 {
		t.Fatalf("the answer was signed by %s, whose row is %v; the device is %s", first.SignerSidecarId, row, deviceId)
	}
	if first.ClientId == world.running.Identity().ClientId || api.ClientRemoved(first.ClientId) {
		t.Errorf("the run's client is %s", first.ClientId)
	}
	world.awaitLog("own notes/out", 1)
	if again := world.answered("again", "first again"); again.SignerSidecarId != first.SignerSidecarId {
		t.Errorf("one run signed as %s and as %s", first.SignerSidecarId, again.SignerSidecarId)
	}
	joinedAt := generation()

	// what it leaves behind: nothing that can act, and the Delegation of the file for the next run
	world.stop()
	world.await("the run's sidecar ended", func() (bool, string) {
		_, runs := world.rows()
		row := testGoAppRow(runs, first.SignerSidecarId)
		return (row == nil || row.GetRevokedAt() != 0) && api.ClientRemoved(first.ClientId), fmt.Sprint(row, api.ClientRemoved(first.ClientId))
	})
	if review := world.run(); !review.Seen {
		t.Error("the same file is shown again")
	}
	world.awaitLog("watching", 2)
	second := world.answered("once more", "first once more")
	if delegations, _ = world.rows(); len(delegations) != 1 || delegations[0].GetEndedAt() != 0 || delegations[0].GetAdmissions() != 2 {
		t.Errorf("after the second start the Delegations are %v", delegations)
	}
	if second.SignerSidecarId == first.SignerSidecarId || second.SignerSidecarId == deviceId {
		t.Errorf("the second run signed as %s", second.SignerSidecarId)
	}
	if now := generation(); now != joinedAt {
		t.Errorf("a stop and a start took the storage's key from %d to %d", joinedAt, now)
	}

	// another folder is another question, and a no writes nothing
	world.note("write to other")
	world.answer("other", sidecar.GoAppAccessDeny)
	world.awaitLog(`answered "write to other": `, 1)
	if _, err := world.evs.Repo(world.repoId).ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: world.name + "/other/a", Fresh: true}, &bytes.Buffer{}); err == nil {
		t.Error("a write that the person refused is in the storage")
	}

	// the network lets go of the run, as after a long sleep, in which its tokens end too
	api.RemoveClient(second.ClientId)
	world.net.Clock().Advance(time.Hour)
	third := world.answered("after a sleep", "first after a sleep")
	if third.SignerSidecarId == deviceId || third.SignerSidecarId == second.SignerSidecarId {
		t.Errorf("after a sleep the run signed as %s, before it as %s", third.SignerSidecarId, second.SignerSidecarId)
	}

	// another file has none of it
	world.stop()
	review := world.buildAndRun(files["second"])
	if review.Seen || !review.Rebuilt || len(review.Permissions) != 1 {
		t.Errorf("the second file's review: %+v", review)
	}
	world.await("the first file's Delegation ended", func() (bool, string) {
		delegations, _ := world.rows()
		return !slices.ContainsFunc(delegations, func(row *bridge.DelegationRow) bool { return row.GetEndedAt() == 0 }), fmt.Sprint(delegations)
	})
	if log := world.logText(); strings.Contains(log, "second") {
		t.Errorf("the second file did something before it was allowed: %s", log)
	}
	world.answer("notes", sidecar.GoAppAccessReadWrite)
	world.awaitLog("watching", 3)
	fourth := world.answered("rebuilt", "second rebuilt")
	if fourth.SignerSidecarId == third.SignerSidecarId || fourth.SignerSidecarId == deviceId {
		t.Errorf("the second file signed as %s", fourth.SignerSidecarId)
	}

	// taken back while it runs
	permissions := world.page().Permissions
	if len(permissions) != 1 {
		t.Fatalf("the permissions: %+v", permissions)
	}
	world.call(sidecar.DaemonMethodGoAppsWithdraw, &sidecar.DaemonGoAppsWithdrawParams{Key: world.key, PermissionKey: permissions[0].Key})
	world.await("nothing of a Go app can act", func() (bool, string) {
		delegations, runs := world.rows()
		for _, row := range delegations {
			if row.GetEndedAt() == 0 {
				return false, fmt.Sprint(row)
			}
		}
		for _, row := range runs {
			if row.GetRevokedAt() == 0 {
				return false, fmt.Sprint(row)
			}
		}
		return true, ""
	})
	if state := world.page().App.Runs[0].State; state != sidecar.GoAppStateStopped {
		t.Errorf("after the permission was taken back the run is %s", state)
	}
}

// WASM-16: a network's log that takes too long to answer holds up what an ending run says to it, and nothing else: api
// hears of the end all the same, so it doesn't list the run's client until the client's own time is over. On the code
// before, one wait was for both.
func TestDaemonGoAppLeavesApiWhileTheLogIsSlow(t *testing.T) {
	world := newTestGoAppHostedWorld(t)
	world.buildAndRun(buildTestGoAppFile(t, testGoAppJoinProgram))
	world.answer("notes", sidecar.GoAppAccessReadWrite)
	world.awaitLog("watching", 1)
	run := world.answered("hello", "WORD hello")
	networkId := *world.running.NetworkId()
	leaves := world.api.WatchLeaves()
	world.api.RouteConfigDelta(networkId, func(ctx context.Context, signedBytes []byte) (*bridge.AuthPin, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	t.Cleanup(func() { world.api.RouteConfigDelta(networkId, nil) })
	world.note("end")
	world.await("the Go app ended", func() (bool, string) {
		state := world.page().App.Runs[0].State
		return state == sidecar.GoAppStateFinished, state
	})
	if _, runs := world.rows(); testGoAppRow(runs, run.SignerSidecarId).GetRevokedAt() != 0 {
		t.Fatal("the log answered after all")
	}
	if !world.api.ClientRemoved(run.ClientId) {
		t.Error("api lists the client of a run that ended")
	}
	world.await("the canceled log and the separate client removal", func() (bool, string) {
		revoke, remove := leaves.Results(run.SignerSidecarId, run.ClientId)
		return revoke.Canceled && !revoke.Accepted && remove.Accepted, fmt.Sprintf("log %+v, client %+v", revoke, remove)
	})
	world.checkExpiry(run.SignerSidecarId)
}

// Check the actual storage access decision at the admission's end,
// without advancing the other runs or waiting a day for expiration.
func (self *testGoAppJoinWorld) checkExpiry(signerId sidecar.Id) {
	self.t.Helper()
	state := self.running.ConfigFollower().Client().VerifiedState()
	row := state.SidecarRow(signerId)
	if row == nil || !row.GetEphemeral() || row.GetNotAfter() == 0 || row.GetNotAfter() > self.net.Clock().Now().Add(24*time.Hour).UnixMilli() {
		self.t.Fatal("the admission has no bounded lifetime")
	}
	acl, err := state.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	decision := acl.EvsAccess(sidecar.AclSidecarSubject(signerId), self.repoId, sidecar.AclTokenAudienceEvs, time.UnixMilli(row.GetNotAfter()))
	if decision.Allowed || decision.Rights != 0 || decision.Reason != sidecar.AclReasonExpired {
		self.t.Fatalf("at expiry got access %v, reason %v", decision.Rights, decision.Reason)
	}
}
