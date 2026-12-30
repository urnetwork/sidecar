//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// The daemon's methods over one device of the test's.
type goAppTestDaemon struct {
	device  *goAppTestDevice
	methods map[string]*DaemonMethod
	// the agent that calls, nil for the person
	agent *GoAppAgentRun
}

func newGoAppTestDaemon(device *goAppTestDevice) *goAppTestDaemon {
	daemon := &goAppTestDaemon{device: device, methods: map[string]*DaemonMethod{}}
	for _, method := range DaemonGoAppsMethods(&DaemonGoAppsBackends{
		apps:  func(call *DaemonCall) (*GoApps, error) { return device.apps, nil },
		agent: func(ctx context.Context, call *DaemonCall) (*GoAppAgentRun, error) { return daemon.agent, nil },
	}) {
		daemon.methods[method.Name] = method
	}
	return daemon
}

// Calls a method as an app over the socket does: params and answer both go through JSON.
func (self *goAppTestDaemon) call(name string, params any) (*DaemonGoAppsReply, error) {
	t := self.device.world.t
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := self.methods[name].Handler(t.Context(), &DaemonCall{Params: encoded, NetworkId: testNetworkId, Confirmed: true})
	if err != nil {
		return nil, err
	}
	if encoded, err = json.Marshal(answer); err != nil {
		t.Fatal(err)
	}
	reply := &DaemonGoAppsReply{}
	if err := json.Unmarshal(encoded, reply); err != nil {
		t.Fatal(err)
	}
	return reply, reply.Err()
}

func (self *goAppTestDaemon) want(name string, params any) *DaemonGoAppsReply {
	self.device.world.t.Helper()
	reply, err := self.call(name, params)
	if err != nil {
		self.device.world.t.Fatalf("%s: %v", name, err)
	}
	return reply
}

// An app on the daemon does with a Go app what one that holds the core does: it builds, reviews, runs, answers, reads,
// withdraws and stops, and gets the core's own refusals.
func TestGoAppDaemonMethodsAreTheCores(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	// the storage has the note before the program has its answer
	answered := make(chan struct{}, 1)
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.write", map[string]any{"path": "notes/a"}, "one").want(t, "writing", 0)
		answered <- struct{}{}
		<-program.ctx.Done()
		return 0
	})
	daemon := newGoAppTestDaemon(device)
	params := &DaemonGoAppsParams{Key: world.key}
	if apps := daemon.want(DaemonMethodGoAppsList, &DaemonGoAppsParams{}).Apps; len(apps) != 1 || apps[0].Key != world.key {
		t.Fatalf("the list is %+v", apps)
	}
	if key := daemon.want(DaemonMethodGoAppsResolve, &DaemonGoAppsResolveParams{Address: world.key + "/main.go"}).Key; key != world.key {
		t.Errorf("main.go belongs to %q", key)
	}
	daemon.want(DaemonMethodGoAppsBuild, &DaemonGoAppsBuildParams{Key: world.key})
	world.await("the build", func() bool { return !device.apps.isBuilding(world.key) })
	if build := daemon.want(DaemonMethodGoAppsBuildShow, params).Build; build == nil || build.Phase != "" || build.ErrorText != "" {
		t.Errorf("the build is %+v", build)
	}
	daemon.want(DaemonMethodGoAppsBuildCancel, params)

	if _, err := daemon.call(DaemonMethodGoAppsRun, &DaemonGoAppsRunParams{Key: world.key, Digest: "another"}); !isGoAppRefusal(err, GoAppRefusedChanged) {
		t.Errorf("running by another review: %v", err)
	}
	daemon.want(DaemonMethodGoAppsRun, &DaemonGoAppsRunParams{Key: world.key, Digest: daemon.want(DaemonMethodGoAppsReview, params).Review.Digest})
	question := device.question("notes")
	daemon.want(DaemonMethodGoAppsAnswer, &DaemonGoAppsAnswerParams{Key: world.key, QuestionKey: question.Key, Digest: question.Digest, Answer: &GoAppAnswer{Access: GoAppAccessReadWrite}})
	world.await("the note", func() bool {
		content, _ := world.storage.newest("notes-api/notes/a")
		return len(answered) == 1 && content == "one"
	})
	page := daemon.want(DaemonMethodGoAppsPage, params).Page
	if page == nil || len(page.App.Runs) != 1 || len(page.Permissions) != 1 {
		t.Fatalf("the page is %+v", page)
	}
	if lines := daemon.want(DaemonMethodGoAppsLog, &DaemonGoAppsLogParams{Key: world.key, Limit: 10}).Lines; len(lines) == 0 {
		t.Error("the log has no line")
	}
	daemon.want(DaemonMethodGoAppsBudget, &DaemonGoAppsBudgetParams{Key: world.key, NanoUsd: 5})
	daemon.want(DaemonMethodGoAppsKeep, &DaemonGoAppsDeviceParams{Key: world.key})
	daemon.want(DaemonMethodGoAppsWithdraw, &DaemonGoAppsWithdrawParams{Key: world.key, PermissionKey: page.Permissions[0].Key})
	device.awaitState(GoAppStateStopped)
	daemon.want(DaemonMethodGoAppsStop, &DaemonGoAppsDeviceParams{Key: world.key})
	if page = daemon.want(DaemonMethodGoAppsPage, params).Page; page.DayBudgetNanoUsd != 5 || len(page.Permissions) != 0 {
		t.Errorf("afterwards the page is %+v", page)
	}

	if _, err := daemon.call(DaemonMethodGoAppsPage, &DaemonGoAppsParams{Key: GoAppKey(world.repoId, "elsewhere")}); !errors.Is(err, ErrGoAppUnknown) {
		t.Errorf("a folder without a Go app: %v", err)
	}
	other := NewId()
	if _, err := daemon.call(DaemonMethodGoAppsLog, &DaemonGoAppsLogParams{Key: world.key, DeviceId: &other}); !errors.Is(err, ErrGoAppLogAway) {
		t.Errorf("another device's log: %v", err)
	}
	if places := daemon.want(DaemonMethodGoAppsPlaces, params).Places; len(places.Places) != 0 || places.Review != nil {
		t.Errorf("one that ended could run on %+v", places)
	}
	if _, err := daemon.call(DaemonMethodGoAppsStop, map[string]any{"key": world.key, "everywhere": true}); !errors.Is(err, ErrDaemonGoAppsParams) {
		t.Errorf("params that no method has: %v", err)
	}
}

// A watch tells what changed since its cursor, a line in the log apart from the rest, waits while nothing does, and says
// to read everything to a caller that starts or that saw another run of the daemon.
func TestGoAppDaemonWatchTellsWhatChanged(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	daemon := newGoAppTestDaemon(device)
	first := daemon.want(DaemonMethodGoAppsWatch, &DaemonGoAppsWatchParams{})
	if !first.All || first.Cursor == "" {
		t.Fatalf("the first watch answers %+v", first)
	}
	if again := daemon.want(DaemonMethodGoAppsWatch, &DaemonGoAppsWatchParams{Cursor: NewId().String() + "-9"}); !again.All {
		t.Error("a cursor of another run of the daemon isn't told to read everything")
	}
	watch := func(cursor string, change func()) *DaemonGoAppsReply {
		answered := make(chan *DaemonGoAppsReply, 1)
		go func() {
			reply, err := daemon.call(DaemonMethodGoAppsWatch, &DaemonGoAppsWatchParams{Cursor: cursor})
			if err != nil {
				t.Error(err)
			}
			answered <- reply
		}()
		change()
		var reply *DaemonGoAppsReply
		world.await("the watch", func() bool {
			select {
			case reply = <-answered:
				return true
			default:
				return false
			}
		})
		return reply
	}
	logged := watch(first.Cursor, func() { device.apps.notify("one", true); device.apps.notify("one", true) })
	if logged.All || len(logged.Changes) != 1 || logged.Changes[0].Key != "one" || !logged.Changes[0].LogOnly {
		t.Fatalf("after a line in the log: %+v", logged)
	}
	both := watch(logged.Cursor, func() {
		device.apps.notify("two", false)
		device.apps.notify("one", false)
		device.apps.notify("one", true)
	})
	if len(both.Changes) == 0 || both.Changes[len(both.Changes)-1].LogOnly {
		t.Fatalf("after changes of two: %+v", both)
	}
	if changes := daemon.want(DaemonMethodGoAppsWatch, &DaemonGoAppsWatchParams{Cursor: logged.Cursor}).Changes; len(changes) != 2 || changes[0].LogOnly || changes[1].Key != "two" {
		t.Errorf("both of them: %+v", changes)
	}
	cursor := daemon.want(DaemonMethodGoAppsWatch, &DaemonGoAppsWatchParams{Cursor: logged.Cursor}).Cursor
	began := world.clock.Now()
	if quiet := watch(cursor, func() {}); quiet.All || len(quiet.Changes) != 0 || quiet.Cursor != cursor || world.clock.Now().Sub(began) < daemonGoAppWatchWait {
		t.Errorf("with nothing new it answers %+v after %s", quiet, world.clock.Now().Sub(began))
	}
	if all := watch(cursor, func() { device.apps.notify("", false) }); !all.All {
		t.Errorf("after a change of anything: %+v", all)
	}
}

// A device that takes long to start one is waited for over several calls, which join one another: the Go app is sent
// there once.
func TestGoAppDaemonWaitsForAnotherDevice(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	// it is on and runs nothing
	other := world.addDevice("nas", &GoAppsHost{})
	device.build(goAppTestSource, func(program *goAppTestProgram) int { <-program.ctx.Done(); return 0 })
	device.run()
	device.awaitState(GoAppStateRunning)
	daemon := newGoAppTestDaemon(device)
	params := &DaemonGoAppsRunOnParams{Key: world.key, DeviceId: other.id,
		Digest: daemon.want(DaemonMethodGoAppsPlaces, &DaemonGoAppsParams{Key: world.key}).Places.Digest}
	began, waits := world.clock.Now(), 0
	for {
		answered := make(chan error, 1)
		waiting := false
		go func() {
			reply, err := daemon.call(DaemonMethodGoAppsRunOn, params)
			waiting = err == nil && reply.Waiting
			answered <- err
		}()
		var err error
		world.await("the other device", func() bool {
			select {
			case err = <-answered:
				return true
			default:
				return false
			}
		})
		if !waiting {
			if !isGoAppRefusal(err, GoAppRefusedDeviceOffline) {
				t.Errorf("a device that never starts it: %v", err)
			}
			break
		}
		waits += 1
	}
	if waits < 2 || world.clock.Now().Sub(began) < device.settings.PlaceTimeout {
		t.Errorf("it answered %d times that it waits, over %s", waits, world.clock.Now().Sub(began))
	}
	record, err := device.apps.record(t.Context(), world.key)
	if err != nil || len(record.Keep) != 1 || record.Keep[0].AtMillis >= began.Add(time.Minute).UnixMilli() {
		t.Errorf("it was sent there again: %+v, %v", record, err)
	}
}

// WASM-14: an agent builds, runs and stops in its own run. It keeps no permission of the person's file, and reaches no
// other device.
func TestGoAppDaemonAgentActsInItsOwnRun(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	device.build(goAppTestSource, func(program *goAppTestProgram) int { <-program.ctx.Done(); return 0 })
	daemon := newGoAppTestDaemon(device)
	daemon.agent = newGoAppTestAgent(t, device)
	daemon.want(DaemonMethodGoAppsBuild, &DaemonGoAppsBuildParams{Key: world.key})
	world.await("the build", func() bool { return !device.apps.isBuilding(world.key) })
	built := daemon.want(DaemonMethodGoAppsBuildShow, &DaemonGoAppsParams{Key: world.key}).Build
	if built == nil || built.Sha256 == "" {
		t.Fatalf("the agent's build is %+v", built)
	}
	for _, params := range []*DaemonGoAppsRunParams{{Key: world.key, Digest: "seen"}, {Key: world.key, PermissionKeys: []string{"all"}}} {
		if _, err := daemon.call(DaemonMethodGoAppsRun, params); !errors.Is(err, ErrDaemonMethodPersonOnly) {
			t.Errorf("an agent with the person's review: %v", err)
		}
	}
	if _, err := daemon.call(DaemonMethodGoAppsRun, &DaemonGoAppsRunParams{Key: world.key}); !isGoAppRefusal(err, GoAppRefusedChanged) {
		t.Errorf("an agent that names no file: %v", err)
	}
	daemon.want(DaemonMethodGoAppsRun, &DaemonGoAppsRunParams{Key: world.key, Sha256: built.Sha256})
	if view := device.awaitState(GoAppStateRunning); view.RunId != daemon.agent.Run.Id() {
		t.Errorf("it runs in %s and not in the agent's run", view.RunId)
	}
	if _, err := daemon.call(DaemonMethodGoAppsStop, &DaemonGoAppsDeviceParams{Key: world.key, DeviceId: &device.id}); !errors.Is(err, ErrDaemonMethodPersonOnly) {
		t.Errorf("an agent that names a device: %v", err)
	}
	daemon.want(DaemonMethodGoAppsStop, &DaemonGoAppsDeviceParams{Key: world.key})
	device.awaitState(GoAppStateStopped)

	// the rows hold for one whose run nobody can tell too
	for _, name := range []string{DaemonMethodGoAppsNew, DaemonMethodGoAppsAnswer, DaemonMethodGoAppsBudget, DaemonMethodGoAppsRunOn, DaemonMethodGoAppsReview,
		DaemonMethodGoAppsKeep, DaemonMethodGoAppsWithdraw, DaemonMethodGoAppsPlaces} {
		if !DaemonMethodRefusesAgents(name) {
			t.Errorf("an agent's shell may call %s", name)
		}
	}
}

// WASM-6: no method of the daemon answers a Go app, one that every agent may call among them.
func TestGoAppReachesNoDaemonMethod(t *testing.T) {
	for _, name := range DaemonMethodRuleNames() {
		if _, err := (&Daemon{}).ruledContext(withSidecarProgramCaller(t.Context()), &DaemonMethod{Name: name}, &DaemonCall{}); !errors.Is(err, ErrDaemonMethodPersonOnly) {
			t.Errorf("%s answers a Go app: %v", name, err)
		}
	}
}
