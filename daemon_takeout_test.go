//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

// The daemon's takeout methods (daemon_takeout.go) over a network that a test holds and a fake unlock.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type testTakeoutDaemon struct {
	t       *testing.T
	daemon  *Daemon
	unlock  *testRecoveryUnlock
	takeout *Takeout
	methods map[string]*DaemonMethod
	left    chan struct{}
}

// A daemon whose computer has an unlock that says yes, over world.
func newTestTakeoutDaemon(t *testing.T, world *testTakeoutWorld) *testTakeoutDaemon {
	t.Helper()
	self := &testTakeoutDaemon{t: t, daemon: newDispatchTestDaemon(t), unlock: &testRecoveryUnlock{}, takeout: world.takeout(), methods: map[string]*DaemonMethod{}, left: make(chan struct{})}
	self.daemon.SetPersonUnlock(self.unlock)
	running := self.takeout.sidecar
	running.leg = &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{&storageComponent{sidecar: running, takeout: self.takeout}}}
	for _, method := range DaemonTakeoutMethods(self.daemon) {
		self.methods[method.Name] = method
	}
	return self
}

// A call as `ur` in the person's terminal sends it.
func (self *testTakeoutDaemon) request(name string, params any) *DaemonCall {
	self.t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	return &DaemonCall{
		daemon: self.daemon, Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: int64(os.Getpid())}, Params: raw, Sidecar: self.takeout.sidecar,
		NetworkId: testNetworkId, Confirmed: self.methods[name].Confirm, SessionDone: self.left,
	}
}

func (self *testTakeoutDaemon) call(name string, params any) *DaemonTakeoutReply {
	self.t.Helper()
	result, err := self.methods[name].Handler(self.t.Context(), self.request(name, params))
	if err != nil {
		self.t.Fatalf("%s: %v", name, err)
	}
	return result.(*DaemonTakeoutReply)
}

func (self *testTakeoutDaemon) noUnlock() {
	self.unlock.setAnswer(func(context.Context) error { return &PersonUnlockRefusal{Reason: PersonUnlockNoAgent} })
}

func TestDaemonTakeoutAsksForTheUnlock(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})
	logins := newTestTakeoutSection(TakeoutPartLogins, map[string]string{"logins.csv": "a password"})
	world := newTestTakeoutWorld(t, files, logins)
	daemon := newTestTakeoutDaemon(t, world)
	dir := t.TempDir()
	if room := daemon.call(DaemonMethodTakeoutRoom, &DaemonTakeoutPlaceParams{Dir: dir}); room.Refusal != TakeoutProblemNone || room.Room == nil || room.Room.NeedByteCount <= 0 {
		t.Fatalf("the room: %+v", room)
	}
	start := &DaemonTakeoutStartParams{Dir: dir, Logins: true, Word: TakeoutWord}
	daemon.unlock.setAnswer(func(context.Context) error { return &PersonUnlockRefusal{Reason: PersonUnlockDeclined} })
	if reply := daemon.call(DaemonMethodTakeoutStart, start); reply.Refusal != TakeoutProblemUnlock || reply.UnlockReason != PersonUnlockDeclined || reply.Takeout.AsksWord != "" {
		t.Errorf("turned down, with a word: %+v", reply)
	}
	if left := testTakeoutFiles(t, dir); len(left) != 0 || files.written["a"] != 0 {
		t.Errorf("a refused copy wrote %v", left)
	}
	daemon.unlock.setAnswer(nil)
	if reply := daemon.call(DaemonMethodTakeoutStart, start); reply.Refusal != TakeoutProblemNone {
		t.Fatalf("unlocked: %+v", reply)
	}
	if err := daemon.takeout.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	prompts := daemon.unlock.shown()
	if len(prompts) != 2 || prompts[1].Purpose != PersonUnlockTakeoutLogins || prompts[1].Folder != dir || prompts[1].Network == "" {
		t.Errorf("the prompts were %+v", prompts)
	}
	reply := daemon.call(DaemonMethodTakeoutStatus, &DaemonTakeoutParams{})
	if reply.Takeout.State != TakeoutDone || testTakeoutFiles(t, reply.Takeout.Finished.Path)["Logins/logins.csv"] != "a password" {
		t.Errorf("it stands at %+v", reply.Takeout)
	}
	// the copy counted everything, so the next one can begin at once
	if reply := daemon.call(DaemonMethodTakeoutClearDone, &DaemonTakeoutParams{}); reply.Takeout.State != TakeoutReady || reply.Takeout.Finished != nil {
		t.Errorf("cleared, it stands at %+v", reply.Takeout)
	}
}

// Without an unlock to ask for a typed word does, for all but the logins, and never where the computer could have asked.
func TestDaemonTakeoutByAWord(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})
	logins := newTestTakeoutSection(TakeoutPartLogins, map[string]string{"logins.csv": "a password"})
	daemon := newTestTakeoutDaemon(t, newTestTakeoutWorld(t, files, logins))
	daemon.noUnlock()
	dir := t.TempDir()
	for _, c := range []struct {
		word    string
		logins  bool
		refusal TakeoutProblem
	}{
		{refusal: TakeoutProblemWord}, {logins: true, refusal: TakeoutProblemWord}, {word: "yes", refusal: TakeoutProblemTyped}, {word: TakeoutWord, logins: true, refusal: TakeoutProblemUnlock},
	} {
		reply := daemon.call(DaemonMethodTakeoutStart, &DaemonTakeoutStartParams{Dir: dir, Word: c.word, Logins: c.logins})
		if reply.Refusal != c.refusal || reply.Takeout.AsksWord != TakeoutWord || reply.Takeout.CanLogins {
			t.Errorf("%q with logins %t: %+v, %+v", c.word, c.logins, reply, reply.Takeout)
		}
	}
	if left := testTakeoutFiles(t, dir); len(left) != 0 {
		t.Errorf("a refused copy wrote %v", left)
	}
	if reply := daemon.call(DaemonMethodTakeoutStart, &DaemonTakeoutStartParams{Dir: dir, Word: " Takeout "}); reply.Refusal != TakeoutProblemNone {
		t.Fatalf("the word: %+v", reply)
	}
	if err := daemon.takeout.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if logins.written["logins.csv"] != 0 {
		t.Error("a word gave the logins")
	}
}

// A copy that stopped goes on in its own place after another unlock. One with logins takes no word.
func TestDaemonTakeoutGoesOn(t *testing.T) {
	files := newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a", "b": "b"})
	logins := newTestTakeoutSection(TakeoutPartLogins, map[string]string{"logins.csv": "a password"})
	daemon := newTestTakeoutDaemon(t, newTestTakeoutWorld(t, files, logins))
	if reply := daemon.call(DaemonMethodTakeoutGoOn, &DaemonTakeoutStartParams{}); reply.Refusal != TakeoutProblemUnavailable || len(daemon.unlock.shown()) != 0 {
		t.Errorf("nothing stopped: %+v", reply)
	}
	files.onWrite = func(string) { daemon.takeout.Cancel() }
	dir := t.TempDir()
	if reply := daemon.call(DaemonMethodTakeoutStart, &DaemonTakeoutStartParams{Dir: dir, Logins: true}); reply.Refusal != TakeoutProblemNone {
		t.Fatalf("%+v", reply)
	}
	daemon.takeout.Wait(t.Context())
	files.onWrite = nil
	reply := daemon.call(DaemonMethodTakeoutStatus, &DaemonTakeoutParams{})
	if copied := reply.Takeout.Copy; reply.Takeout.State != TakeoutStopped || copied == nil || copied.PlaceId != "" || copied.PlaceName != dir || !copied.Logins {
		t.Fatalf("it stands at %+v, %+v", reply.Takeout, reply.Takeout.Copy)
	}
	daemon.noUnlock()
	for _, word := range []string{"", TakeoutWord} {
		if reply := daemon.call(DaemonMethodTakeoutGoOn, &DaemonTakeoutStartParams{Word: word}); reply.Refusal != TakeoutProblemUnlock || reply.UnlockReason != PersonUnlockNoAgent {
			t.Errorf("with logins and the word %q: %+v", word, reply)
		}
	}
	daemon.unlock.setAnswer(nil)
	if reply := daemon.call(DaemonMethodTakeoutGoOn, &DaemonTakeoutStartParams{}); reply.Refusal != TakeoutProblemNone {
		t.Fatalf("%+v", reply)
	}
	if err := daemon.takeout.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// What changes something is the person's own app's or terminal's, and a caller that left has said no yes.
func TestDaemonTakeoutIsThePersonsAlone(t *testing.T) {
	daemon := newTestTakeoutDaemon(t, newTestTakeoutWorld(t, newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})))
	dir := t.TempDir()
	for what, change := range map[string]func(call *DaemonCall){
		"unconfirmed":      func(call *DaemonCall) { call.Confirmed = false },
		"an agent":         func(call *DaemonCall) { call.Hello.Agent = "agent" },
		"a container":      func(call *DaemonCall) { call.Hello.fromContainer = true },
		"another mode":     func(call *DaemonCall) { call.Hello.Mode = "stream" },
		"without a caller": func(call *DaemonCall) { call.Hello = nil },
	} {
		for name, method := range daemon.methods {
			if !method.Confirm {
				continue
			}
			call := daemon.request(name, &DaemonTakeoutStartParams{Dir: dir})
			change(call)
			if reply, err := method.Handler(t.Context(), call); !errors.Is(err, ErrDaemonMethodPersonOnly) || reply != nil {
				t.Errorf("%s, %s: %v, %v", what, name, reply, err)
			}
		}
	}
	// one whose process the system doesn't name can't be told from an agent's
	call := daemon.request(DaemonMethodTakeoutStart, &DaemonTakeoutStartParams{Dir: dir})
	call.Hello.PeerPid = 0
	if _, err := daemon.methods[DaemonMethodTakeoutStart].Handler(t.Context(), call); !errors.Is(err, ErrDaemonMethodPersonOnly) || len(daemon.unlock.shown()) != 0 {
		t.Errorf("without a process: %v, %d prompts", err, len(daemon.unlock.shown()))
	}
	close(daemon.left)
	daemon.unlock.setAnswer(func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	})
	if reply := daemon.call(DaemonMethodTakeoutStart, &DaemonTakeoutStartParams{Dir: dir}); reply.Refusal != TakeoutProblemUnlock {
		t.Errorf("the caller left: %+v", reply)
	}
	if left := testTakeoutFiles(t, dir); len(left) != 0 {
		t.Errorf("it wrote %v", left)
	}
	for _, name := range daemon.names() {
		if !DaemonMethodRefusesAgents(name) {
			t.Errorf("an agent's shell may call %s", name)
		}
	}
}

func (self *testTakeoutDaemon) names() []string {
	names := []string{}
	for name := range self.methods {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func TestDaemonTakeoutPlaces(t *testing.T) {
	daemon := newTestTakeoutDaemon(t, newTestTakeoutWorld(t, newTestTakeoutSection(TakeoutPartFiles, map[string]string{"a": "a"})))
	name := DaemonMethodTakeoutStart
	for _, dir := range []string{"", "copy", "./copy"} {
		if _, err := daemon.methods[name].Handler(t.Context(), daemon.request(name, &DaemonTakeoutStartParams{Dir: dir})); !errors.Is(err, errDaemonStorageParams) {
			t.Errorf("%q: %v", dir, err)
		}
	}
	if reply := daemon.call(name, &DaemonTakeoutStartParams{Dir: filepath.Join(t.TempDir(), "gone")}); reply.Refusal != TakeoutProblemFolder {
		t.Errorf("a folder that isn't there: %+v", reply)
	}
	if count := len(daemon.unlock.shown()); count != 0 {
		t.Errorf("%d prompts for places that can't be written", count)
	}
}
