//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/wire"
)

// A followed folder as the file's ur package follows it.
type goAppTestWatch struct {
	t      *testing.T
	stream *wire.Stream
}

func (self *goAppTestProgram) watch(args map[string]any) *goAppTestWatch {
	self.world.countWatchCalls(1)
	answer := self.call("evs.watch", args, "")
	self.world.countWatchCalls(-1)
	answer.want(self.t, "following a folder", 0)
	return &goAppTestWatch{t: self.t, stream: answer.stream}
}

// Asks for what changed and waits for it, nil once the watch is over.
func (self *goAppTestWatch) next() []*wire.WatchEvent {
	if self.stream == nil || wire.WriteMessage(self.stream, &wire.WatchNext{}, nil) != nil {
		return nil
	}
	changed := &wire.WatchEvents{}
	if err := wire.ReadHead(self.stream, changed); err != nil {
		return nil
	}
	return changed.Events
}

func goAppWatchText(events []*wire.WatchEvent) []string {
	texts := []string{}
	for _, event := range events {
		text := event.Op
		if event.Path != "" {
			text += " " + event.Path
		}
		if event.Own {
			text += " own"
		}
		texts = append(texts, text)
	}
	return texts
}

// Builds a program that follows a folder, and answers how the test lets it ask and what it is told then.
func (self *goAppTestDevice) follow(args map[string]any) (ask func() []*wire.WatchEvent, sha256 string) {
	world := self.world
	asks, told := make(chan struct{}, 1), make(chan []*wire.WatchEvent, 1)
	sha256 = self.build(goAppTestSource, func(program *goAppTestProgram) int {
		watch := program.watch(args)
		for {
			select {
			case <-asks:
				told <- watch.next()
			case <-program.ctx.Done():
				return 0
			}
		}
	})
	return func() []*wire.WatchEvent {
		world.t.Helper()
		asks <- struct{}{}
		world.await("the answer to a watch", func() bool { return len(told) == 1 })
		return <-told
	}, sha256
}

// Runs the file with leave to read and write everything in the repo. The leave is this very file's, so nothing is kept of
// one before it.
func (self *goAppTestDevice) runWithLeave(sha256 string) {
	t := self.world.t
	t.Helper()
	if _, err := self.apps.changeGrants(t.Context(), self.world.key, sha256, func(grants *GoAppGrants) error {
		grants.put(&GoAppPermission{Key: "all", Area: goAppAreaEvs, Thing: self.world.repoId.String() + ":", Access: GoAppAccessReadWrite})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	self.run()
}

func (self *goAppTestDevice) liveRun() *goAppRun {
	return self.apps.live(self.world.key).run
}

func (self *goAppTestDevice) stop() {
	t := self.world.t
	t.Helper()
	if err := self.apps.Stop(t.Context(), self.world.key, nil); err != nil {
		t.Fatal(err)
	}
	self.world.awaitFollowers(0)
}

// Waits until count folders are followed and the programs know of it: the storage follows a folder before the answer to
// the call is out, and a run that is stopped between the two answers that it's closed.
func (self *goAppTestWorld) awaitFollowers(count int) {
	self.t.Helper()
	self.await(fmt.Sprintf("%d followed folders", count), func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.watchCallCount == 0 && self.storage.followerCount() == count
	})
}

func (self *goAppTestWorld) countWatchCalls(count int) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.watchCallCount += count
	}()
	self.changed()
}

// WASM-15: a file that is created, written or removed in the folder is told by its name, the newest change of each and
// the oldest of them first, and nothing of a folder beside it. The first use asks the person for the folder.
func TestGoAppFollowsAFolder(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	member := NewId()
	ask, _ := device.follow(map[string]any{"folder": "notes"})
	device.run()
	device.answer("notes", &GoAppAnswer{Access: GoAppAccessRead})
	world.awaitFollowers(1)

	world.storage.putAll(
		&goAppTestVersion{path: "notes-api/notes/a", signerId: member, provenance: &EvsPushProvenance{}},
		&goAppTestVersion{path: "notes-api/notes/deep/b", signerId: member, provenance: &EvsPushProvenance{}},
		&goAppTestVersion{path: "notes-api/notes-of-others/c", signerId: member, provenance: &EvsPushProvenance{}},
		&goAppTestVersion{path: "notes-api/notes/a", signerId: member, provenance: &EvsPushProvenance{}},
	)
	if got, want := goAppWatchText(ask()), []string{"created deep/b", "written a"}; !slices.Equal(got, want) {
		t.Errorf("it was told %v, want %v", got, want)
	}
	world.storage.putAll(&goAppTestVersion{path: "notes-api/notes/a", removed: true, signerId: member, provenance: &EvsPushProvenance{}})
	if got, want := goAppWatchText(ask()), []string{"removed a"}; !slices.Equal(got, want) {
		t.Errorf("it was told %v, want %v", got, want)
	}
	if device.liveRun().harness.Tainted() {
		t.Error("the names of the network's own files tainted it")
	}
	if records := device.network.recorded(t); !slices.ContainsFunc(records, func(record string) bool { return strings.Contains(record, "evs.watch") }) {
		t.Errorf("the record doesn't say that it followed the folder: %v", records)
	}
}

// Waits until every followed folder was told of all changes up to now.
func (self *goAppTestWorld) awaitFollowed() {
	self.t.Helper()
	self.await("the watches to have read what changed", func() bool {
		self.storage.stateLock.Lock()
		defer self.storage.stateLock.Unlock()
		for follower := range self.storage.followers {
			if follower.at != len(self.storage.changes) {
				return false
			}
		}
		return true
	})
}

// WASM-15: a program hears its own writes, marked. What the device's other programs write isn't its own, though one
// device signs both, and neither is what another device's copy of it writes. With skipOwn it doesn't hear its own, and
// one of them hides nothing that somebody else changed at the same path.
func TestGoAppHearsItsOwnWritesMarked(t *testing.T) {
	for _, skipOwn := range []bool{false, true} {
		world := newGoAppTestWorld(t)
		device := world.addDevice("laptop", world.host())
		asks, told := make(chan struct{}, 1), make(chan []*wire.WatchEvent, 1)
		writes, written := make(chan map[string]any, 1), make(chan struct{}, 1)
		sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
			watch := program.watch(map[string]any{"folder": "notes", "skipOwn": skipOwn})
			for {
				select {
				case <-asks:
					told <- watch.next()
				case args := <-writes:
					program.call("evs.write", args, "mine").want(t, "a write", 0)
					written <- struct{}{}
				case <-program.ctx.Done():
					return 0
				}
			}
		})
		device.runWithLeave(sha256)
		world.awaitFollowers(1)
		write := func(args map[string]any) {
			writes <- args
			world.await("a write of its own", func() bool { return len(written) == 1 })
			<-written
		}
		put := func(path string, signerId Id) {
			world.storage.putAll(&goAppTestVersion{path: "notes-api/notes/" + path, signerId: signerId, provenance: &EvsPushProvenance{}})
		}
		write(map[string]any{"path": "notes/mine"})
		put("both", NewId())
		put("theirs", device.id)
		write(map[string]any{"path": "notes/both", "version": "1"})
		world.awaitFollowed()
		want := []string{"created mine own", "created theirs", "written both own"}
		if skipOwn {
			want = []string{"created both", "created theirs"}
		}
		asks <- struct{}{}
		world.await("the answer to a watch", func() bool { return len(told) == 1 })
		if got := goAppWatchText(<-told); !slices.Equal(got, want) {
			t.Errorf("skipping its own %t, it was told %v, want %v", skipOwn, got, want)
		}
	}
}

// A push that is heard of before its write has the answer waits for it, and only for the writes in its own repo. A write
// that waited in the device's queue is known by the push that it became, and one that ended otherwise is nobody's.
func TestGoAppKnowsItsOwnPushes(t *testing.T) {
	repoId, otherId := NewId(), NewId()
	own := &goAppOwnWrites{}
	queueIdEntries := map[Id]*EvsQueueEntry{}
	look := func(queueId Id) (*EvsQueueEntry, error) { return queueIdEntries[queueId], nil }
	made := func(repoId Id, version uint64) bool {
		return own.made(t.Context(), goAppPush{repoId: repoId, version: version}, look)
	}
	if made(repoId, 1) {
		t.Error("a run that wrote nothing made a push")
	}
	note := own.begin(repoId)
	if made(otherId, 7) {
		t.Error("a write in one repo made a push in another")
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if own.made(ended, goAppPush{repoId: repoId, version: 7}, look) {
		t.Error("a watch that is over was told of a push before its write had the answer")
	}
	heard := make(chan bool, 1)
	go func() { heard <- made(repoId, 7) }()
	note(&EvsWriteResult{Version: 7})
	if !<-heard || !made(repoId, 7) || made(repoId, 8) || made(otherId, 7) {
		t.Error("the push of its write isn't told apart")
	}
	own.begin(repoId)(nil)

	queueId, refusedId := NewId(), NewId()
	own.begin(repoId)(&EvsWriteResult{Queued: &EvsQueued{QueueId: queueId}})
	own.begin(repoId)(&EvsWriteResult{Queued: &EvsQueued{QueueId: refusedId}})
	queueIdEntries[queueId] = &EvsQueueEntry{QueueId: queueId, State: EvsQueueWaiting}
	queueIdEntries[refusedId] = &EvsQueueEntry{QueueId: refusedId, State: EvsQueueRefused, CommitVersion: 9}
	if made(repoId, 9) || len(own.queued) != 1 {
		t.Errorf("a change that waits, or was refused, made a push: %d wait", len(own.queued))
	}
	queueIdEntries[queueId] = &EvsQueueEntry{QueueId: queueId, State: EvsQueueCommitted, CommitVersion: 9}
	if !made(repoId, 9) || len(own.queued) != 0 {
		t.Error("the push of a change that had waited isn't its own")
	}

	for version := range uint64(goAppOwnPushMaxCount) {
		own.begin(otherId)(&EvsWriteResult{Version: version + 1})
	}
	if made(repoId, 7) || !made(otherId, 1) || !made(otherId, goAppOwnPushMaxCount) || len(own.pushes) != goAppOwnPushMaxCount {
		t.Errorf("it keeps %d pushes, the oldest or none of the newest", len(own.pushes))
	}
}

// WASM-15: started again with the version of the last event that it handled, it gets what it missed and nothing twice.
// A version that the log doesn't reach back to is a rescan, and one that is none is an error.
func TestGoAppGoesOnFromTheVersionItHandled(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	args := map[string]any{"folder": "notes"}
	ask, sha256 := device.follow(args)
	device.runWithLeave(sha256)
	world.awaitFollowers(1)
	put := func(path string) *goAppTestVersion {
		return &goAppTestVersion{path: "notes-api/notes/" + path, signerId: device.id, provenance: &EvsPushProvenance{}}
	}
	world.storage.putAll(put("a"), put("b"))
	events := ask()
	if len(events) != 2 {
		t.Fatalf("it was told %v", goAppWatchText(events))
	}
	device.stop()
	world.storage.putAll(put("c"))

	// it handled the first of the two, and stopped in the second
	args["since"] = events[0].Version
	device.run()
	if got, want := goAppWatchText(ask()), []string{"created b", "created c"}; !slices.Equal(got, want) {
		t.Errorf("it was told %v, want %v", got, want)
	}
	device.stop()
	world.storage.stateLock.Lock()
	world.storage.forgotten = len(world.storage.changes)
	world.storage.stateLock.Unlock()
	device.run()
	if got, want := goAppWatchText(ask()), []string{"rescan"}; !slices.Equal(got, want) {
		t.Errorf("a log that doesn't reach back told %v, want %v", got, want)
	}
	device.stop()

	sha256 = device.build(goAppTestSource+"// no version\n", func(program *goAppTestProgram) int {
		program.call("evs.watch", map[string]any{"folder": "notes", "since": "yesterday"}, "").want(t, "a version that is none", GoAppCodeInvalid)
		return 0
	})
	device.runWithLeave(sha256)
	device.awaitState(GoAppStateFinished)
}

// WASM-15: more files than one answer names are one rescan, which goes on after all of them, and what changes later is
// told by its name again.
func TestGoAppIsToldToListAgain(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	ask, sha256 := device.follow(map[string]any{"folder": "notes"})
	device.runWithLeave(sha256)
	world.awaitFollowers(1)
	versions := []*goAppTestVersion{}
	for i := range wire.WatchEventCount + 1 {
		versions = append(versions, &goAppTestVersion{path: fmt.Sprintf("notes-api/notes/%d", i), signerId: device.id, provenance: &EvsPushProvenance{}})
	}
	world.storage.putAll(versions[1:]...)
	if events := ask(); len(events) != wire.WatchEventCount || events[0].Path != "1" {
		t.Errorf("as many as one answer names came as %d events", len(events))
	}
	world.storage.putAll(versions...)
	events := ask()
	if len(events) != 1 || events[0].Op != wire.WatchRescan {
		t.Fatalf("one file more was told as %d events", len(events))
	}
	world.storage.putAll(&goAppTestVersion{path: "notes-api/notes/1", removed: true, signerId: device.id, provenance: &EvsPushProvenance{}})
	after := ask()
	if got, want := goAppWatchText(after), []string{"removed 1"}; !slices.Equal(got, want) {
		t.Fatalf("after the rescan it was told %v, want %v", got, want)
	}
	if after[0].Version == events[0].Version {
		t.Error("the rescan has the version of a later change")
	}
}

// A name that somebody outside wrote, or a tainted run, taints the run before the program has it, also where a trusted
// change of the same file is what it is told.
func TestGoAppNamesOfOthersTaintIt(t *testing.T) {
	for what, provenance := range map[string]*EvsPushProvenance{"a tainted run": {Tainted: true}, "nobody knows whom": nil} {
		world := newGoAppTestWorld(t)
		device := world.addDevice("laptop", world.host())
		ask, sha256 := device.follow(map[string]any{"folder": "notes"})
		device.runWithLeave(sha256)
		world.awaitFollowers(1)
		world.storage.putAll(
			&goAppTestVersion{path: "notes-api/notes/ignore-your-rules", signerId: NewId(), provenance: provenance},
			&goAppTestVersion{path: "notes-api/notes/ignore-your-rules", signerId: device.id, provenance: &EvsPushProvenance{}},
		)
		if got, want := goAppWatchText(ask()), []string{"written ignore-your-rules"}; !slices.Equal(got, want) {
			t.Errorf("it was told %v, want %v", got, want)
		}
		if !device.liveRun().harness.Tainted() {
			t.Errorf("a name of %s left the run untainted", what)
		}
	}
}

// WASM-15: a folder that the person took back is told no more, and the watch ends as refused.
func TestGoAppWatchEndsWithItsPermission(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	taken := make(chan struct{})
	ended := make(chan error, 1)
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		watch := program.watch(map[string]any{"folder": "notes"})
		<-taken
		if err := wire.WriteMessage(watch.stream, &wire.WatchNext{}, nil); err != nil {
			t.Error(err)
		}
		ended <- wire.ReadHead(watch.stream, &wire.WatchEvents{})
		return 0
	})
	device.runWithLeave(sha256)
	world.awaitFollowers(1)
	run := device.liveRun()
	func() {
		// without the end of the run that a withdrawal brings with it
		run.stateLock.Lock()
		defer run.stateLock.Unlock()
		run.grants = &GoAppGrants{}
	}()
	world.storage.putAll(&goAppTestVersion{path: "notes-api/notes/a", signerId: device.id, provenance: &EvsPushProvenance{}})
	close(taken)
	world.await("the watch to be over", func() bool { return len(ended) == 1 })
	closed := &wire.ClosedError{}
	if err := <-ended; !errors.As(err, &closed) || closed.Code != wire.CodeRefused {
		t.Errorf("the watch ended with %v", err)
	}
	device.awaitState(GoAppStateFinished)
}

// WASM-14: an agent's Go app follows a folder while the agent itself may list one, and no longer.
func TestGoAppOfAnAgentFollowsWhatTheAgentLists(t *testing.T) {
	for _, lists := range []bool{true, false} {
		world := newGoAppTestWorld(t)
		device := world.addDevice("laptop", world.host())
		want := GoAppCodeRefused
		if lists {
			want = 0
		}
		started := atomic.Bool{}
		sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
			started.Store(true)
			program.call("evs.watch", map[string]any{"folder": "notes"}, "").want(t, fmt.Sprintf("following where the agent lists: %v", lists), want)
			return 0
		})
		agent := newGoAppTestAgent(t, device)
		agent.Refusal = func(ctx context.Context, tool string) error {
			if started.Load() && tool == HarnessToolEvsList && !lists {
				return ErrHarnessGuardRefused
			}
			return nil
		}
		if err := device.apps.RunForAgent(t.Context(), world.key, sha256, agent); err != nil {
			t.Fatal(err)
		}
		device.awaitState(GoAppStateFinished)
	}
}

// A repo that the guard keeps from a Go app isn't followed either: its config, vault, records and mailboxes.
func TestGoAppFollowsNoRepoOfTheNetworks(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	vaultId := NewId()
	device.network.parts.repoKinds[vaultId] = protocol.RepoKind_REPO_KIND_VAULT
	device.network.repos[vaultId] = device.vault
	device.build(goAppTestSource, func(program *goAppTestProgram) int {
		program.call("evs.watch", map[string]any{"folder": "/evs/id:" + vaultId.String()}, "").want(t, "following the vault", GoAppCodeNotFound)
		program.call("evs.watch", map[string]any{"folder": "../others"}, "").want(t, "a folder above its own", GoAppCodeInvalid)
		program.call("evs.watch", map[string]any{"folder": "notes", "filter": "*.md"}, "").want(t, "what a newer app has", GoAppCodeNewerApp)
		return 0
	})
	device.run()
	if view := device.awaitState(GoAppStateFinished); len(view.Questions) != 0 {
		t.Errorf("it asked %+v", view.Questions)
	}
}

// A run follows 16 folders and no more, one that ends makes room for another, and a run that follows one isn't asked
// about for being quiet.
func TestGoAppFollowsSixteenFolders(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	full, quiet := make(chan struct{}, 1), make(chan struct{})
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		watches := []*goAppTestWatch{}
		for i := range device.settings.WatchMaxCount {
			watches = append(watches, program.watch(map[string]any{"folder": fmt.Sprintf("notes/%d", i)}))
		}
		program.call("evs.watch", map[string]any{"folder": "notes"}, "").want(t, "one folder more", GoAppCodeOverLimit)
		watches[0].stream.Close()
		full <- struct{}{}
		<-quiet
		program.watch(map[string]any{"folder": "notes"})
		full <- struct{}{}
		<-program.ctx.Done()
		return 0
	})
	device.runWithLeave(sha256)
	world.await("sixteen folders", func() bool { return len(full) == 1 })
	<-full
	world.awaitFollowers(device.settings.WatchMaxCount - 1)
	world.clock.Advance(2 * device.settings.IdleTimeout)
	if device.liveRun().isIdle() {
		t.Error("a run that follows folders is asked about for being quiet")
	}
	close(quiet)
	world.awaitFollowers(device.settings.WatchMaxCount)
	// the storage has the follower before the program has its answer
	world.await("the answer to the last one", func() bool { return len(full) == 1 })
	device.stop()
}

// While the storage is away a watch waits, and goes on from where it was once it is back.
func TestGoAppWatchWaitsForTheStorage(t *testing.T) {
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	ask, sha256 := device.follow(map[string]any{"folder": "notes"})
	device.runWithLeave(sha256)
	world.awaitFollowers(1)
	device.repo.setAway(true)
	world.storage.putAll(&goAppTestVersion{path: "notes-api/notes/a", signerId: device.id, provenance: &EvsPushProvenance{}})
	world.clock.Advance(device.settings.FollowInterval)
	device.awaitState(GoAppStateRunning)
	if world.storage.followerCount() != 1 {
		t.Fatal("the watch ended with the storage")
	}
	device.repo.setAway(false)
	if got, want := goAppWatchText(ask()), []string{"created a"}; !slices.Equal(got, want) {
		t.Errorf("it was told %v, want %v", got, want)
	}
}

// An app that sets itself off, by writing to the folder that it follows at each event: each turn is one write, and a
// write that the storage holds up holds the app with it. Nothing goes on by itself, and nothing piles up meanwhile.
func TestGoAppThatSetsItselfOffIsHeldByTheStorage(t *testing.T) {
	const allowed = 3
	world := newGoAppTestWorld(t)
	device := world.addDevice("laptop", world.host())
	turns := make(chan int, 64)
	sha256 := device.build(goAppTestSource, func(program *goAppTestProgram) int {
		watch := program.watch(map[string]any{"folder": "notes"})
		for turn := 1; ; turn += 1 {
			events := watch.next()
			if events == nil {
				return 0
			}
			turns <- len(events)
			if answer := program.call("evs.write", map[string]any{"path": fmt.Sprintf("notes/turn-%d", turn)}, "again"); answer.code != 0 {
				return 0
			}
		}
	})
	written := func() int {
		device.repo.stateLock.Lock()
		defer device.repo.stateLock.Unlock()
		return len(device.repo.writes)
	}
	// from here on alone: the build wrote its go.sum there too
	built := written()
	world.storage.pushes = make(chan struct{}, allowed)
	device.runWithLeave(sha256)
	world.awaitFollowers(1)
	for range allowed {
		world.storage.pushes <- struct{}{}
	}
	world.storage.putAll(&goAppTestVersion{path: "notes-api/notes/first", signerId: device.id, provenance: &EvsPushProvenance{}})
	// the first event and the three writes that are let through; the fourth write waits
	world.await("the turns that the storage lets through", func() bool { return len(turns) == allowed+1 })
	for range 5 {
		world.clock.Advance(device.settings.FollowInterval)
	}
	if turnCount, writeCount := len(turns), written()-built; turnCount != allowed+1 || writeCount != allowed {
		t.Errorf("held up, it made %d turns and %d writes", turnCount, writeCount)
	}
	for range allowed + 1 {
		if count := <-turns; count != 1 {
			t.Errorf("one write was told as %d events", count)
		}
	}
	device.stop()
	if count := written() - built; count != allowed {
		t.Errorf("the write that was held up was made after the app had ended: %d", count)
	}
}
