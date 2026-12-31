//go:build !js && !ios && !android

package tuning

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
	"github.com/urnetwork/sidecar/bench/paired"
)

// A store in memory, whose files are swapped in whole as the real one's are.
type testStore struct {
	prefix string
	state  *testStoreState
}

type testStoreState struct {
	stateLock sync.Mutex
	files     map[string][]byte
	// writes left before every further one fails, negative for no end
	writes int
}

func newTestStore() *testStore {
	return &testStore{state: &testStoreState{files: map[string][]byte{}, writes: -1}}
}

func (self *testStore) Open(name string) (io.ReadCloser, error) {
	self.state.stateLock.Lock()
	defer self.state.stateLock.Unlock()
	data, ok := self.state.files[self.prefix+name]
	if !ok {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (self *testStore) Create(name string) (sidecar.SidecarStoreWriter, error) {
	return &testStoreWriter{store: self, name: self.prefix + name}, nil
}

func (self *testStore) Remove(name string) error {
	self.state.stateLock.Lock()
	defer self.state.stateLock.Unlock()
	delete(self.state.files, self.prefix+name)
	return nil
}

func (self *testStore) List(prefix string) ([]sidecar.SidecarStoreEntry, error) {
	self.state.stateLock.Lock()
	defer self.state.stateLock.Unlock()
	entries := []sidecar.SidecarStoreEntry{}
	for _, name := range slices.Sorted(maps.Keys(self.state.files)) {
		if relative, ok := strings.CutPrefix(name, self.prefix); ok && strings.HasPrefix(relative, prefix) {
			entries = append(entries, sidecar.SidecarStoreEntry{Name: relative})
		}
	}
	return entries, nil
}

func (self *testStore) Directory(name string, class string) (sidecar.SidecarStore, error) {
	if name == "" {
		return self, nil
	}
	return &testStore{prefix: self.prefix + name + "/", state: self.state}, nil
}

// The writes left before every further one fails, negative for no end.
func (self *testStore) setWrites(count int) {
	self.state.stateLock.Lock()
	defer self.state.stateLock.Unlock()
	self.state.writes = count
}

type testStoreWriter struct {
	bytes.Buffer
	store *testStore
	name  string
}

func (self *testStoreWriter) Commit() error {
	state := self.store.state
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	if state.writes == 0 {
		return errors.New("the disk is full")
	}
	state.writes--
	state.files[self.name] = bytes.Clone(self.Bytes())
	return nil
}

func (self *testStoreWriter) Close() error {
	return nil
}

// What a scripted model does with one run.
type testOutcome struct {
	passed bool
	// What the run is charged, on anything but a person's own key, which is charged its tokens at the entered price.
	cost uint64
	// How many times a usual run's tokens it takes, 0 for once.
	tokens uint64
	took   time.Duration
	// Answers instead of a judged run: a call refused unpaid, after as many paid ones as paid says. With lost the failed
	// call's own cost never came either.
	failure *sidecar.InferError
	paid    int
	lost    bool
	err     error
	// The run's time was up in its second call, whose cost never came.
	late bool
	// Waits for the run's end, or for testModels.release, before it answers.
	hold bool
	// A file the model leaves beside its answer, by this name and with it as the content, "" for none.
	leaves string
}

// A model by script: every run asks its limit for two calls and answers as play says.
type testModels struct {
	entry *sidecar.InferCatalogEntry
	play  func(arm Arm, task string, number int) testOutcome

	stateLock sync.Mutex
	// the runs asked for, in order, and how often each
	played []string
	times  map[string]int
	// the most runs at once, and the runs now
	most, now int
	held      chan struct{}
	// lets the runs that are held go on, nil for never
	release chan struct{}
	// why the model can't be used now, nil where it can
	absent error
}

func (self *testModels) setAbsent(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.absent = err
}

func (self *testModels) HarnessTunedEntry(ctx context.Context, model string) (*sidecar.InferCatalogEntry, error) {
	if model != sidecar.HarnessTunedModel(self.entry) {
		return nil, sidecar.ErrInferModelUnknown
	}
	self.stateLock.Lock()
	absent := self.absent
	self.stateLock.Unlock()
	if absent != nil {
		return nil, absent
	}
	entry := *self.entry
	return &entry, nil
}

// The list has one model, under the name its maker gives it too.
func (self *testModels) HarnessListedModel(ctx context.Context, name string) (string, error) {
	if strings.EqualFold(name[strings.LastIndexByte(name, '/')+1:], "glm-5.2") {
		return "glm-5.2", nil
	}
	return "", nil
}

func (self *testModels) RunHarnessTrial(ctx context.Context, args *sidecar.HarnessTrialArgs) (*sidecar.HarnessTrialResult, error) {
	arm := Arm{Settings: args.Settings}
	for _, effort := range self.entry.Efforts {
		if self.entry.Name(effort) == args.Model {
			arm.Effort = effort
		}
	}
	arm.Settings.Effort = ""
	set, err := bench.Tuning()
	if err != nil {
		return nil, err
	}
	task := ""
	for _, each := range set.Tasks {
		if each.Prompt == args.Prompt {
			task = each.Id
		}
	}
	place := arm.String() + " " + task
	self.stateLock.Lock()
	self.times[place]++
	number := self.times[place]
	self.played = append(self.played, place)
	self.now++
	self.most = max(self.most, self.now)
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.now--
	}()
	outcome := self.play(arm, task, number)
	if outcome.err != nil {
		return nil, outcome.err
	}
	result := &sidecar.HarnessTrialResult{End: sidecar.HarnessTrialDone, Turns: 2, Elapsed: outcome.took}
	usage := sidecar.InferUsage{InputTokens: 1000, CachedTokens: 500, OutputTokens: 100, ChargeNanoUsd: outcome.cost / 2}
	if self.entry.Kind == sidecar.InferCatalogKindKey {
		usage = testKeyUsage(self.entry, max(outcome.tokens, 1), uint64(len(task)))
		outcome.cost = 2 * usage.ChargeNanoUsd
	}
	worst := 3 * outcome.cost
	if self.entry.Kind == sidecar.InferCatalogKindPlan || self.entry.Kind == sidecar.InferCatalogKindLocal {
		worst = 0
	}
	for call := range 2 {
		settle, err := args.Admit(ctx, worst)
		if err != nil {
			result.End = sidecar.HarnessTrialLimit
			return result, nil
		}
		if outcome.failure != nil && call == outcome.paid {
			if outcome.lost {
				settle(nil)
				result.Usage.UnknownCalls++
			} else {
				settle(&sidecar.InferUsage{})
			}
			break
		}
		if outcome.late && call == 1 {
			settle(nil)
			result.End, result.Files = sidecar.HarnessTrialTime, maps.Clone(args.Files)
			result.Usage.Calls++
			result.Usage.UnknownCalls++
			return result, nil
		}
		if outcome.hold {
			if self.held != nil {
				self.held <- struct{}{}
			}
			select {
			case <-self.release:
				outcome.hold = false
			case <-ctx.Done():
				settle(nil)
				result.End = sidecar.HarnessTrialStopped
				return result, nil
			}
		}
		settle(&usage)
		result.Usage.Calls++
		result.Usage.InputTokens += usage.InputTokens
		result.Usage.CachedTokens += usage.CachedTokens
		result.Usage.CacheWriteTokens += usage.CacheWriteTokens
		result.Usage.OutputTokens += usage.OutputTokens
		result.Usage.ChargeNanoUsd += usage.ChargeNanoUsd
	}
	if outcome.failure != nil {
		result.End, result.Failure = sidecar.HarnessTrialModel, outcome.failure
		return result, nil
	}
	result.Files = maps.Clone(args.Files)
	if outcome.passed {
		result.Files = set.Task(task).Answer()
	}
	if outcome.leaves != "" {
		result.Files[outcome.leaves] = []byte(outcome.leaves)
	}
	return result, nil
}

// A model that takes four efforts, high as the release's, priced at a dollar.
func testEntry(kind sidecar.InferCatalogKind) *sidecar.InferCatalogEntry {
	return &sidecar.InferCatalogEntry{Provider: "engy", Model: "glm-5.2", Kind: kind, Tools: true, ContextWindow: 200_000, MaxOutput: 8000,
		Efforts: []sidecar.InferEffort{sidecar.InferEffortOff, sidecar.InferEffortLow, sidecar.InferEffortMedium, sidecar.InferEffortHigh, sidecar.InferEffortMax}, DefaultEffort: sidecar.InferEffortHigh,
		HarnessStrength: sidecar.HarnessStrengthStrong,
		Remote:          &sidecar.InferRemoteModel{ProviderModelId: "glm-5.2", InputNanoUsdPerMillion: 1_000_000_000, CachedInputNanoUsdPerMillion: 100_000_000, OutputNanoUsdPerMillion: 5_000_000_000}}
}

const testModel = "engy-glm-5.2"

// One cent.
const testCent = 10_000_000

// A tuner on a scripted model.
type testWorld struct {
	t      *testing.T
	models *testModels
	store  *testStore
	slot   *Slot
	folder string
	tuner  *Tuner
}

func newTestWorld(t *testing.T, play func(arm Arm, task string, number int) testOutcome) *testWorld {
	world := &testWorld{t: t, store: newTestStore(), slot: &Slot{}, folder: filepath.Join(t.TempDir(), "tuning"),
		models: &testModels{entry: testEntry(sidecar.InferCatalogKindDirect), times: map[string]int{}, play: play}}
	world.open()
	return world
}

// Opens the tuner again, as ur's next start does.
func (self *testWorld) open() {
	self.t.Helper()
	tasks, err := bench.Tuning()
	if err != nil {
		self.t.Fatal(err)
	}
	settings := DefaultSettings()
	settings.Draws, settings.LeaveTimeout, settings.RetryWait = 400, 50*time.Millisecond, 20*time.Millisecond
	self.tuner, err = NewTuner(&TunerArgs{Models: modelsOf(self.models), Store: self.store, Folder: self.folder, Tasks: tasks, Version: "1.2.3", Settings: settings, Slot: self.slot})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(self.tuner.Close)
}

// Waits until the tuning stands, and answers it.
func (self *testWorld) stands(id sidecar.Id) *View {
	self.t.Helper()
	for {
		_, changed := self.tuner.Changes()
		view, err := self.tuner.Show(id)
		if err != nil {
			self.t.Fatal(err)
		}
		if view.State != StateRunning {
			return view
		}
		select {
		case <-changed:
		case <-time.After(time.Minute):
			self.t.Fatalf("still %+v", view)
		}
	}
}

// Whether something is to go on with a tuning that stands by itself: a wait, or the person's return.
func (self *testWorld) goesOn(id sidecar.Id) bool {
	self.tuner.stateLock.Lock()
	defer self.tuner.stateLock.Unlock()
	return self.tuner.waits[id] != nil || slices.Contains(self.tuner.awayIds, id)
}

// Starts a tuning within dollars and waits until it stands.
func (self *testWorld) tune(dollars uint64) *View {
	self.t.Helper()
	view, err := self.tuner.Start(self.t.Context(), testModel, Limit{NanoUsd: dollars * 1_000_000_000})
	if err != nil {
		self.t.Fatal(err)
	}
	return self.stands(view.Id)
}

// Every run solves its task, medium for half of what the others cost.
func testMediumIsBetter(arm Arm, task string, number int) testOutcome {
	outcome := testOutcome{passed: true, cost: 2 * testCent, tokens: 2, took: time.Minute}
	if arm.Effort == sidecar.InferEffortMedium {
		outcome.cost, outcome.tokens, outcome.took = testCent, 1, 40*time.Second
	}
	return outcome
}

// TUNE-10 and TUNE-11. A tuning tries each effort from low up, then the groups at the best one, then judges on the other 36 tasks in
// three rounds with both sides in turns. The settings it finds become a row that fits the model.
func TestTuningFindsWhatIsBetter(t *testing.T) {
	world := newTestWorld(t, testMediumIsBetter)
	view := world.tune(100)
	if view.State != StateDone || view.Result == nil || view.Result.Verdict != paired.Better || view.Result.Tuned.Effort != sidecar.InferEffortMedium {
		t.Fatalf("%+v, %+v", view, view.Result)
	}
	// low, medium, high and max, two groups, and 36 tasks on both sides in three rounds
	if view.Runs != 4*12+2*12+36*2*3 || view.Tries != view.Runs || view.Result.Rounds != 3 {
		t.Fatalf("%d runs in %d tries", view.Runs, view.Tries)
	}
	names := []string{}
	for _, tried := range view.Result.Tried {
		names = append(names, fmt.Sprintf("%s %s %v", tried.Name, tried.Arm, tried.Kept))
	}
	if want := []string{"effort low false", "effort medium true", "effort high false", "effort max false", "checks medium -fresh_retries -guards -parse_gates false", "reminders medium -batch_reminders false"}; !slices.Equal(names, want) {
		t.Fatalf("tried %q", names)
	}
	for i := 72; i < len(world.models.played); i++ {
		if strings.HasSuffix(world.models.played[i], "-1") {
			t.Fatalf("a choosing task judged: %s", world.models.played[i])
		}
	}
	if world.models.most > DefaultSettings().ConcurrentCount {
		t.Fatalf("%d runs at once", world.models.most)
	}
	model, row, err := world.tuner.Row(view.Id)
	if err != nil || model != testModel || row.Settings != (sidecar.HarnessTunedSettings{Effort: sidecar.InferEffortMedium}) || row.Revisions["effort"] != 1 ||
		row.Pin != sidecar.HarnessTunedPin(world.models.entry) || row.Base != sidecar.HarnessTunedBase(world.models.entry) || row.TuningId != view.Id.String() {
		t.Fatalf("%s %+v, %v", model, row, err)
	}
	if left, err := os.ReadDir(world.folder); err != nil || len(left) != 0 {
		t.Fatalf("left behind: %v, %v", left, err)
	}
}

// TUNE-10. Where nothing beats the release's settings on the choosing tasks, nothing more is spent, and there is no row.
func TestTuningStopsWhereNothingWins(t *testing.T) {
	world := newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
		cost := uint64(2 * testCent)
		if arm != (Arm{Effort: sidecar.InferEffortHigh}) {
			cost += testCent / 10
		}
		return testOutcome{passed: true, cost: cost, took: time.Minute}
	})
	view := world.tune(100)
	if view.State != StateDone || view.Result.Verdict != paired.NoBetter || view.Result.Reason != ReasonNothingFound || view.Runs != 72 || view.Result.Tuned != nil {
		t.Fatalf("%+v, %+v", view, view.Result)
	}
	if _, _, err := world.tuner.Row(view.Id); !errors.Is(err, ErrState) {
		t.Fatalf("a row of nothing: %v", err)
	}
}

// Settings that solve fewer of the careful tasks than the release's are never better, whatever they save. The tasks count
// together, and the numbers of both sides stand beside every verdict, a better one included.
func TestTuningStaysCareful(t *testing.T) {
	// a tuning in which medium fails a task of each of ours in its first round, and the release's effort one of each of theirs
	tune := func(ours []string, theirs []string) *View {
		t.Helper()
		world := newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
			outcome := testMediumIsBetter(arm, task, number)
			switch arm.Effort {
			case sidecar.InferEffortMedium:
				outcome.passed = number != 1 || !slices.Contains(ours, task)
			case sidecar.InferEffortHigh:
				outcome.passed = number != 1 || !slices.Contains(theirs, task)
			}
			return outcome
		})
		return world.tune(100)
	}
	careful := func(view *View, runs int, release int, tuned int, words string) {
		t.Helper()
		if len(view.Result.Careful) != 1 {
			t.Fatalf("no count of the careful tasks: %+v", view.Result)
		}
		if count := view.Result.Careful[0]; count.Runs != runs || count.Release != release || count.Tuned != tuned || !slices.Equal(count.Kinds, bench.CarefulKinds) {
			t.Fatalf("%+v", count)
		}
		if summary := Summary(view.Subject, view.Result); !strings.Contains(summary, words) {
			t.Fatalf("%q isn't in %q", words, summary)
		}
	}
	for _, task := range []string{"planted-2", "unknown-3"} {
		view := tune([]string{task}, nil)
		if view.Result.Verdict != paired.NoBetter || view.Result.Reason != ReasonCareful || view.Result.Rounds != 6 {
			t.Fatalf("%s failed, and still %+v", task, view.Result)
		}
		careful(view, 36, 36, 35, "Careful tasks: 35 of 36 solved, 36 of 36 before.")
	}
	// luck on one task and on another even out
	view := tune([]string{"planted-2"}, []string{"unknown-3"})
	if view.Result.Verdict != paired.Better {
		t.Fatalf("%+v", view.Result)
	}
	careful(view, 18, 17, 17, "Careful tasks: 17 of 18 solved, 17 of 18 before. A small difference doesn't show in 18 runs.")
	view = tune(nil, []string{"planted-2"})
	if view.Result.Verdict != paired.Better {
		t.Fatalf("%+v", view.Result)
	}
	careful(view, 18, 17, 18, "Careful tasks: 18 of 18 solved, 17 of 18 before.")
	// a loss on another kind is judged as any other
	if view := tune([]string{"sort-2"}, nil); view.Result.Verdict != paired.Better {
		t.Fatalf("%+v", view.Result)
	}
	// on the choosing tasks it costs the effort its place, so there is nothing to judge
	if view := tune([]string{"planted-1"}, nil); view.Result.Verdict != paired.NoBetter || view.Result.Reason != ReasonNothingFound {
		t.Fatalf("%+v", view.Result)
	}
}

// TUNE-8. On a phone the runs under way end once the person leaves the app, no other begins, and the tuning goes on by
// itself when they are back. A run that takes too long is cut off, and what it paid stays counted. On a plan that run is
// played again as well. Where calls are paid the person is asked first (decision 1282). After a stop, or once the app was
// ended, it waits for the person.
func TestTuningWaitsForThePersonsReturn(t *testing.T) {
	var world *testWorld
	left, holding := false, false
	world = newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		world.models.stateLock.Lock()
		played := len(world.models.played)
		// several runs can begin before the first of them is here
		if holding && 19 <= played {
			outcome.hold, holding = true, false
		}
		leave := !left && 20 <= played
		left = left || leave
		world.models.stateLock.Unlock()
		if leave {
			world.tuner.Leave()
		}
		return outcome
	})
	begin := func(kind sidecar.InferCatalogKind, limit Limit, holds bool) *View {
		t.Helper()
		world.models.stateLock.Lock()
		world.models.entry, world.models.played, left, holding = testEntry(kind), nil, false, holds
		world.models.stateLock.Unlock()
		view, err := world.tuner.Start(t.Context(), testModel, limit)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	leaves := func(kind sidecar.InferCatalogKind, limit Limit, holds bool, pause Pause) *View {
		t.Helper()
		away := world.stands(begin(kind, limit, holds).Id)
		cut := 0
		if holds {
			cut = 1
		}
		if away.State != StatePaused || away.Pause != pause || away.Runs < 19 || 24 < away.Runs || away.Tries != away.Runs+cut {
			t.Fatalf("%s: %+v", kind, away)
		}
		// it stays paused for as long as nobody looks
		if again, err := world.tuner.Show(away.Id); err != nil || again.State != StatePaused || again.Runs != away.Runs {
			t.Fatalf("%s: %+v, %v", kind, again, err)
		}
		return away
	}
	ends := func(id sidecar.Id, tries int) {
		t.Helper()
		if done := world.stands(id); done.State != StateDone || done.Runs != 288 || done.Tries != tries || done.Result.Verdict != paired.Better {
			t.Fatalf("%+v", done)
		}
	}
	returns := func() {
		_, returned := world.tuner.Changes()
		world.tuner.Return()
		<-returned
	}
	paid, runs := Limit{NanoUsd: 100_000_000_000}, Limit{Runs: 400}
	away := leaves(sidecar.InferCatalogKindDirect, paid, false, PauseAway)
	returns()
	ends(away.Id, 288)
	away = leaves(sidecar.InferCatalogKindPlan, runs, true, PauseAway)
	returns()
	ends(away.Id, 289)
	// what may have been paid is the person's to play again
	away = leaves(sidecar.InferCatalogKindDirect, paid, true, PauseLost)
	if world.goesOn(away.Id) {
		t.Fatal("it would go on by itself")
	}
	world.tuner.Return()
	world.tuner.goOnAway()
	world.tuner.goOn(away.Id)
	if again, err := world.tuner.Show(away.Id); err != nil || again.State != StatePaused || again.Pause != PauseLost || again.Tries != away.Tries || again.SpentNanoUsd != away.SpentNanoUsd {
		t.Fatalf("%+v, %v", again, err)
	}
	if _, err := world.tuner.Go(t.Context(), away.Id, nil); err != nil {
		t.Fatal(err)
	}
	ends(away.Id, 289)
	// an app that was closed while they were out goes on once it is opened again
	away = leaves(sidecar.InferCatalogKindDirect, paid, false, PauseAway)
	world.tuner.Close()
	world.open()
	if again, err := world.tuner.Show(away.Id); err != nil || again.Pause != PauseAway || again.Runs != away.Runs {
		t.Fatalf("%+v, %v", again, err)
	}
	world.tuner.goOnAway()
	ends(away.Id, 288)
	// a stop is the person's word, whichever way they go after it
	world.models.held = make(chan struct{}, 100)
	view := begin(sidecar.InferCatalogKindDirect, paid, true)
	<-world.models.held
	if _, err := world.tuner.Stop(t.Context(), view.Id); err != nil {
		t.Fatal(err)
	}
	world.tuner.Leave()
	world.tuner.Return()
	if stopped, err := world.tuner.Show(view.Id); err != nil || stopped.State != StatePaused || stopped.Pause != PauseStopped {
		t.Fatalf("%+v, %v", stopped, err)
	}
}

// TUNE-6 and TUNE-7. The limit is never passed, whatever runs at once. A higher one goes on where it stopped: no run
// that was judged is played again, and the end is the same as without a stop.
func TestTuningKeepsToItsLimit(t *testing.T) {
	world := newTestWorld(t, testMediumIsBetter)
	view := world.tune(1)
	if view.State != StatePaused || view.Pause != PauseLimit || 1_000_000_000 < view.SpentNanoUsd || view.SpentNanoUsd < 900_000_000 || view.Result != nil {
		t.Fatalf("%+v spent %d", view.Record, view.SpentNanoUsd)
	}
	judged := view.Runs
	world.open()
	if view, err := world.tuner.Show(view.Id); err != nil || view.Pause != PauseLimit || view.Runs != judged {
		t.Fatalf("after a restart %+v, %v", view, err)
	}
	if _, err := world.tuner.Go(t.Context(), view.Id, &Limit{Runs: 1000}); !errors.Is(err, ErrLimitNeeded) {
		t.Fatalf("a number of runs for a model that charges: %v", err)
	}
	if _, err := world.tuner.Go(t.Context(), view.Id, &Limit{NanoUsd: 100_000_000_000}); err != nil {
		t.Fatal(err)
	}
	done := world.stands(view.Id)
	if done.State != StateDone || done.Result.Verdict != paired.Better || done.Runs != 288 {
		t.Fatalf("%+v, %+v", done, done.Result)
	}
	// only the runs the limit cut off are played twice
	if again := done.Tries - done.Runs; again > DefaultSettings().ConcurrentCount {
		t.Fatalf("%d runs were paid for twice", again)
	}
}

// TUNE-7. A stop ends the runs under way, whose cost still counts, and going on doesn't play what was judged. A crash
// reads the same way, and counts what an open call could have cost.
func TestTuningStopsAndGoesOn(t *testing.T) {
	var world *testWorld
	holding := true
	world = newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		world.models.stateLock.Lock()
		defer world.models.stateLock.Unlock()
		outcome.hold = holding && 10 < len(world.models.played)
		return outcome
	})
	world.models.held = make(chan struct{}, 100)
	view, err := world.tuner.Start(t.Context(), testModel, Limit{NanoUsd: 100_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	for range DefaultSettings().ConcurrentCount {
		<-world.models.held
	}
	if _, err := world.tuner.Start(t.Context(), testModel, Limit{NanoUsd: 1_000_000_000}); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second tuning: %v", err)
	}
	if err := world.tuner.Forget(view.Id); !errors.Is(err, ErrState) {
		t.Fatalf("a running tuning was forgotten: %v", err)
	}
	// what the disk holds now is what a crash leaves
	crashed := newTestStore()
	world.store.state.stateLock.Lock()
	crashed.state.files = maps.Clone(world.store.state.files)
	world.store.state.stateLock.Unlock()
	stopped, err := world.tuner.Stop(t.Context(), view.Id)
	if err != nil || stopped.State != StatePaused || stopped.Pause != PauseStopped || stopped.Runs != 10 || stopped.Tries != 14 {
		t.Fatalf("%+v, %v", stopped, err)
	}
	world.store = crashed
	world.open()
	view, err = world.tuner.Show(view.Id)
	if err != nil || view.State != StatePaused || view.Pause != PauseRestarted || view.Runs != 10 || view.SpentNanoUsd != stopped.SpentNanoUsd {
		t.Fatalf("after a crash %+v, %v, and %d was spent before", view, err, stopped.SpentNanoUsd)
	}
	world.models.stateLock.Lock()
	holding = false
	world.models.stateLock.Unlock()
	if _, err := world.tuner.Go(t.Context(), view.Id, nil); err != nil {
		t.Fatal(err)
	}
	if done := world.stands(view.Id); done.State != StateDone || done.Runs != 288 || done.Tries != 292 {
		t.Fatalf("%+v", done)
	}
	if err := world.tuner.Forget(view.Id); err != nil {
		t.Fatal(err)
	}
	if len(world.store.state.files) != 0 {
		t.Fatalf("%d files after it was forgotten", len(world.store.state.files))
	}
}

// TUNE-7. A tuning that ends after each run it judged, in turns by the person's stop and by a crash, judges every run once:
// what was under way is all that is played again, and the end is the same as without a stop.
func TestTuningStopsAfterEachRun(t *testing.T) {
	var world *testWorld
	judged, free := map[string]int{}, true
	world = newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
		world.models.stateLock.Lock()
		defer world.models.stateLock.Unlock()
		// one run of each start is answered, and the others are under way when it ends
		held := !free
		if free {
			free = false
			judged[arm.String()+" "+task]++
		}
		outcome := testMediumIsBetter(arm, task, number)
		outcome.hold = held
		return outcome
	})
	view, err := world.tuner.Start(t.Context(), testModel, Limit{NanoUsd: 1000 * 1_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	id, spent := view.Id, uint64(0)
	for runs := 1; ; runs++ {
		for {
			_, changed := world.tuner.Changes()
			if view, err = world.tuner.Show(id); err != nil {
				t.Fatal(err)
			}
			if view.State != StateRunning || view.Runs == runs {
				break
			}
			select {
			case <-changed:
			case <-time.After(time.Minute):
				t.Fatalf("run %d isn't judged: %+v", runs, view)
			}
		}
		if view.Runs == 288 {
			break
		}
		if view.State != StateRunning || view.Runs != runs {
			t.Fatalf("after %d runs %+v", runs, view)
		}
		crashed := newTestStore()
		world.store.state.stateLock.Lock()
		crashed.state.files = maps.Clone(world.store.state.files)
		world.store.state.stateLock.Unlock()
		pause := PauseStopped
		if view, err = world.tuner.Stop(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if runs%2 == 0 {
			pause, world.store = PauseRestarted, crashed
			world.tuner.Close()
			world.open()
			if view, err = world.tuner.Show(id); err != nil {
				t.Fatal(err)
			}
		}
		if view.State != StatePaused || view.Pause != pause || view.Runs != runs || view.SpentNanoUsd <= spent {
			t.Fatalf("ended after %d runs at %d spent: %+v", runs, spent, view)
		}
		spent = view.SpentNanoUsd
		world.models.stateLock.Lock()
		free = true
		world.models.stateLock.Unlock()
		if _, err := world.tuner.Go(t.Context(), id, nil); err != nil {
			t.Fatal(err)
		}
	}
	done := world.stands(id)
	if done.State != StateDone || done.Result.Verdict != paired.Better || done.Result.Tuned.Effort != sidecar.InferEffortMedium || done.Result.Rounds != 3 || done.Runs != 288 || done.Tries <= done.Runs {
		t.Fatalf("%+v, %+v", done, done.Result)
	}
	count := 0
	for place, times := range judged {
		count += times
		// a choosing task is played once on a side, and a judging one in each of the three rounds
		if want := map[bool]int{true: 1, false: 3}[strings.HasSuffix(place, "-1")]; times != want {
			t.Errorf("%s was judged %d times, not %d", place, times, want)
		}
	}
	if count != done.Runs {
		t.Errorf("%d runs were paid to their end for %d in the result", count, done.Runs)
	}
}

// TUNE-7. What ends the program, or what the tuning runs on, isn't the person's stop: the tuning says so, starts nothing
// more, and goes on from there once the person asks.
func TestTuningSaysThatItsProgramEnded(t *testing.T) {
	for name, end := range map[string]func(tuner *Tuner){
		"closed": (*Tuner).Close,
		"cancelled, and closed after its core": func(tuner *Tuner) {
			tuner.Cancel()
			tuner.Close()
		},
	} {
		t.Log(name)
		var world *testWorld
		holding, closing := true, false
		world = newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
			outcome := testMediumIsBetter(arm, task, number)
			world.models.stateLock.Lock()
			defer world.models.stateLock.Unlock()
			outcome.hold = holding && 10 < len(world.models.played)
			if closing {
				// a core that closes answers no call
				outcome.failure = &sidecar.InferError{Code: sidecar.InferErrorEngineFailed}
			}
			return outcome
		})
		world.models.held = make(chan struct{}, 100)
		view, err := world.tuner.Start(t.Context(), testModel, Limit{NanoUsd: 100_000_000_000})
		if err != nil {
			t.Fatal(err)
		}
		for range DefaultSettings().ConcurrentCount {
			<-world.models.held
		}
		world.models.stateLock.Lock()
		closing = true
		world.models.stateLock.Unlock()
		end(world.tuner)
		if _, err := world.tuner.Go(t.Context(), view.Id, nil); !errors.Is(err, ErrState) {
			t.Fatalf("a closed tuner went on: %v", err)
		}
		world.open()
		ended, err := world.tuner.Show(view.Id)
		if err != nil || ended.State != StatePaused || ended.Pause != PauseRestarted || ended.Runs != 10 {
			t.Fatalf("%+v, %v", ended, err)
		}
		world.models.stateLock.Lock()
		holding, closing = false, false
		world.models.stateLock.Unlock()
		if _, err := world.tuner.Go(t.Context(), view.Id, nil); err != nil {
			t.Fatal(err)
		}
		if done := world.stands(view.Id); done.State != StateDone || done.Runs != 288 {
			t.Fatalf("%+v", done)
		}
	}
	// a stop stays the person's, also where the program ends after it
	world := newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		outcome.hold = true
		return outcome
	})
	world.models.held = make(chan struct{}, 100)
	view, err := world.tuner.Start(t.Context(), testModel, Limit{NanoUsd: 100_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	<-world.models.held
	if _, err := world.tuner.Stop(t.Context(), view.Id); err != nil {
		t.Fatal(err)
	}
	world.tuner.Close()
	world.open()
	if stopped, err := world.tuner.Show(view.Id); err != nil || stopped.Pause != PauseStopped {
		t.Fatalf("%+v, %v", stopped, err)
	}
}

// TUNE-8. A provider that is busy isn't a failed task: its call cost nothing, so the run is played again, twice at most.
// A plan's limit, an empty balance and a refusal pause at once, and none of them moves to something else.
func TestTuningPauses(t *testing.T) {
	flaky := newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		if task == "sort-1" && number < 3 {
			outcome.failure = &sidecar.InferError{Code: sidecar.InferErrorCapacity}
		}
		return outcome
	})
	if view := flaky.tune(100); view.State != StateDone || view.Result.Verdict != paired.Better || view.Tries != view.Runs+2*6 {
		t.Fatalf("%+v", view)
	}
	for code, pause := range map[sidecar.InferErrorCode]Pause{sidecar.InferErrorCapacity: PauseOutage, sidecar.InferErrorInsufficientQuota: PauseBalance,
		sidecar.InferErrorModelRefused: PauseRefused, sidecar.InferErrorPlanLimit: PausePlanLimit,
		sidecar.InferErrorKeyLimit: PauseKeyLimit, sidecar.InferErrorKeyRefused: PauseRefused, sidecar.InferErrorKeyRegion: PauseRefused, sidecar.InferErrorModelUnavailable: PauseRefused} {
		world := newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
			outcome := testMediumIsBetter(arm, task, number)
			if task == "sort-1" {
				outcome.failure = &sidecar.InferError{Code: code}
			}
			return outcome
		})
		view := world.tune(100)
		if view.State != StatePaused || view.Pause != pause || 48 <= view.Runs {
			t.Fatalf("%s: %+v", code, view)
		}
	}
	broken := newTestWorld(t, testMediumIsBetter)
	broken.store.setWrites(40)
	if view := broken.tune(100); view.State != StatePaused || view.Pause != PauseComputer {
		t.Fatalf("a full disk: %+v", view)
	}
}

// TUNE-8. A disk that is full says so whichever line of a run finds it: its begin, a call's reservation, or its verdict.
func TestTuningNamesAFullDiskAtEachWrite(t *testing.T) {
	const firstWrites, runWrites = 40, 8
	for writes := firstWrites; writes < firstWrites+runWrites; writes++ {
		world := newTestWorld(t, testMediumIsBetter)
		// one run after the other, so that the count alone says which line it is
		world.tuner.settings.ConcurrentCount = 1
		world.store.setWrites(writes)
		if view := world.tune(100); view.State != StatePaused || view.Pause != PauseComputer {
			t.Errorf("full after %d writes: %s %s with %d of %d spent", writes, view.State, view.Pause, view.SpentNanoUsd, view.Limit.NanoUsd)
		}
	}
}

// TUNE-8. A plan's limit with a time goes on by itself then, and not after a stop.
func TestTuningWaitsForItsPlan(t *testing.T) {
	limited := true
	var world *testWorld
	world = newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		world.models.stateLock.Lock()
		defer world.models.stateLock.Unlock()
		if limited && task == "sort-1" {
			outcome.failure = &sidecar.InferError{Code: sidecar.InferErrorPlanLimit, RetryAtMs: time.Now().Add(time.Hour).UnixMilli()}
		}
		return outcome
	})
	world.models.entry = testEntry(sidecar.InferCatalogKindPlan)
	if _, err := world.tuner.Start(t.Context(), testModel, Limit{NanoUsd: 1}); !errors.Is(err, ErrLimitNeeded) {
		t.Fatalf("money for a plan: %v", err)
	}
	view, err := world.tuner.Start(t.Context(), testModel, Limit{Runs: 400})
	if err != nil {
		t.Fatal(err)
	}
	view = world.stands(view.Id)
	if view.Pause != PausePlanLimit || view.UntilMs < time.Now().UnixMilli() || view.SpentNanoUsd != 0 {
		t.Fatalf("%+v", view)
	}
	if world.models.most > DefaultSettings().PlanConcurrentCount {
		t.Fatalf("%d runs at once on a plan", world.models.most)
	}
	world.models.stateLock.Lock()
	limited = false
	world.models.stateLock.Unlock()
	// its time has come
	world.tuner.goOn(view.Id)
	if view = world.stands(view.Id); view.State != StateDone || view.Result.Verdict != paired.Better {
		t.Fatalf("%+v", view)
	}
}

// A tuning whose model, release settings or tasks changed ends, and its runs are never joined with new ones. What they
// measured can still be sent, as what it is.
func TestTuningEndsWhenItsSubjectChanges(t *testing.T) {
	for why, change := range map[string]func(world *testWorld){
		"another model": func(world *testWorld) { world.models.entry.Remote.ProviderModelId = "glm-5.2-b" },
		"another release": func(world *testWorld) {
			world.models.entry.HarnessSettings = &sidecar.HarnessModelSettings{MeasuredOn: "2026-12-23", ParseGates: sidecar.HarnessSwitchOff}
		},
		"other tasks": func(world *testWorld) {
			tasks := *world.tuner.args.Tasks
			tasks.Sha256 = strings.Repeat("0", 64)
			world.tuner.args.Tasks = &tasks
		},
	} {
		world := newTestWorld(t, testMediumIsBetter)
		view := world.tune(1)
		change(world)
		if _, err := world.tuner.Go(t.Context(), view.Id, &Limit{NanoUsd: 100_000_000_000}); !errors.Is(err, ErrChanged) {
			t.Fatalf("%s: %v", why, err)
		}
		if view, err := world.tuner.Show(view.Id); err != nil || view.State != StateEnded || view.Pause != PauseChanged {
			t.Fatalf("%s: %+v, %v", why, view, err)
		}
		file, err := world.tuner.File(t.Context(), view.Id, false)
		if err != nil || !file.Claim.Unfinished || file.Claim.Result != nil || len(file.Claim.Runs) != view.Runs || !strings.HasPrefix(file.Claim.Summary(), "Not finished.") {
			t.Fatalf("%s: %+v, %v", why, file, err)
		}
		// it never counts as a verdict, nor says other than its runs
		for from, to := range map[string]string{`"unfinished": true,`: ``, fmt.Sprintf(`"cost": %d,`, file.Claim.Cost): `"cost": 1,`} {
			changed := bytes.Replace(file.Data, []byte(from), []byte(to), 1)
			if bytes.Equal(changed, file.Data) {
				t.Fatalf("%s: no %s", why, from)
			}
			if _, err := CheckClaim(t.Context(), changed, world.tuner.args.Tasks, world.tuner.settings); !errors.Is(err, ErrClaim) {
				t.Fatalf("%s: %s: %v", why, to, err)
			}
		}
	}
}

// Another version of the program alone changes nothing that a run measures, so what was paid for still counts (decided
// 2026-12-26: a tuning outlives an update of ur.io). But only the person goes on with it. Until then it can be sent.
func TestTuningOutlivesAnUpdate(t *testing.T) {
	limited := true
	var world *testWorld
	world = newTestWorld(t, func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		world.models.stateLock.Lock()
		defer world.models.stateLock.Unlock()
		if limited && task == "sort-1" && arm.Effort == sidecar.InferEffortMedium {
			outcome.failure = &sidecar.InferError{Code: sidecar.InferErrorPlanLimit, RetryAtMs: time.Now().Add(time.Hour).UnixMilli()}
		}
		return outcome
	})
	world.models.entry = testEntry(sidecar.InferCatalogKindPlan)
	view, err := world.tuner.Start(t.Context(), testModel, Limit{Runs: 400})
	if err != nil {
		t.Fatal(err)
	}
	if view = world.stands(view.Id); view.Pause != PausePlanLimit || view.Updated || view.Runs == 0 {
		t.Fatalf("%+v", view)
	}
	if _, err := world.tuner.File(t.Context(), view.Id, false); !errors.Is(err, ErrState) {
		t.Fatalf("a file of a tuning that goes on: %v", err)
	}
	world.models.stateLock.Lock()
	limited = false
	world.models.stateLock.Unlock()
	world.tuner.args.Version = "1.2.4"
	played := len(world.models.played)
	world.tuner.goOn(view.Id)
	waiting := world.stands(view.Id)
	if waiting.State != StatePaused || waiting.Pause != PauseRestarted || !waiting.Updated || waiting.Runs != view.Runs || waiting.Left == nil || world.goesOn(view.Id) || len(world.models.played) != played {
		t.Fatalf("%+v", waiting)
	}
	file, err := world.tuner.File(t.Context(), view.Id, false)
	if err != nil || !file.Claim.Unfinished || len(file.Claim.Runs) != view.Runs {
		t.Fatalf("%+v, %v", file, err)
	}
	if err := world.tuner.Sent(view.Id); err != nil {
		t.Fatal(err)
	}
	if view, err = world.tuner.Go(t.Context(), view.Id, nil); err != nil || view.SentDay != "" || view.Updated {
		t.Fatalf("%+v, %v", view, err)
	}
	if view = world.stands(view.Id); view.State != StateDone || view.Result.Verdict != paired.Better {
		t.Fatalf("%+v", view)
	}
	// what stood before the update wasn't paid for again
	if more := len(world.models.played) - played; more != view.Runs-waiting.Runs {
		t.Fatalf("%d runs were played for %d", more, view.Runs-waiting.Runs)
	}
	file, err = world.tuner.File(t.Context(), view.Id, false)
	if err != nil || file.Claim.Unfinished || file.Claim.Harness.Version != "1.2.4" || !slices.Equal(file.Claim.Harness.Earlier, []string{"1.2.3"}) {
		t.Fatalf("%+v, %v", file, err)
	}
}

// The estimate counts what is left, at the model's price until real runs replace it.
func TestEstimate(t *testing.T) {
	world := newTestWorld(t, testMediumIsBetter)
	subject, estimate, err := world.tuner.Estimate(t.Context(), testModel)
	if err != nil || !subject.Charged() {
		t.Fatal(err)
	}
	// 16,000 fresh, 64,000 cached and 6,000 output tokens at $1, $0.10 and $5
	const run = 16_000_000 + 6_400_000 + 30_000_000
	if estimate.LikelyRuns != 288 || estimate.MostRuns != 504 || estimate.LikelyNanoUsd != 288*run || estimate.MeasuredRuns != 0 ||
		estimate.Limit.NanoUsd != 23_000_000_000 || estimate.LikelySeconds != 288*90/4 {
		t.Fatalf("%+v", estimate)
	}
	view := world.tune(1)
	if view.Left == nil || view.Left.MeasuredRuns != view.Runs || view.Left.LikelyNanoUsd > uint64(view.Left.LikelyRuns)*2*testCent || view.Left.LikelyRuns != 288-view.Runs {
		t.Fatalf("%+v after %d runs", view.Left, view.Runs)
	}
	world.models.entry = testEntry(sidecar.InferCatalogKindLocal)
	if subject, estimate, err := world.tuner.Estimate(t.Context(), testModel); err != nil || subject.Charged() || estimate.LikelyNanoUsd != 0 || estimate.Limit.Runs != 432 || estimate.LikelySeconds != 288*240 {
		t.Fatalf("%+v, %v", estimate, err)
	}
	world.models.entry = testEntry(sidecar.InferCatalogKindDirect)
	world.models.entry.Remote.InputNanoUsdPerMillion, world.models.entry.Remote.OutputNanoUsdPerMillion, world.models.entry.Remote.CachedInputNanoUsdPerMillion = 0, 0, 0
	if _, estimate, err := world.tuner.Estimate(t.Context(), testModel); err != nil || !estimate.PriceUnknown {
		t.Fatalf("%+v, %v", estimate, err)
	}
	if _, err := world.tuner.Start(t.Context(), testModel, Limit{NanoUsd: 1_000_000_000}); !errors.Is(err, ErrLimitNeeded) {
		t.Fatalf("a model without a price started: %v", err)
	}
}

// What a crash left in the folder goes at the next start, and nothing else does.
func TestTunerClearsItsFolder(t *testing.T) {
	world := newTestWorld(t, testMediumIsBetter)
	for _, name := range []string{"ur-harness-1234/a.txt", "kept/b.txt"} {
		path := filepath.Join(world.folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	world.open()
	left, err := os.ReadDir(world.folder)
	if err != nil || len(left) != 1 || left[0].Name() != "kept" {
		t.Fatalf("left %v, %v", left, err)
	}
}
