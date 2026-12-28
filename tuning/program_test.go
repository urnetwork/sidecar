//go:build !js && !ios && !android && !sdk_mobile_bind

package tuning

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench/paired"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One end of a port in memory. Both ends close together, as the program's Worker ends.
type testPort struct {
	out, in chan []byte
	ended   chan struct{}
	end     *sync.Once
}

func newTestPorts() (*testPort, *testPort) {
	there, back, ended, end := make(chan []byte, 1000), make(chan []byte, 1000), make(chan struct{}), &sync.Once{}
	return &testPort{out: there, in: back, ended: ended, end: end}, &testPort{out: back, in: there, ended: ended, end: end}
}

func (self *testPort) Send(message []byte) {
	select {
	case self.out <- message:
	case <-self.ended:
	}
}

func (self *testPort) Next() ([]byte, error) {
	select {
	case message := <-self.in:
		return message, nil
	case <-self.ended:
		return nil, ProgramGone("lost")
	}
}

func (self *testPort) Close() {
	self.end.Do(func() { close(self.ended) })
}

// A page's tunings over a scripted model, with their program at the other end of a port.
type testPage struct {
	*testService
	tunings *programTunings
	// refuses to load the program
	offline error

	stateLock sync.Mutex
	ports     []*testPort
}

func newTestPage(t *testing.T, play func(arm Arm, task string, number int) testOutcome) *testPage {
	world := newTestWorld(t, play)
	self := &testPage{testService: &testService{t: t, support: &testSupport{}, target: &sidecar.Sidecar{}, service: NewService(&ServiceArgs{}), world: world}}
	self.service.support = func(*sidecar.Sidecar) (support, error) { return self.support, nil }
	self.reload(sidecar.RealClock{})
	return self
}

// The page as it is loaded anew, over the store it had.
func (self *testPage) reload(clock sidecar.Clock) {
	store, err := openStore(self.world.store)
	if err != nil {
		self.t.Fatal(err)
	}
	self.tunings = newProgramTunings(&programTuningsArgs{Models: modelsOf(self.world.models), Store: store, Open: self.open, Version: "1.2.3",
		WatchWait: time.Hour, IdleTimeout: time.Hour, Clock: clock})
	self.t.Cleanup(self.tunings.Close)
	self.service.stateLock.Lock()
	defer self.service.stateLock.Unlock()
	self.service.tuners[self.target] = self.tunings
}

func (self *testPage) open(ctx context.Context) (ProgramPort, error) {
	if self.offline != nil {
		return nil, self.offline
	}
	page, program := newTestPorts()
	settings := DefaultSettings()
	settings.Draws, settings.LeaveTimeout, settings.RetryWait = 400, 50*time.Millisecond, 20*time.Millisecond
	go ServeProgram(context.Background(), program, settings)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ports = append(self.ports, page)
	return page, nil
}

// The programs loaded so far.
func (self *testPage) opened() []*testPort {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.ports)
}

func pageCall[T any](self *testPage, method string, params *Params) (*T, error) {
	self.t.Helper()
	answer, err := self.service.Call(self.t.Context(), self.target, method, params)
	if err != nil || answer == nil {
		return nil, err
	}
	return answer.(*T), nil
}

// Waits until the tuning stands, the way a page watches it.
func (self *testPage) stands(id sidecar.Id) *View {
	self.t.Helper()
	params := &Params{Id: id.String()}
	for {
		status, err := pageCall[StatusView](self, MethodStatus, params)
		if err != nil || len(status.Tunings) != 1 {
			self.t.Fatalf("%+v, %v", status, err)
		}
		if status.Tunings[0].State != StateRunning {
			return status.Tunings[0]
		}
		params.After = &status.Revision
	}
}

// A page tunes from the estimate to the sent file with its program, which isn't loaded before there is something for it.
// The page finds what a computer finds.
func TestProgramTunes(t *testing.T) {
	page := newTestPage(t, testMediumIsBetter)
	status, err := pageCall[StatusView](page, MethodStatus, &Params{})
	if err != nil || len(status.Tunings) != 0 || len(page.opened()) != 0 {
		t.Fatalf("%+v, %v, %d programs", status, err, len(page.opened()))
	}
	// who watches the empty list hears of the first tuning
	watched := make(chan *StatusView, 1)
	go func() {
		answer, _ := page.service.Call(t.Context(), page.target, MethodStatus, &Params{After: new(uint64)})
		status, _ := answer.(*StatusView)
		watched <- status
	}()
	estimate, err := pageCall[EstimateView](page, MethodEstimate, &Params{Model: testModel})
	if err != nil || estimate.Estimate.LikelyRuns != 288 || !estimate.Subject.Charged() {
		t.Fatalf("%+v, %v", estimate, err)
	}
	if _, err := pageCall[View](page, MethodStart, &Params{Model: testModel}); !errors.Is(err, ErrLimitNeeded) || len(page.world.models.played) != 0 {
		t.Fatalf("a start without a limit: %v", err)
	}
	if status := <-watched; status == nil {
		t.Fatal("the watch heard nothing")
	}
	started, err := pageCall[View](page, MethodStart, &Params{Model: testModel, Limit: &estimate.Estimate.Limit})
	if err != nil {
		t.Fatal(err)
	}
	done := page.stands(started.Id)
	here := page.world.tune(100)
	if done.State != StateDone || done.Result.Verdict != paired.Better || done.Runs != here.Runs || done.SpentNanoUsd != here.SpentNanoUsd {
		t.Fatalf("%+v, not as a computer's %+v", done, here)
	}
	id := started.Id.String()
	file, err := pageCall[FileView](page, MethodFile, &Params{Id: id})
	if err != nil || !strings.HasPrefix(file.Summary, "Better") {
		t.Fatalf("%+v, %v", file, err)
	}
	if _, err := pageCall[sidecar.SupportSendAnswer](page, MethodSend, &Params{Id: id, Sha256: strings.Repeat("0", 64)}); !errors.Is(err, errShownFile) || len(page.support.sent) != 0 {
		t.Fatalf("another file than was shown: %v", err)
	}
	if answer, err := pageCall[sidecar.SupportSendAnswer](page, MethodSend, &Params{Id: id, Sha256: file.Sha256}); err != nil || answer.Result == nil || len(page.support.sent) != 1 {
		t.Fatalf("%+v, %v", answer, err)
	}
	if sent := page.stands(started.Id); sent.SentDay == "" {
		t.Fatalf("%+v", sent)
	}
	for _, method := range []string{MethodRow, methodSent, programAdmit, programStop, "none"} {
		if _, err := page.service.Call(t.Context(), page.target, method, &Params{Id: id}); !errors.Is(err, errParams) {
			t.Fatalf("%s: %v", method, err)
		}
	}
	if _, err := pageCall[View](page, MethodForget, &Params{Id: id}); err != nil {
		t.Fatal(err)
	}
	if _, err := pageCall[StatusView](page, MethodStatus, &Params{Id: id}); !errors.Is(err, ErrUnknown) {
		t.Fatalf("a tuning that was removed: %v", err)
	}
	if len(page.opened()) != 1 {
		t.Fatalf("%d programs", len(page.opened()))
	}
}

// A program that is lost, or a page that is, spends nothing that the ledger doesn't have. The tuning waits for the
// person, and goes on from its runs.
func TestProgramIsLost(t *testing.T) {
	for _, how := range []string{"program", "page"} {
		var page *testPage
		holds := true
		page = newTestPage(t, func(arm Arm, task string, number int) testOutcome {
			outcome := testMediumIsBetter(arm, task, number)
			page.world.models.stateLock.Lock()
			defer page.world.models.stateLock.Unlock()
			outcome.hold = holds && 20 < len(page.world.models.played)
			return outcome
		})
		models := page.world.models
		models.held = make(chan struct{}, 100)
		started, err := pageCall[View](page, MethodStart, &Params{Model: testModel, Limit: &Limit{NanoUsd: 100_000_000_000}})
		if err != nil {
			t.Fatal(err)
		}
		<-models.held
		peer, _ := page.tunings.current()
		page.opened()[0].Close()
		<-peer.ctx.Done()
		if how == "page" {
			page.tunings.Close()
			if _, err := pageCall[View](page, MethodStart, &Params{Model: testModel, Limit: &Limit{NanoUsd: 1}}); err == nil {
				t.Fatal("tunings that closed started one")
			}
			page.reload(sidecar.RealClock{})
		}
		models.stateLock.Lock()
		holds = false
		models.stateLock.Unlock()
		waiting := page.stands(started.Id)
		_, runs, _, err := page.world.tuner.runList(started.Id)
		if err != nil {
			t.Fatal(err)
		}
		cost := uint64(0)
		for _, run := range runs {
			cost += run.Cost
		}
		// the call under way is in it at the most it could cost
		if waiting.State != StatePaused || waiting.Pause != PauseRestarted || len(runs) == 0 || waiting.SpentNanoUsd <= cost || len(page.opened()) != 2 {
			t.Fatalf("%s: %+v, %d programs", how, waiting, len(page.opened()))
		}
		if _, err := pageCall[View](page, MethodGo, &Params{Id: started.Id.String()}); err != nil {
			t.Fatal(err)
		}
		if done := page.stands(started.Id); done.State != StateDone || done.Result.Verdict != paired.Better {
			t.Fatalf("%s: %+v", how, done)
		}
	}
}

// Closing waits until all that was paid for is written, and says so to the next page.
func TestProgramClosesWithItsPage(t *testing.T) {
	page := newTestPage(t, func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		outcome.hold = true
		return outcome
	})
	page.world.models.held = make(chan struct{}, 100)
	started, err := pageCall[View](page, MethodStart, &Params{Model: testModel, Limit: &Limit{NanoUsd: 100_000_000_000}})
	if err != nil {
		t.Fatal(err)
	}
	<-page.world.models.held
	page.service.Release(page.target)
	if view, err := page.world.tuner.Show(started.Id); err != nil || view.State != StatePaused || view.Pause != PauseRestarted || view.SpentNanoUsd == 0 {
		t.Fatalf("%+v, %v", view, err)
	}
	select {
	case <-page.opened()[0].ended:
	default:
		t.Fatal("the program runs on")
	}
}

// The limit holds over the port as it does without one.
func TestProgramKeepsToItsLimit(t *testing.T) {
	page := newTestPage(t, testMediumIsBetter)
	limit := Limit{NanoUsd: 100 * testCent}
	started, err := pageCall[View](page, MethodStart, &Params{Model: testModel, Limit: &limit})
	if err != nil {
		t.Fatal(err)
	}
	if view := page.stands(started.Id); view.Pause != PauseLimit || limit.NanoUsd < view.SpentNanoUsd || view.SpentNanoUsd == 0 {
		t.Fatalf("%+v", view)
	}
	higher := Limit{NanoUsd: 100_000_000_000}
	if _, err := pageCall[View](page, MethodGo, &Params{Id: started.Id.String(), Limit: &higher}); err != nil {
		t.Fatal(err)
	}
	if view := page.stands(started.Id); view.State != StateDone {
		t.Fatalf("%+v", view)
	}
}

// The program ends once nothing runs and nobody asks, not before, and is loaded again for the next one who does.
func TestProgramEndsWhenIdle(t *testing.T) {
	page := newTestPage(t, func(arm Arm, task string, number int) testOutcome {
		outcome := testMediumIsBetter(arm, task, number)
		outcome.hold = true
		return outcome
	})
	models := page.world.models
	models.held, models.release = make(chan struct{}, 1000), make(chan struct{})
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	page.reload(clock)
	started, err := pageCall[View](page, MethodStart, &Params{Model: testModel, Limit: &Limit{NanoUsd: 100_000_000_000}})
	if err != nil {
		t.Fatal(err)
	}
	<-models.held
	program := page.opened()[0]
	// its time comes twice, and each time it says that it is at work
	clock.Advance(2 * time.Hour)
	select {
	case <-program.ended:
		t.Fatal("a program with a run in it ended")
	default:
	}
	close(models.release)
	deadline := time.After(time.Minute)
	for ended := false; !ended; {
		clock.Advance(time.Hour)
		select {
		case <-program.ended:
			ended = true
		case <-deadline:
			t.Fatal("the program stays")
		default:
			runtime.Gosched()
		}
	}
	status, err := pageCall[StatusView](page, MethodStatus, &Params{Id: started.Id.String()})
	if err != nil || status.Tunings[0].State != StateDone || len(page.opened()) != 2 {
		t.Fatalf("%+v, %v, %d programs", status, err, len(page.opened()))
	}
	// what was seen of the first program is no reason to wait with the second
	first := uint64(1)<<programRevisionBits | status.Revision&(1<<programRevisionBits-1)
	if again, err := pageCall[StatusView](page, MethodStatus, &Params{After: &first}); err != nil || again.Revision == first {
		t.Fatalf("%+v, %v", again, err)
	}
}

// A program that can't be loaded says why, and the next ask tries again.
func TestProgramIsOffline(t *testing.T) {
	page := newTestPage(t, testMediumIsBetter)
	for word, is := range map[string]error{"offline": ErrProgramOffline, "unverified": ErrProgramOutdated, "lost": ErrProgramGone} {
		page.offline = ProgramGone(word)
		if _, err := pageCall[EstimateView](page, MethodEstimate, &Params{Model: testModel}); !errors.Is(err, is) {
			t.Fatalf("%s: %v", word, err)
		}
	}
	page.offline = nil
	if _, err := pageCall[EstimateView](page, MethodEstimate, &Params{Model: testModel}); err != nil {
		t.Fatal(err)
	}
}

// Of the person's store the program reaches the tunings' files alone.
func TestProgramReachesOnlyItsFiles(t *testing.T) {
	store := newTestStore()
	id := sidecar.NewId().String()
	for _, name := range []string{"", "record.json", "../" + id + "/record.json", id + "/../harness.json", id + "/record.json/x", id + "/runs/1.json", "x" + id + "/record.json", id + "/runs/../../../a", id + "\n/record.json"} {
		for _, call := range []string{programRead, programWrite, programRemove} {
			if _, err := programStoreCall(store, call, &programFile{Name: name}); !errors.Is(err, errParams) {
				t.Fatalf("%s %q: %v", call, name, err)
			}
		}
		if name == "" {
			continue
		}
		if _, err := programStoreCall(store, programList, &programFile{Name: name}); !errors.Is(err, errParams) {
			t.Fatalf("list %q: %v", name, err)
		}
	}
	for _, name := range []string{id + "/record.json", id + "/" + attemptName(1)} {
		if _, err := programStoreCall(store, programWrite, &programFile{Name: name, Data: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
		if data, err := programStoreCall(store, programRead, &programFile{Name: name}); err != nil || string(data.([]byte)) != "{}" {
			t.Fatalf("%v, %v", data, err)
		}
	}
	for prefix, count := range map[string]int{"": 2, id + "/": 2, id + "/runs/": 1} {
		if names, err := programStoreCall(store, programList, &programFile{Name: prefix}); err != nil || len(names.([]string)) != count {
			t.Fatalf("%q: %v, %v", prefix, names, err)
		}
	}
}

// An error means the same on the other side, also after it went both ways. What a provider said stays where it was
// heard.
func TestProgramErrorsCross(t *testing.T) {
	cross := func(err error) error {
		data, marshalErr := json.Marshal(newProgramError(err))
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		crossed := &programError{}
		if err := json.Unmarshal(data, crossed); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "acct-1234") {
			t.Fatalf("%s crossed", data)
		}
		return crossed.err()
	}
	for _, known := range []map[string]error{refusals, programErrors} {
		for id, is := range known {
			if crossed := cross(cross(fmt.Errorf("%w: here", is))); !errors.Is(crossed, is) || !strings.HasSuffix(crossed.Error(), ": here") {
				t.Fatalf("%s: %v", id, crossed)
			}
		}
	}
	for id := range programErrors {
		if refusals[id] != nil {
			t.Fatalf("%s names two errors", id)
		}
	}
	var failure *sidecar.InferError
	if crossed := cross(cross(&sidecar.InferError{Code: sidecar.InferErrorPlanLimit, RetryAtMs: 5, Message: "acct-1234 reached its limit"})); !errors.As(crossed, &failure) ||
		failure.Code != sidecar.InferErrorPlanLimit || failure.RetryAtMs != 5 || errors.Is(crossed, ErrState) {
		t.Fatalf("%v", crossed)
	}
}
