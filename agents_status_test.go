//go:build !ios_extension && !sidecar_http

// An agent's status (§20.6, D-SKILL-2): written at most once a StatusMinInterval, the newest note winning, held by a
// write the test keeps in flight; refreshed while its run stays open and not after; offline once older than
// OfflineAfter; held to the card's own sidecar, another writer's version passed over and alarmed; never written by a
// sidecar that is not the agent's.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A world on a clock the test moves, with the laptop's agent fix registered and a writer whose writes the test hears.
type testAgentStatusEnv struct {
	world   *testAgentCardsWorld
	laptop  *AgentsClient
	phone   *AgentsClient
	writer  *AgentStatusWriter
	written chan testAgentStatusWritten
}

// One write the writer made.
type testAgentStatusWritten struct {
	name AgentName
	err  error
}

func newTestAgentStatusEnv(t *testing.T, clocks ...func(*harnessTestClock) Clock) *testAgentStatusEnv {
	t.Helper()
	world := newTestAgentCardsWorld(t)
	world.timers = newHarnessTestClock()
	env := &testAgentStatusEnv{world: world, laptop: world.client(world.laptop), phone: world.client(world.phone),
		written: make(chan testAgentStatusWritten, 64)}
	if len(clocks) != 0 {
		env.laptop.clock = clocks[0](world.timers)
	}
	if _, err := env.laptop.Register(world.ctx, &AgentRegisterArgs{Name: "fix", Harness: "ur 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	writer, err := NewAgentStatusWriter(&AgentStatusWriterArgs{Client: env.laptop, Written: func(name AgentName, err error) {
		env.written <- testAgentStatusWritten{name: name, err: err}
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	env.writer = writer
	return env
}

// The next write the writer made.
func (self *testAgentStatusEnv) next(t *testing.T) testAgentStatusWritten {
	t.Helper()
	return <-self.written
}

// How many versions status/<name>.json holds.
func (self *testAgentStatusEnv) statusVersions(name AgentName) int {
	repo := self.world.agentsRepo()
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return len(repo.paths[agentStatusPath(name)])
}

// A working status of activity, now.
func (self *testAgentStatusEnv) working(activity string) *AgentStatus {
	return &AgentStatus{State: AgentStateWorking, Activity: activity, Task: "the limiter", Updated: self.world.now(), RunId: testConfigId("run")}
}

func TestStatusRateLimited(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	// the barrier around the write: the world holds the writer's first write in flight until the test lets it go
	held, release := make(chan struct{}), make(chan struct{})
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.beforeWrite = func() {
			close(held)
			<-release
		}
	}()
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("one")})
	<-held
	// notes while the write is held and after it coalesce, the newest winning
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("two")})
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("three")})
	close(release)
	if written := env.next(t); written.err != nil || written.name != "fix" {
		t.Fatalf("the first write: %+v", written)
	}
	// the writer waits on its timer, a minute after the write: nothing more is written before it
	if err := world.timers.AwaitTimers(world.ctx, 1); err != nil {
		t.Fatal(err)
	}
	world.timers.Advance(world.settings.StatusMinInterval - time.Second)
	if count := env.statusVersions("fix"); count != 1 {
		t.Fatalf("%d status versions within a minute of the first", count)
	}
	world.timers.Advance(time.Second)
	if written := env.next(t); written.err != nil {
		t.Fatal(written.err)
	}
	read, err := env.phone.Status(world.ctx, "fix")
	if err != nil {
		t.Fatal(err)
	}
	if count := env.statusVersions("fix"); count != 2 || read.Status.Activity != "three" {
		t.Fatalf("%d versions, the newest %q: the newest note should win the second write", count, read.Status.Activity)
	}
}

// Under a name whose run is over, another run's status is written at once from a minute after the last write on, and not
// while the first run's is kept there.
func TestStatusWritesAtOnce(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	want := func(atOnce bool, when string) {
		t.Helper()
		if env.writer.writesAtOnce("fix") != atOnce {
			t.Fatalf("%s: written at once is %t, want %t", when, !atOnce, atOnce)
		}
	}
	want(true, "before any status")
	over := make(chan struct{})
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("one"), Done: over})
	want(false, "with a status on its way")
	if written := env.next(t); written.err != nil {
		t.Fatal(written.err)
	}
	world.timers.Advance(world.settings.StatusMinInterval)
	want(false, "while the run goes on")
	close(over)
	want(true, "a minute after the write, the run over")
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("two"), Done: over})
	if written := env.next(t); written.err != nil {
		t.Fatal(written.err)
	}
	world.timers.Advance(world.settings.StatusMinInterval - time.Second)
	want(false, "within a minute of the write")
	world.timers.Advance(time.Second)
	want(true, "a minute after it")
}

func TestStatusOfflineAfterFifteenMinutes(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	if err := env.laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "fix", Status: env.working("tests")}); err != nil {
		t.Fatal(err)
	}
	read, err := env.phone.Status(world.ctx, "fix")
	if err != nil {
		t.Fatal(err)
	}
	if read.State != AgentStateWorking || !read.Trusted || read.WriterSidecarId != world.laptop {
		t.Fatalf("a fresh status: %+v", read)
	}
	world.timers.Advance(world.settings.OfflineAfter - time.Second)
	if read, _ := env.phone.Status(world.ctx, "fix"); read.State != AgentStateWorking {
		t.Fatalf("a status a second short of the bound reads %s", read.State)
	}
	world.timers.Advance(time.Second)
	read, err = env.phone.Status(world.ctx, "fix")
	if err != nil {
		t.Fatal(err)
	}
	if read.State != AgentStateOffline || read.Status.State != AgentStateWorking || read.Age != world.settings.OfflineAfter {
		t.Fatalf("a status at the bound: shown %s, written %s, age %s", read.State, read.Status.State, read.Age)
	}
}

func TestStatusRefreshWhileRunOpen(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	runDone := make(chan struct{})
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("waiting on its inbox"), Done: runDone})
	if written := env.next(t); written.err != nil {
		t.Fatal(written.err)
	}
	// nothing new is noted, and the open run's status is written again at the refresh interval, with a new updated
	world.timers.Advance(world.settings.StatusRefreshInterval)
	if written := env.next(t); written.err != nil {
		t.Fatal(written.err)
	}
	read, err := env.phone.Status(world.ctx, "fix")
	if err != nil {
		t.Fatal(err)
	}
	if env.statusVersions("fix") != 2 || read.Status.Activity != "waiting on its inbox" || !read.Status.Updated.Equal(world.now()) {
		t.Fatalf("the refresh: %d versions, %+v", env.statusVersions("fix"), read.Status)
	}
	// the run closes: no refresh follows; a note of an agent with no card is the test's mark that the writer has run
	// its round past the refresh's time
	close(runDone)
	world.timers.Advance(world.settings.StatusRefreshInterval)
	env.writer.Note(&AgentStatusNote{Name: "unregistered", Status: env.working("nothing")})
	if written := env.next(t); written.name != "unregistered" || !errors.Is(written.err, ErrAgentCardAbsent) {
		t.Fatalf("the mark: %+v", written)
	}
	if count := env.statusVersions("fix"); count != 2 {
		t.Fatalf("%d status versions after the run closed", count)
	}
	if open, _, _ := env.writer.line("fix"); open {
		t.Fatal("a closed run's line is still open")
	}
}

func TestStatusHeldToItsWriter(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	if err := env.laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "fix", Status: env.working("its own")}); err != nil {
		t.Fatal(err)
	}
	// another device of the member and a tagged sidecar it sponsors write at the laptop agent's status path
	forged, err := EncodeAgentStatus(&AgentStatus{State: AgentStateBlocked, Activity: "forged", Updated: world.now()}, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	repo := world.agentsRepo()
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		repo.put(world.phone, agentStatusPath("fix"), forged)
		repo.put(world.cloud, agentStatusPath("fix"), forged)
	}()
	read, err := env.phone.Status(world.ctx, "fix")
	if err != nil {
		t.Fatal(err)
	}
	if read.Status.Activity != "its own" || len(read.PassedOver) != 2 || world.alarmCount() != 2 {
		t.Fatalf("the status past two forgeries: %+v, %d alarms", read, world.alarmCount())
	}
	// the phone may not write the laptop's agent's status, nor anyone a status for a card that does not stand
	if err := env.phone.WriteStatus(world.ctx, &AgentStatusWrite{Name: "fix", Status: env.working("not mine")}); !errors.Is(err, ErrAgentsNotWriter) {
		t.Fatalf("another sidecar's status write: %v", err)
	}
	if err := env.laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "nobody", Status: env.working("x")}); !errors.Is(err, ErrAgentCardAbsent) {
		t.Fatalf("a status with no card: %v", err)
	}
	// a tainted run's status reads untrusted
	if err := env.laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "fix", Status: env.working("read the web"), Tainted: true}); err != nil {
		t.Fatal(err)
	}
	if read, _ := env.phone.Status(world.ctx, "fix"); read.Trusted || read.Status.Activity != "read the web" {
		t.Fatalf("a tainted run's status: %+v", read)
	}
}

func TestStatusGrammar(t *testing.T) {
	settings := DefaultSkillSettings()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	status := &AgentStatus{State: AgentStateIdle, Activity: "é", Task: "t", Updated: at}
	data, err := EncodeAgentStatus(status, settings)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"state":"idle","activity":"é","task":"t","updated":"2026-12-01T10:00:00Z","run_id":""}`+"\n" {
		t.Fatalf("the bytes: %s", data)
	}
	refused := []string{
		`{"state":"sleeping","activity":"","task":"","updated":"2026-12-01T10:00:00Z","run_id":""}`,
		`{"state":"idle","activity":"a` + "\\u0007" + `","task":"","updated":"2026-12-01T10:00:00Z","run_id":""}`,
		`{"state":"idle","activity":"","task":"","updated":"yesterday","run_id":""}`,
		`{"state":"idle","activity":"","task":"","updated":"2026-12-01T10:00:00Z","run_id":"ABC"}`,
		`{"state":"idle"} {}`,
	}
	for _, text := range refused {
		if _, err := ParseAgentStatus([]byte(text), settings); !errors.Is(err, ErrAgentStatusInvalid) {
			t.Errorf("%s: %v", text, err)
		}
	}
	long := &AgentStatus{State: AgentStateIdle, Activity: strings.Repeat("é", settings.StatusActivityCharCount+1), Updated: at}
	if _, err := EncodeAgentStatus(long, settings); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Errorf("an activity past its bound: %v", err)
	}
	if cut := AgentStatusText("a\nb  ", 2); cut != "a" {
		t.Errorf("a cut text: %q", cut)
	}
}

// Builds a bounded full snapshot large enough to require the legacy projection.
func testAgentStatusLargeWork(t *testing.T, now time.Time) *AgentWorkSnapshot {
	t.Helper()
	settings := DefaultAgentWorkSettings()
	plan := &AgentWorkPlan{Goal: "Review the deliveries"}
	for i := range 40 {
		plan.Steps = append(plan.Steps, AgentWorkStep{
			Id: fmt.Sprintf("review-%02d", i), Title: strings.Repeat("文", 65), State: AgentWorkDoing,
		})
	}
	work := &agentWorkRun{}
	if _, err := work.apply(t.Context(), "plan", &agentWorkUpdate{Plan: plan}, now, settings); err != nil {
		t.Fatal(err)
	}
	items := &agentWorkItemUpdate{Step: "review-00"}
	for i := range 30 {
		items.Items = append(items.Items, AgentWorkItem{
			Id: fmt.Sprintf("item-%02d", i), Name: fmt.Sprintf("Delivery %d", i), State: AgentWorkFailed,
		})
	}
	if _, err := work.apply(t.Context(), "examples", &agentWorkUpdate{Items: items}, now, settings); err != nil {
		t.Fatal(err)
	}
	projection, err := work.status(now, settings)
	if err != nil {
		t.Fatal(err)
	}
	return projection
}

// The work extension has its own read bound; older files and base/padding
// limits retain their original bytes and behavior. Publication remains legible
// to a decoder that can only read the original whole-file envelope.
func TestAgentStatusWorkSeparatesExpandedAndLegacyLimits(t *testing.T) {
	settings := DefaultSkillSettings()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	status := &AgentStatus{State: AgentStateIdle, Activity: "waiting & ready", Updated: now, RunId: testConfigId("work"),
		Work: testAgentStatusLargeWork(t, now)}
	expanded, err := EncodeAgentStatus(status, settings)
	if err != nil || len(expanded) <= settings.StatusMaxByteCount {
		t.Fatalf("the expanded encoded status is %d bytes: %v", len(expanded), err)
	}
	decoded, err := ParseAgentStatus(expanded, settings)
	if err != nil || len(decoded.Work.Steps[0].Items.ProblemItems) != 20 || decoded.Work.Steps[0].Items.Counts.Failed != 30 {
		t.Fatalf("expanded preview: %+v, %v", decoded, err)
	}
	legacy, err := encodeCompatibleAgentStatus(status, settings)
	if err != nil || len(legacy) > settings.StatusMaxByteCount {
		t.Fatalf("the published status is %d bytes: %v", len(legacy), err)
	}
	old := struct {
		Activity string `json:"activity"`
		State    string `json:"state"`
	}{}
	if err := json.Unmarshal(legacy, &old); err != nil || old.Activity != status.Activity || old.State != string(status.State) {
		t.Fatalf("an old reader lost its status: %+v, %v", old, err)
	}
	decoded, err = ParseAgentStatus(legacy, settings)
	if err != nil || decoded.Work == nil || !decoded.Work.Truncated || decoded.Work.Counts.Doing != 40 ||
		decoded.Work.Steps[0].Items.Counts.Failed != 30 || len(decoded.Work.Steps[0].Items.ProblemItems) > 20 {
		t.Fatalf("legacy-compatible projection: %+v, %v", decoded, err)
	}
	noWork := *status
	noWork.Work = nil
	canonical, err := EncodeAgentStatus(&noWork, settings)
	if err != nil || bytes.Contains(canonical, []byte(`"work":`)) {
		t.Fatalf("absent work was serialized: %q, %v", canonical, err)
	}
	for _, data := range [][]byte{canonical, expanded} {
		padding := bytes.Repeat([]byte(" "), settings.StatusMaxByteCount+1)
		if _, err := ParseAgentStatus(append(padding, data...), settings); !errors.Is(err, ErrAgentStatusInvalid) {
			t.Fatalf("oversize base fields were accepted: %v", err)
		}
	}
	oversizeWork := append([]byte{}, expanded[:len(expanded)-3]...)
	oversizeWork = append(oversizeWork, bytes.Repeat([]byte(" "), DefaultAgentWorkSettings().StatusByteCount)...)
	oversizeWork = append(oversizeWork, expanded[len(expanded)-3:]...)
	if _, err := ParseAgentStatus(oversizeWork, settings); !errors.Is(err, ErrAgentStatusInvalid) {
		t.Fatalf("an oversize work extension was accepted: %v", err)
	}
}

// The status writer keeps work and clear updates behind the same minute gate
// seen by the member's other device, retaining the observed activity and taint.
func TestAgentStatusWorkUpdatesUseExistingMinuteGate(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	awaitWriteAt := func(at time.Time) {
		t.Helper()
		ctx, cancel := context.WithTimeout(world.ctx, ScaledForTest(15*time.Second))
		defer cancel()
		for {
			world.timers.stateLock.Lock()
			armed := world.timers.armed
			ready := len(env.writer.wake) == 0 && slices.ContainsFunc(world.timers.timers, func(timer *harnessTestTimer) bool {
				return timer.at.Equal(at)
			})
			world.timers.stateLock.Unlock()
			if ready {
				return
			}
			select {
			case <-armed:
			case <-ctx.Done():
				t.Fatalf("the writer did not arm a work update for %v: %v", at, ctx.Err())
			}
		}
	}
	status := env.working("reviewing the inbox")
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: status})
	if written := env.next(t); written.err != nil {
		t.Fatal(written.err)
	}
	work := testAgentStatusLargeWork(t, world.now())
	changed := &AgentStatus{State: AgentStateIdle, Updated: world.now(), RunId: status.RunId, Work: work}
	env.writer.note(&AgentStatusNote{Name: "fix", Status: changed, Tainted: true}, true)
	awaitWriteAt(world.now().Add(world.settings.StatusMinInterval))
	world.timers.Advance(world.settings.StatusMinInterval - time.Second)
	read, err := env.phone.Status(world.ctx, "fix")
	if err != nil || read.Status.Work != nil || env.statusVersions("fix") != 1 {
		t.Fatalf("work bypassed the minute gate: %+v, %v", read, err)
	}
	world.timers.Advance(time.Second)
	if written := env.next(t); written.err != nil {
		t.Fatal(written.err)
	}
	read, err = env.phone.Status(world.ctx, "fix")
	if err != nil || read.Status.Work == nil || read.Status.Activity != status.Activity || read.Trusted ||
		read.Status.Work.Goal != work.Goal || read.Status.Work.Counts.Doing != 40 {
		t.Fatalf("second device did not receive bounded work and provenance: %+v, %v", read, err)
	}
	cleared := *changed
	cleared.Work = nil
	env.writer.note(&AgentStatusNote{Name: "fix", Status: &cleared, Tainted: true}, true)
	awaitWriteAt(world.now().Add(world.settings.StatusMinInterval))
	world.timers.Advance(world.settings.StatusMinInterval)
	if written := env.next(t); written.err != nil {
		t.Fatal(written.err)
	}
	read, err = env.phone.Status(world.ctx, "fix")
	if err != nil || read.Status.Work != nil || read.Status.Activity != status.Activity || env.statusVersions("fix") != 3 {
		t.Fatalf("work clear not visible in the minute-gated status: %+v, %v", read, err)
	}
}

// Stops the writer before it can arm the first work deadline.
type testAgentStatusArmClock struct {
	*harnessTestClock
	at       time.Time
	entered  chan struct{}
	resume   chan struct{}
	armedFor chan time.Time
	blockArm sync.Once
}

func (self *testAgentStatusArmClock) hold(at time.Time) bool {
	held := false
	if at.Equal(self.at) {
		self.blockArm.Do(func() {
			held = true
			close(self.entered)
			<-self.resume
		})
	}
	return held
}

func (self *testAgentStatusArmClock) AfterAt(at time.Time) <-chan time.Time {
	return self.After(at.Sub(self.Now()))
}

func (self *testAgentStatusArmClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	if self.hold(self.Now().Add(timeout)) {
		self.armedFor <- self.Now().Add(timeout)
	}
	return self.harnessTestClock.AfterFunc(timeout, function)
}

func (self *testAgentStatusArmClock) AfterFuncAt(at time.Time, function func()) func() bool {
	if self.hold(at) {
		self.armedFor <- at
	}
	return self.harnessTestClock.AfterFunc(at.Sub(self.Now()), function)
}

// Advancing to the write deadline while the writer is about to arm the timer
// must wake the writer without requiring another minute to pass.
func TestAgentStatusWorkKeepsDeadlineWhenTimerArmIsDelayed(t *testing.T) {
	var clock *testAgentStatusArmClock
	env := newTestAgentStatusEnv(t, func(base *harnessTestClock) Clock {
		clock = &testAgentStatusArmClock{harnessTestClock: base, at: base.Now().Add(DefaultSkillSettings().StatusMinInterval),
			entered: make(chan struct{}), resume: make(chan struct{}), armedFor: make(chan time.Time, 1)}
		return clock
	})
	resume := sync.OnceFunc(func() { close(clock.resume) })
	t.Cleanup(resume)
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(15*time.Second))
	defer cancel()
	status := env.working("reviewing the inbox")
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: status})
	select {
	case written := <-env.written:
		if written.err != nil {
			t.Fatal(written.err)
		}
	case <-ctx.Done():
		t.Fatal("the first status was not written")
	}
	changed := *status
	changed.Work = testAgentStatusLargeWork(t, clock.Now())
	env.writer.note(&AgentStatusNote{Name: "fix", Status: &changed}, true)
	select {
	case <-clock.entered:
	case <-ctx.Done():
		t.Fatal("the work deadline was not scheduled")
	}
	clock.Advance(clock.at.Sub(clock.Now()))
	resume()
	select {
	case at := <-clock.armedFor:
		if !at.Equal(clock.at) {
			t.Fatalf("delayed arming moved the timer from %v to %v", clock.at, at)
		}
	case <-ctx.Done():
		t.Fatal("the held timer did not arm")
	}
	select {
	case written := <-env.written:
		if written.err != nil {
			t.Fatal(written.err)
		}
	case <-ctx.Done():
		t.Fatal("the work status did not write at the original deadline")
	}
	if _, lastAt, found := env.writer.line("fix"); !found || !lastAt.Equal(clock.at) || env.statusVersions("fix") != 2 {
		t.Fatalf("the second write moved off its deadline: %v", lastAt)
	}
}

// A matching registered name alone cannot publish a different native agent's work.
func TestAgentStatusWorkRequiresTheRegisteredAgent(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	status := env.working("working")
	status.Work = testAgentStatusLargeWork(t, env.world.now())
	err := env.laptop.WriteStatus(context.Background(), &AgentStatusWrite{Name: "fix", Status: status, agentId: testConfigId("other-agent")})
	if !errors.Is(err, ErrAgentsNotWriter) || env.statusVersions("fix") != 0 {
		t.Fatalf("a mismatched agent published a status: %v", err)
	}
}
