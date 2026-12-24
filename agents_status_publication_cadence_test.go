//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"
)

const testAgentStatusPublicationTrip = 250 * time.Millisecond

// The test drives the actual take/write/settle operations on an owning
// fake clock. Only the single in-flight write runs in another goroutine.
func newTestAgentStatusPublication(t *testing.T, ctx context.Context) (*testAgentStatusEnv, *AgentStatusWriter) {
	t.Helper()
	env := newTestAgentStatusEnv(t)
	env.writer.Close()
	writer := &AgentStatusWriter{
		client: func() (*AgentsClient, error) { return env.laptop, nil }, settings: env.world.settings,
		clock: env.world.timers, ctx: ctx, settled: connect.NewMonitor(), lines: map[AgentName]*agentStatusLine{},
	}
	return env, writer
}

func takeTestAgentStatusPublication(t *testing.T, env *testAgentStatusEnv, writer *AgentStatusWriter) *agentStatusJob {
	t.Helper()
	jobs, _ := writer.takeDue(env.world.now())
	if len(jobs) != 1 || jobs[0].name != "fix" {
		t.Fatalf("wanted one native status job, got %d", len(jobs))
	}
	return jobs[0]
}

func testAgentStatusPublicationTimes(env *testAgentStatusEnv) []time.Time {
	repo := env.world.agentsRepo()
	env.world.stateLock.Lock()
	defer env.world.stateLock.Unlock()
	versions := repo.paths[agentStatusPath("fix")]
	times := make([]time.Time, len(versions))
	for i, version := range versions {
		times[i] = version.time
	}
	return times
}

func readTestAgentStatusPublication(t *testing.T, ctx context.Context, env *testAgentStatusEnv, activity string, version uint64) {
	t.Helper()
	read, err := env.phone.Status(ctx, "fix")
	if err != nil || read == nil || read.Status == nil || read.Status.Activity != activity || read.Version != version ||
		!read.Trusted || read.WriterSidecarId != env.world.laptop {
		t.Fatalf("the reader did not hold the expected committed status version %d: %v", version, err)
	}
}

func awaitTestAgentPublicationSignal(t *testing.T, ctx context.Context, gate <-chan struct{}) {
	t.Helper()
	select {
	case <-gate:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func waitTestAgentPublicationResult(t *testing.T, ctx context.Context, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return nil
	}
}

func TestAgentStatusAcknowledgedVersionsStayAMinuteApart(t *testing.T) {
	checkAgentStatusPublishedVersionsStayAMinuteApart(t, false)
}

func TestAgentStatusLostAcknowledgementVersionsStayAMinuteApart(t *testing.T) {
	checkAgentStatusPublishedVersionsStayAMinuteApart(t, true)
}

func checkAgentStatusPublishedVersionsStayAMinuteApart(t *testing.T, lost bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	env, writer := newTestAgentStatusPublication(t, ctx)
	interval := env.world.settings.StatusMinInterval
	if interval != time.Minute {
		t.Fatal("this regression checks the release minute under a real status write")
	}
	firstStart := env.world.now()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	defer finish()
	env.world.stateLock.Lock()
	env.world.beforeWrite = func() {
		close(entered)
		<-release
	}
	if lost {
		env.world.loseAnswers = 1
	}
	env.world.stateLock.Unlock()
	writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("first activity")})
	first := takeTestAgentStatusPublication(t, env, writer)
	done := make(chan error, 1)
	go func() { done <- writer.write(first) }()
	awaitTestAgentPublicationSignal(t, ctx, entered)
	writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("newest activity")})
	if len(testAgentStatusPublicationTimes(env)) != 0 {
		t.Fatal("the transport gate did not stop the first write before its commit")
	}
	env.world.timers.Advance(testAgentStatusPublicationTrip)
	finish()
	err := waitTestAgentPublicationResult(t, ctx, done)
	var want error
	if lost {
		want = errTestAgentsAnswerLost
	}
	if !errors.Is(err, want) {
		t.Fatalf("first publication acknowledgement = %v, want %v", err, want)
	}
	writer.settle(first, err)
	readTestAgentStatusPublication(t, ctx, env, "first activity", 1)

	// Try the old eligibility time first. If the actual first
	// completion delayed it, advance by only the remaining wait.
	env.world.timers.Advance(firstStart.Add(interval).Sub(env.world.now()))
	now := env.world.now()
	jobs, deadline := writer.takeDue(now)
	wait := deadline.Sub(now)
	if len(jobs) == 0 {
		if wait != testAgentStatusPublicationTrip {
			t.Fatalf("the next write did not wait from the first commit: remaining %s", wait)
		}
		readTestAgentStatusPublication(t, ctx, env, "first activity", 1)
		env.world.timers.Advance(wait)
		jobs = []*agentStatusJob{takeTestAgentStatusPublication(t, env, writer)}
	}
	if len(jobs) != 1 {
		t.Fatalf("wanted exactly one pending status, found %d", len(jobs))
	}
	err = writer.write(jobs[0])
	writer.settle(jobs[0], err)
	if err != nil {
		t.Fatal(err)
	}
	readTestAgentStatusPublication(t, ctx, env, "newest activity", 2)
	published := testAgentStatusPublicationTimes(env)
	if len(published) != 2 || !published[0].Equal(firstStart.Add(testAgentStatusPublicationTrip)) {
		t.Fatal("the writer did not make the two known committed revisions")
	}
	if spacing := published[1].Sub(published[0]); spacing != interval {
		t.Fatalf("two visible status versions committed %s apart, want %s", spacing, interval)
	}
}

type testAgentStatusPreflightFailureRepo struct {
	AgentsRepoAccess
	failCardHistory func() error
}

func (self *testAgentStatusPreflightFailureRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if args.Path == AgentCardPath("fix") {
		return nil, self.failCardHistory()
	}
	return self.AgentsRepoAccess.History(ctx, args)
}

func TestAgentStatusClientOpenFailureKeepsAttemptFloorWithoutARevision(t *testing.T) {
	checkAgentStatusPreflightFailureKeepsAttemptFloorWithoutARevision(t, false)
}

func TestAgentStatusCardAuthFailureKeepsAttemptFloorWithoutARevision(t *testing.T) {
	checkAgentStatusPreflightFailureKeepsAttemptFloorWithoutARevision(t, true)
}

func checkAgentStatusPreflightFailureKeepsAttemptFloorWithoutARevision(t *testing.T, failCardRead bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	env, writer := newTestAgentStatusPublication(t, ctx)
	saveClient, saveRepo := writer.client, env.laptop.args.Repo
	unavailable := errors.New("fixture failed before attempting a status write")
	didDelay := false
	fail := func() error {
		if didDelay {
			t.Fatal("the fake fault ran more than once during an attempt")
		}
		didDelay = true
		env.world.timers.Advance(testAgentStatusPublicationTrip)
		return unavailable
	}
	if failCardRead {
		env.laptop.args.Repo = func(repoId Id) AgentsRepoAccess {
			return &testAgentStatusPreflightFailureRepo{AgentsRepoAccess: saveRepo(repoId), failCardHistory: fail}
		}
	} else {
		writer.client = func() (*AgentsClient, error) { return nil, fail() }
	}

	attemptAt := env.world.now()
	writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("not published")})
	first := takeTestAgentStatusPublication(t, env, writer)
	writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("first real version")})
	err := writer.write(first)
	writer.settle(first, err)
	if !didDelay || !errors.Is(err, unavailable) || len(testAgentStatusPublicationTimes(env)) != 0 {
		t.Fatalf("the delayed before-write fault made a committed version or missed its failing stage: %v", err)
	}
	writer.client, env.laptop.args.Repo = saveClient, saveRepo
	due := attemptAt.Add(env.world.settings.StatusMinInterval)
	env.world.timers.Advance(due.Add(-time.Nanosecond).Sub(env.world.now()))
	now := env.world.now()
	jobs, deadline := writer.takeDue(now)
	wait := deadline.Sub(now)
	if len(jobs) != 0 || wait != time.Nanosecond {
		t.Fatalf("the delayed before-write failure moved or bypassed the original reservation: wait %s, jobs %d", wait, len(jobs))
	}
	env.world.timers.Advance(wait)
	next := takeTestAgentStatusPublication(t, env, writer)
	err = writer.write(next)
	writer.settle(next, err)
	if err != nil {
		t.Fatal(err)
	}
	readTestAgentStatusPublication(t, ctx, env, "first real version", 1)
	if times := testAgentStatusPublicationTimes(env); len(times) != 1 || !times[0].Equal(due) {
		t.Fatal("the first successful retry did not publish exactly one newest version at the existing reservation")
	}
}

func TestAgentStatusSummaryFailureDoesNotMoveConfirmedPublication(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	env, writer := newTestAgentStatusPublication(t, ctx)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	defer finish()
	env.world.stateLock.Lock()
	env.world.beforeWrite = func() {
		env.world.stateLock.Lock()
		defer env.world.stateLock.Unlock()
		env.world.beforeWrite = func() {
			close(entered)
			<-release
			env.world.stateLock.Lock()
			defer env.world.stateLock.Unlock()
			env.world.writeRefused[env.world.laptop] = true
		}
	}
	env.world.stateLock.Unlock()
	status := env.working("published before the summary")
	writer.Note(&AgentStatusNote{Name: "fix", Status: status,
		Summary: &AgentSummary{Source: AgentSummarySourceHarness, Text: "A completed turn."}})
	first := takeTestAgentStatusPublication(t, env, writer)
	done := make(chan error, 1)
	go func() { done <- writer.write(first) }()
	awaitTestAgentPublicationSignal(t, ctx, entered)
	open, _, _ := writer.line("fix")
	if !open {
		t.Fatal("the written status did not retain its open run")
	}
	readTestAgentStatusPublication(t, ctx, env, status.Activity, 1)
	acknowledgedAt := env.world.now()
	env.world.timers.Advance(testAgentStatusPublicationTrip)
	finish()
	err := waitTestAgentPublicationResult(t, ctx, done)
	writer.settle(first, err)
	if !errors.Is(err, ErrEvsWriteInvalid) {
		t.Fatalf("the separate note's summary was not refused: %v", err)
	}
	_, anchor, _ := writer.line("fix")
	if line := writer.lines["fix"]; line.last == nil || line.last.Activity != status.Activity || !anchor.Equal(acknowledgedAt) {
		t.Fatal("a failed summary erased or re-timed its already confirmed status publication")
	}
}
