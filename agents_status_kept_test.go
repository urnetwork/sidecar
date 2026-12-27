//go:build !ios_extension && !sidecar_http

// A status in a network that keeps every version of a file (agentsLatestVersioning): written where it says something new,
// read for KeptOfflineAfter, and offline once its run ended.

package sidecar

import (
	"errors"
	"testing"
	"time"
)

// A world that keeps every version, and a writer whose rounds the test makes.
func newTestAgentStatusKept(t *testing.T) (*testAgentStatusEnv, *AgentStatusWriter) {
	t.Helper()
	env, writer := newTestAgentStatusPublication(t, t.Context())
	env.world.stateLock.Lock()
	env.world.keepsVersions = true
	env.world.stateLock.Unlock()
	return env, writer
}

// The writer's round after d: how many versions the status has then.
func (self *testAgentStatusEnv) keptRound(t *testing.T, writer *AgentStatusWriter, d time.Duration) int {
	t.Helper()
	self.world.timers.Advance(d)
	writer.checkKept()
	jobs, _ := writer.takeDue(self.world.now())
	for _, job := range jobs {
		err := writer.write(job)
		writer.settle(job, err)
		if err != nil {
			t.Fatal(err)
		}
	}
	return self.statusVersions("fix")
}

func TestStatusKeptIsWrittenForWhatIsNew(t *testing.T) {
	env, writer := newTestAgentStatusKept(t)
	settings := env.world.settings
	done := make(chan struct{})
	note := func(state AgentState, activity string) {
		status := env.working(activity)
		status.State = state
		writer.Note(&AgentStatusNote{Name: "fix", Status: status, Done: done})
	}
	check := func(got, want int, what string) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: %d versions, want %d", what, got, want)
		}
	}
	shows := func(state AgentState, activity string) {
		t.Helper()
		read, err := env.phone.Status(env.world.ctx, "fix")
		if err != nil || !read.Kept || read.State != state || read.Status.Activity != activity {
			t.Fatalf("a phone reads %+v, %v, want %s %q", read, err, state, activity)
		}
	}
	note(AgentStateWorking, "one")
	check(env.keptRound(t, writer, 0), 1, "the first")
	shows(AgentStateWorking, "one")

	// what it does right now goes with the refresh
	note(AgentStateWorking, "two")
	check(env.keptRound(t, writer, settings.StatusMinInterval), 1, "another activity")
	check(env.keptRound(t, writer, settings.StatusKeptRefreshInterval-settings.StatusMinInterval-time.Second), 1, "before the refresh")
	shows(AgentStateWorking, "one")
	check(env.keptRound(t, writer, time.Second), 2, "the refresh")
	shows(AgentStateWorking, "two")

	// a changed state, a minute after the last write
	note(AgentStateIdle, "idle")
	check(env.keptRound(t, writer, settings.StatusMinInterval-time.Second), 2, "within the minute")
	check(env.keptRound(t, writer, time.Second), 3, "it rests")
	shows(AgentStateIdle, "idle")

	// there and back again within the minute is nothing new
	note(AgentStateWorking, "three")
	note(AgentStateIdle, "idle")
	check(env.keptRound(t, writer, settings.StatusMinInterval), 3, "there and back")

	// past the day's changes, one in StatusKeptInterval
	count := 3
	state := AgentStateIdle
	flip := func() {
		if state = AgentStateIdle; count%2 == 1 {
			state = AgentStateWorking
		}
		note(state, "flip")
	}
	for len(writer.lines["fix"].keptTimes) < settings.StatusKeptDayCount {
		flip()
		count++
		check(env.keptRound(t, writer, settings.StatusMinInterval), count, "a changed state")
	}
	flip()
	check(env.keptRound(t, writer, settings.StatusKeptInterval-time.Second), count, "past the day's changes")
	count++
	check(env.keptRound(t, writer, time.Second), count, "past the day's changes, after the longer interval")
	shows(state, "flip")

	// the run ends: offline when a status that is never kept would read so
	close(done)
	check(env.keptRound(t, writer, settings.OfflineAfter-time.Second), count, "just ended")
	count++
	check(env.keptRound(t, writer, time.Second), count, "ended")
	shows(AgentStateOffline, "flip")
	check(env.keptRound(t, writer, 24*time.Hour), count, "a day after its end")
}

// A device that went away: its last state stands with its age, and never for good.
func TestStatusKeptReadsOfflineLater(t *testing.T) {
	env, _ := newTestAgentStatusKept(t)
	world := env.world
	if err := env.laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "fix", Status: env.working("tests")}); err != nil {
		t.Fatal(err)
	}
	active := func(want int64) {
		t.Helper()
		if state, err := env.phone.State(world.ctx); err != nil || state.ActiveCount != want {
			t.Fatalf("%+v active, %v, want %d", state, err, want)
		}
	}
	world.timers.Advance(world.settings.KeptOfflineAfter - time.Second)
	read, err := env.phone.Status(world.ctx, "fix")
	if err != nil || read.State != AgentStateWorking || read.Age != world.settings.KeptOfflineAfter-time.Second {
		t.Fatalf("a kept status a second short of the bound: %+v, %v", read, err)
	}
	active(1)
	world.timers.Advance(time.Second)
	if read, err = env.phone.Status(world.ctx, "fix"); err != nil || read.State != AgentStateOffline {
		t.Fatalf("a kept status at the bound: %+v, %v", read, err)
	}
	active(0)
}

// A changed state that couldn't be written is tried again, not left until the refresh.
func TestStatusKeptIsTriedAgain(t *testing.T) {
	env, writer := newTestAgentStatusKept(t)
	refuse := func(refused bool) {
		env.world.stateLock.Lock()
		defer env.world.stateLock.Unlock()
		env.world.writeRefused[env.world.laptop] = refused
	}
	writer.Note(&AgentStatusNote{Name: "fix", Status: env.working("tests")})
	if count := env.keptRound(t, writer, 0); count != 1 {
		t.Fatal(count)
	}
	idle := env.working("idle")
	idle.State = AgentStateIdle
	writer.Note(&AgentStatusNote{Name: "fix", Status: idle})
	env.world.timers.Advance(env.world.settings.StatusMinInterval)
	refuse(true)
	job := takeTestAgentStatusPublication(t, env, writer)
	err := writer.write(job)
	writer.settle(job, err)
	if !errors.Is(err, ErrEvsWriteInvalid) {
		t.Fatal(err)
	}
	refuse(false)
	if count := env.keptRound(t, writer, env.world.settings.StatusMinInterval); count != 2 {
		t.Fatalf("%d versions a minute after a refused write", count)
	}
	if read, err := env.phone.Status(env.world.ctx, "fix"); err != nil || read.State != AgentStateIdle {
		t.Fatalf("a phone reads %+v, %v", read, err)
	}
}
