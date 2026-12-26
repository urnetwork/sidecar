//go:build !ios_extension && !sidecar_http && !js

// DUE-19 and DUE-24's commands: which of the enclaves a command names it runs
// in. Every host and clock here is scripted. No command runs anywhere.
package sidecar

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// A device's agent and the enclaves its commands may name.
type testCommandWorld struct {
	world  *harnessTestWorld
	agent  *harnessAgent
	ctx    context.Context
	hosts  []harnessCommandHost
	loads  []float64
	asleep []bool
	// How many of an enclave's next reports get lost, and how many it gave.
	lost, gave []int
}

// The first enclave holds the data. The others need the setup.
func newTestCommandWorld(t *testing.T, loads ...float64) *testCommandWorld {
	t.Helper()
	world, value := newHarnessWorkEventWorld(t, nil)
	self := &testCommandWorld{world: world, agent: value.(*harnessAgent), loads: loads, asleep: make([]bool, len(loads)),
		lost: make([]int, len(loads)), gave: make([]int, len(loads))}
	local := testHarnessHostSample(world.clock, Id{9})
	world.harness.hosts = testHarnessHostPool(t, world.clock, &local).hosts
	device := world.harness.hosts.sources[local.SidecarId]
	device.Enclave = false
	world.harness.hosts.sources[local.SidecarId] = device
	world.harness.hosts.hosts[local.SidecarId].source = device
	ctx, err := self.agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	self.ctx = ctx
	t.Cleanup(func() {
		self.agent.stateLock.Lock()
		self.agent.steering = nil
		self.agent.stateLock.Unlock()
		self.agent.endRun()
	})
	for i := range loads {
		id := Id{byte(i + 1)}
		host := harnessCommandHost{name: "build" + string(rune('1'+i)), source: HarnessHostSource{SidecarId: id, Enclave: true,
			Allowed: func(ctx context.Context) bool { return ctx.Err() == nil },
			Sample: func(ctx context.Context) (*HarnessHostSample, error) {
				if agent, _ := ctx.Value(harnessSchedulerAgent{}).(*harnessAgent); agent != self.agent {
					return nil, errors.New("no agent asks for this report")
				}
				world.harness.hosts.stateLock.Lock()
				defer world.harness.hosts.stateLock.Unlock()
				if self.asleep[i] {
					return nil, errors.New("asleep")
				}
				if self.lost[i] > 0 {
					self.lost[i]--
					self.gave[i] = 0
					return nil, errors.New("lost")
				}
				self.gave[i]++
				if self.agent.run.Tainted() {
					return nil, errors.New("a tainted run is refused here")
				}
				sample := testHarnessHostSample(world.clock, id)
				sample.Logical, sample.Load = sample.Physical, self.loads[i]
				return &sample, nil
			}}}
		if i > 0 {
			host.other = true
			host.setup = world.harness.commandHosts.setup(self.agent, id, "git fetch origin 0123abcd")
		}
		self.hosts = append(self.hosts, host)
	}
	return self
}

// Script one enclave's next reports.
func (self *testCommandWorld) load(i int, load float64) {
	pool := self.world.harness.hosts
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	self.loads[i] = load
}

// The enclave gives no more reports, until it wakes.
func (self *testCommandWorld) sleep(i int, asleep bool) {
	pool := self.world.harness.hosts
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	self.asleep[i] = asleep
}

// Where one command went.
type testCommandPlaced struct {
	lease *harnessHostLease
	host  string
	err   error
}

// Place a build in the background and wait until it is queued or answered.
func (self *testCommandWorld) place(t *testing.T, short bool) chan testCommandPlaced {
	t.Helper()
	placed := make(chan testCommandPlaced, 1)
	go func() {
		lease, host, err := self.agent.placeCommand(self.ctx, harnessHostWork{kind: "bash make", shell: true, short: short, threads: 1}, self.hosts)
		result := testCommandPlaced{lease: lease, err: err}
		if host != nil {
			result.host = host.name
		}
		placed <- result
	}()
	return placed
}

// Wait until the command waits on that row, at the scripted time.
func (self *testCommandWorld) awaitWait(t *testing.T, row string) {
	t.Helper()
	awaitTestState(t, "the command waits on "+row, func() bool {
		for _, wait := range self.world.harness.RunWaits(self.agent.run.Id()).Open {
			if wait.Row == row {
				return true
			}
		}
		return false
	})
}

// Step the clock by that much, once count waits are set for the time it then shows. The clock stands still between two
// steps, so a wait that begins after the step made for it counts from where that one ended, and nothing ends it.
func (self *testCommandWorld) step(t *testing.T, by time.Duration, count int) {
	t.Helper()
	clock := self.world.clock
	due := clock.Now().Add(by)
	awaitTestState(t, "what the clock's next step is for is set", func() bool {
		clock.stateLock.Lock()
		defer clock.stateLock.Unlock()
		set := 0
		for _, timer := range clock.timers {
			if timer.at.Equal(due) {
				set++
			}
		}
		return count <= set
	})
	clock.Advance(by)
}

// Step the clock to a waiting command's next look at each enclave, and no further: a step that passes the end of a read
// under way loses that report.
func (self *testCommandWorld) look(t *testing.T) {
	t.Helper()
	self.step(t, self.world.harness.hosts.localityInterval(), len(self.hosts))
}

// Step the clock to the end of the command's wait for its data's full host (K-98). An enclave that frees or wakes
// meanwhile takes the command only then, five seconds after the command came, whatever it waited for before.
func (self *testCommandWorld) leaveData(t *testing.T, came time.Time) {
	t.Helper()
	self.awaitWait(t, "K-98")
	until := came.Add(self.world.harness.hosts.settings.LocalityWait)
	self.step(t, until.Sub(self.world.clock.Now()), 1)
}

// Where the command went, within the fixture's own bound.
func (self *testCommandWorld) answer(t *testing.T, placed <-chan testCommandPlaced) testCommandPlaced {
	t.Helper()
	select {
	case result := <-placed:
		return result
	case <-time.After(testScaled(30 * time.Second)):
		for _, wait := range self.world.harness.RunWaits(self.agent.run.Id()).Open {
			t.Errorf("the command still waits on %s, %s", wait.Row, wait.On)
		}
		t.Fatal("the command was not placed")
	}
	panic("unreachable")
}

// A build waits for the full enclave that holds its data, goes there when it
// frees in time, and goes to the next one at five seconds.
func TestHarnessHostsCommandWaitsForItsData(t *testing.T) {
	world := newTestCommandWorld(t, 1, .1)
	first := world.place(t, false)
	world.awaitWait(t, "K-98")
	world.load(0, .1)
	pool := world.world.harness.hosts
	world.world.clock.Advance(3 * time.Second)
	ctx := context.WithValue(world.ctx, harnessSchedulerAgent{}, world.agent)
	if _, err := pool.refresh(ctx, pool.sourceSnapshot()[Id{1}], false); err != nil {
		t.Fatal(err)
	}
	if placed := world.answer(t, first); placed.err != nil || placed.host != "build1" {
		t.Fatalf("freed in time, the build went to %q, %v", placed.host, placed.err)
	} else {
		placed.lease.close()
	}
	world.load(0, 1)
	if _, err := pool.refresh(ctx, pool.sourceSnapshot()[Id{1}], false); err != nil {
		t.Fatal(err)
	}
	second := world.place(t, false)
	world.awaitWait(t, "K-98")
	world.step(t, 5*time.Second, 1)
	placed := world.answer(t, second)
	if placed.err != nil || placed.host != "build2" || !placed.lease.request.work.shell {
		t.Fatalf("at five seconds the build went to %q, %v", placed.host, placed.err)
	}
	placed.lease.close()
	// A short command does not wait for its data's host.
	if placed := world.answer(t, world.place(t, true)); placed.err != nil || placed.host != "build2" {
		t.Fatalf("a short command went to %q, %v", placed.host, placed.err)
	} else {
		placed.lease.close()
	}
}

// With no room anywhere a command waits, and starts on the enclave that frees
// once its data's host, still full, has had its five seconds.
func TestHarnessHostsCommandWaitsForRoom(t *testing.T) {
	world := newTestCommandWorld(t, 1, 1)
	came := world.world.clock.Now()
	placed := world.place(t, false)
	world.awaitWait(t, "K-97")
	world.load(1, .1)
	world.look(t)
	world.leaveData(t, came)
	result := world.answer(t, placed)
	if result.err != nil || result.host != "build2" {
		t.Fatalf("the command went to %q, %v", result.host, result.err)
	}
	result.lease.completed(false)
	history := world.world.harness.hosts.hosts[Id{2}].history["bash make"]
	if history == nil {
		t.Fatal("what the command took there was not kept for the next one")
	}
}

// An enclave that is asleep takes nothing and is not waited for. Where none
// answers the command runs on the host it names.
func TestHarnessHostsCommandLeavesOutSleepingHosts(t *testing.T) {
	world := newTestCommandWorld(t, .1, .1)
	world.asleep[0] = true
	if placed := world.answer(t, world.place(t, false)); placed.err != nil || placed.host != "build2" {
		t.Fatalf("the command went to %q, %v", placed.host, placed.err)
	} else {
		placed.lease.close()
	}
	// One that fell asleep since its last report takes nothing either.
	world = newTestCommandWorld(t, .1, .1)
	placed := world.answer(t, world.place(t, false))
	if placed.err != nil || placed.host != "build1" {
		t.Fatalf("the command went to %q, %v", placed.host, placed.err)
	}
	placed.lease.close()
	world.sleep(0, true)
	world.world.clock.Advance(2 * time.Second)
	if placed = world.answer(t, world.place(t, false)); placed.err != nil || placed.host != "build2" {
		t.Fatalf("the command went to the sleeping %q, %v", placed.host, placed.err)
	}
	placed.lease.close()
	world = newTestCommandWorld(t, .1, .1)
	world.asleep[0], world.asleep[1] = true, true
	if placed := world.answer(t, world.place(t, false)); placed.err != nil || placed.lease != nil || placed.host != "" {
		t.Fatalf("the command went to %q, %v", placed.host, placed.err)
	}
}

// An enclave that was asleep when the command came and wakes with room takes it
// at five seconds, while the others are still full.
func TestHarnessHostsCommandTakesAHostThatWakes(t *testing.T) {
	world := newTestCommandWorld(t, 1, .1)
	world.asleep[1] = true
	came := world.world.clock.Now()
	placed := world.place(t, false)
	world.awaitWait(t, "K-97")
	world.sleep(1, false)
	world.look(t)
	world.leaveData(t, came)
	result := world.answer(t, placed)
	if result.err != nil || result.host != "build2" {
		t.Fatalf("the command went to %q, %v", result.host, result.err)
	}
	result.lease.close()
}

// One lost report of every enclave does not send a waiting command to the full
// one it names. It asks them again, and waits for those that answer.
func TestHarnessHostsCommandOutlastsLostReports(t *testing.T) {
	world := newTestCommandWorld(t, 1, 1)
	came := world.world.clock.Now()
	placed := world.place(t, false)
	world.awaitWait(t, "K-97")
	pool := world.world.harness.hosts
	pool.stateLock.Lock()
	world.lost[0], world.lost[1] = 1, 1
	pool.stateLock.Unlock()
	// One look at each. With a second one in the same step, one enclave can answer again before the other's report is lost.
	world.look(t)
	awaitTestState(t, "the enclaves are asked again", func() bool {
		pool.stateLock.Lock()
		defer pool.stateLock.Unlock()
		return len(placed) != 0 || world.lost[0]+world.lost[1] == 0 && world.gave[0] > 0 && world.gave[1] > 0
	})
	if len(placed) != 0 {
		result := <-placed
		t.Fatalf("after one lost report the command went to %q, %v", result.host, result.err)
	}
	world.awaitWait(t, "K-97")
	world.load(1, .1)
	world.look(t)
	world.leaveData(t, came)
	result := world.answer(t, placed)
	if result.err != nil || result.host != "build2" {
		t.Fatalf("the command went to %q, %v", result.host, result.err)
	}
	result.lease.close()
}

// A build that found no room anywhere waits for its data's full host once
// another enclave frees, until five seconds after it came. Which of the two
// reports first decides nothing. Each look at the hosts is made here.
func TestHarnessHostsCommandWaitsForItsDataInEitherOrder(t *testing.T) {
	for _, holderFirst := range []bool{false, true} {
		func() {
			defer nameTestCase(t, map[bool]string{false: "the freed one reports first", true: "the data's host reports first"}[holderFirst])()
			clock := newHarnessTestClock()
			holder, other := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2})
			holder.Load, other.Load = 1, 1
			h := testHarnessHostPool(t, clock, &holder, &other)
			pool := h.hosts
			work := testHarnessHostWork(holder.SidecarId, "build")
			work.shell = true
			work.targets = append(work.targets, harnessHostTarget{id: other.SidecarId, transfer: 1})
			request := &harnessHostRequest{work: work, asked: clock.Now(), until: clock.Now().Add(pool.settings.LocalityWait)}
			waits := func(when string, locality bool) {
				t.Helper()
				answer, err := h.tryHost(t.Context(), pool, request)
				if err != nil {
					t.Fatal(err)
				}
				if answer.lease != nil {
					t.Fatalf("%s the build went to %s", when, answer.lease.host.source.SidecarId)
				}
				if answer.locality != locality {
					t.Fatalf("%s the build waits on %q, for its data's host %t, wanted %t", when, answer.on, answer.locality, locality)
				}
			}
			waits("with no room anywhere", false)
			clock.Advance(pool.localityInterval())
			reports := func(sample *HarnessHostSample, load float64) {
				t.Helper()
				sample.At, sample.Load = clock.Now(), load
				if _, err := pool.refresh(t.Context(), pool.sources[sample.SidecarId], false); err != nil {
					t.Fatal(err)
				}
			}
			if holderFirst {
				reports(&holder, 1)
				waits("after the full host's report", false)
				reports(&other, .1)
			} else {
				reports(&other, .1)
				waits("before the full host's report", true)
				reports(&holder, 1)
			}
			waits("after both reports", true)
			clock.Advance(request.until.Sub(clock.Now()) - time.Nanosecond)
			waits("just before five seconds", true)
			clock.Advance(time.Nanosecond)
			answer, err := h.tryHost(t.Context(), pool, request)
			if err != nil {
				t.Fatal(err)
			}
			if answer.lease == nil {
				t.Fatalf("at five seconds the build still waits on %q", answer.on)
			}
			defer answer.lease.close()
			if placed := answer.lease.host.source.SidecarId; placed != other.SidecarId {
				t.Fatalf("at five seconds the build went to %s, wanted %s", placed, other.SidecarId)
			}
		}()
	}
}

// One lost report of the enclave that holds the data does not end the wait for
// it: the build goes there once it reports that it freed in time, and to the
// next one at five seconds where it stays silent. Each look at the hosts is
// made here, so none can miss the lost report.
func TestHarnessHostsCommandWaitOutlastsItsHostsLostReport(t *testing.T) {
	for _, silent := range []bool{false, true} {
		func() {
			defer nameTestCase(t, map[bool]string{false: "one report lost", true: "silent from then on"}[silent])()
			clock := newHarnessTestClock()
			holder, other := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2})
			holder.Load = 1
			h := testHarnessHostPool(t, clock, &holder, &other)
			pool := h.hosts
			work := testHarnessHostWork(holder.SidecarId, "build")
			work.shell = true
			work.targets = append(work.targets, harnessHostTarget{id: other.SidecarId, transfer: 1})
			request := &harnessHostRequest{work: work, asked: clock.Now(), until: clock.Now().Add(pool.settings.LocalityWait)}
			look := func() harnessHostAnswer {
				t.Helper()
				answer, err := h.tryHost(t.Context(), pool, request)
				if err != nil {
					t.Fatal(err)
				}
				return answer
			}
			first := look()
			if first.lease != nil || !first.locality {
				t.Fatalf("the build does not wait for its data's full host: %+v", first)
			}
			waits := func(when string) {
				t.Helper()
				answer := look()
				if answer.lease != nil {
					t.Fatalf("%s the build went to %s", when, answer.lease.host.source.SidecarId)
				}
				if !answer.locality || answer.on != first.on {
					t.Fatalf("%s the build waits on %q, wanted %q", when, answer.on, first.on)
				}
			}
			pool.offline(holder.SidecarId)
			waits("after one lost report")
			clock.Advance(pool.settings.LocalityWait - time.Nanosecond)
			waits("just before five seconds")
			want := other.SidecarId
			if silent {
				clock.Advance(time.Nanosecond)
			} else {
				want, holder.At, holder.Load = holder.SidecarId, clock.Now(), .1
				if _, err := pool.refresh(t.Context(), pool.sources[holder.SidecarId], false); err != nil {
					t.Fatal(err)
				}
			}
			answer := look()
			if answer.lease == nil {
				t.Fatalf("the build still waits on %q", answer.on)
			}
			defer answer.lease.close()
			if placed := answer.lease.host.source.SidecarId; placed != want {
				t.Fatalf("the build went to %s, wanted %s", placed, want)
			}
		}()
	}
}

// A build that waits for the full enclave with its data does not wait on for one
// it may no longer go to: once that access ends it goes to the next one at once.
func TestHarnessHostsCommandLeavesAHostWhoseAccessEnded(t *testing.T) {
	clock := newHarnessTestClock()
	holder, other := testHarnessHostSample(clock, Id{1}), testHarnessHostSample(clock, Id{2})
	holder.Load = 1
	h := testHarnessHostPool(t, clock, &holder, &other)
	pool := h.hosts
	allowed := true
	source := pool.sources[holder.SidecarId]
	source.Allowed = func(context.Context) bool { return allowed }
	pool.sources[holder.SidecarId], pool.hosts[holder.SidecarId].source = source, source
	work := testHarnessHostWork(holder.SidecarId, "build")
	work.shell = true
	work.targets = append(work.targets, harnessHostTarget{id: other.SidecarId, transfer: 1})
	request := &harnessHostRequest{work: work, asked: clock.Now(), until: clock.Now().Add(pool.settings.LocalityWait)}
	answer, err := h.tryHost(t.Context(), pool, request)
	if err != nil || answer.lease != nil || !answer.locality {
		t.Fatalf("the build does not wait for its data's full host: %+v, %v", answer, err)
	}
	allowed = false
	answer, err = h.tryHost(t.Context(), pool, request)
	if err != nil {
		t.Fatal(err)
	}
	if answer.lease == nil {
		t.Fatalf("the build still waits on %q, whose access ended", answer.on)
	}
	defer answer.lease.close()
	if placed := answer.lease.host.source.SidecarId; placed != other.SidecarId {
		t.Fatalf("the build went to %s, wanted %s", placed, other.SidecarId)
	}
}

// A command whose caller gives it up while the host's access is asked for leaves with no answer about the host, which
// stays open to the next command. It was left out until its next report came.
func TestHarnessHostsCommandGivenUpKeepsTheHost(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	h := testHarnessHostPool(t, clock, &sample)
	pool := h.hosts
	givenUp, giveUp := context.WithCancel(t.Context())
	defer giveUp()
	source := pool.sources[sample.SidecarId]
	// what a sign-in read answers for a caller that is gone says nothing of the host
	source.Allowed = func(ctx context.Context) bool {
		giveUp()
		return ctx.Err() == nil
	}
	pool.sources[sample.SidecarId], pool.hosts[sample.SidecarId].source = source, source
	work := testHarnessHostWork(sample.SidecarId, "build")
	work.shell = true
	request := func() *harnessHostRequest {
		return &harnessHostRequest{work: work, asked: clock.Now(), until: clock.Now().Add(pool.settings.LocalityWait)}
	}
	if answer, err := h.tryHost(givenUp, pool, request()); err == nil || answer.lease != nil {
		t.Fatalf("a command that was given up is placed: %+v, %v", answer, err)
	}
	answer, err := h.tryHost(t.Context(), pool, request())
	if err != nil {
		t.Fatalf("the next command finds no host: %v", err)
	}
	if answer.lease == nil {
		t.Fatalf("the next command waits on %q", answer.on)
	}
	answer.lease.close()
}

// An enclave whose report never comes holds a command up no longer than the
// time between two reports.
func TestHarnessHostsCommandLeavesOutSilentHosts(t *testing.T) {
	world := newTestCommandWorld(t, .1, .1)
	asked := make(chan struct{})
	world.hosts[0].source.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
		close(asked)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	command := world.place(t, false)
	<-asked
	pool := world.world.harness.hosts
	// only the silent enclave is left to wait for
	awaitTestState(t, "build2 has reported", func() bool {
		pool.stateLock.Lock()
		defer pool.stateLock.Unlock()
		host := pool.hosts[Id{2}]
		return host != nil && host.reachable && !host.sample.At.IsZero()
	})
	world.world.clock.Advance(pool.settings.SampleInterval)
	placed := world.answer(t, command)
	if placed.err != nil || placed.host != "build2" {
		t.Fatalf("the command went to %q, %v", placed.host, placed.err)
	}
	placed.lease.close()
}

// A run that read something untrusted or private spreads no command, and
// asks no enclave for its capacity.
func TestHarnessHostsCommandStaysOnceTainted(t *testing.T) {
	for name, mark := range map[string]func(*testCommandWorld) error{
		"tainted": func(world *testCommandWorld) error {
			return world.agent.run.Taint(world.ctx, RunTaintUntrustedData)
		},
		"private": func(world *testCommandWorld) error { return world.agent.run.Mark(world.ctx, harnessMarkAll) },
	} {
		func() {
			defer nameTestCase(t, name)()
			world := newTestCommandWorld(t, 1, .1)
			if err := mark(world); err != nil {
				t.Fatal(err)
			}
			if placed := world.answer(t, world.place(t, false)); placed.err != nil || placed.lease != nil {
				t.Fatalf("the command was placed on %q, %v", placed.host, placed.err)
			}
			if links := len(world.world.harness.hosts.links); links != 0 {
				t.Fatalf("%d enclaves were asked", links)
			}
		}()
	}
}

// A run that reads something untrusted while its command waits stops the wait,
// and the command stays on the host it names. The enclaves stay in reach of
// every other agent's commands.
func TestHarnessHostsCommandStopsWaitingOnceTainted(t *testing.T) {
	world := newTestCommandWorld(t, 1, 1)
	placed := world.place(t, false)
	world.awaitWait(t, "K-97")
	if err := world.agent.run.Taint(world.ctx, RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	pool := world.world.harness.hosts
	world.look(t)
	if result := world.answer(t, placed); result.err != nil || result.lease != nil || result.host != "" {
		t.Fatalf("the command went to %q, %v", result.host, result.err)
	}
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	for i := range world.hosts {
		if host := pool.hosts[Id{byte(i + 1)}]; !host.reachable {
			t.Fatalf("a tainted run's request put build%d out of everyone's reach", i+1)
		}
	}
}

// A run that reads something untrusted just after its waiting command was asked whether it may still leave its host ends
// the wait too. The watch of the hosts says so once and ends, so a look at the hosts that is under way then may not go
// on to wait for the next change, which nobody makes.
func TestHarnessHostsCommandHearsWhatChangesDuringItsLook(t *testing.T) {
	clock := newHarnessTestClock()
	full := testHarnessHostSample(clock, Id{1})
	full.Load = 1
	h := testHarnessHostPool(t, clock, &full)
	pool := h.hosts
	work := testHarnessHostWork(full.SidecarId, "build")
	work.shell = true
	tainted := false
	work.allowed = func() bool {
		if tainted {
			return false
		}
		tainted = true
		pool.stateLock.Lock()
		defer pool.stateLock.Unlock()
		pool.changedWithLock()
		return true
	}
	request := &harnessHostRequest{work: work, asked: clock.Now(), until: clock.Now().Add(pool.settings.LocalityWait)}
	answer, err := h.tryHost(t.Context(), pool, request)
	if err != nil || answer.lease != nil {
		t.Fatalf("the full host was given: %+v, %v", answer, err)
	}
	select {
	case <-answer.changed:
	default:
		t.Fatalf("the command waits on %q and does not hear that it may no longer go there", answer.on)
	}
	if _, err := h.tryHost(t.Context(), pool, request); !errors.Is(err, errHarnessNoHost) {
		t.Fatalf("the command of a tainted run still waits for a host: %v", err)
	}
}

// A command that says nothing of a setup has its data on the host it names
// first. It goes there while there is room, and waits for it before it leaves.
func TestHarnessHostsCommandWithNoSetupKeepsItsHost(t *testing.T) {
	world := newTestCommandWorld(t, .5, .1)
	world.hosts[1].setup = nil
	placed := world.answer(t, world.place(t, false))
	if placed.err != nil || placed.host != "build1" {
		t.Fatalf("with room on build1 the command went to %q, %v", placed.host, placed.err)
	}
	placed.lease.close()
	world.load(0, 1)
	world.world.clock.Advance(2 * time.Second)
	waiting := world.place(t, false)
	world.awaitWait(t, "K-98")
	world.step(t, world.world.harness.hosts.settings.LocalityWait, 1)
	if placed = world.answer(t, waiting); placed.err != nil || placed.host != "build2" {
		t.Fatalf("after the wait the command went to %q, %v", placed.host, placed.err)
	}
	placed.lease.close()
}

// DUE-24. A read its asker gave up says nothing of the host, which stays in
// reach of the others. Nor does the request of a tainted run, which the host
// would refuse, and which is not sent. A host that fails to answer is lost.
func TestHarnessHostsReadGivenUpKeepsTheHost(t *testing.T) {
	world := newTestCommandWorld(t, .1, .1)
	placed := world.answer(t, world.place(t, false))
	if placed.err != nil {
		t.Fatal(placed.err)
	}
	placed.lease.close()
	pool := world.world.harness.hosts
	source := pool.sourceSnapshot()[Id{2}]
	reachable := func() bool {
		pool.stateLock.Lock()
		defer pool.stateLock.Unlock()
		return pool.hosts[Id{2}].reachable
	}
	asker := context.WithValue(world.ctx, harnessSchedulerAgent{}, world.agent)
	read := source
	ctx, cancel := context.WithCancel(asker)
	read.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
		cancel()
		return nil, ctx.Err()
	}
	if _, err := pool.refresh(ctx, read, false); err == nil || !reachable() {
		t.Fatalf("a read that was given up: %v, reachable %t", err, reachable())
	}
	asked := 0
	read.Sample = func(ctx context.Context) (*HarnessHostSample, error) {
		asked++
		if err := world.agent.run.Taint(ctx, RunTaintUntrustedData); err != nil {
			t.Error(err)
		}
		return nil, errors.New("a tainted run is refused here")
	}
	for range 2 {
		if _, err := pool.refresh(asker, read, false); err == nil || !reachable() {
			t.Fatalf("a tainted run's read: %v, reachable %t", err, reachable())
		}
	}
	if asked != 1 {
		t.Fatalf("the host was asked %d times, once before the run was tainted", asked)
	}
	read.Sample = func(context.Context) (*HarnessHostSample, error) { return nil, errors.New("no answer") }
	if _, err := pool.refresh(world.ctx, read, false); err == nil || reachable() {
		t.Fatalf("a host that gave no answer: %v, reachable %t", err, reachable())
	}
}

// Only a completed setup counts, and one text runs once on one enclave.
// Commands that need it at once take turns.
func TestHarnessCommandSetup(t *testing.T) {
	var hosts harnessCommandHosts
	life, end := context.WithCancel(t.Context())
	root := &harnessAgent{lifeCtx: life}
	setup := hosts.setup(root, Id{1}, "fetch a")
	if setup != hosts.setup(root, Id{1}, "fetch a") || setup == hosts.setup(root, Id{2}, "fetch a") || setup == hosts.setup(root, Id{1}, "fetch b") {
		t.Fatal("a setup was mistaken for another")
	}
	none := func(<-chan struct{}) error { t.Fatal("nothing runs the setup"); return nil }
	failed := errors.New("failed")
	if err := setup.run(none, func() (bool, error) { return false, failed }); err != failed || setup.complete() {
		t.Fatal("an error completed the setup", err)
	}
	if err := setup.run(none, func() (bool, error) { return false, nil }); err != nil || setup.complete() {
		t.Fatal("a failing setup completed", err)
	}
	started, finish := make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() {
		first <- setup.run(none, func() (bool, error) { close(started); <-finish; return true, nil })
	}()
	<-started
	waited := false
	err := setup.run(func(busy <-chan struct{}) error {
		waited = true
		close(finish)
		<-busy
		return nil
	}, func() (bool, error) { t.Error("the setup ran twice"); return false, nil })
	if err != nil || !waited || <-first != nil || !setup.complete() {
		t.Fatal("the second command did not wait for the first one's setup", err)
	}
	end()
	awaitTestState(t, "the ended agent's setups are forgotten", func() bool {
		hosts.stateLock.Lock()
		defer hosts.stateLock.Unlock()
		return len(hosts.setups) == 0 && len(hosts.roots) == 0
	})
}

// The other enclaves are named once each and are few. A setup needs one.
func TestHarnessSshExecOtherHosts(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.Hosts.CommandHostCount = 2
	tool := &harnessSshExec{harness: &Harness{settings: settings}}
	call := &HarnessCall{toolName: "ssh_exec"}
	in, err := tool.input(call, []byte(`{"host":"build1","command":"make","or_hosts":["build2","build3"],"setup":"git fetch"}`))
	if err != nil || in.Host != "build1" || in.Setup != "git fetch" || !reflect.DeepEqual(in.OrHosts, []string{"build2", "build3"}) {
		t.Fatalf("%+v, %v", in, err)
	}
	for _, args := range []string{
		`{"host":"build1","command":"make","or_hosts":["build1"]}`,
		`{"host":"build1","command":"make","or_hosts":["build2","build2"]}`,
		`{"host":"build1","command":"make","or_hosts":["build2","build3","build4"]}`,
		`{"host":"build1","command":"make","or_hosts":[""]}`,
		`{"host":"build1","command":"make","or_hosts":null}`,
		`{"host":"build1","command":"make","setup":"git fetch"}`,
		`{"host":"build1","command":"make","user":"root"}`,
	} {
		if _, err := tool.input(call, []byte(args)); !errors.Is(err, ErrSshCommandRefused) {
			t.Fatalf("accepted %s: %v", args, err)
		}
	}
	for setup, want := range map[bool]string{false: `enclave "build2": lost`, true: `enclave "build2": the command was not sent, since its setup gave no result: lost`} {
		if err := (&harnessSshHostError{host: "build2", setup: setup, err: errors.New("lost")}); err.Error() != want {
			t.Fatalf("a failure of the setup %t says %q", setup, err)
		}
	}
	plain := harnessCallKeys(tool, []byte(`{"host":"build1","command":"make"}`))
	if len(plain) != 1 || plain[0].String() != "enclave:build1" || !plain[0].Writes {
		t.Fatalf("a command on one enclave writes %v", plain)
	}
	several := harnessCallKeys(tool, []byte(`{"host":"build1","command":"make","or_hosts":["build2"]}`))
	if len(several) != 1 || !several[0].ownCalls || !several[0].Writes {
		t.Fatalf("a command that may run in several enclaves writes %v", several)
	}
}
