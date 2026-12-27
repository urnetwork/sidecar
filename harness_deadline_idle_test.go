//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Helping work on a host's idle room (harness_deadline_idle.go).

import (
	"testing"
)

// DUE-21. Helping work takes only room that is free as it asks. It waits for none and stops no other work, and it
// gives its own room back as soon as first-pass work needs it.
func TestHarnessHostHelpTakesOnlyIdleRoom(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	sample.Physical, sample.Logical = 1, 1
	harness := testHarnessHostPool(t, clock, &sample)
	help := testHarnessHostWork(sample.SidecarId, "bash go test")
	help.rank, help.threads, help.restartable, help.optional = harnessHostHelp, 1, true, true
	first, err := harness.reserveHost(t.Context(), help)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close()
	if second, err := harness.reserveHost(t.Context(), help); err == nil {
		second.close()
		t.Fatal("helping work found room on a full host")
	}
	if len(harness.hosts.queue) != 0 || first.interrupted() {
		t.Fatalf("helping work left %d requests waiting, and stopped the first %t", len(harness.hosts.queue), first.interrupted())
	}

	pass := testHarnessHostWork(sample.SidecarId, "bash go build")
	pass.threads = 1
	admitted := make(chan *harnessHostLease, 1)
	go func() {
		lease, err := harness.reserveHost(t.Context(), pass)
		if err != nil {
			t.Error(err)
		}
		admitted <- lease
	}()
	select {
	case <-first.ctx.Done():
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if !first.interrupted() {
		t.Fatal("the first pass did not take its room back")
	}
	first.close()
	lease := <-admitted
	defer lease.close()
	if lease == nil || lease.request.work.rank != harnessHostFirst {
		t.Fatalf("the first pass got %+v", lease)
	}
}

// DUE-21, D-DUE-19. Wider tests and attempts take idle room ahead of later work that is ready for it, which other helping
// work leaves to it. Where the first pass needs a core, later work gives its own first.
func TestHarnessHostWiderWorkComesBeforeLater(t *testing.T) {
	clock := newHarnessTestClock()
	sample := testHarnessHostSample(clock, Id{1})
	sample.Physical, sample.Logical = 2, 2
	harness := testHarnessHostPool(t, clock, &sample)
	// two jobs nobody measured never share a host
	for _, kind := range []string{"bash go test", "bash go build", "bash go vet"} {
		if err := harness.hosts.measure(sample.SidecarId, kind, 1024*1024, 1, false); err != nil {
			t.Fatal(err)
		}
	}
	reserve := func(rank harnessHostRank) (*harnessHostLease, error) {
		work := testHarnessHostWork(sample.SidecarId, "bash go test")
		work.rank, work.threads, work.restartable, work.optional = rank, 1, true, true
		return harness.reserveHost(t.Context(), work)
	}
	// a later item that is ready and has not looked at the host yet
	ready := testHarnessHostWork(sample.SidecarId, "bash go build")
	ready.rank, ready.threads = harnessHostLater, 1
	harness.hosts.queue = []*harnessHostRequest{{work: ready}}
	if help, err := reserve(harnessHostHelp); err == nil {
		help.close()
		t.Fatal("helping work went before a later item")
	}
	wider, err := reserve(harnessHostWider)
	if err != nil {
		t.Fatalf("a wider test waits for a later item: %v", err)
	}
	defer wider.close()
	harness.hosts.queue = nil
	later, err := reserve(harnessHostLater)
	if err != nil {
		t.Fatal(err)
	}
	defer later.close()

	pass := testHarnessHostWork(sample.SidecarId, "bash go vet")
	pass.threads = 1
	pool := harness.hosts
	pool.stateLock.Lock()
	request := &harnessHostRequest{work: pass}
	fit, _, err := pool.chooseWithLock(request, clock.Now())
	if err != nil {
		pool.stateLock.Unlock()
		t.Fatal(err)
	}
	stops := pool.yieldWithLock(request, fit, clock.Now())
	pool.stateLock.Unlock()
	if len(stops) != 1 || !later.interrupted() || wider.interrupted() {
		t.Fatalf("the first pass stopped %d, the later item %t and the wider test %t", len(stops), later.interrupted(), wider.interrupted())
	}
}

// DUE-21. An attempt starts beside the agent's turn, so the turn's own path goes on from its last node. A node the turn
// wrote between the attempt's start and its link would otherwise be off the path that a reopened run reads.
func TestHarnessDeadlineIdleAttemptLeavesTheTurnsPath(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	leafOf := func() string {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		return agent.leafNodeId
	}
	for _, helps := range []bool{true, false} {
		leaf := leafOf()
		child, err := world.harness.launch(t.Context(), agent.id, &HarnessLaunchSpec{Name: "attempt", Model: harnessTestModel, Tools: []string{AgentToolWorkPlan}, helps: helps})
		if err != nil {
			t.Fatal(err)
		}
		if moved := leafOf() != leaf; moved == helps {
			t.Errorf("helps %t: the turn's path moved: %t", helps, moved)
		}
		linked := false
		world.journal.stateLock.Lock()
		for _, node := range world.journal.runNodes[agent.run.Id()] {
			link := node.Entry.Link()
			linked = linked || link != nil && link.AgentId == child.id
		}
		world.journal.stateLock.Unlock()
		if !linked {
			t.Errorf("helps %t: the agent's tree does not name the child", helps)
		}
		child.Close()
	}
}

// DUE-21, §31.11. Every attempt of a set has its share of all the budget has left. So where a budget binds, one step's
// attempts are under way at a time, and a boundary shares out what they left. A step has its attempts once.
func TestHarnessDeadlineIdleAttemptsShareTheBudget(t *testing.T) {
	bound, free := HarnessLaunchSpec{Budget: &HarnessBudget{RunNanoUsd: 1}}, HarnessLaunchSpec{}
	help := &harnessIdleHelp{counts: harnessIdleCounts{attempted: map[string]bool{"done": true}}}
	competes := func(step string) bool {
		help.stateLock.Lock()
		defer help.stateLock.Unlock()
		return help.competesWithLock(step)
	}
	help.offer(bound, 3, "", 0)
	if help.attemptCount != 2 || !competes("wire") || competes("done") {
		t.Fatalf("%d attempts are offered", help.attemptCount)
	}
	help.shared, help.making = true, true
	if competes("paint") {
		t.Fatal("a second step takes the share the first one has")
	}
	help.offer(bound, 3, "", 0)
	if competes("paint") {
		t.Fatal("a boundary offers the room of attempts that are being made")
	}
	help.making, help.attempts = false, []*harnessIdleAttempts{{}}
	help.offer(bound, 3, "", 0)
	if competes("paint") {
		t.Fatal("a boundary offers the room of attempts under way")
	}
	help.offer(free, 3, "", 0)
	help.shared = true
	if !competes("paint") {
		t.Fatal("a run with no budget to share holds a step's attempts back")
	}
	help.attempts = nil
	help.offer(bound, 3, "", 0)
	if !competes("paint") {
		t.Fatal("the room the ended attempts left is not offered")
	}
}
