//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What the person does to one thing inside a run that goes on: one job ends and the other goes on, a message comes back
// before the model has it and not after, and nobody but the person does either.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"testing"
	"time"
)

// The person stops one job of two. The other goes on, and the agent reads who stopped the first.
func TestHarnessRunActStopsOneJob(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	finish := make(chan struct{})
	started := make(chan string, 2)
	tool := &harnessTestTool{name: "compare", tier: HarnessToolTierRead}
	tool.execute = func(ctx context.Context, id string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		started <- id
		select {
		case <-finish:
			return &HarnessToolResult{Text: "compared", Trust: HarnessToolTrusted}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	world, agent := testHarnessJobWorld(t, tool, 2)
	jobs := []string{}
	for _, id := range []string{"one", "two"} {
		result := agent.runCall(ctx, agent.run, &HarnessPiToolCall{Id: id, Name: tool.name, Arguments: json.RawMessage(`{"path":"x","background":true}`)})
		var view harnessJobView
		if err := json.Unmarshal(result.details, &view); err != nil || view.Job == "" {
			t.Fatalf("background start: %s, %v", result.text, err)
		}
		jobs = append(jobs, view.Job)
		<-started
	}
	work, err := world.harness.JobsAndMessages(agent.Id())
	if err != nil || len(work.Jobs) != 2 || work.Jobs[0].Job != jobs[0] || work.Jobs[0].Tool != tool.name || work.Jobs[0].Status != "running" || len(work.Queued) != 0 {
		t.Fatalf("it runs %+v, %v", work, err)
	}

	for _, refused := range []string{"", "never"} {
		if _, err := world.harness.StopJob(agent.Id(), refused); !errors.Is(err, ErrHarnessRunActRefused) {
			t.Fatalf("job %q: %v", refused, err)
		}
	}
	if _, err := world.harness.StopJob(NewId(), jobs[0]); !errors.Is(err, ErrHarnessAgentUnknown) {
		t.Fatalf("another agent's: %v", err)
	}
	for range 2 {
		if reply, err := world.harness.StopJob(agent.Id(), jobs[0]); err != nil || reply.State != HarnessRunActStopping && reply.State != HarnessRunActEnded {
			t.Fatalf("stopped it is %+v, %v", reply, err)
		}
	}
	for {
		work, err := world.harness.JobsAndMessages(agent.Id())
		if err != nil {
			t.Fatal(err)
		}
		if len(work.Jobs) == 1 {
			if work.Jobs[0].Job != jobs[1] || work.Jobs[0].Status != "running" {
				t.Fatalf("what goes on is %+v", work.Jobs[0])
			}
			break
		}
		if err := ctx.Err(); err != nil {
			t.Fatal(err)
		}
		runtime.Gosched()
	}
	close(finish)
	agent.jobs.workers.Wait()
	agent.jobs.stateLock.Lock()
	stopped, _ := agent.jobs.idJobs[jobs[0]].viewWithLock()
	done, _ := agent.jobs.idJobs[jobs[1]].viewWithLock()
	agent.jobs.stateLock.Unlock()
	if stopped.Status != "stopped" || stopped.StoppedBy != "person" || done.Status == "stopped" || done.StoppedBy != "" {
		t.Fatalf("they ended as %+v, %+v", stopped, done)
	}
	if reply, err := world.harness.StopJob(agent.Id(), jobs[1]); err != nil || reply.State != HarnessRunActEnded {
		t.Fatalf("one that had ended is %+v, %v", reply, err)
	}
}

// A message that waits comes back once and leaves the others. One that isn't the person's own words stays, and one that the model took is
// said to be taken.
func TestHarnessRunActTakesAMessageBack(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.Steer("first")
	agent.FollowUp("second")
	func() {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		agent.queueWithLock(&harnessQueued{text: "a result", origin: HarnessPersonOrigin(), wake: true}, false)
		agent.queueWithLock(&harnessQueued{text: "an agent's", origin: &HarnessOrigin{Kind: HarnessOriginUnknown}}, false)
	}()
	read := func() []*HarnessQueuedMessage {
		t.Helper()
		work, err := world.harness.JobsAndMessages(agent.Id())
		if err != nil {
			t.Fatal(err)
		}
		return work.Queued
	}
	queued := read()
	if len(queued) != 4 || queued[0].Text != "first" || queued[0].How != HarnessQueuedSteer || !queued[0].Mine ||
		queued[1].Text != "second" || queued[1].How != HarnessQueuedFollowUp || !queued[1].Mine || queued[2].Mine || queued[3].Mine {
		t.Fatalf("it waits as %+v", queued)
	}
	if again := read(); again[1].Id != queued[1].Id {
		t.Fatal("a message changed its id")
	}

	for _, refused := range []string{"", "never", queued[2].Id, queued[3].Id} {
		if _, err := world.harness.TakeBackMessage(agent.Id(), refused); !errors.Is(err, ErrHarnessRunActRefused) {
			t.Fatalf("message %q: %v", refused, err)
		}
	}
	if reply, err := world.harness.TakeBackMessage(agent.Id(), queued[1].Id); err != nil || reply.State != HarnessRunActReturned || reply.Text != "second" {
		t.Fatalf("it comes back as %+v, %v", reply, err)
	}
	if reply, err := world.harness.TakeBackMessage(agent.Id(), queued[1].Id); err != nil || reply.State != HarnessRunActTaken || reply.Text != "" {
		t.Fatalf("again it is %+v, %v", reply, err)
	}
	if left := read(); len(left) != 3 || left[0].Id != queued[0].Id || left[1].Id != queued[2].Id {
		t.Fatalf("what is left is %+v", left)
	}
}

// Neither the reads nor the acts are open to a program that an agent runs, or to a call that nobody confirmed.
func TestHarnessRunActIsThePersonsAlone(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.FollowUp("mine")
	work, err := world.harness.JobsAndMessages(agent.Id())
	if err != nil {
		t.Fatal(err)
	}
	params := &HarnessRunActParams{Agent: agent.Id().String(), Id: work.Queued[0].Id}
	methods := newTestHarnessDaemonMethods(world, map[int64]bool{200: true})
	reply := &HarnessRunActReply{}
	for _, name := range []string{HarnessDaemonMethodJobs, HarnessDaemonMethodJobStop, HarnessDaemonMethodTakeBack} {
		for _, caller := range []*testHarnessCaller{{pid: 200, confirmed: true}, {pid: 100}, {confirmed: true}} {
			if err := caller.call(methods[name], params, reply); !errors.Is(err, ErrHarnessPersonOnly) {
				t.Fatalf("%s of %+v: %v", name, caller, err)
			}
		}
	}
	person := &testHarnessCaller{pid: 100, confirmed: true}
	if err := person.call(methods[HarnessDaemonMethodTakeBack], params, reply); err != nil || reply.State != HarnessRunActReturned || reply.Text != "mine" {
		t.Fatalf("the person's call: %+v, %v", reply, err)
	}
}
