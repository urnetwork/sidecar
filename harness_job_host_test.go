//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A job held for a host with room.

import (
	"context"
	"encoding/json"
	"runtime"
	"testing"
	"time"
)

// DUE-18. A shard that finds its host full answers as a queued job at once,
// starts when there is room, and after a memory warning gives its slot back,
// waits, and runs again as the same job.
func TestHarnessJobHeldForHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	world, agent := testHarnessJobWorld(t, &harnessTestTool{name: "another_tool", tier: HarnessToolTierRead}, 1)
	bash := newTestHarnessBashWorld(t, nil, nil)
	log := harnessCollect(t, agent)
	sample := testHarnessHostSample(world.clock, Id{1})
	sample.Load = .95
	source := HarnessHostSource{SidecarId: sample.SidecarId, Local: true, Enclave: true, Allowed: func(context.Context) bool { return true },
		Sample: func(context.Context) (*HarnessHostSample, error) {
			fresh := sample.clone()
			fresh.At = world.clock.Now()
			return &fresh, nil
		}}
	pool, err := NewHarnessHostPool(world.harness.settings.Hosts, world.clock, source)
	if err != nil {
		t.Fatal(err)
	}
	refresh := func() {
		t.Helper()
		if _, err := pool.refresh(ctx, source, false); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	world.harness.hosts = pool
	world.harness.container = bash.container
	agent.profile = HarnessProfileEnclave
	started := make(chan *EnclaveContainerExec, 2)
	bash.container.onExec = func(exec *EnclaveContainerExec) error {
		started <- exec
		return nil
	}
	awaitExec := func(count int) *testHarnessBashProcess {
		t.Helper()
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		// the container lists the process just after it lets the command go on
		for ctx.Err() == nil {
			if _, processes := bash.container.started(); len(processes) == count {
				return processes[count-1]
			}
			runtime.Gosched()
		}
		t.Fatal(ctx.Err())
		return nil
	}
	args := json.RawMessage(`{"command":"cd shards/01 && make test"}`)
	toolCall := &HarnessPiToolCall{Id: "shard", Name: harnessToolBash, Arguments: args}
	result := agent.runJobCall(ctx, toolCall, true, func(ctx context.Context, job *harnessJob) *harnessCallResult {
		call := NewHarnessCall(&HarnessCallArgs{Run: bash.run, AgentName: "builder", Profile: HarnessProfileEnclave, ToolCallId: toolCall.Id, ToolName: harnessToolBash})
		call.job, call.agent = job, agent
		ran, err := harnessRunToolCall(ctx, call, bash.spec, bash.tool, args, nil)
		if err != nil {
			return &harnessCallResult{toolCall: toolCall, isError: true, keep: true, text: err.Error()}
		}
		return &harnessCallResult{toolCall: toolCall, builtIn: true, keep: true, text: ran.result.Text, details: ran.result.Details, untrusted: true}
	})
	var view harnessJobView
	if err := json.Unmarshal(result.details, &view); err != nil || view.Status != "queued" || view.Job == "" {
		t.Fatalf("a shard held for its host answered %s, %v", result.text, err)
	}
	if execs, _ := bash.container.started(); len(execs) != 0 {
		t.Fatal("a shard started past the CPU target")
	}
	status := func(want string) {
		t.Helper()
		for {
			events := log.until(t, HarnessEventJobUpdate)
			var got string
			if events[len(events)-1].Decode("status", &got) && got == want {
				return
			}
		}
	}
	sample.Load = .2
	refresh()
	first := awaitExec(1)
	status("running")
	sample.Pressure = true
	pool.pressure(sample.SidecarId, true)
	status("queued")
	if execs, _ := bash.container.started(); len(execs) != 1 || first.killCount() != 1 {
		t.Fatalf("the warned host kept %d commands", len(execs))
	}
	sample.Pressure = false
	refresh()
	second := awaitExec(2)
	status("running")
	second.exit(0)
	var stop string
	events := log.until(t, HarnessEventJobEnd)
	if !events[len(events)-1].Decode("stopReason", &stop) || stop != "done" {
		t.Fatalf("job end %+v", events[len(events)-1])
	}
	agent.jobs.workers.Wait()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}
