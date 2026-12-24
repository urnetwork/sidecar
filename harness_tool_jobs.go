//go:build !ios_extension && !sidecar_http

// The three job tools address the calling agent's own invocations. A read
// or wait takes only the text the tool made visible to the model. Private
// details and a non-retained final result stay out of every later message.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"time"
)

const (
	HarnessToolJobRead = "job_read"
	HarnessToolJobWait = "job_wait"
	HarnessToolJobStop = "job_stop"

	harnessJobReadSchema = `{"type":"object","properties":{"id":{"type":"string"},"from":{"type":"integer","minimum":1},"lines":{"type":"integer","minimum":1}},"required":["id"],"additionalProperties":false}`
	harnessJobWaitSchema = `{"type":"object","properties":{"ids":{"type":"array","items":{"type":"string"}},"mode":{"type":"string","enum":["any","all"]},"timeout_ms":{"type":"integer","minimum":0}},"required":["ids","mode"],"additionalProperties":false}`
	harnessJobStopSchema = `{"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false}`
)

var errHarnessJobUnknown = errors.New("no job of that id belongs to this agent")

// An optional one-based line range for a job's current output.
type harnessJobReadArgs struct {
	Id    string `json:"id"`
	From  *int   `json:"from,omitempty"`
	Lines *int   `json:"lines,omitempty"`
}

// The caller's ordered set of jobs and its own deadline.
type harnessJobWaitArgs struct {
	Ids       []string `json:"ids"`
	Mode      string   `json:"mode"`
	TimeoutMs *int64   `json:"timeout_ms,omitempty"`
}

// Completed output and remaining ids, preserving request order.
type harnessJobWaitResult struct {
	Settled []*harnessJobView `json:"settled"`
	Working []string          `json:"working"`
}

// Lines are one based. Preserve each selected terminator as the tool emitted it.
func harnessJobLines(text string, from, lines *int) string {
	if from != nil {
		for i := 1; i < *from; i += 1 {
			_, rest, found := strings.Cut(text, "\n")
			if !found {
				return ""
			}
			text = rest
		}
	}
	if lines != nil {
		end := 0
		for range *lines {
			next := strings.IndexByte(text[end:], '\n')
			if next < 0 {
				return text
			}
			end += next + 1
		}
		return text[:end]
	}
	return text
}

// Return a range from the running output or the retained final result.
func harnessJobReadCall(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error) {
	in := &harnessJobReadArgs{}
	if harnessDesignArgs(args, in) != nil || in.Id == "" || in.From != nil && *in.From < 1 || in.Lines != nil && *in.Lines < 1 {
		return nil, errHarnessAgentArguments
	}
	view, untrusted, err := caller.jobs.read(in.Id, false)
	if err != nil {
		return nil, err
	}
	view.SoFar = harnessJobLines(view.SoFar, in.From, in.Lines)
	view.Result = harnessJobLines(view.Result, in.From, in.Lines)
	result, err := harnessJobResult(view, untrusted)
	if err == nil && (view.Status == "done" || view.Status == "stopped") {
		if caller.jobs.consume(view.Job) != nil {
			result.resultOf = []string{view.Call}
		}
	}
	return result, err
}

// Preserve the least trusted contributing output.
func harnessJobResult(view any, untrusted bool) (*HarnessToolResult, error) {
	if untrusted {
		return harnessAgentResult(view, HarnessToolUntrusted)
	}
	return harnessAgentResult(view, HarnessToolTrusted)
}

// Cancel only the caller's job, preserving its available output.
func harnessJobStopCall(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error) {
	var in struct {
		Id string `json:"id"`
	}
	if harnessDesignArgs(args, &in) != nil || in.Id == "" {
		return nil, errHarnessAgentArguments
	}
	view, untrusted, err := caller.jobs.read(in.Id, true)
	if err != nil {
		return nil, err
	}
	return harnessJobResult(view, untrusted)
}

// Stops every job that has not ended, its output so far kept.
func (self *harnessJobs) stop() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, job := range self.idJobs {
		if job.result == nil {
			job.stopped = true
			job.cancel()
		}
	}
}

// Observe and optionally stop one job under its owner's lock.
func (self *harnessJobs) read(id string, stop bool) (*harnessJobView, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	job := self.idJobs[id]
	if job == nil {
		return nil, false, errHarnessJobUnknown
	}
	if stop && job.result == nil {
		job.stopped = true
		job.cancel()
	}
	view, untrusted := job.viewWithLock()
	return view, untrusted, nil
}

// Validate ids and timeout before yielding the parent's slot.
func harnessJobWaitCall(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error) {
	in := &harnessJobWaitArgs{}
	if harnessDesignArgs(args, in) != nil || len(in.Ids) == 0 || in.Mode != "any" && in.Mode != "all" {
		return nil, errHarnessAgentArguments
	}
	seen := map[string]bool{}
	for _, id := range in.Ids {
		if id == "" || seen[id] {
			return nil, errHarnessAgentArguments
		}
		seen[id] = true
	}
	settings := tool.harness.settings
	timeout := settings.AgentWaitTimeout
	if in.TimeoutMs != nil {
		if *in.TimeoutMs < 0 || *in.TimeoutMs > settings.AgentWaitMaxTimeout.Milliseconds() {
			return nil, errHarnessAgentTimeout
		}
		timeout = time.Duration(*in.TimeoutMs) * time.Millisecond
	}
	var result *HarnessToolResult
	var err error
	caller.yieldWorkSlot(ctx, func() {
		result, err = caller.jobs.wait(ctx, caller, call.ToolCallId(), in, timeout)
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return result, err
}

// Install the change notification under the same lock as the snapshot.
// No completion can fall between reading the jobs and starting a wait.
func (self *harnessJobs) snapshot(ids []string) (*harnessJobWaitResult, bool, <-chan struct{}, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	result := &harnessJobWaitResult{Settled: []*harnessJobView{}, Working: []string{}}
	untrusted := false
	for _, id := range ids {
		job := self.idJobs[id]
		if job == nil {
			return nil, false, nil, errHarnessJobUnknown
		}
		if job.result == nil {
			result.Working = append(result.Working, id)
		} else {
			view, taint := job.viewWithLock()
			result.Settled = append(result.Settled, view)
			untrusted = untrusted || taint
		}
	}
	if self.changed == nil {
		self.changed = make(chan struct{})
	}
	return result, untrusted, self.changed, nil
}

// Recheck the ordered set after each completion or deadline.
func (self *harnessJobs) wait(ctx context.Context, caller *harnessAgent, callId string, in *harnessJobWaitArgs, timeout time.Duration) (*HarnessToolResult, error) {
	deadline := caller.harness.clock.Now().Add(timeout)
	expired := timeout <= 0
	for {
		result, untrusted, changed, err := self.snapshot(in.Ids)
		if err != nil {
			return nil, err
		}
		if expired || len(result.Working) == 0 || in.Mode == "any" && len(result.Settled) > 0 {
			answer, err := harnessJobResult(result, untrusted)
			if err == nil {
				for _, view := range result.Settled {
					self.consume(view.Job)
					answer.resultOf = append(answer.resultOf, view.Call)
				}
			}
			return answer, err
		}
		err = caller.harness.Wait(ctx, &HarnessWait{Row: "K-24", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsAgent, On: "requested jobs", AgentId: caller.id, RunId: caller.run.Id(), CallId: callId, Deadline: deadline}, changed, func() error { expired = true; return nil })
		if err != nil {
			return nil, err
		}
	}
}
