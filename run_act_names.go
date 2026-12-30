//go:build !ios_extension && !sidecar_http

// What the person does to one thing inside a run that goes on (DESIGN-COMPUTE §7.10; DESIGN-UI T25): stop one job of it, and take back a
// message of theirs that the model has not been given. The names and shapes are here, without the harness, so that every build of the sdk
// that shows a run has them; harness_run_act.go does it. The extension's Worker shows none (§15.4).
package sidecar

import (
	"errors"
)

// The daemon's three methods, which take the person's app or terminal and never a program that an agent runs.
const (
	HarnessDaemonMethodJobs     = "harness.jobs"
	HarnessDaemonMethodJobStop  = "harness.job_stop"
	HarnessDaemonMethodTakeBack = "harness.take_back"
)

// How a message waits (HarnessQueuedMessage.How).
const (
	// for the agent's next step
	HarnessQueuedSteer = "steer"
	// until the agent has no other work
	HarnessQueuedFollowUp = "follow_up"
)

// What became of it (HarnessRunActReply.State).
const (
	// the job is told to stop, or was before; its own end says when it did
	HarnessRunActStopping = "stopping"
	// the job had ended by itself
	HarnessRunActEnded = "ended"
	// the message is the person's again
	HarnessRunActReturned = "returned"
	// the model was given the message before
	HarnessRunActTaken = "taken"
)

var (
	// The act names no job or no message of this agent that a person has a part in.
	ErrHarnessRunActRefused = errors.New("this agent has no such job, or no such message of yours")
	// The other device is from before it.
	ErrHarnessRunActOutdated = errors.New("the other device needs an update before one job of a session there can be stopped, or a message taken back, from here")
)

// A job of an agent that has not ended.
type HarnessJobRow struct {
	Job  string `json:"job"`
	Call string `json:"call"`
	Tool string `json:"tool"`
	// queued, running or stopping
	Status string `json:"status"`
	// how long it has run, 0 while it is queued
	ElapsedMillis int64 `json:"elapsed_ms"`
}

// A message that an agent has not been given.
type HarnessQueuedMessage struct {
	Id string `json:"id"`
	// HarnessQueuedSteer or HarnessQueuedFollowUp
	How  string `json:"how"`
	Text string `json:"text"`
	// the person wrote it, so they can take it back. Any other is an agent's, a schedule's or another member's
	Mine bool `json:"mine,omitempty"`
}

// What of an agent's run can be stopped or taken back now.
type HarnessRunWork struct {
	Jobs   []*HarnessJobRow        `json:"jobs"`
	Queued []*HarnessQueuedMessage `json:"queued"`
}

// The params of the three methods: Id is the job's or the message's, "" for HarnessDaemonMethodJobs.
type HarnessRunActParams struct {
	Network string `json:"network,omitempty"`
	Agent   string `json:"agent"`
	Id      string `json:"id,omitempty"`
}

// The answer to an act on a running job or waiting message: what became of it, and the text of a message taken back.
type HarnessRunActReply struct {
	State string `json:"state"`
	// of a message taken back
	Text string `json:"text,omitempty"`
}
