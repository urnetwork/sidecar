//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
	"time"
)

// The label is not a link. An exact run and agent can only come from current work.
func TestThreadReviewRunWorkAddress(t *testing.T) {
	settings := DefaultThreadSettings()
	run, agent := NewId(), NewId()
	stamp := time.Unix(1_800_000_000, 0)
	for _, mode := range []string{"current", "unverified", "pending", "flagged", "forked", "question", "no run", "no agent", "typed", "display only"} {
		work := &Thread{Id: NewId(), Found: true, Kind: ThreadKindWork, What: ThreadWhatChildBranch, State: ThreadStateOpen,
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent}, Title: "Run " + run.String(),
			WaitsOn: ThreadWaitsOnPerson, OpenedMillis: stamp.UnixMilli(), ActivityMillis: stamp.UnixMilli()}
		v := &ThreadVersion{EntryId: NewId(), Thread: work}
		switch mode {
		case "unverified":
			work.Unverified = true
		case "pending":
			v.Pending = true
		case "flagged":
			v.Flagged = true
		case "forked":
			v.Forked = true
		case "question":
			work.Kind = ThreadKindQuestion
		case "no run":
			work.Source.RunId = nil
		case "no agent":
			work.Source.AgentId = nil
		case "typed":
			work.Found = false
		case "display only":
			work.Source.Kind = ThreadSourceSession
		}
		row := threadReviewOf(v, stamp, settings)
		if mode == "current" {
			if row.SourceRunId != run.String() || row.SourceAgentId != agent.String() {
				t.Fatal("lost the observed address")
			}
		} else if row.SourceRunId != "" || row.SourceAgentId != "" {
			t.Fatal(mode, "supplied an address")
		}
	}
}
