//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"slices"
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

// THR-4. Work judged by remote-tracking refs says how old they were, and a worktree under a temporary folder that it is
// at risk. Work the host's own heads judged says neither, and closed work no longer rests on the refs.
func TestThreadReviewSaysHowOldItsRefsAreAndWhatIsAtRisk(t *testing.T) {
	settings := DefaultThreadSettings()
	now := time.Unix(1_800_000_000, 0)
	row := func(state ThreadState, where ThreadWhere) *ThreadReviewRow {
		thread := &Thread{Id: NewId(), Kind: ThreadKindWork, What: ThreadWhatUnmerged, State: state, Title: "login: 1 commit not in main",
			Source: ThreadSource{Kind: ThreadSourceSession, Harness: "claude", Session: "s1"}, Where: where, WaitsOn: ThreadWaitsOnPerson}
		if !state.Counted() {
			thread.Close = &ThreadClose{By: ThreadCloserEvidence, AtMillis: now.UnixMilli(), Evidence: ThreadEvidenceReachable}
		}
		return threadReviewOf(&ThreadVersion{EntryId: NewId(), Thread: thread}, now, settings)
	}
	stale := now.Add(-72 * time.Hour).UnixMilli()
	for _, one := range []struct {
		name  string
		state ThreadState
		where ThreadWhere
		age   time.Duration
		marks []string
	}{
		{name: "the host's heads", state: ThreadStateOpen, where: ThreadWhere{Branch: "login"}, marks: []string{}},
		{name: "refs of three days ago", state: ThreadStateOpen, where: ThreadWhere{Branch: "login", RefsReadMillis: stale}, age: 72 * time.Hour,
			marks: []string{"remote refs read 3d ago"}},
		{name: "refs of a clock that is ahead", state: ThreadStateOpen, where: ThreadWhere{Branch: "login", RefsReadMillis: now.Add(time.Hour).UnixMilli()},
			age: time.Millisecond, marks: []string{"remote refs read 0m ago"}},
		{name: "a temporary folder", state: ThreadStateOpen, where: ThreadWhere{Worktree: "/tmp/try", AtRisk: true}, marks: []string{"at risk in a temporary folder"}},
		{name: "closed", state: ThreadStateFinished, where: ThreadWhere{Branch: "login", RefsReadMillis: stale}, marks: []string{}},
	} {
		if shown := row(one.state, one.where); shown == nil || shown.RefsAgeMillis != one.age.Milliseconds() || !slices.Equal(shown.Marks(), one.marks) {
			t.Errorf("%s reads %+v", one.name, shown)
		}
	}
}

// IMP-9. Work on a branch of the person's store says what brings the branch to their own clone, until it is closed. A
// repository of a folder or a host has no such line, nor has a branch whose name a shell would read as more than a name.
func TestThreadReviewGetsTheBranch(t *testing.T) {
	now, runId, agentId := time.Unix(1_800_000_000, 0), NewId(), NewId()
	const branch = "ur/stackpack/limits"
	for _, one := range []struct {
		name  string
		what  ThreadWhat
		where ThreadWhere
		state ThreadState
		want  string
	}{
		{name: "a pushed branch", what: ThreadWhatChildBranch, where: ThreadWhere{Repository: "ur://acme/api", Branch: branch}, state: ThreadStateOpen, want: "git fetch ur://acme/api refs/heads/" + branch},
		{name: "its pull request", what: ThreadWhatPullRequest, where: ThreadWhere{Repository: "ur://acme/api", Branch: branch}, state: ThreadStateOpen, want: "git fetch ur://acme/api refs/heads/" + branch},
		{name: "a finished one", what: ThreadWhatChildBranch, where: ThreadWhere{Repository: "ur://acme/api", Branch: branch}, state: ThreadStateFinished, want: ""},
		{name: "a worktree's", what: ThreadWhatWorktree, where: ThreadWhere{Repository: "ur://acme/api", Branch: branch}, state: ThreadStateOpen, want: ""},
		{name: "a folder's", what: ThreadWhatChildBranch, where: ThreadWhere{Repository: "/src/api", Branch: branch}, state: ThreadStateOpen, want: ""},
		{name: "a shell's words", what: ThreadWhatChildBranch, where: ThreadWhere{Repository: "ur://acme/api", Branch: "ur/stackpack/$(id)"}, state: ThreadStateOpen, want: ""},
	} {
		thread := &Thread{Id: NewId(), Kind: ThreadKindWork, What: one.what, State: one.state, Title: "Import stackpack", Where: one.where,
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &runId, AgentId: &agentId}, WaitsOn: ThreadWaitsOnPerson}
		if !one.state.Counted() {
			thread.Close = &ThreadClose{By: ThreadCloserEvidence, AtMillis: now.UnixMilli(), Evidence: ThreadEvidenceReachable}
		}
		row := threadReviewOf(&ThreadVersion{EntryId: NewId(), Thread: thread}, now, DefaultThreadSettings())
		if row == nil || row.Fetch != one.want || slices.Contains(row.Marks(), "get the branch: "+one.want) != (one.want != "") {
			t.Errorf("%s reads %+v", one.name, row)
		}
	}
}
