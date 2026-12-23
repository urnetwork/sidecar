package harnesswaits

import (
	"slices"
	"testing"
)

// Each way a wait and its row can differ is told by the row and the call, a comparison with a row keeps none from being
// stale, and a row with no deadline says why.
func TestFindings(t *testing.T) {
	rows := []*Row{
		{Id: "K-1", Wait: "a job", Holds: "the agent", Deadline: "its timeout", Default: "returns those ended", Cause: "job"},
		{Id: "K-2", Wait: "a person", Holds: "the call, parked", Deadline: "none: the person's pace", Cause: "person"},
		{Id: "K-3", Wait: "a build", Holds: "the build", Deadline: "none: it is not a run's", Cause: CauseOutside},
	}
	const job = `_ = &HarnessWait{Row: "K-1", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsAgent, On: "jobs", Deadline: at}`
	const person = `_ = &HarnessWait{Row: "K-2", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "you"}`
	for _, sample := range []struct {
		name  string
		body  string
		calls []string
		stale []string
	}{
		{name: "matched", body: job + "\n" + person},
		{name: "cause", body: `_ = &HarnessWait{Row: "K-1", Cause: HarnessWaitStore, Holds: HarnessWaitHoldsAgent, On: "jobs", Deadline: at}` + "\n" + person,
			calls: []string{"harness_a.go:3: K-1 has cause store, want job"}},
		{name: "holds", body: `_ = &HarnessWait{Row: "K-1", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsRun, On: "jobs", Deadline: at}` + "\n" + person,
			calls: []string{"harness_a.go:3: K-1 cannot hold run: it holds the agent"}},
		{name: "deadline", body: `_ = &HarnessWait{Row: "K-1", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsAgent, On: "jobs"}` + "\n" + person,
			calls: []string{"harness_a.go:3: K-1 needs a deadline: its timeout"}},
		{name: "default", body: `_ = &HarnessWait{Row: "K-1", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsAgent, On: "jobs", Deadline: at, Default: "goes on"}` + "\n" + person,
			calls: []string{`harness_a.go:3: K-1 has default "goes on", want "returns those ended"`}},
		{name: "a computed default", body: `_ = &HarnessWait{Row: "K-1", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsAgent, On: "jobs", Deadline: at, Default: outcome}` + "\n" + person,
			calls: []string{`harness_a.go:3: K-1 has default "words the code computes", want "returns those ended"`}},
		{name: "left out", body: `_ = &HarnessWait{Row: "K-1", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsAgent, Deadline: at}` + "\n" + person,
			calls: []string{"harness_a.go:3: a wait must name Cause, Holds and On; it leaves out On"}},
		{name: "only compared", body: person + "\n" + `if w.Row == "K-1" { return }` + "\n" + `switch w.Row { case "K-1": return }`,
			stale: []string{"Appendix K's K-1 is stale: no wait of the code names it (a job)"}},
		{name: "chosen as it runs", body: person + "\n" + `row := "K-1"; _ = row`},
		{name: "no row", body: job + "\n" + person + "\n" + `if w.Row == "K-3" { return }`,
			calls: []string{"harness_a.go:5:13: K-3 is no row of a run's work in Appendix K"}},
	} {
		code, err := ReadCode(map[string][]byte{"harness_a.go": []byte("package sidecar\nfunc wait() {\n" + sample.body + "\n}\n")})
		if err != nil {
			t.Fatalf("%s: %v", sample.name, err)
		}
		if findings := CallFindings(rows, code); !slices.Equal(findings, sample.calls) {
			t.Errorf("%s: the calls are found as %q, want %q", sample.name, findings, sample.calls)
		}
		if findings := StaleFindings(rows, code, nil); !slices.Equal(findings, sample.stale) {
			t.Errorf("%s: the rows are found as %q, want %q", sample.name, findings, sample.stale)
		}
	}
	code, err := ReadCode(map[string][]byte{"harness_a.go": []byte("package sidecar\nfunc wait() {\n" + job + "\n" + person + "\n}\n")})
	if err != nil {
		t.Fatal(err)
	}
	if findings := StaleFindings(rows, code, map[string]string{"K-2": "§1", "K-9": "§2"}); len(findings) != 2 {
		t.Errorf("a listed row the code names and one the register lacks are found as %q", findings)
	}
	rows[1].Deadline = "none"
	if findings := RowFindings(rows); !slices.Equal(findings, []string{`Appendix K's K-2 has no deadline and does not say why: "none"`}) {
		t.Errorf("a row with no reason is found as %q", findings)
	}
}

// What a wait may hold is what its row's cell holds; a cell that holds none of the four names a call, and what a cell
// says it never holds is not held.
func TestRowAllows(t *testing.T) {
	for _, sample := range []struct {
		holds   string
		allowed []string
	}{
		{holds: "the call, its verification", allowed: []string{"call"}},
		{holds: "the run's agents on that plan; for a mentor's plan, the consult's call alone", allowed: []string{"agent", "call", "run"}},
		{holds: "nothing of the sender's: the message", allowed: []string{"call"}},
		{holds: "the versions, never the agent, which reads the last version", allowed: []string{"call"}},
		{holds: "the restart", allowed: []string{"call"}},
		{holds: "the session", allowed: []string{"session"}},
		{holds: "the import's turn", allowed: []string{"agent"}},
	} {
		row := &Row{Id: "K-1", Holds: sample.holds}
		allowed := []string{}
		for _, holds := range []string{"agent", "call", "run", "session"} {
			if row.Allows(holds) {
				allowed = append(allowed, holds)
			}
		}
		if !slices.Equal(allowed, sample.allowed) {
			t.Errorf("%q lets a wait hold %q, want %q", sample.holds, allowed, sample.allowed)
		}
	}
	for deadline, event := range map[string]bool{"the catalog's fetch": true, "the call in flight's end": true, "the fetch's own limit": false, "20 s": false} {
		if (&Row{Deadline: deadline}).EventDeadline() != event {
			t.Errorf("%q is read as another event's end: %t", deadline, !event)
		}
	}
}
