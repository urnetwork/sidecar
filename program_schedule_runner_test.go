//go:build !ios_extension && !sidecar_http

// Exercise durable runner claims, missed wakes and their matching terminal outcomes.
package sidecar

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A device activation, the named enclave's claim and its finish in
// order of receipt. The reader is free to encounter them in any order.
func testProgramRunnerChain() (*programScheduleCatalog, *programScheduleVersion, *programScheduleVersion, *programScheduleVersion) {
	runner := NewId()
	base := &programScheduleVersion{entryId: NewId(), writer: NewId(), writtenMillis: 100, actionId: make([]byte, sha256.Size),
		body: &protocol.ProgramScheduleBody{
			ScheduleId: NewId().Bytes(), ProgramId: NewId().Bytes(), ApprovalId: NewId().Bytes(), ManifestSha256: make([]byte, sha256.Size), State: programScheduleStateActive,
			RunnerSidecarId: runner.Bytes(), Trigger: "daily 07:00", Zone: "UTC", CatchUpMinutes: 30, PauseLimitMinutes: 60,
		}}
	claim := &programScheduleVersion{entryId: NewId(), writer: runner, enclaveWriter: true, writtenMillis: 200, body: proto.Clone(base.body).(*protocol.ProgramScheduleBody)}
	claim.body.Replaces = base.entryId.Bytes()
	claim.body.LastTimeMillis = 200
	claim.body.LastRunId = NewId().Bytes()
	claim.body.LastOutcome = ProgramScheduleRunning
	done := &programScheduleVersion{entryId: NewId(), writer: runner, enclaveWriter: true, writtenMillis: 201, body: proto.Clone(claim.body).(*protocol.ProgramScheduleBody)}
	done.body.Replaces = claim.entryId.Bytes()
	done.body.LastOutcome = ProgramScheduleCompleted
	catalog := &programScheduleCatalog{complete: true, versions: []*programScheduleVersion{done, base, claim}}
	return catalog, base, claim, done
}

// A replacement, even one of the same sponsor, may not write under
// the old runner's approval. Claims and results cannot edit any term.
func TestProgramScheduleRunnerClaimAndOutcome(t *testing.T) {
	catalog, _, _, done := testProgramRunnerChain()
	history, err := catalog.history()
	if err != nil || history.heads[recordIdOf(done.body.GetScheduleId())] != done {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*programScheduleVersion, *programScheduleVersion, *programScheduleVersion){
		"writer":            func(base, claim, done *programScheduleVersion) { claim.writer = NewId() },
		"replacement":       func(base, claim, done *programScheduleVersion) { done.writer = NewId() },
		"approval":          func(base, claim, done *programScheduleVersion) { claim.body.ApprovalId = NewId().Bytes() },
		"runner activation": func(base, claim, done *programScheduleVersion) { base.enclaveWriter = true },
		"no signed action":  func(base, claim, done *programScheduleVersion) { base.actionId = nil },
		"action":            func(base, claim, done *programScheduleVersion) { done.actionId = make([]byte, sha256.Size) },
		"run":               func(base, claim, done *programScheduleVersion) { done.body.LastRunId = NewId().Bytes() },
		"scope":             func(base, claim, done *programScheduleVersion) { done.body.NarrowedScopeJson = []byte("{}") },
		"pause limit":       func(base, claim, done *programScheduleVersion) { done.body.PauseLimitMinutes++ },
		"turn off":          func(base, claim, done *programScheduleVersion) { done.body.State = programScheduleStateOff },
		"manifest":          func(base, claim, done *programScheduleVersion) { done.body.ManifestSha256[0]++ },
		"skip and finish":   func(base, claim, done *programScheduleVersion) { claim.body.LastOutcome = ProgramScheduleSkippedLate },
		"second claim": func(base, claim, done *programScheduleVersion) {
			done.body.LastOutcome = ProgramScheduleRunning
			done.body.LastTimeMillis++
			done.body.LastRunId = NewId().Bytes()
		},
	} {
		catalog, base, claim, done := testProgramRunnerChain()
		change(base, claim, done)
		if _, err := catalog.history(); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
			t.Errorf("%s accepted, error %v", name, err)
		}
	}
}

// A skip while the previous run is active still permits that run's
// remaining work. Its final result closes only that claim.
func TestProgramScheduleRunnerActiveThroughSkip(t *testing.T) {
	catalog, _, claim, done := testProgramRunnerChain()
	skip := &programScheduleVersion{entryId: NewId(), writer: claim.writer, enclaveWriter: true, writtenMillis: 202, body: proto.Clone(claim.body).(*protocol.ProgramScheduleBody)}
	skip.body.Replaces = claim.entryId.Bytes()
	skip.body.LastOutcome = ProgramScheduleSkippedBusy
	skip.body.LastTimeMillis = 202
	done.body.Replaces = skip.entryId.Bytes()
	done.body.LastTimeMillis = 202
	done.writtenMillis = 203
	catalog.versions = append(catalog.versions, skip)
	history, err := catalog.history()
	if err != nil {
		t.Fatal(err)
	}
	run := recordIdOf(claim.body.GetLastRunId())
	if !history.running(skip, claim.writer, run) || history.running(skip, NewId(), run) || history.running(skip, claim.writer, NewId()) || history.running(done, claim.writer, run) {
		t.Fatal("running claim did not follow its writer and last result")
	}
	claim.writer = NewId()
	if history.running(skip, skip.writer, run) {
		t.Fatal("accepted another writer's claim")
	}
}

// A person's Run on the runner's chain: a claim at the old time under its own run id, and an end that leaves the time.
func testProgramPersonalChain() (*programScheduleCatalog, *programScheduleVersion, *programScheduleVersion, *programScheduleVersion) {
	catalog, _, _, last := testProgramRunnerChain()
	claim := &programScheduleVersion{entryId: NewId(), writer: last.writer, enclaveWriter: true, writtenMillis: 300, body: proto.Clone(last.body).(*protocol.ProgramScheduleBody)}
	claim.body.Replaces = last.entryId.Bytes()
	claim.body.LastOutcome = ProgramScheduleRunning
	claim.body.LastRunId = programPersonalRunId(claim.body).Bytes()
	done := &programScheduleVersion{entryId: NewId(), writer: last.writer, enclaveWriter: true, writtenMillis: 301, body: proto.Clone(claim.body).(*protocol.ProgramScheduleBody)}
	done.body.Replaces = claim.entryId.Bytes()
	done.body.LastOutcome = ProgramScheduleCompleted
	catalog.versions = append(catalog.versions, done, claim)
	return catalog, last, claim, done
}

// Whoever replays the history knows a person's Run by its run id (QD-2149). A claim that merely leaves the time alone,
// one made for another entry and one beside a run still going refuse the history, and so does an end that moves the
// trigger's clock.
func TestProgramScheduleRunnerPersonalClaim(t *testing.T) {
	catalog, _, claim, done := testProgramPersonalChain()
	history, err := catalog.history()
	if err != nil || history.heads[recordIdOf(done.body.GetScheduleId())] != done || !history.running(claim, claim.writer, recordIdOf(claim.body.GetLastRunId())) {
		t.Fatal("the person's Run did not replay", err)
	}
	if count, busy, err := history.usage(recordIdOf(done.body.GetProgramId()), time.UnixMilli(302), nil); err != nil || busy || count != 2 {
		t.Fatalf("the day counts %d runs, busy %t, %v", count, busy, err)
	}
	for name, change := range map[string]func(last, claim, done *programScheduleVersion){
		"unchanged time alone": func(last, claim, done *programScheduleVersion) {
			claim.body.LastRunId = NewId().Bytes()
			done.body.LastRunId = claim.body.GetLastRunId()
		},
		"another entry's run": func(last, claim, done *programScheduleVersion) {
			other := proto.Clone(claim.body).(*protocol.ProgramScheduleBody)
			other.Replaces = NewId().Bytes()
			claim.body.LastRunId = programPersonalRunId(other).Bytes()
			done.body.LastRunId = claim.body.GetLastRunId()
		},
		"beside another run": func(last, claim, done *programScheduleVersion) {
			last.body.LastOutcome = ProgramScheduleSkippedBusy
			for _, row := range []*programScheduleVersion{last, claim, done} {
				row.body.LastTimeMillis = 250
			}
		},
		"another writer": func(last, claim, done *programScheduleVersion) { claim.writer = NewId() },
		"an end that moves the clock": func(last, claim, done *programScheduleVersion) {
			done.body.LastTimeMillis++
		},
	} {
		catalog, last, claim, done := testProgramPersonalChain()
		change(last, claim, done)
		if _, err := catalog.history(); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
			t.Errorf("%s accepted, error %v", name, err)
		}
	}
}

// A run may outlive the approval it was claimed under. Its own runner still ends it, where the new approval names that
// runner too, and one that has another runner now holds nothing back.
func TestProgramScheduleRunnerEndsAcrossAnApproval(t *testing.T) {
	chain := func(change func(approved, done *programScheduleVersion)) (*programScheduleCatalog, *programScheduleVersion) {
		catalog, _, claim, done := testProgramRunnerChain()
		approved := &programScheduleVersion{entryId: NewId(), writer: NewId(), writtenMillis: 201, actionId: make([]byte, sha256.Size), body: proto.Clone(claim.body).(*protocol.ProgramScheduleBody)}
		approved.body.Replaces, approved.body.ApprovalId = claim.entryId.Bytes(), NewId().Bytes()
		done.body.Replaces, done.body.ApprovalId, done.writtenMillis = approved.entryId.Bytes(), approved.body.ApprovalId, 202
		change(approved, done)
		catalog.versions = append(catalog.versions, approved)
		return catalog, approved
	}
	catalog, approved := chain(func(approved, done *programScheduleVersion) {})
	history, err := catalog.history()
	if err != nil {
		t.Fatal("a run its approval's change found going can't end", err)
	}
	program, now := recordIdOf(approved.body.GetProgramId()), time.UnixMilli(203)
	if count, active, err := history.usage(program, now, nil); err != nil || count != 1 || active {
		t.Fatal("after its end", count, active, err)
	}
	for name, change := range map[string]func(approved, done *programScheduleVersion){
		"another writer": func(approved, done *programScheduleVersion) { done.writer = NewId() },
		"another run":    func(approved, done *programScheduleVersion) { done.body.LastRunId = NewId().Bytes() },
		"another runner": func(approved, done *programScheduleVersion) {
			approved.body.RunnerSidecarId = NewId().Bytes()
			done.writer, done.body.RunnerSidecarId = recordIdOf(approved.body.RunnerSidecarId), approved.body.RunnerSidecarId
		},
	} {
		catalog, _ := chain(change)
		if _, err := catalog.history(); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
			t.Errorf("%s ended it, error %v", name, err)
		}
	}
	// still going: it holds back the next run only while its runner may go on with it
	for name, want := range map[string]bool{"same runner": true, "another runner": false, "off": false} {
		catalog, approved := chain(func(approved, done *programScheduleVersion) {
			switch name {
			case "another runner":
				approved.body.RunnerSidecarId = NewId().Bytes()
			case "off":
				approved.body.State = programScheduleStateOff
			}
		})
		catalog.versions = slices.DeleteFunc(catalog.versions, func(version *programScheduleVersion) bool {
			return version.body.GetLastOutcome() == ProgramScheduleCompleted
		})
		history, err := catalog.history()
		if err != nil {
			t.Fatal(name, err)
		}
		if count, active, err := history.usage(recordIdOf(approved.body.GetProgramId()), now, nil); err != nil || count != 1 || active != want {
			t.Fatal(name, count, active, err)
		}
		runner := recordIdOf(approved.body.GetRunnerSidecarId())
		if claim := history.unended(approved, runner); (claim != nil) != want || history.unended(approved, NewId()) != nil {
			t.Fatal(name, "its end is wanted of", claim)
		}
	}
}

// Every order of versions, a version's place in the vault being its writer's own.
func testProgramVersionOrders(versions []*programScheduleVersion) [][]*programScheduleVersion {
	if len(versions) == 0 {
		return [][]*programScheduleVersion{nil}
	}
	orders := [][]*programScheduleVersion{}
	for i, first := range versions {
		for _, rest := range testProgramVersionOrders(slices.Delete(slices.Clone(versions), i, i+1)) {
			orders = append(orders, append([]*programScheduleVersion{first}, rest...))
		}
	}
	return orders
}

// A person changes a schedule on one device while its runner writes on another, and neither has read the other's version. The
// person's change stands over that run, and the run's end over the claim. No schedule of the vault is lost with it.
func TestProgramScheduleChangeBesideTheRunnersClaim(t *testing.T) {
	after := func(previous *programScheduleVersion, change func(version *programScheduleVersion)) *programScheduleVersion {
		version := &programScheduleVersion{entryId: NewId(), writer: NewId(), writtenMillis: 202, body: proto.Clone(previous.body).(*protocol.ProgramScheduleBody)}
		version.body.Replaces = previous.entryId.Bytes()
		change(version)
		return version
	}
	off := func(version *programScheduleVersion) { version.body.State = programScheduleStateOff }
	approve := func(version *programScheduleVersion) {
		version.actionId, version.body.State, version.body.ApprovalId = make([]byte, sha256.Size), programScheduleStateActive, NewId().Bytes()
	}
	for _, c := range []struct {
		name string
		// what the vault has beside the activation and the claim, the last one being the schedule's newest
		more    func(base, claim, done *programScheduleVersion) []*programScheduleVersion
		state   uint32
		outcome string
	}{
		{name: "off beside the claim", state: programScheduleStateOff, outcome: ProgramScheduleRunning,
			more: func(base, claim, done *programScheduleVersion) []*programScheduleVersion {
				return []*programScheduleVersion{after(base, off)}
			}},
		{name: "off beside the claim and its end", state: programScheduleStateOff, outcome: ProgramScheduleCompleted,
			more: func(base, claim, done *programScheduleVersion) []*programScheduleVersion {
				return []*programScheduleVersion{done, after(base, off)}
			}},
		{name: "off beside the end", state: programScheduleStateOff, outcome: ProgramScheduleCompleted,
			more: func(base, claim, done *programScheduleVersion) []*programScheduleVersion {
				return []*programScheduleVersion{done, after(claim, off)}
			}},
		{name: "off beside the claim, then the end", state: programScheduleStateOff, outcome: ProgramScheduleCompleted,
			more: func(base, claim, done *programScheduleVersion) []*programScheduleVersion {
				turned := after(base, off)
				// a member's own device ends its run on what it has read by then
				claim.enclaveWriter, done.enclaveWriter = false, false
				done.body.Replaces, done.body.State = turned.entryId.Bytes(), programScheduleStateOff
				return []*programScheduleVersion{turned, done}
			}},
		{name: "a new approval beside the claim", state: programScheduleStateActive, outcome: ProgramScheduleRunning,
			more: func(base, claim, done *programScheduleVersion) []*programScheduleVersion {
				return []*programScheduleVersion{after(base, approve)}
			}},
		{name: "a new approval beside the claim, then the end", state: programScheduleStateActive, outcome: ProgramScheduleCompleted,
			more: func(base, claim, done *programScheduleVersion) []*programScheduleVersion {
				approved := after(base, approve)
				done.body.Replaces, done.body.ApprovalId = approved.entryId.Bytes(), approved.body.ApprovalId
				return []*programScheduleVersion{approved, done}
			}},
		{name: "off and approved again by a device that has read no claim", state: programScheduleStateActive, outcome: ProgramScheduleRunning,
			more: func(base, claim, done *programScheduleVersion) []*programScheduleVersion {
				turned := after(base, off)
				return []*programScheduleVersion{turned, after(turned, approve)}
			}},
	} {
		catalog, base, claim, done := testProgramRunnerChain()
		more := c.more(base, claim, done)
		newest := more[len(more)-1]
		_, other, _, _ := testProgramRunnerChain()
		for _, order := range testProgramVersionOrders(append([]*programScheduleVersion{base, claim}, more...)) {
			catalog.versions = append([]*programScheduleVersion{other}, order...)
			history, err := catalog.history()
			if err != nil {
				t.Fatalf("%s: no schedule of the vault opens: %v", c.name, err)
			}
			head := history.heads[recordIdOf(base.body.GetScheduleId())]
			if head.entryId != newest.entryId || head.body.GetState() != c.state || head.body.GetLastOutcome() != c.outcome ||
				recordIdOf(head.body.GetLastRunId()) != recordIdOf(claim.body.GetLastRunId()) {
				t.Fatalf("%s: the schedule stands as %v", c.name, head.body)
			}
			if history.heads[recordIdOf(other.body.GetScheduleId())] != other {
				t.Fatalf("%s: the other schedule is lost", c.name)
			}
			want := c.state == programScheduleStateActive && c.outcome == ProgramScheduleRunning
			if count, active, err := history.usage(recordIdOf(base.body.GetProgramId()), time.UnixMilli(203), nil); err != nil || count != 1 || active != want {
				t.Fatalf("%s: %d runs, one going %t, %v", c.name, count, active, err)
			}
		}
	}

	// neither says which of the two stands
	for name, more := range map[string]func(base, claim *programScheduleVersion) []*programScheduleVersion{
		"two changes": func(base, claim *programScheduleVersion) []*programScheduleVersion {
			return []*programScheduleVersion{after(base, off), after(base, approve)}
		},
		"two claims": func(base, claim *programScheduleVersion) []*programScheduleVersion {
			return []*programScheduleVersion{claim, after(base, func(version *programScheduleVersion) {
				version.writer, version.enclaveWriter, version.body.LastTimeMillis = claim.writer, true, 201
				version.body.LastRunId, version.body.LastOutcome = NewId().Bytes(), ProgramScheduleRunning
			})}
		},
		"a change that tells of another run": func(base, claim *programScheduleVersion) []*programScheduleVersion {
			return []*programScheduleVersion{claim, after(base, func(version *programScheduleVersion) {
				off(version)
				version.body.LastTimeMillis, version.body.LastRunId, version.body.LastOutcome = 200, NewId().Bytes(), ProgramScheduleRunning
			})}
		},
	} {
		catalog, base, claim, _ := testProgramRunnerChain()
		catalog.versions = append([]*programScheduleVersion{base}, more(base, claim)...)
		if _, err := catalog.history(); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
