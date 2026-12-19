//go:build !ios_extension && !sidecar_http

// Exercise durable runner claims, missed wakes and their matching terminal outcomes.
package sidecar

import (
	"crypto/sha256"
	"errors"
	"testing"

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
