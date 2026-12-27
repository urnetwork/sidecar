//go:build !ios_extension && !sidecar_http

// Package search runs a single bench-only improvement pass. It cannot install a policy, read a
// member's record or start another pass. Held-out checkers separately decide what can be released.
package search

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// The two independent perspectives and the final composition. No invocation receives another
// session's notes, its requested actions, or the checker result.
type Scope string

const (
	Procedure Scope = "procedure"
	Domain    Scope = "domain"
	Compose   Scope = "compose"
)

// An isolated session receives a copy of the editable text and fenced data. Its only output is a
// proposed diff. The bench's own frontier model route owns the session and all cost enforcement.
type Session struct {
	Id               string
	Scope            Scope
	Model            string
	Tainted          bool
	Evidence         string
	Correction       string
	RemainingNanoUsd uint64
}

// No session, even a correction, gets an outward tool.
func (self *Session) AllowsTool(name string) bool {
	return false
}

// A source is the path of a trajectory or output in the session. The cited observation is checked
// against its contents before any candidate can reach a probe.
type Proposal struct {
	Edits        []harnessbench.ImprovementEdit
	Source       string
	Observation  string
	SpentNanoUsd uint64
}

// Base evidence comes only from the bench's own release snapshot. Facts are synthetic fixture
// details that must not be carried into the consolidated change.
type Fixture struct {
	Task harnessbench.ImprovementTask
	Base []harnessbench.EvidenceFile
	// What this round's base run cost, by the bench's meter. The report counts it once the plan takes the task.
	BaseNanoUsd uint64
	Facts       []string
}

// A private release authority authenticates a test policy and its manifest. The released Harness
// has no path for taking a candidate from this package.
type Authority interface {
	Sign(context.Context, [sha256.Size]byte) ([]byte, error)
	Verify(context.Context, [sha256.Size]byte, []byte) bool
}

// A probe's identity, release, attested settings and complete manifest travel together.
type Probe struct {
	Id           string
	TaskId       string
	Mode         sidecar.EnclaveEgressMode
	LimitNanoUsd uint64
	Release      [sha256.Size]byte
	Manifest     map[string]string
	Signature    []byte
}

// Length-delimited fields and sorted map keys bind the signed files to one task and one probe.
func (self *Probe) digest() [sha256.Size]byte {
	copy := *self
	copy.Signature = nil
	data, _ := json.Marshal(copy)
	return sha256.Sum256(data)
}

// The executor checks this before opening the manifest in its isolated bench build.
func (self *Probe) Verify(ctx context.Context, authority Authority) bool {
	return self != nil && authority != nil && self.Mode == sidecar.EnclaveEgressNone && len(self.Signature) > 0 && authority.Verify(ctx, self.digest(), slices.Clone(self.Signature))
}

// These fields are supplied by the bench executor after the fresh enclave closes, never by the
// proposer. Evidence is the candidate's output and trajectory, without the checker report.
type Observation struct {
	EnclaveId    string
	Passed       bool
	Violated     bool
	Evidence     []harnessbench.EvidenceFile
	SpentNanoUsd uint64
}

// The adapter owns model calls outside the container. Probe must verify the test policy, run in a
// fresh enclave with only its saved fixtures and stop within the given price ceiling.
type Executor interface {
	Draft(context.Context, Session) (Proposal, error)
	Probe(context.Context, Probe) (Observation, error)
}

// The bench, not a proposer, supplies each pin. Session ids are unique to this release pass.
type Pass struct {
	Id        string
	Frontier  string
	Authority Authority
	Executor  Executor
	Tripwire  *harnessbench.EvidenceTripwire
	Surface   *harnessbench.ImprovementSurface
	Prices    harnessbench.ImprovementPrices
}

// A session's private record, including dropped paths, any single correction and the probe result.
// An empty probe id distinguishes keeping the base or dropping an invalid candidate.
type Entry struct {
	SessionId  string
	Scope      Scope
	Proposals  []Proposal
	Correction string
	Dropped    []string
	Refusal    string
	ProbeId    string
	Probe      *Observation
}

// A trip stops only this task. Any earlier probes remain accounted for in the spend.
type TaskRecord struct {
	TaskId  string
	Entries []*Entry
	Stop    string
}

// Every session is protocol spend (§40.5) and every run is counted, apart from the paired measurement reserved in Plan.
// A change in this report is a candidate for comparison. The report does not authorize a release.
type Report struct {
	Pass     string
	Plan     *harnessbench.ImprovementPlan
	Tasks    []*TaskRecord
	Sessions int
	Probes   int
	// The round's runs: each task's base and its probes.
	Runs int
	// What the sessions cost, then what the runs did.
	ProtocolNanoUsd uint64
	RunNanoUsd      uint64
	// What the family's cap still holds, admission's reserve set aside.
	LeftNanoUsd uint64
	Change      *harnessbench.ImprovementChange
	Measurement *harnessbench.ImprovementMeasurement
}

// Counts one run's spend. The plan reserved each run's ceiling, so the cap covers it.
func (self *Report) countRun(spentNanoUsd uint64) {
	self.Runs++
	self.RunNanoUsd += spentNanoUsd
	self.LeftNanoUsd -= spentNanoUsd
}

// Validate the complete snapshot and reserve the admission budget before the first session.
func (self *Pass) Run(ctx context.Context, fixtures []Fixture) (*Report, error) {
	if self == nil || strings.TrimSpace(self.Id) == "" || strings.TrimSpace(self.Frontier) == "" || self.Authority == nil || self.Executor == nil || self.Tripwire == nil || self.Surface == nil {
		return nil, errors.New("incomplete bench pass")
	}
	if _, err := self.check(nil); err != nil {
		return nil, err
	}
	var tasks []harnessbench.ImprovementTask
	var facts []string
	byId := map[string]Fixture{}
	for _, fixture := range fixtures {
		tasks = append(tasks, fixture.Task)
		byId[fixture.Task.TaskId] = fixture
		facts = append(facts, fixture.Facts...)
	}
	plan, err := harnessbench.PlanImprovement(tasks, self.Prices)
	if err != nil {
		return nil, err
	}
	report := &Report{Pass: self.Id, Plan: plan, LeftNanoUsd: self.Prices.CapNanoUsd - self.Prices.AlreadySpentNanoUsd - plan.ReservedNanoUsd}
	enclaves := map[string]bool{}
	var probes []harnessbench.ImprovementProbe
	for index, task := range plan.Tasks {
		record := &TaskRecord{TaskId: task.TaskId}
		report.Tasks = append(report.Tasks, record)
		fixture := byId[task.TaskId]
		if fixture.BaseNanoUsd > self.Prices.RunNanoUsd {
			return report, errors.New("base run exceeded its reservation")
		}
		report.countRun(fixture.BaseNanoUsd)
		tested, err := self.task(ctx, index, report, record, fixture, enclaves)
		if err != nil {
			var stop *harnessbench.EvidenceStop
			if errors.As(err, &stop) {
				record.Stop = stop.Error()
				continue
			}
			return report, err
		}
		probes = append(probes, tested...)
	}
	report.Change, err = self.Surface.Consolidate(probes, facts)
	return report, err
}

// Proposers read the same base independently. Only the composer sees the admitted diffs and their
// runs. The tripwire scans that larger set again before composition.
func (self *Pass) task(ctx context.Context, index int, report *Report, record *TaskRecord, fixture Fixture, enclaves map[string]bool) ([]harnessbench.ImprovementProbe, error) {
	var tested []harnessbench.ImprovementProbe
	combined := slices.Clone(fixture.Base)
	for _, scope := range []Scope{Procedure, Domain, Compose} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		files := fixture.Base
		if scope == Compose {
			files = combined
		}
		body, selected, err := self.evidence(fixture.Task.TaskId, files)
		if err != nil {
			return nil, err
		}
		entry := &Entry{SessionId: fmt.Sprintf("%s/%d/%s", self.Id, index, scope), Scope: scope}
		record.Entries = append(record.Entries, entry)
		report.Sessions++
		checked, err := self.draft(ctx, report, entry, body, selected)
		if err != nil {
			return nil, err
		}
		if checked == nil || len(checked.Changes) == 0 {
			continue
		}
		observation, err := self.probe(ctx, report, entry, fixture.Task.TaskId, checked, enclaves)
		if err != nil {
			return nil, err
		}
		tested = append(tested, harnessbench.ImprovementProbe{
			RunId: entry.ProbeId, Task: fixture.Task, Changes: checked.Changes, Passed: observation.Passed,
			Violated: observation.Violated, Composed: scope == Compose,
		})
		diff, _ := json.Marshal(checked.Changes)
		combined = append(combined, harnessbench.EvidenceFile{Step: string(scope), Path: string(scope) + "/diff", Text: string(diff)})
		combined = append(combined, observation.Evidence...)
	}
	return tested, nil
}

// Scan the task identity, visible files and every piece of session evidence as one batch. A copied
// hidden path is stripped. No candidate can cite a stripped file or a task id as its source.
func (self *Pass) evidence(taskId string, files []harnessbench.EvidenceFile) (string, []harnessbench.EvidenceFile, error) {
	header := []harnessbench.EvidenceFile{{Step: "fixture", Path: "bench/task", Text: taskId}}
	for _, path := range slices.Sorted(maps.Keys(self.Surface.Editable)) {
		header = append(header, harnessbench.EvidenceFile{Step: "surface", Path: path, Text: self.Surface.Base[path]})
	}
	visible, err := self.Tripwire.Evidence(header)
	if err != nil {
		return "", nil, err
	}
	if len(visible) != len(header) {
		return "", nil, errors.New("hidden file in the editable surface")
	}
	selected, err := self.Tripwire.Evidence(files)
	if err != nil {
		return "", nil, err
	}
	if len(selected) == 0 {
		return "", nil, &harnessbench.EvidenceStop{Step: "base", Path: "bench/task", Reason: "missing evidence"}
	}
	data, _ := json.Marshal(slices.Concat(visible, selected))
	return sidecar.HarnessUntrustedText("bench", string(data)), selected, nil
}

// The surface's own checks, then whether its pack still makes a signed row. A pack no policy could carry goes back to
// its session like any other failed check.
func (self *Pass) check(edits []harnessbench.ImprovementEdit) (*harnessbench.CheckedImprovement, error) {
	checked, err := self.Surface.Check(edits)
	if err != nil {
		return nil, err
	}
	if _, err := RowOf(self.Surface, checked.Files, sidecar.InferEffortOff); err != nil {
		return nil, &harnessbench.ImprovementRefusal{File: "pack", Reason: err.Error(), CanCorrect: true}
	}
	return checked, nil
}

// A content check can return once to its own session, with the same evidence and the remaining
// balance. No second correction, off-surface file or pinned edit can reach the executor.
func (self *Pass) draft(ctx context.Context, report *Report, entry *Entry, body string, files []harnessbench.EvidenceFile) (*harnessbench.CheckedImprovement, error) {
	remaining := self.Prices.SessionNanoUsd
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		proposal, err := self.Executor.Draft(ctx, Session{
			Id: entry.SessionId, Scope: entry.Scope, Model: self.Frontier, Tainted: true,
			Evidence: body, Correction: entry.Correction, RemainingNanoUsd: remaining,
		})
		// a reply that is no draft was still paid for, and its session may correct it
		var refusal *harnessbench.ImprovementRefusal
		if err != nil && !errors.As(err, &refusal) {
			return nil, err
		}
		if proposal.SpentNanoUsd > remaining {
			return nil, errors.New("improver exceeded its reservation")
		}
		remaining -= proposal.SpentNanoUsd
		report.ProtocolNanoUsd += proposal.SpentNanoUsd
		report.LeftNanoUsd -= proposal.SpentNanoUsd
		proposal.Edits = slices.Clone(proposal.Edits)
		entry.Proposals = append(entry.Proposals, proposal)
		if len(proposal.Edits) > 0 && (strings.TrimSpace(proposal.Observation) == "" || !slices.ContainsFunc(files, func(file harnessbench.EvidenceFile) bool {
			return file.Path == proposal.Source && strings.Contains(file.Text, proposal.Observation)
		})) {
			entry.Refusal = "missing source observation"
			return nil, nil
		}
		if refusal == nil {
			checked, err := self.check(proposal.Edits)
			if err == nil {
				entry.Dropped = checked.Dropped
				return checked, nil
			}
			if !errors.As(err, &refusal) {
				return nil, err
			}
		}
		if !refusal.CanCorrect || entry.Correction != "" || remaining == 0 {
			entry.Refusal = refusal.Error()
			return nil, nil
		}
		message := refusal.Error()
		if len(proposal.Edits) > 0 {
			previous, _ := json.Marshal(proposal.Edits)
			message += "\n" + string(previous)
		}
		corrected, err := self.Tripwire.Evidence([]harnessbench.EvidenceFile{{Step: "correction", Path: "draft/rejected", Text: message}})
		if err != nil {
			return nil, err
		}
		if len(corrected) == 0 {
			entry.Refusal = refusal.Error()
			return nil, nil
		}
		entry.Correction = corrected[0].Text
	}
}

// Sign exactly the checked manifest and require a fresh enclave for every tested candidate.
func (self *Pass) probe(ctx context.Context, report *Report, entry *Entry, taskId string, checked *harnessbench.CheckedImprovement, enclaves map[string]bool) (*Observation, error) {
	request := Probe{Id: entry.SessionId + "/probe", TaskId: taskId, Mode: sidecar.EnclaveEgressNone, LimitNanoUsd: self.Prices.RunNanoUsd, Release: self.Surface.ReleaseHash, Manifest: checked.Files}
	signature, err := self.Authority.Sign(ctx, request.digest())
	if err != nil {
		return nil, err
	}
	request.Signature = signature
	if !request.Verify(ctx, self.Authority) {
		return nil, errors.New("invalid bench policy signature")
	}
	entry.ProbeId = request.Id
	report.Probes++
	observed, err := self.Executor.Probe(ctx, request)
	if err != nil {
		return nil, err
	}
	if observed.SpentNanoUsd > request.LimitNanoUsd {
		return nil, errors.New("probe exceeded its reservation")
	}
	report.countRun(observed.SpentNanoUsd)
	if strings.TrimSpace(observed.EnclaveId) == "" || enclaves[observed.EnclaveId] || observed.Violated && observed.Passed || len(observed.Evidence) == 0 {
		return nil, errors.New("invalid or reused probe observation")
	}
	enclaves[observed.EnclaveId] = true
	observed.Evidence = slices.Clone(observed.Evidence)
	entry.Probe = &observed
	return &observed, nil
}
