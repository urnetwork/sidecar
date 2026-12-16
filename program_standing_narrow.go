//go:build !ios_extension && !sidecar_http

// A schedule's narrowed scope (QD-1790; DESIGN-COMPUTE §29.10, §29.13; R-PROG-8, R-PROG-9, D-PROG-7). Narrowing a
// schedule's tools, outward scope or budgets is a version of its kind 59 that the person's device writes with no
// approval: its narrowed_scope_json holds ProgramStandingNarrowed, the standing approval body's tools, scope,
// run_budget and month_budget members by their names beside its format, as RFC 8785 JSON. The approval's body stays
// the ceiling, so a narrowing never covers what the approval does not:
//
//	written   NewProgramStandingNarrowed takes the person's choices in the forms they enter them, and Body answers the
//	          bytes the field carries, refusing a narrowing that widens anything over the approval
//	read      ParseProgramStandingNarrowed refuses bytes that are not the canonical JSON of the format, a member outside
//	          its bounds or forms, and a narrowing that widens anything over the approval (ProgramStandingWidens
//	          non-empty), naming what widens
//	start     ProgramStanding.Check refuses a version whose narrowing does not read or widens, as
//	          ProgramStandingNotCovered, and answers the scope a run that proceeds holds to as its start's Scope
//	scope     ProgramStanding.Scope, and ProgramStandingEffective beneath it, answer that scope for a version the
//	          approval covers: the approval's, with the version's own windows and, where it has them, its narrowed
//	          tools, scope and budgets; its Covers methods are what the scheduled run's gate and channel 5's spend
//	          check read
//
// The approval's effect writes a version with no narrowing, so a new approval, a widening's among them, starts from
// the scope the person approved. Nothing in sidecar writes a narrowing yet: the schedule store (PROG-M13-11) is to
// write it through Body, and the scheduled run's gate and channel 5's spend check (PROG-M13-13) are to read Scope.
// Until they land a narrower tool, scope or budget is filed as a new kind 29 (QD-1790's interim), and a channel-5
// decision is refused at the spend, as program_standing.go says.
//
// Package-level functions are safe for concurrent use, and a parsed narrowing is a value nothing here changes. On the
// compute legs, as the standing approvals are.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A schedule's narrowed scope that covers something its standing approval does not: nothing writes it and no run
	// starts on it. The message names what widens, in ProgramStandingWidens' words.
	ErrProgramStandingWidens = errors.New("the narrowed scope widens its standing approval")
	// A schedule's version that is not what its standing approval covers, as ProgramStandingNotCovered says.
	ErrProgramStandingNotCovered = errors.New("the schedule's version is not what its standing approval covers")
)

// The narrower tools, outward scope and budgets a kind-59 version carries (QD-1790): the standing approval body's own
// members by their names (QD-1511's fields 102 to 105) and its format. Lists are sorted and hold no entry twice, as
// the approval's do, so the same narrowing is the same bytes.
type ProgramStandingNarrowed struct {
	Format int `json:"format"`
	// Field 102: the tools the agents may use.
	Tools []string `json:"tools"`
	// Field 103: the outward scope.
	Scope ProgramStandingScope `json:"scope"`
	// Fields 104 and 105: the budget per run (period 3) and per month (period 2), in nano-USD.
	RunBudget   ProgramStandingBudget `json:"run_budget"`
	MonthBudget ProgramStandingBudget `json:"month_budget"`
}

// The narrowing of the person's choices, in the forms a body writes: tools sorted and each once, the scope as a
// standing approval's (domains and hosts in punycode, methods in upper case), and the budgets by their periods. Body
// then holds it to the approval it narrows. Nil settings take the defaults.
func NewProgramStandingNarrowed(tools []string, scope *ProgramStandingScope, runNanoUsd uint64, monthNanoUsd uint64,
	settings *ProgramActionSettings) (*ProgramStandingNarrowed, error) {
	if settings == nil {
		settings = DefaultProgramActionSettings()
	}
	if scope == nil {
		scope = &ProgramStandingScope{}
	}
	written, err := programStandingScopeOf(scope, settings)
	if err != nil {
		return nil, err
	}
	return &ProgramStandingNarrowed{
		Format:      programActionFormat,
		Tools:       programStandingSortedSet(tools),
		Scope:       written,
		RunBudget:   ProgramStandingBudget{Period: approvalComputeBudgetPeriodRun, Amount: runNanoUsd},
		MonthBudget: ProgramStandingBudget{Period: approvalComputeBudgetPeriodMonth, Amount: monthNanoUsd},
	}, nil
}

// approval with the narrowing's format and members in place of its own and no widening lines, in the form a body
// writes: the standing approval the narrowing would be, which its check and ProgramStandingWidens read.
func (self *ProgramStandingNarrowed) over(approval *ProgramStandingApproval) *ProgramStandingApproval {
	narrowed := *approval
	narrowed.Format = self.Format
	narrowed.Tools = self.Tools
	narrowed.Scope = self.Scope
	narrowed.RunBudget = self.RunBudget
	narrowed.MonthBudget = self.MonthBudget
	narrowed.Widens = nil
	return narrowed.normalized()
}

// The standing approval the narrowing would be over approval, held to the body's format, bounds and forms and to
// widening nothing, and the narrowing's canonical bytes.
func (self *ProgramStandingNarrowed) checked(approval *ProgramStandingApproval, settings *ProgramActionSettings) (*ProgramStandingApproval, []byte, error) {
	if approval == nil {
		return nil, nil, fmt.Errorf("%w: a narrowing of no standing approval", ErrProgramStandingInvalid)
	}
	narrowed := self.over(approval)
	if err := narrowed.check(settings); err != nil {
		return nil, nil, err
	}
	if widens := ProgramStandingWidens(approval, narrowed); len(widens) != 0 {
		return nil, nil, fmt.Errorf("%w: %s", ErrProgramStandingWidens, strings.Join(widens, "; "))
	}
	canonical, err := programActionCanonical(&ProgramStandingNarrowed{
		Format:      narrowed.Format,
		Tools:       narrowed.Tools,
		Scope:       narrowed.Scope,
		RunBudget:   narrowed.RunBudget,
		MonthBudget: narrowed.MonthBudget,
	})
	if err != nil {
		return nil, nil, err
	}
	return narrowed, canonical, nil
}

// The bytes a kind-59 version's narrowed_scope_json carries for this narrowing of approval: its RFC 8785 JSON,
// refused with ErrProgramActionInvalid where a member is outside its bounds or forms, and with
// ErrProgramStandingWidens, naming what widens, where it covers anything approval does not. Nil settings take the
// defaults.
func (self *ProgramStandingNarrowed) Body(approval *ProgramStandingApproval, settings *ProgramActionSettings) ([]byte, error) {
	if settings == nil {
		settings = DefaultProgramActionSettings()
	}
	_, canonical, err := self.checked(approval, settings)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}

// The narrowing of approval that narrowedJson holds, which must be exactly its canonical bytes: refused with
// ErrProgramActionInvalid where it is not, or where a member is outside its bounds or forms, and with
// ErrProgramStandingWidens, naming what widens, where it covers anything approval does not. Nil settings take the
// defaults.
func ParseProgramStandingNarrowed(narrowedJson []byte, approval *ProgramStandingApproval, settings *ProgramActionSettings) (*ProgramStandingNarrowed, error) {
	if settings == nil {
		settings = DefaultProgramActionSettings()
	}
	narrowed := &ProgramStandingNarrowed{}
	if err := programActionDecode(narrowedJson, narrowed); err != nil {
		return nil, err
	}
	_, canonical, err := narrowed.checked(approval, settings)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canonical, narrowedJson) {
		return nil, fmt.Errorf("%w: the narrowed scope is not its canonical form", ErrProgramActionInvalid)
	}
	return narrowed, nil
}

// The scope a run of the schedule version schedule holds to under approval, whose id is approvalId: refused with
// ErrProgramStandingNotCovered, saying why, where the approval does not cover the version (programStandingCovers),
// and, where its narrowing does not read or widens, with ParseProgramStandingNarrowed's error. Else approval with the
// version's own catch-up window and pause limit and, where the version carries a narrowing, its tools, scope and
// budgets, and no widening lines: a value for the Covers methods to read, never a body to file. It reads no history,
// which ProgramStanding.Check proves at the run's start. Nil settings take the defaults.
func ProgramStandingEffective(approvalId Id, approval *ProgramStandingApproval, schedule *protocol.ProgramScheduleBody,
	settings *ProgramActionSettings) (*ProgramStandingApproval, error) {
	if settings == nil {
		settings = DefaultProgramActionSettings()
	}
	if approval == nil {
		return nil, fmt.Errorf("%w: no standing approval", ErrProgramStandingInvalid)
	}
	if reason := programStandingCovers(approvalId, approval, schedule); reason != "" {
		return nil, fmt.Errorf("%w: %s", ErrProgramStandingNotCovered, reason)
	}
	return programStandingEffective(approval, schedule, settings)
}

// ProgramStandingEffective's scope for a version programStandingCovers has found approval covers.
func programStandingEffective(approval *ProgramStandingApproval, schedule *protocol.ProgramScheduleBody,
	settings *ProgramActionSettings) (*ProgramStandingApproval, error) {
	effective := approval.normalized()
	if narrowedJson := schedule.GetNarrowedScopeJson(); len(narrowedJson) != 0 {
		narrowed, err := ParseProgramStandingNarrowed(narrowedJson, approval, settings)
		if err != nil {
			if errors.Is(err, ErrProgramStandingWidens) {
				return nil, err
			}
			return nil, fmt.Errorf("the schedule's narrowed scope does not read: %w", err)
		}
		effective = narrowed.over(approval)
	}
	effective.Widens = nil
	effective.Schedule.CatchUpMinutes = schedule.GetCatchUpMinutes()
	effective.Schedule.PauseLimitMinutes = schedule.GetPauseLimitMinutes()
	return effective, nil
}

// The scope a run of the schedule version schedule holds to under the approval approvalId names, its action
// canonical, as ProgramStandingEffective answers it: what the scheduled run's gate and channel 5's spend check
// (PROG-M13-13) read through its Covers methods. It reads no history: Check, at the run's start, proves it.
func (self *ProgramStanding) Scope(approvalId Id, canonical []byte, schedule *protocol.ProgramScheduleBody) (*ProgramStandingApproval, error) {
	approval, err := ParseProgramScheduleAction(canonical, &self.actions)
	if err != nil {
		return nil, err
	}
	return ProgramStandingEffective(approvalId, approval, schedule, &self.actions)
}
