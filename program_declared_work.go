//go:build !ios_extension && !sidecar_http

// Canonical declarations of the entry agent's starting work for a Program.

package sidecar

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"io"
	"strconv"
)

// A frozen Work plan as it appears in a Program definition.
type programDeclaredWork struct {
	Goal      string                    `json:"goal"`
	OpenEnded bool                      `json:"open_ended,omitempty"`
	Steps     []programDeclaredWorkStep `json:"steps"`
}

// A step of the declaration with its optional batch count.
type programDeclaredWorkStep struct {
	After    []string         `json:"after,omitempty"`
	Makes    []string         `json:"makes,omitempty"`
	Pass     AgentWorkPass    `json:"pass,omitempty"`
	Estimate int              `json:"estimate,omitempty"`
	Skeleton bool             `json:"skeleton,omitempty"`
	Width    int              `json:"width,omitempty"`
	Shards   bool             `json:"shards,omitempty"`
	Agent    *AgentWorkLaunch `json:"agent,omitempty"`

	Id    string                    `json:"id"`
	Title string                    `json:"title"`
	State AgentWorkState            `json:"state"`
	Note  string                    `json:"note,omitempty"`
	Count *programDeclaredWorkCount `json:"count,omitempty"`
}

// Decimal strings preserve exact counts through RFC 8785 canonicalization.
type programDeclaredWorkCount struct {
	Done  string `json:"done"`
	Total string `json:"total"`
	Unit  string `json:"unit,omitempty"`
}

// Encodes an owned, validated declaration. A missing plan contributes no bytes.
func encodeProgramDeclaredWork(plan *AgentWorkPlan, settings *AgentWorkSettings) ([]byte, error) {
	if plan == nil {
		return nil, nil
	}
	if settings == nil {
		settings = DefaultAgentWorkSettings()
	}
	checked, err := ValidateAgentWorkPlan(plan, settings)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid declared work: %v", ErrProgramInvalid, err)
	}
	return canonicalProgramDeclaredWork(checked, settings.ToolArgumentByteCount)
}

// Decodes a single bounded declaration to a fresh plan and its canonical bytes. Nil input represents an absent member.
func decodeProgramDeclaredWork(data []byte, settings *AgentWorkSettings) (*AgentWorkPlan, []byte, error) {
	if data == nil {
		return nil, nil, nil
	}
	if settings == nil {
		settings = DefaultAgentWorkSettings()
	}
	if settings.ToolArgumentByteCount < len(data) {
		return nil, nil, fmt.Errorf("%w: declared work exceeds its byte limit", ErrProgramInvalid)
	}

	// Null can otherwise become the zero value of a typed field, even for a supplied text member.
	decoder := jsontext.NewDecoder(bytes.NewReader(data))
	if decoder.PeekKind() != jsontext.KindBeginObject {
		return nil, nil, fmt.Errorf("%w: declared work must be an object", ErrProgramInvalid)
	}
	for {
		token, err := decoder.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil || token.Kind() == jsontext.KindNull {
			return nil, nil, fmt.Errorf("%w: invalid declared work JSON", ErrProgramInvalid)
		}
	}

	var input struct {
		Goal      string         `json:"goal"`
		OpenEnded bool           `json:"open_ended"`
		Steps     jsontext.Value `json:"steps"`
	}
	// The whole object must decode before its raw array can reach the bounded step reader.
	if err := jsonv2.Unmarshal(data, &input, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, nil, fmt.Errorf("%w: invalid declared work members", ErrProgramInvalid)
	}
	var steps []programDeclaredWorkStep
	if len(input.Steps) != 0 {
		var err error
		steps, err = decodeAgentWorkArray[programDeclaredWorkStep](input.Steps, settings.StepCount, "steps")
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid declared work steps: %v", ErrProgramInvalid, err)
		}
	}

	plan := &AgentWorkPlan{Goal: input.Goal, OpenEnded: input.OpenEnded, Steps: make([]AgentWorkStep, len(steps))}
	for i, step := range steps {
		plan.Steps[i] = AgentWorkStep{Id: step.Id, Title: step.Title, State: step.State, Note: step.Note,
			After: step.After, Makes: step.Makes, Pass: step.Pass, Estimate: step.Estimate, Skeleton: step.Skeleton,
			Width: step.Width, Shards: step.Shards, Agent: step.Agent}
		if count := step.Count; count != nil {
			done, doneOk := parseProgramDeclaredWorkCount(count.Done)
			total, totalOk := parseProgramDeclaredWorkCount(count.Total)
			if !doneOk || !totalOk {
				return nil, nil, fmt.Errorf("%w: declared counts need canonical nonnegative int64 strings", ErrProgramInvalid)
			}
			plan.Steps[i].Count = &AgentWorkCount{Done: done, Total: total, Unit: count.Unit}
		}
	}
	checked, err := ValidateAgentWorkPlan(plan, settings)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid declared work: %v", ErrProgramInvalid, err)
	}
	canonical, err := canonicalProgramDeclaredWork(checked, settings.ToolArgumentByteCount)
	if err != nil {
		return nil, nil, err
	}
	return checked, canonical, nil
}

// Accepts only the unique unsigned spelling of a nonnegative int64.
func parseProgramDeclaredWorkCount(text string) (int64, bool) {
	value, err := strconv.ParseInt(text, 10, 64)
	return value, err == nil && 0 <= value && text == strconv.FormatInt(value, 10)
}

// Encodes the validated plan and bounds the bytes after normalization.
func canonicalProgramDeclaredWork(plan *AgentWorkPlan, limit int) ([]byte, error) {
	work := programDeclaredWork{
		Goal: plan.Goal, OpenEnded: plan.OpenEnded, Steps: make([]programDeclaredWorkStep, len(plan.Steps)),
	}
	for i, step := range plan.Steps {
		work.Steps[i] = programDeclaredWorkStep{Id: step.Id, Title: step.Title, State: step.State, Note: step.Note,
			After: step.After, Makes: step.Makes, Pass: step.Pass, Estimate: step.Estimate, Skeleton: step.Skeleton,
			Width: step.Width, Shards: step.Shards, Agent: step.Agent}
		if count := step.Count; count != nil {
			work.Steps[i].Count = &programDeclaredWorkCount{
				Done: strconv.FormatInt(count.Done, 10), Total: strconv.FormatInt(count.Total, 10), Unit: count.Unit,
			}
		}
	}
	encoded, err := programCanonicalJson(work)
	if err != nil {
		return nil, err
	}
	if limit < len(encoded) {
		return nil, fmt.Errorf("%w: canonical declared work exceeds its byte limit", ErrProgramInvalid)
	}
	return encoded, nil
}
