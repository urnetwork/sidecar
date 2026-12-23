//go:build !ios_extension && !sidecar_http

// Format 1 of the standing-approval manifest binds the parts of a program that determine its execution (QD-1514).

package sidecar

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"time"
)

const programManifestFormat = 1

// The execution fields stored for a program agent and covered by its standing approval.
type programAgentSpec struct {
	Reviewer                *HarnessReviewer         `json:"reviewer,omitempty"`
	ReviewerDisclosure      *HarnessReviewDisclosure `json:"reviewer_disclosure,omitempty"`
	Task                    string                   `json:"task,omitempty"`
	Hedge                   HarnessHedge             `json:"hedge,omitempty"`
	SingleAttempt           bool                     `json:"single_attempt,omitempty"`
	PlanFirst               bool                     `json:"plan_first,omitempty"`
	Mentor                  string                   `json:"mentor,omitempty"`
	Fallback                string                   `json:"fallback,omitempty"`
	Test                    string                   `json:"test,omitempty"`
	MentorLabelAcknowledged bool                     `json:"mentorLabelAcknowledged,omitempty"`
	Name                    string                   `json:"name"`
	Model                   string                   `json:"model"`
	Profile                 HarnessProfile           `json:"profile"`
	Tools                   []string                 `json:"tools"`
	Budget                  *HarnessBudget           `json:"budget"`
	Instructions            string                   `json:"instructions"`
}

// The manifest's agent includes the graph role alongside its execution fields.
type programManifestAgent struct {
	programAgentSpec
	Role            string `json:"role"`
	PlanModelPicked bool   `json:"plan_model_picked,omitempty"`
}

// Takes the declared fields and rejects runtime state outside the standing approval.
func programAgentSpecOf(spec HarnessAgentSpec) (programAgentSpec, error) {
	if !harnessReviewChoiceValid(spec.Reviewer, spec.ReviewerDisclosure) {
		return programAgentSpec{}, fmt.Errorf("%w: invalid reviewer or acknowledgment", ErrProgramInvalid)
	}
	if spec.Task != "" && PickerTask(spec.Task).Label() == "" {
		return programAgentSpec{}, fmt.Errorf("%w: invalid task", ErrProgramInvalid)
	}
	switch spec.Hedge {
	case "", HarnessHedgeAuto, HarnessHedgeOn, HarnessHedgeOff:
	default:
		return programAgentSpec{}, fmt.Errorf("%w: invalid hedge choice", ErrProgramInvalid)
	}
	if spec.Parent != nil || spec.MaxTurnCount != 0 || spec.Program != nil || !spec.Deadline.IsZero() ||
		spec.programWindow != 0 || spec.programItemWindow != 0 || spec.continuousProgram || spec.programStart {
		return programAgentSpec{}, fmt.Errorf("%w: a program agent carries per-run settings", ErrProgramInvalid)
	}
	return programAgentSpec{
		Hedge: spec.Hedge, Name: spec.Name, Model: spec.Model, Profile: spec.Profile, Tools: append([]string{}, spec.Tools...),
		Task: spec.Task, SingleAttempt: spec.SingleAttempt, PlanFirst: spec.PlanFirst, Mentor: spec.Mentor, Fallback: spec.Fallback, Test: spec.Test, MentorLabelAcknowledged: spec.MentorLabelAcknowledged,
		Budget: spec.Budget, Instructions: spec.Instructions, Reviewer: spec.Reviewer, ReviewerDisclosure: spec.ReviewerDisclosure,
	}, nil
}

// The canonical JSON definition covered by a standing approval.
type programManifest struct {
	Task           string                 `json:"task,omitempty"`
	Deadline       uint64                 `json:"deadline,omitempty"`
	ItemDeadline   uint64                 `json:"item_deadline,omitempty"`
	QuestionWait   uint64                 `json:"question_timeout,omitempty"`
	Format         int                    `json:"format"`
	Kind           ProgramKind            `json:"kind"`
	Entry          string                 `json:"entry"`
	Inputs         []ProgramInput         `json:"inputs"`
	Agents         []programManifestAgent `json:"agents"`
	Edges          []ProgramEdge          `json:"edges"`
	Work           json.RawMessage        `json:"work,omitempty"`
	StartingPrompt string                 `json:"starting_prompt,omitempty"`
	Template       *ProgramTemplate       `json:"template,omitempty"`
	Import         json.RawMessage        `json:"import,omitempty"`
}

// Freezes the declared work as the bytes shared by the body, the archive and the execution manifest. Nil settings
// take the format's defaults; an absent declaration contributes no bytes.
func programWorkBytes(program *Program, settings *ProgramSettings) ([]byte, error) {
	if program == nil {
		return nil, fmt.Errorf("%w: no manifest", ErrProgramInvalid)
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if !program.startingPromptValid(settings) {
		return nil, ErrProgramInvalid
	}
	return encodeProgramDeclaredWork(program.DeclaredWork, settings.declaredWorkSettings())
}

// Hashes the canonical format 1 manifest a standing approval covers (QD-1514). A declared starting plan is a member
// of it, so changing the declaration needs a fresh standing approval; a program without one keeps its old digest.
func ProgramManifestSha256(program *Program) ([sha256.Size]byte, error) {
	work, err := programWorkBytes(program, nil)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return programManifestSha256WithWork(program, work)
}

// Hashes the manifest using the same checked work bytes the signed body or the archive carries.
func programManifestSha256WithWork(program *Program, work []byte) ([sha256.Size]byte, error) {
	if program == nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: no manifest", ErrProgramInvalid)
	}
	importBytes, err := program.importBytes()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if err := program.checkDeadlines(); err != nil {
		return [sha256.Size]byte{}, err
	}
	manifest := programManifest{
		Deadline:       uint64(program.Deadline / time.Second),
		ItemDeadline:   uint64(program.ItemDeadline / time.Second),
		QuestionWait:   uint64(program.QuestionTimeout / time.Second),
		Format:         programManifestFormat,
		Kind:           program.Kind,
		Entry:          program.Entry,
		StartingPrompt: program.startingPrompt,
		Inputs:         append([]ProgramInput{}, program.Inputs...),
		Agents:         make([]programManifestAgent, 0, len(program.Agents)),
		Edges:          append([]ProgramEdge{}, program.Edges...),
		Template:       program.Template,
		Import:         importBytes,
	}
	if len(work) != 0 {
		manifest.Work = work
	}
	for _, agent := range program.Agents {
		spec, err := programAgentSpecOf(agent.Spec)
		if err != nil {
			return [sha256.Size]byte{}, err
		}
		if spec.Name == program.Entry {
			manifest.Task = spec.Task
		}
		manifest.Agents = append(manifest.Agents, programManifestAgent{programAgentSpec: spec, Role: agent.Role, PlanModelPicked: agent.planModelPicked})
	}
	slices.SortStableFunc(manifest.Agents, func(a, b programManifestAgent) int {
		return cmp.Compare(a.Name, b.Name)
	})
	for i := 1; i < len(manifest.Agents); i += 1 {
		if manifest.Agents[i-1].Name == manifest.Agents[i].Name {
			return [sha256.Size]byte{}, fmt.Errorf("%w: repeated manifest agent name", ErrProgramInvalid)
		}
	}
	slices.SortFunc(manifest.Edges, func(a, b ProgramEdge) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Kind, b.Kind))
	})
	encoded, err := programCanonicalJson(manifest)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// RFC 8785's number space may round a budget amount. A value that would change on read cannot be approved.
func programCanonicalJson[T any](value T) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode canonical JSON", ErrProgramInvalid)
	}
	encoded, err := CanonicalJson(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode canonical JSON", ErrProgramInvalid)
	}
	var decoded T
	if err := json.Unmarshal(encoded, &decoded); err != nil || !reflect.DeepEqual(value, decoded) {
		return nil, fmt.Errorf("%w: canonical JSON changes the definition", ErrProgramInvalid)
	}
	return encoded, nil
}
