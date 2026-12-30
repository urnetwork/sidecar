//go:build !ios_extension && !sidecar_http

// Member-owned program definitions and their validation (DESIGN-COMPUTE §29.4).

package sidecar

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// How the definition came into the member's vault.
type ProgramKind string

const (
	ProgramKindTemplate ProgramKind = "template"
	ProgramKindImport   ProgramKind = "import"
	ProgramKindPrompt   ProgramKind = "prompt"
	ProgramKindImported ProgramKind = "imported"
	ProgramKindDerived  ProgramKind = "derived"
)

const (
	ProgramEdgeLaunches = "launches"
	ProgramEdgeMessages = "messages"
	ProgramInputText    = "text"
	ProgramInputFile    = "file"
	ProgramInputDate    = "date"
)

// A program definition and the member's preferences (DESIGN-COMPUTE §29.4).
type Program struct {
	// Execution text comes only from first-prompt capture or the verified
	// vault. Ordinary views, control replies and JSON copies omit it.
	startingPrompt string
	Id             Id
	Kind           ProgramKind
	Name           string
	Description    string
	Parent         *Id
	Source         string
	Entry          string
	Agents         []ProgramAgent
	Edges          []ProgramEdge
	Inputs         []ProgramInput
	Template       *ProgramTemplate `json:"template,omitempty"`
	DeclaredWork   *AgentWorkPlan   `json:"-"`
	// From the actual start, after any signed schedule window.
	Deadline time.Duration `json:"-"`
	// An open-ended program's bound from each individual arrival.
	ItemDeadline time.Duration `json:"-"`
	// How long a question of an attended run waits for the person before the run goes on with nothing decided (§33.5,
	// K-95), for the entry agent and every agent the run launches. Zero waits for the answer.
	QuestionTimeout time.Duration `json:"-"`
	Trusted         bool
	Favorite        bool
	Import          *ProgramImportReference `json:"import,omitempty"`
}

// One agent in the definition and the short role the graph displays.
type ProgramAgent struct {
	Spec HarnessAgentSpec
	Role string
	// Read only from an approver-authored personal record. Never exported.
	planModelPicked bool
}

// A launch or message between named agents.
type ProgramEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// A named value the person supplies before a run.
type ProgramInput struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Prompt string `json:"prompt"`
}

var ErrProgramInvalid = errors.New("program invalid")

// Checks the graph, member preferences and any declared entry plan.
func (self *Program) Validate(settings *ProgramSettings) error {
	if err := self.validateDefinition(settings); err != nil {
		return err
	}
	_, err := programWorkBytes(self, settings)
	return err
}

// Checks the definition and preferences when the caller checks the declared work separately.
func (self *Program) validateDefinition(settings *ProgramSettings) error {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if self == nil || self.Id == (Id{}) || programKindNumber(self.Kind) == 0 {
		return fmt.Errorf("%w: missing program, id or kind", ErrProgramInvalid)
	}
	if !self.startingPromptValid(settings) {
		return fmt.Errorf("%w: invalid starting prompt", ErrProgramInvalid)
	}
	if _, err := self.importBytes(); err != nil {
		return err
	}
	if _, err := self.templateBytes(settings); err != nil {
		return err
	}
	if err := self.checkDeadlines(); err != nil {
		return err
	}
	if self.Kind == ProgramKindDerived && self.Parent == nil ||
		self.Parent != nil && (*self.Parent == (Id{}) || *self.Parent == self.Id) {
		return fmt.Errorf("%w: invalid parent", ErrProgramInvalid)
	}
	if strings.TrimSpace(self.Name) == "" || !programPlainText(self.Name, false) ||
		utf8.RuneCountInString(self.Name) > settings.NameMaxCharCount {
		return fmt.Errorf("%w: invalid name", ErrProgramInvalid)
	}
	if !programPlainText(self.Description, true) || utf8.RuneCountInString(self.Description) > settings.DescriptionMaxCharCount {
		return fmt.Errorf("%w: invalid description", ErrProgramInvalid)
	}
	if !programPlainText(self.Source, false) {
		return fmt.Errorf("%w: invalid source", ErrProgramInvalid)
	}
	if len(self.Agents) > settings.AgentMaxCount || len(self.Edges) > settings.EdgeMaxCount || len(self.Inputs) > settings.InputMaxCount {
		return fmt.Errorf("%w: too many agents, edges or inputs", ErrProgramInvalid)
	}
	agentNames := make(map[string]bool, len(self.Agents))
	skill := DefaultSkillSettings()
	for _, agent := range self.Agents {
		spec, err := programAgentSpecOf(agent.Spec)
		if err != nil {
			return err
		}
		if _, err := ParseAgentName(spec.Name, skill); err != nil || agentNames[spec.Name] {
			return fmt.Errorf("%w: invalid or repeated agent name", ErrProgramInvalid)
		}
		agentNames[spec.Name] = true
		if strings.TrimSpace(spec.Model) == "" || !programPlainText(spec.Model, false) || !utf8.ValidString(spec.Instructions) {
			return fmt.Errorf("%w: invalid agent model or instructions", ErrProgramInvalid)
		}
		if spec.MentorLabelAcknowledged && spec.Mentor == "" || spec.Mentor == spec.Model || spec.Fallback == spec.Model {
			return fmt.Errorf("%w: invalid mentor or fallback", ErrProgramInvalid)
		}
		for _, model := range []string{spec.Mentor, spec.Fallback} {
			if model != "" && (!programPlainText(model, false) || strings.TrimSpace(model) == "") {
				return fmt.Errorf("%w: invalid mentor or fallback model", ErrProgramInvalid)
			}
		}
		if spec.Test != "" && (spec.Profile != HarnessProfileEnclave || !programPlainText(spec.Test, false)) {
			return fmt.Errorf("%w: invalid enclave test command", ErrProgramInvalid)
		}
		if spec.Profile != HarnessProfileLocal && spec.Profile != HarnessProfileEnclave {
			return fmt.Errorf("%w: invalid agent profile", ErrProgramInvalid)
		}
		for _, tool := range spec.Tools {
			if strings.TrimSpace(tool) == "" || !programPlainText(tool, false) {
				return fmt.Errorf("%w: invalid agent tool", ErrProgramInvalid)
			}
		}
		if !programPlainText(agent.Role, false) || utf8.RuneCountInString(agent.Role) > settings.RoleMaxCharCount {
			return fmt.Errorf("%w: invalid agent role", ErrProgramInvalid)
		}
	}
	if !agentNames[self.Entry] {
		return fmt.Errorf("%w: entry names no agent", ErrProgramInvalid)
	}
	for _, edge := range self.Edges {
		if !agentNames[edge.From] || !agentNames[edge.To] {
			return fmt.Errorf("%w: edge names an unknown agent", ErrProgramInvalid)
		}
		if edge.Kind != ProgramEdgeLaunches && edge.Kind != ProgramEdgeMessages {
			return fmt.Errorf("%w: invalid edge kind", ErrProgramInvalid)
		}
	}
	inputNames := make(map[string]bool, len(self.Inputs))
	for _, input := range self.Inputs {
		if strings.TrimSpace(input.Name) == "" || !programPlainText(input.Name, false) ||
			!programPlainText(input.Prompt, true) || inputNames[input.Name] {
			return fmt.Errorf("%w: invalid or repeated input", ErrProgramInvalid)
		}
		inputNames[input.Name] = true
		switch input.Kind {
		case ProgramInputText, ProgramInputFile, ProgramInputDate:
		default:
			return fmt.Errorf("%w: invalid input kind", ErrProgramInvalid)
		}
	}
	return nil
}

// An absent field retains the original manifest. An empty or malformed
// field on the wire is rejected separately before protobuf decoding.
func (self *Program) startingPromptValid(settings *ProgramSettings) bool {
	text := self.startingPrompt
	return text == "" || self.Kind == ProgramKindPrompt && len(self.Inputs) == 0 &&
		len(text) <= settings.RunInputMaxByteCount && strings.TrimSpace(text) != "" && programPlainText(text, true)
}

// Derives the name of a new prompt program from the first line, limited by characters.
func ProgramNameFromFirstPrompt(firstPrompt string, settings *ProgramSettings) string {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	line, _, _ := strings.Cut(firstPrompt, "\n")
	line = strings.TrimSuffix(line, "\r")
	charCount := 0
	for index := range line {
		if charCount >= settings.NameMaxCharCount {
			return line[:index]
		}
		charCount += 1
	}
	return line
}

// Holds a display field to valid UTF-8 and printable text, with spacing for a multiline field.
func programPlainText(value string, multiline bool) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if multiline && (character == '\n' || character == '\r' || character == '\t') {
			continue
		}
		if unicode.IsControl(character) || !multiline && (character == '\u2028' || character == '\u2029') {
			return false
		}
	}
	return true
}

// The fixed record numbers from QD-1516 and QD-1944.
func programKindNumber(kind ProgramKind) uint32 {
	switch kind {
	case ProgramKindPrompt:
		return 1
	case ProgramKindImported:
		return 2
	case ProgramKindDerived:
		return 3
	case ProgramKindTemplate:
		return 4
	case ProgramKindImport:
		return 5
	}
	return 0
}
