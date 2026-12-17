//go:build !ios_extension && !sidecar_http

// A teacher pack (§31.10) is a build artifact admitted by held-out trials.
// It travels in the signed model row. Runtime has no generation or upload
// path. A hint is shown only after the corresponding tool fails.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
)

// A single hint names the exact tool and its matching error fragment.
type HarnessTeacherHint struct {
	Tool  string `json:"tool"`
	Match string `json:"match"`
	Note  string `json:"note"`
}

// Public, synthetic examples and workflow guidance for one measured effort.
type HarnessTeacherContent struct {
	Effort   InferEffort          `json:"effort"`
	Workflow string               `json:"workflow"`
	Examples []string             `json:"examples"`
	Skills   []string             `json:"skills,omitempty"`
	Hints    []HarnessTeacherHint `json:"hints,omitempty"`
}

// An immutable, comparable copy. Catalog clones and policy pins never
// share an editable example or hint slice.
type HarnessTeacherPack struct{ encoded string }

// Decode strictly and keep the single canonical serialization.
func (self *HarnessTeacherPack) UnmarshalJSON(data []byte) error {
	if err := computePolicyJsonStrict(data, reflect.TypeFor[HarnessTeacherContent](), DefaultAttestSettings()); err != nil {
		return err
	}
	canonical, err := CanonicalJson(data)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	var content HarnessTeacherContent
	if err := decoder.Decode(&content); err != nil {
		return err
	}
	settings := DefaultInferSettings()
	if content.Effort == "" || strings.TrimSpace(content.Workflow) == "" || len(content.Examples) < settings.TeacherMinimumExamples || len(content.Examples) > settings.TeacherMaximumExamples || len(content.Skills) > settings.TeacherMaximumSkills || len(data) > settings.TeacherByteCount {
		return errors.New("invalid teacher pack size, examples or effort")
	}
	for _, list := range [][]string{content.Examples, content.Skills} {
		for _, text := range list {
			if strings.TrimSpace(text) == "" {
				return errors.New("empty teacher pack item")
			}
		}
	}
	for _, hint := range content.Hints {
		if hint.Tool == "" || hint.Match == "" || strings.TrimSpace(hint.Note) == "" {
			return errors.New("incomplete teacher hint")
		}
	}
	self.encoded = string(canonical)
	return nil
}

// The signed representation is an object, never an editable string.
func (self HarnessTeacherPack) MarshalJSON() ([]byte, error) {
	if self.encoded == "" {
		return []byte("null"), nil
	}
	return []byte(self.encoded), nil
}

// Decode a private copy for the selected turn.
func (self HarnessTeacherPack) content() *HarnessTeacherContent {
	var content HarnessTeacherContent
	if self.encoded == "" || json.Unmarshal([]byte(self.encoded), &content) != nil {
		return nil
	}
	return &content
}

// Only a measured pack at the admitted effort can supplement the fixed
// instructions. Weak prompts stay small unless their signed switch opts in.
func (self *harnessAgent) teaching(ctx context.Context, messages *[]*HarnessPiMessage) error {
	selection, err := self.harness.modelEntry(ctx, self.currentModel())
	if err != nil {
		return nil
	}
	options := selection.Entry.Amplifiers
	var text strings.Builder
	if options.TunedPrompt != "" && self.controls.TunedPrompt.enabled(!self.weakHarness()) {
		text.WriteString(options.TunedPrompt)
		text.WriteByte('\n')
	}
	if pack := options.TeacherPack.content(); pack != nil && pack.Effort == selection.Effort && self.controls.TeacherPack.enabled(!self.weakHarness()) {
		text.WriteString(pack.Workflow)
		for _, example := range pack.Examples {
			text.WriteString("\nWorked example\n" + example)
		}
		for _, skill := range pack.Skills {
			text.WriteString("\nSkill\n" + skill)
		}
	}
	if text.Len() == 0 {
		return nil
	}
	budget, _ := harnessWorkingBudget(self.harness.settings, selection.Entry)
	if self.contextTokens()+harnessEstimateTokens(self.harness.settings, text.Len()) >= budget {
		return nil
	}
	return self.steerAmplifier(ctx, nil, text.String(), messages)
}

// Match against real error results only, never arbitrary response text.
func (self *harnessAgent) teacherHint(ctx context.Context, results []*HarnessPiMessage, messages *[]*HarnessPiMessage) error {
	if !self.controls.TeacherPack.enabled(!self.weakHarness()) {
		return nil
	}
	pack := self.amplifier.policy.TeacherPack.content()
	if pack == nil || pack.Effort != self.amplifier.effort {
		return nil
	}
	for _, result := range results {
		if !result.IsError() {
			continue
		}
		for _, hint := range pack.Hints {
			if result.ToolName() == hint.Tool && strings.Contains(result.Text(), hint.Match) {
				return self.steerAmplifier(ctx, nil, hint.Note, messages)
			}
		}
	}
	return nil
}
