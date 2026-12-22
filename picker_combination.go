//go:build !ios_extension

// Canonical task ids and the worker and mentor combinations eligible for comparison.
package sidecar

import (
	"slices"
	"strings"
)

// Supplied explicitly by the person or the program.
type PickerTask string

// Stable ids used in programs, policy, CLI flags, results and local settings.
const (
	PickerChat     PickerTask = "chat"
	PickerQuickFix PickerTask = "quick_fix"
	PickerHardBug  PickerTask = "hard_bug"
	PickerBuild    PickerTask = "build"
	PickerFiles    PickerTask = "files"
	PickerOps      PickerTask = "ops"
	PickerResearch PickerTask = "research"
)

// Return the seven types in the order shown in the picker.
func PickerTasks() []PickerTask {
	return []PickerTask{PickerChat, PickerQuickFix, PickerHardBug, PickerBuild, PickerFiles, PickerOps, PickerResearch}
}

// Return the canonical English name. Surfaces localize the same ids.
func (self PickerTask) Label() string {
	switch self {
	case PickerChat:
		return "Chat"
	case PickerQuickFix:
		return "Quick fixes"
	case PickerHardBug:
		return "Hard bugs"
	case PickerBuild:
		return "Big builds"
	case PickerFiles:
		return "Files and data"
	case PickerOps:
		return "Operations"
	case PickerResearch:
		return "Research"
	default:
		return ""
	}
}

// Name an eligible catalog entry and the serving identity that invalidates a measurement.
type PickerModel struct {
	Id           string      `json:"id"`
	Route        string      `json:"route"`
	Provider     string      `json:"provider"`
	Family       string      `json:"family,omitempty"`
	Serving      string      `json:"serving"`
	Quantization string      `json:"quantization,omitempty"`
	Parser       string      `json:"parser,omitempty"`
	Open         bool        `json:"open,omitempty"`
	Price        PickerPrice `json:"price"`
}

// Mark a measurement stale even if a provider reuses its serving id.
func (self PickerModel) changed(setup PickerSetup) bool {
	return self.Provider != setup.Provider || self.Serving != setup.Serving ||
		(self.Quantization != "" && self.Quantization != setup.Quantization) ||
		(self.Parser != "" && self.Parser != setup.Parser)
}

// Who changed the model's serving, as a person knows them. A release is what changes a local model.
func (self PickerModel) changedBy() string {
	switch {
	case self.Route == "local":
		return "a release"
	case self.Route == "plan" && self.Provider == "chatgpt":
		return "OpenAI"
	case self.Route == "plan" && self.Provider == "grok":
		return "xAI"
	}
	return inferProviderWord(self.Provider)
}

// A provider's name as it writes it, for a line a person reads: its slug but for SayGM's and Chutes'.
func inferProviderWord(slug string) string {
	switch slug {
	case "saygm":
		return "SayGM"
	case "chutes":
		return "Chutes"
	}
	return slug
}

// Exclude managed harnesses and attached sessions.
func (self PickerModel) eligible() bool {
	switch self.Route {
	case "local", "tee", "direct", "plan":
		return true
	default:
		return false
	}
}

// Use the same id in picker choices, bench reports and release files.
type PickerCombination struct {
	Worker string
	Mentor string
	Role   string
}

// Return an empty id when one of the members or its role is malformed.
func (self PickerCombination) Id() string {
	if self.Worker == "" || strings.ContainsAny(self.Worker+self.Mentor, "+ \t\n\r") {
		return ""
	}
	if self.Role == "" && self.Mentor == "" {
		return self.Worker
	}
	if (self.Role != "mentor" && self.Role != "fallback") || self.Mentor == "" || self.Mentor == self.Worker {
		return ""
	}
	return self.Worker + "+" + self.Role + ":" + self.Mentor
}

// Accept only canonical ids, so two roles can never be mistaken for one.
func ParsePickerCombination(id string) (PickerCombination, bool) {
	worker, pair, found := strings.Cut(id, "+")
	result := PickerCombination{Worker: worker}
	if found {
		result.Role, result.Mentor, _ = strings.Cut(pair, ":")
	}
	return result, id != "" && result.Id() == id
}

// Restrict plan pairs to the named larger sibling or an open worker.
func pickerAllowedPair(worker PickerModel, mentor PickerModel) bool {
	if mentor.Route == "tee" {
		return worker.Route == "tee" || worker.Route == "local"
	}
	if mentor.Route != "plan" || (mentor.Family != "openai" && mentor.Family != "grok") {
		return false
	}
	if worker.Open && worker.Route != "plan" {
		return true
	}
	if worker.Route != "plan" || worker.Family != mentor.Family {
		return false
	}
	if worker.Family == "grok" {
		return strings.Contains(worker.Id, "4.3") && strings.Contains(mentor.Id, "4.7")
	}
	return (strings.Contains(worker.Id, "luna") || strings.Contains(worker.Id, "sol")) && strings.Contains(mentor.Id, "astra")
}

// Enumerate combinations in catalog order. Missing evidence cannot establish a stronger mentor.
func PickerCandidates(task PickerTask, models []PickerModel, success map[string]float64) []PickerCombination {
	if !slices.Contains(PickerTasks(), task) {
		return nil
	}
	var result []PickerCombination
	for _, worker := range models {
		if !worker.eligible() {
			continue
		}
		result = append(result, PickerCombination{Worker: worker.Id})
		workerRate, known := success[worker.Id]
		if task == PickerChat || !known {
			continue
		}
		for _, mentor := range models {
			if !pickerAllowedPair(worker, mentor) || success[mentor.Id] <= workerRate {
				continue
			}
			for _, role := range []string{"mentor", "fallback"} {
				result = append(result, PickerCombination{Worker: worker.Id, Mentor: mentor.Id, Role: role})
			}
		}
	}
	return result
}
