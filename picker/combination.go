package picker

import (
	"slices"
	"strings"
)

// Task is supplied explicitly by the person or the program.
type Task string

// Stable ids used in programs, policy, CLI flags, results and local settings.
const (
	Chat     Task = "chat"
	QuickFix Task = "quick_fix"
	HardBug  Task = "hard_bug"
	Build    Task = "build"
	Files    Task = "files"
	Ops      Task = "ops"
	Research Task = "research"
)

// Tasks returns the seven types in the order shown in the picker.
func Tasks() []Task { return []Task{Chat, QuickFix, HardBug, Build, Files, Ops, Research} }

// Label returns the canonical English name. Surfaces localize the same ids.
func (self Task) Label() string {
	switch self {
	case Chat:
		return "Chat"
	case QuickFix:
		return "Quick fixes"
	case HardBug:
		return "Hard bugs"
	case Build:
		return "Big builds"
	case Files:
		return "Files and data"
	case Ops:
		return "Operations"
	case Research:
		return "Research"
	default:
		return ""
	}
}

// Model names an eligible catalog entry and the serving identity that invalidates a measurement.
type Model struct {
	Id           string `json:"id"`
	Route        string `json:"route"`
	Provider     string `json:"provider"`
	Family       string `json:"family,omitempty"`
	Serving      string `json:"serving"`
	Quantization string `json:"quantization,omitempty"`
	Parser       string `json:"parser,omitempty"`
	Open         bool   `json:"open,omitempty"`
	Price        Price  `json:"price"`
}

// changed marks a measurement stale even if a provider reuses its serving id.
func (self Model) changed(setup Setup) bool {
	return self.Provider != setup.Provider || self.Serving != setup.Serving ||
		(self.Quantization != "" && self.Quantization != setup.Quantization) ||
		(self.Parser != "" && self.Parser != setup.Parser)
}

// eligible excludes managed harnesses and attached sessions.
func (self Model) eligible() bool {
	switch self.Route {
	case "local", "tee", "direct", "plan":
		return true
	default:
		return false
	}
}

// Combination uses the same id in picker choices, bench reports and release files.
type Combination struct {
	Worker string
	Mentor string
	Role   string
}

// Id returns an empty id when one of the members or its role is malformed.
func (self Combination) Id() string {
	if self.Worker == "" || strings.ContainsAny(self.Worker+self.Mentor, "+ \t\n\r") {
		return ""
	}
	if self.Role == "" && self.Mentor == "" {
		return self.Worker
	}
	if (self.Role != "review" && self.Role != "fallback") || self.Mentor == "" || self.Mentor == self.Worker {
		return ""
	}
	return self.Worker + "+" + self.Role + ":" + self.Mentor
}

// ParseCombination accepts only canonical ids, so two roles can never be mistaken for one.
func ParseCombination(id string) (Combination, bool) {
	worker, pair, found := strings.Cut(id, "+")
	result := Combination{Worker: worker}
	if found {
		result.Role, result.Mentor, _ = strings.Cut(pair, ":")
	}
	return result, id != "" && result.Id() == id
}

// allowedPair restricts plan pairs to the named larger sibling or an open worker.
func allowedPair(worker Model, mentor Model) bool {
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

// Candidates enumerates combinations in catalog order. Missing evidence cannot establish a stronger mentor.
func Candidates(task Task, models []Model, success map[string]float64) []Combination {
	if !slices.Contains(Tasks(), task) {
		return nil
	}
	var result []Combination
	for _, worker := range models {
		if !worker.eligible() {
			continue
		}
		result = append(result, Combination{Worker: worker.Id})
		workerRate, known := success[worker.Id]
		if task == Chat || !known {
			continue
		}
		for _, mentor := range models {
			if !allowedPair(worker, mentor) || success[mentor.Id] <= workerRate {
				continue
			}
			for _, role := range []string{"review", "fallback"} {
				result = append(result, Combination{Worker: worker.Id, Mentor: mentor.Id, Role: role})
			}
		}
	}
	return result
}
