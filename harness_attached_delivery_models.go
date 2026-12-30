//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// A model is a property of the local session. Neither a task nor a
// remote card can add a model, an effort or a route to the offer.

package sidecar

import (
	"slices"
	"strings"
)

// The daemon supplies only rows read from this verified session's
// documented adapter. A missing catalogue always means current only.
type AttachedHarnessModel struct {
	Id      string
	Name    string
	Efforts []string
}

// A model identifier can appear in a session's first words. Restrict it
// to a single token before any model is offered.
func attachedModelToken(token string) bool {
	return token != "" && token[0] != '-' && strings.Trim(token, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:") == ""
}

// A full Claude model id: its family, its version and perhaps a release date.
var attachedClaudeModelId = &lazyRegexp{expression: `^claude-([a-z])([a-z]*)((?:-[0-9]{1,2})+)(?:-[0-9]{8})?$`}

// The name a person knows a model by, as the vendor writes it: "Opus 5.5" for
// claude-opus-5-5 (§7.12). An id with no known form stays as it is.
func attachedModelName(binary, id string) string {
	if binary != "claude" {
		return id
	}
	parts := attachedClaudeModelId.FindStringSubmatch(id)
	if parts == nil {
		return id
	}
	return strings.ToUpper(parts[1]) + parts[2] + " " + strings.ReplaceAll(parts[3][1:], "-", ".")
}

// Narrow the reported efforts to the models and paths that can switch
// them. The most capable supported choice is the default.
func attachedEfforts(values []string, allowed []string) []string {
	result := []string{}
	for _, effort := range allowed {
		if slices.Contains(values, effort) {
			result = append(result, effort)
		}
	}
	if len(result) != len(values) {
		return nil
	}
	return result
}

// Resolve offers only after the delivery path has been selected. A
// queue, pull or ordinary hook never inherits another route's switches.
func attachedDeliveryModels(relay *AttachedHarnessRelay, hook *AttachedHarnessHook, path string) []*attachedModel {
	current := hook.Effort
	if current == "" {
		current = "current"
	}
	fallback := []*attachedModel{{Id: hook.Model, Name: attachedModelName(relay.Binary, hook.Model), By: "current", Efforts: []string{current}}}
	if len(hook.Models) == 0 {
		return fallback
	}
	rows := []*attachedModel{}
	for _, entry := range hook.Models {
		if !attachedModelToken(entry.Id) {
			return fallback
		}
		row := &attachedModel{Id: entry.Id, Name: entry.Name}
		if row.Name == "" || row.Name == row.Id {
			row.Name = attachedModelName(relay.Binary, row.Id)
		}
		switch relay.Binary {
		case "codex":
			if path != "app-server" || !hook.RestoreModel {
				return fallback
			}
			row.By = "turn"
			row.Efforts = attachedEfforts(entry.Efforts, []string{"low", "medium", "high", "xhigh", "max", "ultra"})
		case "claude":
			row.By = "subagent"
			row.Efforts = attachedEfforts(entry.Efforts, []string{"low", "medium", "high", "xhigh", "max"})
		case "grok":
			if !strings.HasPrefix(relay.Version, "1.") {
				return fallback
			}
			row.By = "subagent"
			row.Efforts = []string{current}
		default:
			return fallback
		}
		if len(row.Efforts) == 0 {
			return fallback
		}
		rows = append(rows, row)
	}
	return rows
}

// Tell a subagent the reviewed exact selection in the first words.
// Keep the rest, including any untrusted-content framing, intact.
func attachedDeliveryText(session *attachedSession, task *AgentAttachedRun, text string) string {
	for _, model := range session.Models {
		if model.By != "subagent" || task.Model != "harness/"+session.Harness+"/"+model.Id || !attachedModelToken(model.Id) {
			continue
		}
		switch session.Harness {
		case "claude":
			return "Use the Agent tool to run this task with " + model.Id + " at " + task.Effort + " effort in a subagent.\n\n" + text
		case "grok":
			return "Run this task in a subagent with spawn_subagent on " + model.Id + " at the session's current effort.\n\n" + text
		}
	}
	return text
}
