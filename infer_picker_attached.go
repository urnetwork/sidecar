//go:build !ios_extension && !sidecar_http

// An attached row opens a review for a whole task. It never chooses an inference worker.
package sidecar

import "strings"

// Keep the session id in the review only. The row identifies its current opaque offer.
// The plus without a mentor role deliberately falls outside the combination grammar.
func (self *InferPicker) addAttached(entry *InferModelsEntry, all bool) {
	choice := entry.Attached
	if entry.Kind != InferCatalogKindAttached || choice == nil || entry.Signed || entry.Label != ComputeLabelNone ||
		!aclAttachedProvider(entry.Provider) || entry.Provider != "harness:"+choice.Binary ||
		!strings.HasPrefix(choice.Name, "harness/"+choice.Binary+"/") || choice.Name != entry.Name ||
		choice.Model == "" || choice.Harness != attachedDisplayName(choice.Binary) || choice.Device == "" ||
		choice.Session == "" || choice.Effort == "" || choice.Effort != string(entry.DefaultEffort) ||
		len(entry.Efforts) == 0 || entry.Efforts[len(entry.Efforts)-1] != entry.DefaultEffort ||
		len(choice.Id) != 64 || strings.Trim(choice.Id, "0123456789abcdef") != "" {
		return
	}
	disabled := entry.attachedReason()
	if !all && (entry.attachedRefused() || disabled != "" && !choice.Closed) {
		return
	}
	id := "attached+" + choice.Id
	self.Rows = append(self.Rows, &InferPickerRow{
		Id: id, Name: choice.Display(), Group: "Attached sessions", Worker: entry, WholeTask: true,
		Privacy: "The harness provider sees the task", Price: "Your plan", Disabled: disabled,
		Tag: PickerTag{Task: self.Task, Combination: id},
	})
}

// Policy still applies when a session has also gone offline.
func (self *InferModelsEntry) attachedRefused() bool {
	return self.Unavailable == "model_refused" || self.RefusedBy != ""
}

// Use the exact policy result that produced the refusal. A stale offer or missing evidence cannot be selected.
func (self *InferModelsEntry) attachedReason() string {
	choice := self.Attached
	if self.attachedRefused() {
		switch self.RefusedBy {
		case ComputeModelRuleFloor:
			return "Your team allows models in a TEE or on your device"
		case ComputeModelRuleTeeOnly:
			return "TEE only is on"
		case ComputeModelRuleProvider:
			return "Your team doesn't allow " + attachedDisplayName(choice.Binary)
		case ComputeModelRuleAllow:
			return "Check your allowed models"
		default:
			return "Model unavailable"
		}
	}
	if choice.Closed || self.Unavailable == "session closed" {
		return "Session closed"
	}
	notice := choice.Disclosure
	if self.Unavailable != "" || notice == nil || notice.Id != self.Provider || notice.Version == 0 || notice.Text == "" {
		return "Disclosure unavailable"
	}
	return ""
}
