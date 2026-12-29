//go:build !ios_extension && !sidecar_http

// What a person is told about a machine's GPUs beside its model, on the run that used it and in the provider's
// disclosure: what no check shows, and what a mode leaves open. Every app and ur show these sentences as they are here,
// and none decides when.
//
//	driver        the machine's NVIDIA driver has CVE-2026-65152, which the owner lets Chutes' lines take until Chutes'
//	              machines have a repaired one (owner decision 1703). Said of each machine by the driver it runs, and
//	              before a run by the lowest one that the signed list takes, so a newer list ends it by itself
//	shared        the model uses some of a machine's GPUs, and other customers may have the others (owner decision 1705)
//	unencrypted   Hopper's mode for several GPUs, PPCIe, leaves the links between them open (Q-TEE-11, CO-116)

package sidecar

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The sentences' keys in the shared localizations (localizations keys/), whose English is the text here.
const (
	AttestGpuNoteKeyDriver = "models_gpu_driver"
	// Before a run alone.
	AttestGpuNoteKeyShared = "models_gpu_shared"
	// Of a machine that was checked.
	AttestGpuNoteKeyUnencrypted = "models_gpu_unencrypted"
	// Before a run, while its machine isn't chosen.
	AttestGpuNoteKeyMayBeUnencrypted = "models_gpu_may_be_unencrypted"
)

// GpuTopology of a machine whose GPUs talk to each other unencrypted, of one whose links between its GPUs are encrypted,
// and of one GPU that runs alone: words of the signed policy, which attest_gpu_report.go reads from the GPUs' reports.
const (
	attestGpuTopologyPpcie  = "ppcie"
	attestGpuTopologyMpt    = "mpt"
	attestGpuTopologySingle = "single"
)

// One sentence for the person.
type AttestGpuNote struct {
	Key string `json:"key"`
	// The provider the sentence names, in place of {provider}; empty for one that names none.
	Provider string `json:"provider,omitempty"`
	Text     string `json:"text"`
}

// The note on a machine whose driver has the hole, with the name of the provider who has to update it.
func attestGpuDriverNote(provider string) AttestGpuNote {
	name := InferProviderName(provider)
	return AttestGpuNote{
		Key: AttestGpuNoteKeyDriver, Provider: name,
		Text: "The graphics driver on the machines of " + name + " has a known security hole. Until " + name + " updates it, another customer on the same machine could use the hole to read your text.",
	}
}

// The note on a model that uses some of a machine's GPUs.
func attestGpuSharedNote() AttestGpuNote {
	return AttestGpuNote{Key: AttestGpuNoteKeyShared, Text: "Other customers may use other graphics cards in the same machine."}
}

// The notes on the machine whose check gave result, none for a machine without GPUs.
func AttestGpuNotes(result *protocol.AttestationResult) []AttestGpuNote {
	var notes []AttestGpuNote
	if result.GetGpuDriverUnrepaired() {
		notes = append(notes, attestGpuDriverNote(result.GetProvider()))
	}
	if result.GetGpuTopology() == attestGpuTopologyPpcie {
		notes = append(notes, AttestGpuNote{Key: AttestGpuNoteKeyUnencrypted, Text: "This machine’s GPUs talk to each other unencrypted."})
	}
	return notes
}

// The notes of an attestation event's result (NewHarnessAttestationEvent), which another device's run sends too.
func AttestGpuNotesOfEvent(result json.RawMessage) []AttestGpuNote {
	fact := struct {
		Provider            string `json:"provider"`
		GpuDriverUnrepaired bool   `json:"gpuDriverUnrepaired"`
		GpuTopology         string `json:"gpuTopology"`
	}{}
	if json.Unmarshal(result, &fact) != nil {
		return nil
	}
	return AttestGpuNotes(&protocol.AttestationResult{
		Provider: fact.Provider, GpuDriverUnrepaired: fact.GpuDriverUnrepaired, GpuTopology: fact.GpuTopology,
	})
}

// The notes as one text, empty for none.
func AttestGpuNotesText(notes []AttestGpuNote) string {
	texts := []string{}
	for _, note := range notes {
		texts = append(texts, note.Text)
	}
	return strings.Join(texts, " ")
}

// The machines with GPUs that may serve model, by the count it uses; every one for a model whose line names none.
func (self *ComputePolicy) gpuProfiles(provider *ComputePolicyProvider, model *ComputePolicyModel) []*ComputePolicyProfile {
	profiles := []*ComputePolicyProfile{}
	for _, profile := range provider.Profiles {
		if profile != nil && 0 < profile.GpuCount && !self.ProfileRevoked(profile.Id) &&
			(model == nil || model.GpuCount == 0 || profile.permitsGpuCount(int(model.GpuCount))) {
			profiles = append(profiles, profile)
		}
	}
	return profiles
}

// What a run on entry's model may meet, by the machines the signed policy lets its provider serve it from: no machine
// is chosen or checked yet.
func inferGpuNotes(policy *ComputePolicy, entry *InferCatalogEntry) []AttestGpuNote {
	if policy == nil || entry.Kind != InferCatalogKindTee {
		return nil
	}
	provider := policy.Provider(entry.Provider)
	if provider == nil {
		return nil
	}
	model := provider.Model(entry.Model)
	profiles := policy.gpuProfiles(provider, model)
	var notes []AttestGpuNote
	if slices.ContainsFunc(profiles, (*ComputePolicyProfile).takesUnrepairedDriver) {
		notes = append(notes, attestGpuDriverNote(provider.Id))
	}
	if model != nil && slices.ContainsFunc(profiles, model.sharesMachine) {
		notes = append(notes, attestGpuSharedNote())
	}
	if slices.ContainsFunc(profiles, func(profile *ComputePolicyProfile) bool { return profile.GpuTopology == attestGpuTopologyPpcie }) {
		notes = append(notes, AttestGpuNote{
			Key:  AttestGpuNoteKeyMayBeUnencrypted,
			Text: "Where the model runs on several GPUs, they may talk to each other unencrypted.",
		})
	}
	return notes
}

// Whether an instance of the model leaves GPUs of a machine under profile to others.
func (self *ComputePolicyModel) sharesMachine(profile *ComputePolicyProfile) bool {
	return self.GpuCount != 0 && self.GpuCount < profile.GpuCount
}

// The notes on the row's worker and mentor, each once.
func (self *InferPickerRow) GpuNotes() []AttestGpuNote {
	var notes []AttestGpuNote
	for _, member := range []*InferModelsEntry{self.Worker, self.Mentor} {
		if member == nil {
			continue
		}
		for _, note := range member.GpuNotes {
			if !slices.Contains(notes, note) {
				notes = append(notes, note)
			}
		}
	}
	return notes
}
