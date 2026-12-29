//go:build !ios_extension && !sidecar_http

// What a person is told about a machine's GPUs beside its model, on the run that used it and in the provider's
// disclosure: what no check shows, and what a mode leaves open. Every app and ur show these sentences as they are here,
// and none decides when.
//
//	placement     Chutes' evidence has no place for the GPU reports' hashes, so only its word puts the GPUs into the
//	              machine whose processor signed (owner decision 1684; D-TEE-14, QD-2142)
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
	AttestGpuNoteKeyPlacement = "models_gpu_placement"
	// Of a machine that was checked.
	AttestGpuNoteKeyUnencrypted = "models_gpu_unencrypted"
	// Before a run, while its machine isn't chosen.
	AttestGpuNoteKeyMayBeUnencrypted = "models_gpu_may_be_unencrypted"
)

// GpuTopology of a machine whose GPUs talk to each other unencrypted, and of one with a single GPU: words of the
// signed policy.
const (
	attestGpuTopologyPpcie  = "ppcie"
	attestGpuTopologySingle = "single"
)

// One sentence for the person.
type AttestGpuNote struct {
	Key string `json:"key"`
	// The provider the sentence names, in place of {provider}; empty for one that names none.
	Provider string `json:"provider,omitempty"`
	Text     string `json:"text"`
}

// The note where nothing proves that the GPU is in the machine that was checked, with the name of the provider that the person
// relies on for it.
func attestGpuPlacementNote(provider string) AttestGpuNote {
	name := InferProviderName(provider)
	return AttestGpuNote{
		Key: AttestGpuNoteKeyPlacement, Provider: name,
		Text: "We can’t prove that the GPU is in the same machine as the processor we checked. For that we rely on " + name + ".",
	}
}

// The notes on the machine whose check gave result, none for a machine without GPUs.
func AttestGpuNotes(result *protocol.AttestationResult) []AttestGpuNote {
	var notes []AttestGpuNote
	if result.GetGpuPlacementUnproven() {
		notes = append(notes, attestGpuPlacementNote(result.GetProvider()))
	}
	if result.GetGpuTopology() == attestGpuTopologyPpcie {
		notes = append(notes, AttestGpuNote{Key: AttestGpuNoteKeyUnencrypted, Text: "This machine’s GPUs talk to each other unencrypted."})
	}
	return notes
}

// The notes of an attestation event's result (NewHarnessAttestationEvent), which another device's run sends too.
func AttestGpuNotesOfEvent(result json.RawMessage) []AttestGpuNote {
	fact := struct {
		Provider             string `json:"provider"`
		GpuPlacementUnproven bool   `json:"gpuPlacementUnproven"`
		GpuTopology          string `json:"gpuTopology"`
	}{}
	if json.Unmarshal(result, &fact) != nil {
		return nil
	}
	return AttestGpuNotes(&protocol.AttestationResult{
		Provider: fact.Provider, GpuPlacementUnproven: fact.GpuPlacementUnproven, GpuTopology: fact.GpuTopology,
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

// Whether one of the provider's schemes leaves it to its word that a GPU is in the machine checked.
func (self *ComputePolicyProvider) gpuPlacementScheme() bool {
	return slices.ContainsFunc(self.Schemes, func(scheme string) bool { return AttestScheme(scheme).gpuPlacementByProvider() })
}

// Whether only the provider's word puts the GPUs of a machine it may serve from into that machine.
func (self *ComputePolicyProvider) gpuPlacementByProvider() bool {
	return self.gpuPlacementScheme() &&
		slices.ContainsFunc(self.Profiles, func(profile *ComputePolicyProfile) bool { return profile != nil && 0 < profile.GpuCount })
}

// What a run on entry's model may meet, by the machines the signed policy lets its provider serve from: no machine is
// chosen or checked yet, and the policy pins them by provider, never by model.
func inferGpuNotes(policy *ComputePolicy, entry *InferCatalogEntry) []AttestGpuNote {
	if policy == nil || entry.Kind != InferCatalogKindTee {
		return nil
	}
	provider := policy.Provider(entry.Provider)
	if provider == nil {
		return nil
	}
	var notes []AttestGpuNote
	if provider.gpuPlacementByProvider() {
		notes = append(notes, attestGpuPlacementNote(provider.Id))
	}
	if slices.ContainsFunc(provider.Profiles, func(profile *ComputePolicyProfile) bool {
		return profile != nil && profile.GpuTopology == attestGpuTopologyPpcie && !policy.ProfileRevoked(profile.Id)
	}) {
		notes = append(notes, AttestGpuNote{
			Key:  AttestGpuNoteKeyMayBeUnencrypted,
			Text: "Where the model runs on several GPUs, they may talk to each other unencrypted.",
		})
	}
	return notes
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
