//go:build !ios_extension && !sidecar_http

// What takes the place of a saved program a redaction rewrote (DESIGN-COMPUTE §37.9; RECORD.md section 6.4). A prompt's
// text is saved as its program, so a value the person typed and redacts later stands there too. A replacement grants
// nothing:
//
//	kinds     a prompt, an imported program and a derived one. A template and an installed import are held to what they
//	          were published or installed as, so neither takes one
//	manifest  its digest is of the new words, so no standing approval of the old ones covers it
//	trust     the person's Trust, and the plan models they picked, stay with the words that are gone (programShown)

package sidecar

import (
	"slices"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether a program of kind is shown by a replacement.
func programReplaced(kind ProgramKind) bool {
	return slices.Contains([]ProgramKind{ProgramKindPrompt, ProgramKindImported, ProgramKindDerived}, kind)
}

// Settles body, a program's definition whose text a redaction masked: what a longer marker outgrew is cut, a prompt's
// name is taken again from the prompt where it was, since it can hold a part of the value, and the canonical forms and
// the manifest digest are of the new words. An error for a definition that takes no replacement or cannot hold its
// markers.
func programBodyMasked(before *protocol.ProgramBody, body *protocol.ProgramBody) error {
	settings := DefaultProgramSettings()
	if prompt := before.GetStartingPrompt(); prompt != "" && before.GetName() == programPromptName(prompt, settings) {
		body.Name = programPromptName(body.GetStartingPrompt(), settings)
	}
	body.Name = programPromptLine(body.GetName(), settings)
	if settings.DescriptionMaxCharCount < utf8.RuneCountInString(body.GetDescription()) {
		body.Description = string([]rune(body.GetDescription())[:settings.DescriptionMaxCharCount])
	}
	for _, agent := range body.GetAgents() {
		spec, err := CanonicalJson(agent.GetSpecJson())
		if err != nil {
			return err
		}
		agent.SpecJson = spec
	}
	if len(body.GetWorkJson()) != 0 {
		work, err := CanonicalJson(body.GetWorkJson())
		if err != nil {
			return err
		}
		body.WorkJson = work
	}
	program, err := programDefinitionOf(body, settings)
	if err != nil {
		return err
	}
	if !programReplaced(program.Kind) {
		return ErrRecordBodyInvalid
	}
	hash, err := programManifestSha256WithWork(program, body.GetWorkJson())
	if err != nil {
		return err
	}
	body.ManifestSha256 = hash[:]
	return nil
}

// Leaves version, read from a replacement, without what the person decided of the words that are gone. False for a
// program that takes none.
func programShown(version *ProgramVersion) bool {
	if !programReplaced(version.Program.Kind) {
		return false
	}
	version.Program.Trusted = false
	for i := range version.Program.Agents {
		version.Program.Agents[i].planModelPicked = false
	}
	return true
}
