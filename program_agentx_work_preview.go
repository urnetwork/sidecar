//go:build !ios_extension && !sidecar_http

// Previews a starting plan from the same unsigned archive as its execution definition.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
)

// An untrusted archive review with any declared work and its available execution digest.
type agentxWorkPreview struct {
	archive         *agentxArchive
	declaredWork    *AgentWorkPlan
	executionSha256 *[sha256.Size]byte
}

// Stages a supplied work field against the original owned manifest.
type agentxWorkValue struct {
	manifest []byte
	raw      []byte
}

// Bounds the work object before the manifest decoder can allocate for all of its names.
func (self *agentxWorkValue) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	const jsonWhitespace = " \t\r\n"
	nameEnd := decoder.InputOffset()
	if nameEnd < 0 || int64(len(self.manifest)) <= nameEnd {
		return agentxRefusal("archive declared work")
	}
	afterName := bytes.TrimLeft(self.manifest[nameEnd:], jsonWhitespace)
	if len(afterName) == 0 || afterName[0] != ':' {
		return agentxRefusal("archive declared work")
	}
	value := bytes.TrimLeft(afterName[1:], jsonWhitespace)
	if len(value) == 0 || value[0] != '{' {
		return agentxRefusal("archive declared work")
	}
	window := value[:min(len(value), programWorkByteCount+1)]
	probe := jsontext.NewDecoder(bytes.NewReader(window))
	bounded, err := probe.ReadValue()
	if programWorkByteCount < len(bounded) ||
		(programWorkByteCount < len(value) && errors.Is(err, io.ErrUnexpectedEOF)) {
		return agentxRefusal("archive declared work bytes")
	}
	if err != nil {
		return agentxRefusal("archive declared work")
	}
	original, err := decoder.ReadValue()
	if err != nil || !bytes.Equal(original, bounded) {
		return agentxRefusal("archive declared work")
	}
	self.raw = bytes.Clone(original)
	return nil
}

// Verifies the entire archive before handing off its untrusted work and definition.
func readAgentxWorkPreview(input io.Reader, settings *ProgramSettings) (*agentxWorkPreview, error) {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	members, digest, err := readAgentxMembersAndDigest(input, settings)
	if err != nil {
		return nil, err
	}
	original := members["agentx.json"].data
	manifest := struct {
		agentxManifest
		Work agentxWorkValue `json:"work"`
	}{
		agentxManifest: newAgentxManifest(members, settings),
		Work:           agentxWorkValue{manifest: original},
	}
	if err := jsonv2.Unmarshal(original, &manifest, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, agentxReadError(err, "archive manifest")
	}
	archive, err := agentxCheckedDefinition(&manifest.agentxManifest, members, settings)
	if err != nil {
		return nil, err
	}
	limits := programWorkFormatLimits()
	plan, err := decodeProgramDeclaredWork(manifest.Work.raw, limits)
	if err != nil {
		return nil, agentxRefusal("archive declared work")
	}
	var work []byte
	if plan != nil {
		work, err = canonicalProgramDeclaredWork(plan, limits.ToolArgumentByteCount)
		if err != nil {
			return nil, agentxRefusal("archive declared work")
		}
	}
	execution, err := programManifestSha256WithWork(archive.definition, work)
	if err != nil && plan != nil {
		return nil, agentxRefusal("archive execution manifest")
	}
	archive.sourceSha256 = digest
	preview := &agentxWorkPreview{archive: archive, declaredWork: plan}
	if err == nil {
		preview.executionSha256 = &execution
	}
	return preview, nil
}
