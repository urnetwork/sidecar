//go:build !ios_extension && !sidecar_http

// Previews a starting plan from the same unsigned archive as its execution definition.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
)

// An untrusted archive review with any declared work and its available execution digest.
type agentxWorkPreview struct {
	archive         *agentxArchive
	declaredWork    *AgentWorkPlan
	executionSha256 *[sha256.Size]byte
}

// Stages one optional work object from the original manifest.
type agentxWorkValue struct {
	member agentxMember
	limit  int
	raw    []byte
}

// Bounds the object before the manifest decoder allocates for all its member names.
// The second reader visits only the declaration, including when the manifest spilled.
func (self *agentxWorkValue) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	nameEnd := decoder.InputOffset()
	if nameEnd < 0 || self.member.size <= nameEnd {
		return agentxRefusal("archive declared work")
	}
	var source io.Reader
	if staged := self.member.staged; staged != nil {
		reader := staged.blob.Reader()
		defer reader.Close()
		source = agentxContextReader{ctx: staged.ctx, reader: io.NewSectionReader(reader, nameEnd, self.member.size-nameEnd)}
	} else {
		source = bytes.NewReader(self.member.data[nameEnd:])
	}
	reader := bufio.NewReader(source)
	for _, want := range []byte{':', '{'} {
		for {
			b, err := reader.ReadByte()
			if err != nil {
				return agentxRefusal("archive declared work")
			}
			if b == want {
				break
			}
			if b != ' ' && b != '\t' && b != '\n' && b != '\r' {
				return agentxRefusal("archive declared work")
			}
		}
	}
	if err := reader.UnreadByte(); err != nil {
		return agentxRefusal("archive declared work")
	}
	probe := jsontext.NewDecoder(&agentxByteLimit{
		reader: reader, remaining: int64(self.limit), refusal: "archive declared work bytes",
	})
	bounded, err := probe.ReadValue()
	if err != nil {
		return agentxReadError(err, "archive declared work")
	}
	original, err := decoder.ReadValue()
	if err != nil || !bytes.Equal(original, bounded) {
		return agentxRefusal("archive declared work")
	}
	self.raw = bounded
	return nil
}

// Reads a private preview and disposes of all staged files before releasing it.
func (self *agentxStaging) preview(ctx context.Context, input io.Reader, settings *ProgramSettings) (preview *agentxWorkPreview, err error) {
	if err := self.begin(ctx); err != nil {
		return nil, err
	}
	defer func() {
		err = self.finish(err)
		if err != nil {
			preview = nil
		}
	}()
	return readAgentxStagedWorkPreview(input, settings, self)
}

// Reads an unsigned archive for review without changing ordinary import admission.
func readAgentxWorkPreview(input io.Reader, settings *ProgramSettings) (*agentxWorkPreview, error) {
	return readAgentxStagedWorkPreview(input, settings, nil)
}

// Verifies the entire archive before handing off its untrusted work and definition.
func readAgentxStagedWorkPreview(input io.Reader, settings *ProgramSettings, stage *agentxStaging) (*agentxWorkPreview, error) {
	if input == nil {
		return nil, agentxRefusal("archive input")
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	limits := *settings
	members, digest, err := readAgentxStagedMembersAndDigest(input, &limits, stage)
	if err != nil {
		return nil, err
	}
	workSettings := DefaultAgentWorkSettings()
	original := members["agentx.json"]
	manifest := struct {
		agentxManifest
		Work agentxWorkValue `json:"work"`
	}{
		agentxManifest: newAgentxManifest(members, &limits),
		Work:           agentxWorkValue{member: original, limit: workSettings.ToolArgumentByteCount},
	}
	if err := original.decodeJson(&manifest, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, agentxReadError(err, "archive manifest")
	}
	plan, work, err := decodeProgramDeclaredWork(manifest.Work.raw, workSettings)
	if err != nil {
		return nil, agentxRefusal("archive declared work")
	}
	archive, err := agentxCheckedDefinition(&manifest.agentxManifest, members, &limits)
	if err != nil {
		return nil, err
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
