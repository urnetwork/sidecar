//go:build !ios_extension && !sidecar_http

// Encodes an unsigned format-1 program archive from a definition and prepared members.

package sidecar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Describes the optional members already prepared by the caller.
type agentxPreparedMembers struct {
	schedule *agentxPreparedSchedule
	sessions []agentxPreparedSession
	files    []agentxPreparedFile
}

// Holds the schedule display fields carried on the archive wire.
type agentxPreparedSchedule struct {
	Trigger string `json:"trigger"`
	Runner  string `json:"runner"`
}

// Borrows one agent's prepared Pi JSONL bytes for the duration of encoding.
type agentxPreparedSession struct {
	agent string
	body  *Blob
}

// Borrows a prepared blob with the digest named by the history.
type agentxPreparedFile struct {
	digest [sha256.Size]byte
	body   *Blob
}

// Holds the archive fields in their writer order.
type agentxWrittenManifest struct {
	Deadline     uint64            `json:"deadline,omitzero"`
	ItemDeadline uint64            `json:"item_deadline,omitzero"`
	QuestionWait uint64            `json:"question_timeout,omitzero"`
	Format       int               `json:"format"`
	Id           string            `json:"id"`
	Kind         ProgramKind       `json:"kind"`
	Name         string            `json:"name"`
	Description  string            `json:"description"`
	Created      string            `json:"created"`
	Parent       *string           `json:"parent"`
	Source       string            `json:"source"`
	Entry        string            `json:"entry"`
	Inputs       []ProgramInput    `json:"inputs"`
	Files        map[string]string `json:"files"`
	Template     jsontext.Value    `json:"template,omitzero"`
	Work         jsontext.Value    `json:"work,omitzero"`
}

// Keeps the entered graph order and the declared edges.
type agentxWrittenGraph struct {
	Nodes []string     `json:"nodes"`
	Edges []agentxEdge `json:"edges"`
}

// Counts bytes before forwarding them to the next archive layer.
type agentxWriteLimit struct {
	writer    io.Writer
	remaining int64
	refusal   agentxRefusal
}

// Refuses a chunk past the limit without forwarding any of that chunk.
func (self *agentxWriteLimit) Write(data []byte) (int, error) {
	if self.remaining < int64(len(data)) {
		return 0, self.refusal
	}
	count, err := self.writer.Write(data)
	self.remaining -= int64(count)
	return count, err
}

// Lets the inventory and tar use the same member bytes without moving a shared cursor.
type agentxWrittenMember struct {
	name           string
	data           io.ReaderAt
	size           int64
	staged         *agentxStagedPayload
	prepared       *Blob
	preparedDigest [sha256.Size]byte
}

// Opens a bounded reader over the complete member.
func (self agentxWrittenMember) reader() *io.SectionReader {
	return io.NewSectionReader(self.data, 0, self.size)
}

// Checks Blob liveness at the measured endpoint before borrowing a reader for this pass.
func (self agentxWrittenMember) copyPrepared(dst io.Writer) ([sha256.Size]byte, error) {
	var end [1]byte
	if n, err := self.prepared.ReadAt(end[:], self.size); n != 0 || err != io.EOF {
		return [sha256.Size]byte{}, agentxRefusal("archive prepared member payload")
	}
	return copyAgentxPreparedPayload(dst, self.prepared.Reader(), self.size)
}

// Measures the exact bytes accepted by dst and closes the traversal's reader.
func copyAgentxPreparedPayload(dst io.Writer, reader io.ReadCloser, size int64) ([sha256.Size]byte, error) {
	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, digest), io.LimitReader(reader, size))
	closeErr := reader.Close()
	if err != nil {
		return [sha256.Size]byte{}, agentxReadError(err, "archive prepared member payload")
	}
	if closeErr != nil || n != size {
		return [sha256.Size]byte{}, agentxRefusal("archive prepared member payload")
	}
	var measured [sha256.Size]byte
	copy(measured[:], digest.Sum(nil))
	return measured, nil
}

// Checks member paths and tracks the allowance for their payloads.
type agentxDefinitionWriter struct {
	settings  *ProgramSettings
	skill     *SkillSettings
	remaining int64
	stage     *agentxStaging
}

// Retains one member within the common payload allowance.
func (self *agentxDefinitionWriter) member(name string, data io.ReaderAt, size int64) (agentxWrittenMember, error) {
	if _, err := agentxMemberOf(name, false, self.settings, self.skill); err != nil {
		return agentxWrittenMember{}, err
	}
	if self.remaining < size {
		return agentxWrittenMember{}, agentxRefusal("expanded archive bytes")
	}
	self.remaining -= size
	return agentxWrittenMember{name: name, data: data, size: size}, nil
}

// Stages one JSON member with exact integer tokens and deterministic member order.
func (self *agentxDefinitionWriter) jsonMember(name string, value any) (agentxWrittenMember, error) {
	write := func(dst io.Writer) error {
		bounded := &agentxWriteLimit{writer: dst, remaining: self.remaining, refusal: "expanded archive bytes"}
		if err := jsonv2.MarshalWrite(bounded, value, jsonv2.Deterministic(true),
			jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false)); err != nil {
			return agentxReadError(err, "archive definition encoding")
		}
		return nil
	}
	if self.stage != nil {
		payload, err := self.stage.capture(self.remaining, write)
		if err != nil {
			return agentxWrittenMember{}, err
		}
		member, err := self.member(name, nil, payload.blob.Size())
		member.staged = payload
		return member, err
	}
	var payload bytes.Buffer
	if err := write(&payload); err != nil {
		return agentxWrittenMember{}, err
	}
	return self.member(name, bytes.NewReader(payload.Bytes()), int64(payload.Len()))
}

// Adds the optional members in archive order without reordering the caller's descriptors.
func (self *agentxDefinitionWriter) appendPrepared(members []agentxWrittenMember, program *Program,
	prepared *agentxPreparedMembers) ([]agentxWrittenMember, error) {
	if prepared.schedule != nil {
		schedule, err := self.jsonMember("schedule.json", prepared.schedule)
		if err != nil {
			return nil, err
		}
		members = append(members, schedule)
	}
	sessions := slices.Clone(prepared.sessions)
	if len(sessions) != 0 {
		agents := make(map[string]bool, len(program.Agents))
		for _, agent := range program.Agents {
			agents[agent.Spec.Name] = true
		}
		for _, session := range sessions {
			if self.skill.NameMaxByteCount < len(session.agent) || !agents[session.agent] {
				return nil, agentxRefusal("archive file agent")
			}
		}
		slices.SortFunc(sessions, func(a, b agentxPreparedSession) int {
			return strings.Compare(a.agent, b.agent)
		})
		for index, session := range sessions {
			if index != 0 && sessions[index-1].agent == session.agent {
				return nil, agentxRefusal("duplicate archive path")
			}
			member, err := self.member("sessions/"+session.agent+".jsonl", nil, session.body.Size())
			if err != nil {
				return nil, err
			}
			member.prepared = session.body
			members = append(members, member)
		}
	}

	files := slices.Clone(prepared.files)
	slices.SortFunc(files, func(a, b agentxPreparedFile) int {
		return bytes.Compare(a.digest[:], b.digest[:])
	})
	for index, file := range files {
		if index != 0 && files[index-1].digest == file.digest {
			return nil, agentxRefusal("duplicate archive path")
		}
		member, err := self.member("files/"+hex.EncodeToString(file.digest[:]), nil, file.body.Size())
		if err != nil {
			return nil, err
		}
		member.prepared = file.body
		members = append(members, member)
	}
	return members, nil
}

// Limits the amount of text held while measuring JSON escapes.
const agentxQuoteChunkSize = 1024

// Deducts each complete JSON string's encoded length using the same minimal quoting as the writer.
func agentxCountQuotedText(remaining *int64, values ...string) error {
	var scratch [6*agentxQuoteChunkSize + 2]byte
	for _, value := range values {
		if *remaining < 2 || *remaining-2 < int64(len(value)) {
			return agentxRefusal("expanded archive bytes")
		}
		if !utf8.ValidString(value) {
			return agentxRefusal("archive program definition")
		}
		*remaining -= 2
		for len(value) != 0 {
			end := min(len(value), agentxQuoteChunkSize)
			for end < len(value) && !utf8.RuneStart(value[end]) {
				end -= 1
			}
			quoted, err := jsontext.AppendQuote(scratch[:0], value[:end])
			if err != nil {
				return agentxRefusal("archive program definition")
			}
			size := int64(len(quoted) - 2)
			if *remaining < size {
				return agentxRefusal("expanded archive bytes")
			}
			*remaining -= size
			value = value[end:]
		}
	}
	return nil
}

// Bounds the whole archive before validation, staging or reading prepared Blob bytes.
func agentxDefinitionAllowance(program *Program, prepared *agentxPreparedMembers, work []byte, settings *ProgramSettings) (int64, int, error) {
	if program == nil || settings.AgentMaxCount < len(program.Agents) ||
		settings.EdgeMaxCount < len(program.Edges) || settings.InputMaxCount < len(program.Inputs) {
		return 0, 0, agentxRefusal("archive program definition")
	}
	if settings.EntryMaxCount < 2 || (settings.EntryMaxCount-2)/2 < len(program.Agents) {
		return 0, 0, agentxRefusal("archive entry count")
	}
	memberCount := 2 + 2*len(program.Agents)
	if program.Template != nil {
		if settings.EntryMaxCount-memberCount < len(program.Template.Install) {
			return 0, 0, agentxRefusal("archive entry count")
		}
		memberCount += len(program.Template.Install)
		if len(program.Template.Tools) != 0 {
			if memberCount == settings.EntryMaxCount {
				return 0, 0, agentxRefusal("archive entry count")
			}
			memberCount += 1
		}
	}
	if prepared.schedule != nil {
		if memberCount == settings.EntryMaxCount {
			return 0, 0, agentxRefusal("archive entry count")
		}
		memberCount += 1
	}
	otherEntries := settings.EntryMaxCount - memberCount
	if otherEntries < len(prepared.sessions) || otherEntries-len(prepared.sessions) < len(prepared.files) {
		return 0, 0, agentxRefusal("archive entry count")
	}
	memberCount += len(prepared.sessions) + len(prepared.files)
	const endBytes = 2 * agentxTarBlockSize
	const memberHeaderBytes = 3 * agentxTarBlockSize
	// The fractional mtime uses one local PAX header and one PAX data block before each regular header.
	if settings.ExpandedMaxByteCount < endBytes ||
		(settings.ExpandedMaxByteCount-endBytes)/memberHeaderBytes < int64(memberCount) {
		return 0, 0, agentxRefusal("expanded archive bytes")
	}
	allowance := settings.ExpandedMaxByteCount - endBytes - int64(memberCount)*memberHeaderBytes
	remaining := allowance
	if work != nil {
		size := int64(len(`,"work":`)) + int64(len(work))
		if remaining < size {
			return 0, 0, agentxRefusal("expanded archive bytes")
		}
		remaining -= size
	}
	if err := agentxCountQuotedText(&remaining, string(program.Kind), program.Name, program.Description, program.Source, program.Entry); err != nil {
		return 0, 0, err
	}
	for _, agent := range program.Agents {
		spec := agent.Spec
		if remaining < int64(len(spec.Instructions)) || remaining/2 < int64(len(spec.Tools)) {
			return 0, 0, agentxRefusal("expanded archive bytes")
		}
		remaining -= int64(len(spec.Instructions))
		if spec.Name == program.Entry && program.startingPrompt != "" {
			if spec.Instructions != "" {
				remaining -= int64(len("\n\n"))
			}
			if remaining < int64(len(program.startingPrompt)) {
				return 0, 0, agentxRefusal("expanded archive bytes")
			}
			remaining -= int64(len(program.startingPrompt))
		}
		if err := agentxCountQuotedText(&remaining, spec.Name, spec.Model, string(spec.Profile), agent.Role); err != nil {
			return 0, 0, err
		}
		if spec.Reviewer != nil {
			if err := agentxCountQuotedText(&remaining, spec.Reviewer.Model); err != nil {
				return 0, 0, err
			}
		}
		if err := agentxCountQuotedText(&remaining, spec.Tools...); err != nil {
			return 0, 0, err
		}
	}
	for _, input := range program.Inputs {
		if err := agentxCountQuotedText(&remaining, input.Name, input.Kind, input.Prompt); err != nil {
			return 0, 0, err
		}
	}
	for _, edge := range program.Edges {
		if err := agentxCountQuotedText(&remaining, edge.From, edge.To, edge.Kind); err != nil {
			return 0, 0, err
		}
	}
	if schedule := prepared.schedule; schedule != nil {
		if err := agentxCountQuotedText(&remaining, schedule.Trigger, schedule.Runner); err != nil {
			return 0, 0, err
		}
		for _, text := range []string{schedule.Trigger, schedule.Runner} {
			if strings.TrimSpace(text) == "" || strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }) {
				return 0, 0, agentxRefusal("archive schedule metadata")
			}
		}
	}
	for _, session := range prepared.sessions {
		if session.body == nil || session.body.Size() <= 0 {
			return 0, 0, agentxRefusal("archive prepared session")
		}
		if remaining < session.body.Size() {
			return 0, 0, agentxRefusal("expanded archive bytes")
		}
		remaining -= session.body.Size()
	}
	if len(prepared.files) != 0 && len(prepared.sessions) == 0 {
		return 0, 0, agentxRefusal("archive file sessions")
	}
	for _, file := range prepared.files {
		if file.body == nil || file.body.Size() < 0 {
			return 0, 0, agentxRefusal("archive prepared file")
		}
		if remaining < file.body.Size() {
			return 0, 0, agentxRefusal("expanded archive bytes")
		}
		remaining -= file.body.Size()
	}
	return allowance, memberCount, nil
}

// Encodes a definition and its supplied creation time.
func encodeAgentxDefinition(program *Program, created time.Time, settings *ProgramSettings) ([]byte, error) {
	return encodeAgentxPreparedDefinition(program, created, nil, settings)
}

// Encodes a definition and supplied members, keeping the result private until all checks pass.
func encodeAgentxPreparedDefinition(program *Program, created time.Time, prepared *agentxPreparedMembers,
	settings *ProgramSettings) ([]byte, error) {
	var archive bytes.Buffer
	if err := encodeAgentxPreparedDefinitionTo(&archive, program, created, prepared, settings, nil); err != nil {
		return nil, err
	}
	return archive.Bytes(), nil
}

// The archive carries the redacted task as ordinary entry instructions. Imports never
// gain a trusted capture or an additional input from it.
func (self *Program) archiveInstructions(spec *HarnessAgentSpec) string {
	if spec.Name != self.Entry || self.startingPrompt == "" {
		return spec.Instructions
	}
	if spec.Instructions == "" {
		return self.startingPrompt
	}
	return spec.Instructions + "\n\n" + self.startingPrompt
}

// Encodes through the common tar and gzip writer. The destination is private staging until this succeeds.
func encodeAgentxPreparedDefinitionTo(output io.Writer, program *Program, created time.Time, prepared *agentxPreparedMembers,
	settings *ProgramSettings, stage *agentxStaging) error {
	if prepared == nil {
		prepared = &agentxPreparedMembers{}
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if program != nil && program.Kind == ProgramKindImport {
		if prepared.schedule != nil || len(prepared.sessions) != 0 || len(prepared.files) != 0 || program.Validate(settings) != nil {
			return ErrProgramInvalid
		}
		archive, err := settings.ExportImportReference(program.Import)
		if err != nil {
			return err
		}
		_, err = io.Copy(output, bytes.NewReader(archive))
		return err
	}
	limits := *settings
	// The definition's starting plan (§29.4), never a run's progress: the same canonical bytes the signed body and the
	// execution manifest carry, so the archive measures and writes exactly what a standing approval covers.
	var work []byte
	if program != nil {
		var err error
		work, err = programWorkBytes(program, &limits)
		if err != nil {
			return agentxRefusal("archive declared work")
		}
	}
	allowance, memberCount, err := agentxDefinitionAllowance(program, prepared, work, &limits)
	if err != nil {
		return err
	}
	if err := program.Validate(&limits); err != nil {
		return agentxRefusal("archive program definition")
	}
	// A declaration needs an exact execution digest. A legacy archive may still carry a wider budget.
	if work != nil {
		if _, err := programManifestSha256WithWork(program, work); err != nil {
			return agentxRefusal("archive execution manifest")
		}
	}
	createdText, err := created.UTC().MarshalText()
	if created.IsZero() || err != nil {
		return agentxRefusal("archive creation time")
	}

	writer := agentxDefinitionWriter{settings: &limits, skill: DefaultSkillSettings(), remaining: allowance, stage: stage}
	members := make([]agentxWrittenMember, 1, memberCount)
	agents := slices.Clone(program.Agents)
	slices.SortFunc(agents, func(a, b ProgramAgent) int {
		return strings.Compare(a.Spec.Name, b.Spec.Name)
	})
	for _, agent := range agents {
		spec := agent.Spec
		path := "agents/" + spec.Name
		specMember, err := writer.jsonMember(path+".json", agentxAgentSpec{
			Hedge: spec.Hedge, Model: spec.Model, Profile: spec.Profile, Tools: spec.Tools,
			Task: spec.Task, SingleAttempt: spec.SingleAttempt, PlanFirst: spec.PlanFirst, Mentor: spec.Mentor, Fallback: spec.Fallback, Test: spec.Test,
			Budget: spec.Budget, Role: agent.Role, Reviewer: spec.Reviewer,
		})
		if err != nil {
			return err
		}
		text := program.archiveInstructions(&spec)
		instructions, err := writer.member(path+".md", strings.NewReader(text), int64(len(text)))
		if err != nil {
			return err
		}
		members = append(members, specMember, instructions)
	}

	graph := agentxWrittenGraph{
		Nodes: make([]string, 0, len(program.Agents)),
		Edges: make([]agentxEdge, 0, len(program.Edges)),
	}
	for _, agent := range program.Agents {
		graph.Nodes = append(graph.Nodes, agent.Spec.Name)
	}
	for _, edge := range program.Edges {
		graph.Edges = append(graph.Edges, agentxEdge{ProgramEdge: edge})
	}
	graphMember, err := writer.jsonMember("graph.json", graph)
	if err != nil {
		return err
	}
	members = append(members, graphMember)
	members, err = writer.appendPrepared(members, program, prepared)
	if err != nil {
		return err
	}
	manifest := agentxWrittenManifest{
		Deadline:     uint64(program.Deadline / time.Second),
		ItemDeadline: uint64(program.ItemDeadline / time.Second),
		QuestionWait: uint64(program.QuestionTimeout / time.Second),
		Format:       1, Id: program.Id.String(), Kind: program.Kind, Name: program.Name,
		Description: program.Description, Created: string(createdText), Source: program.Source,
		Entry: program.Entry, Inputs: program.Inputs, Files: make(map[string]string, len(members)-1), Work: work,
	}
	if program.Template != nil {
		metadata := program.Template.clone()
		for i, file := range metadata.Install {
			member, err := writer.member("install/"+file.Path, strings.NewReader(file.Content), int64(len(file.Content)))
			if err != nil {
				return err
			}
			members = append(members, member)
			metadata.Install[i].Content = ""
		}
		pins, err := metadata.toolManifest()
		if err != nil {
			return agentxRefusal("archive tool manifest")
		}
		if pins != nil {
			member, err := writer.member("install/"+templateToolManifest, bytes.NewReader(pins), int64(len(pins)))
			if err != nil {
				return err
			}
			members = append(members, member)
			metadata.Tools = nil
		}
		manifest.Template, err = programCanonicalJson(metadata)
		if err != nil {
			return agentxRefusal("archive template")
		}
	}
	if program.Parent != nil {
		parent := program.Parent.String()
		manifest.Parent = &parent
	}
	for index := 1; index < len(members); index++ {
		member := &members[index]
		if member.prepared != nil {
			measured, err := member.copyPrepared(io.Discard)
			if err != nil {
				return err
			}
			digest := hex.EncodeToString(measured[:])
			if named, ok := strings.CutPrefix(member.name, "files/"); ok && named != digest {
				return agentxRefusal("blob name digest")
			}
			member.preparedDigest = measured
			manifest.Files[member.name] = digest
			continue
		}
		if member.staged != nil {
			manifest.Files[member.name] = hex.EncodeToString(member.staged.digest[:])
			continue
		}
		digest := sha256.New()
		if _, err := io.Copy(digest, member.reader()); err != nil {
			return agentxRefusal("archive member digest")
		}
		manifest.Files[member.name] = hex.EncodeToString(digest.Sum(nil))
	}
	members[0], err = writer.jsonMember("agentx.json", manifest)
	if err != nil {
		return err
	}
	return writeAgentxMembersTo(output, members, &limits)
}

// Builds one gzip member and finalizes both framing layers before returning the buffer.
func writeAgentxMembers(members []agentxWrittenMember, settings *ProgramSettings) ([]byte, error) {
	var archive bytes.Buffer
	if err := writeAgentxMembersTo(&archive, members, settings); err != nil {
		return nil, err
	}
	return archive.Bytes(), nil
}

// Writes the members in order as one gzip stream, enforcing both tar and compressed byte limits.
func writeAgentxMembersTo(output io.Writer, members []agentxWrittenMember, settings *ProgramSettings) error {
	compressed := &agentxWriteLimit{writer: output, remaining: settings.CompressedMaxByteCount, refusal: "compressed archive bytes"}
	gz, err := gzip.NewWriterLevel(compressed, 6)
	if err != nil {
		return agentxRefusal("archive compression")
	}
	gz.Header = gzip.Header{OS: 255}
	expanded := &agentxWriteLimit{writer: gz, remaining: settings.ExpandedMaxByteCount, refusal: "expanded archive bytes"}
	writer := tar.NewWriter(expanded)
	// A fixed fractional mtime makes archive/tar emit PAX even for short names.
	modified := time.Unix(0, 1).UTC()
	for _, member := range members {
		header := &tar.Header{
			Name: member.name, Size: member.size, Mode: 0o644, ModTime: modified,
			Typeflag: tar.TypeReg, Format: tar.FormatPAX,
		}
		if err := writer.WriteHeader(header); err != nil {
			return agentxReadError(err, "archive member header")
		}
		switch {
		case member.prepared != nil:
			digest, err := member.copyPrepared(writer)
			if err != nil {
				return err
			}
			if digest != member.preparedDigest {
				return agentxRefusal("archive member digest")
			}
		case member.staged != nil:
			if err := member.staged.copyTo(writer); err != nil {
				return err
			}
		default:
			if _, err := io.Copy(writer, member.reader()); err != nil {
				return agentxReadError(err, "archive member payload")
			}
		}
	}
	if err := writer.Close(); err != nil {
		return agentxReadError(err, "archive tar close")
	}
	if err := gz.Close(); err != nil {
		return agentxReadError(err, "archive gzip close")
	}
	return nil
}
