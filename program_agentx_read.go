//go:build !ios_extension && !sidecar_http

// Validates the format-1 program archive before giving import review its untrusted definition.

package sidecar

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Accepted input for manifest-only review. The archive id is still the original file's id.
type agentxArchive struct {
	// Only the personal import reader accepts a reference in place of a graph.
	reference        *ProgramImportReference
	definition       *Program
	graph            agentxGraph
	manifest         []byte
	schedule         []byte
	sourceSha256     [sha256.Size]byte
	memberSha256     map[string][sha256.Size]byte
	historyByteCount *int64
	// The definition's declared starting plan in its canonical bytes, nil when the archive declares none.
	work []byte
}

// An archive rule refused the input before handoff.
var errAgentxRefused = errors.New("agentx refused")

// Carries only a rule name. Tar, gzip and JSON errors can include input text.
type agentxRefusal string

// Gives a refusal without repeating a member name or value.
func (self agentxRefusal) Error() string {
	return errAgentxRefused.Error() + ": " + string(self)
}

// Identifies archive refusals independent of the failed rule.
func (self agentxRefusal) Unwrap() error {
	return errAgentxRefused
}

// Keeps a known refusal when it travels through a decoder.
func agentxReadError(err error, fallback agentxRefusal) error {
	var refusal agentxRefusal
	if errors.As(err, &refusal) {
		return refusal
	}
	return fallback
}

// Reads through an exact byte limit and probes once more to distinguish eof from excess input.
type agentxByteLimit struct {
	reader    io.Reader
	remaining int64
	refusal   agentxRefusal
}

// Leaves excess bytes outside the stream seen by a decoder.
func (self *agentxByteLimit) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if self.remaining <= 0 {
		var extra [1]byte
		n, err := self.reader.Read(extra[:])
		if n != 0 {
			return 0, self.refusal
		}
		return 0, err
	}
	n, err := self.reader.Read(p[:min(int64(len(p)), self.remaining)])
	self.remaining -= int64(n)
	return n, err
}

// Posix tar headers and the two terminating zero blocks use this block size.
const agentxTarBlockSize = 512

// Observes the bytes tar.Next consumes while looking for a header or footer.
type agentxTarStream struct {
	limit       *agentxByteLimit
	stage       *agentxStaging
	inHeader    bool
	headerBytes int64
	zeroSuffix  int64
}

// Counts the bytes of a header read, including padding from the preceding member.
func (self *agentxTarStream) Read(p []byte) (int, error) {
	n, err := self.limit.Read(p)
	if self.inHeader {
		self.headerBytes += int64(n)
		nonzeroPrefix := bytes.TrimRight(p[:n], "\x00")
		if len(nonzeroPrefix) != 0 {
			self.zeroSuffix = 0
		}
		self.zeroSuffix += int64(n - len(nonzeroPrefix))
	}
	return n, err
}

// Requires two zero blocks even when archive/tar accepts a bare eof as the end.
func (self *agentxTarStream) next(reader *tar.Reader, precedingPadding int64) (*tar.Header, error) {
	self.headerBytes, self.zeroSuffix = 0, 0
	self.inHeader = true
	header, err := reader.Next()
	self.inHeader = false
	if err == io.EOF && (self.headerBytes != precedingPadding+2*agentxTarBlockSize ||
		self.zeroSuffix < 2*agentxTarBlockSize) {
		return nil, agentxRefusal("tar end blocks")
	}
	return header, err
}

// Finishes checksums and the compressed source digest, accepting zero tar record padding.
func (self *agentxTarStream) finish() error {
	var buffer [32 * 1024]byte
	var padding int64
	for {
		n, err := self.Read(buffer[:])
		padding += int64(n)
		if len(bytes.Trim(buffer[:n], "\x00")) != 0 {
			return agentxRefusal("data after the tar end")
		}
		if err == io.EOF {
			if padding%agentxTarBlockSize != 0 {
				return agentxRefusal("tar record padding")
			}
			return nil
		}
		if err != nil {
			return agentxReadError(err, "gzip trailer")
		}
	}
}

// The recognized format-1 member types.
type agentxMemberKind uint8

// A directory participates in entry limits and duplicate checks but has no file digest.
const (
	agentxDirectory agentxMemberKind = iota + 1
	agentxManifestMember
	agentxGraphMember
	agentxScheduleMember
	agentxAgentSpecMember
	agentxAgentInstructionsMember
	agentxSessionMember
	agentxBlobMember
	agentxInstallMember
)

// Holds the original digest of one member and retains the body only for definition and review members.
type agentxMember struct {
	kind   agentxMemberKind
	agent  string
	digest [sha256.Size]byte
	size   int64
	data   []byte
	staged *agentxStagedPayload
}

// Checks a digest's exact size and hex encoding.
func agentxSha256(text string) ([sha256.Size]byte, bool) {
	var hash [sha256.Size]byte
	if len(text) != hex.EncodedLen(len(hash)) {
		return hash, false
	}
	_, err := hex.Decode(hash[:], []byte(text))
	return hash, err == nil
}

// Matches raw names against the archive layout. A recognized directory may end with a slash.
func agentxMemberOf(name string, directory bool, settings *ProgramSettings, skill *SkillSettings) (agentxMember, error) {
	if settings.NameMaxByteCount < len(name) || !utf8.ValidString(name) || !norm.NFC.IsNormalString(name) {
		return agentxMember{}, agentxRefusal("archive path length or encoding")
	}
	if directory {
		switch strings.TrimSuffix(name, "/") {
		case "agents", "sessions", "files", "install":
			return agentxMember{kind: agentxDirectory}, nil
		}
		return agentxMember{}, agentxRefusal("unlisted archive directory")
	}
	switch name {
	case "agentx.json":
		return agentxMember{kind: agentxManifestMember}, nil
	case "graph.json":
		return agentxMember{kind: agentxGraphMember}, nil
	case "schedule.json":
		return agentxMember{kind: agentxScheduleMember}, nil
	}

	directoryName, base, _ := strings.Cut(name, "/")
	var kind agentxMemberKind
	var agent string
	switch directoryName {
	case "agents":
		switch {
		case strings.HasSuffix(base, ".json"):
			kind, agent = agentxAgentSpecMember, strings.TrimSuffix(base, ".json")
		case strings.HasSuffix(base, ".md"):
			kind, agent = agentxAgentInstructionsMember, strings.TrimSuffix(base, ".md")
		}
	case "sessions":
		if strings.HasSuffix(base, ".jsonl") {
			kind, agent = agentxSessionMember, strings.TrimSuffix(base, ".jsonl")
		}
	case "install":
		if templatePath(base) {
			return agentxMember{kind: agentxInstallMember}, nil
		}
	case "files":
		if _, ok := agentxSha256(base); ok {
			return agentxMember{kind: agentxBlobMember}, nil
		}
	}
	if kind == 0 {
		return agentxMember{}, agentxRefusal("unlisted archive file")
	}
	if _, err := ParseAgentName(agent, skill); err != nil {
		return agentxMember{}, agentxRefusal("archive agent name")
	}
	return agentxMember{kind: kind, agent: agent}, nil
}

// Limits regular members to the posix archive representation, including when tar exposes sparse data as regular.
func agentxCheckHeader(header *tar.Header) error {
	if header.Format != tar.FormatPAX && header.Format != tar.FormatUSTAR {
		return agentxRefusal("posix tar header")
	}
	if (header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir) ||
		header.Linkname != "" || header.Size < 0 || header.Typeflag == tar.TypeDir && header.Size != 0 {
		return agentxRefusal("archive member type")
	}
	for key := range header.PAXRecords {
		if strings.HasPrefix(key, "GNU.sparse.") {
			return agentxRefusal("sparse archive member")
		}
	}
	return nil
}

// Reads the original member bytes once. History and blobs contribute their size and digest only.
func (self *agentxMember) read(reader io.Reader, name string, stage *agentxStaging) error {
	hash := sha256.New()
	var size int64
	var err error
	switch {
	case self.kind == agentxSessionMember || self.kind == agentxBlobMember:
		size, err = io.Copy(hash, reader)
	case stage != nil:
		self.staged, err = stage.capture(self.size, func(dst io.Writer) error {
			var copyErr error
			size, copyErr = io.Copy(dst, reader)
			return copyErr
		})
	default:
		self.data, err = io.ReadAll(io.TeeReader(reader, hash))
		size = int64(len(self.data))
	}
	if err != nil {
		return agentxReadError(err, "archive member payload")
	}
	if size != self.size {
		return agentxRefusal("archive member size")
	}
	if self.staged != nil {
		self.digest = self.staged.digest
	} else {
		hash.Sum(self.digest[:0])
	}
	if self.kind == agentxBlobMember {
		namedDigest, _ := agentxSha256(strings.TrimPrefix(name, "files/"))
		if self.digest != namedDigest {
			return agentxRefusal("blob name digest")
		}
	}
	return nil
}

// Decodes resident bytes directly and checks the captured digest when reading from staging.
func (self agentxMember) decodeJson(value any, options ...jsonv2.Options) error {
	if self.staged == nil {
		return jsonv2.Unmarshal(self.data, value, options...)
	}
	return self.staged.read(func(reader io.Reader) error {
		return jsonv2.UnmarshalRead(reader, value, options...)
	})
}

// Copies an original metadata member when the eager result needs to own it after disposal.
func (self agentxMember) contents() ([]byte, error) {
	if self.staged == nil {
		return self.data, nil
	}
	if int64(int(self.size)) != self.size {
		return nil, agentxRefusal("archive member size")
	}
	data := make([]byte, int(self.size))
	if err := self.staged.read(func(reader io.Reader) error {
		_, err := io.ReadFull(reader, data)
		return err
	}); err != nil {
		return nil, agentxReadError(err, "archive staging read")
	}
	return data, nil
}

// Forms the eager instruction string without copying a spilled member into an intermediate byte slice.
func (self agentxMember) instructions() (string, error) {
	if self.staged == nil {
		return string(self.data), nil
	}
	if int64(int(self.size)) != self.size {
		return "", agentxRefusal("archive member size")
	}
	var text strings.Builder
	text.Grow(int(self.size))
	if err := self.staged.copyTo(&text); err != nil {
		return "", err
	}
	return text.String(), nil
}

// Reads the bounded archive into owned definition bytes and measured file digests.
func readAgentxMembers(stream *agentxTarStream, settings *ProgramSettings) (map[string]agentxMember, error) {
	reader := tar.NewReader(stream)
	members := map[string]agentxMember{}
	agents := map[string]bool{}
	skill := DefaultSkillSettings()
	var precedingPadding int64
	for {
		header, err := stream.next(reader, precedingPadding)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, agentxReadError(err, "archive header")
		}
		if settings.EntryMaxCount <= len(members) {
			return nil, agentxRefusal("archive entry count")
		}
		if err := agentxCheckHeader(header); err != nil {
			return nil, err
		}
		name := header.Name
		member, err := agentxMemberOf(name, header.Typeflag == tar.TypeDir, settings, skill)
		if err != nil {
			return nil, err
		}
		if member.kind == agentxDirectory {
			name = strings.TrimSuffix(name, "/")
		}
		if _, repeated := members[name]; repeated {
			return nil, agentxRefusal("duplicate archive path")
		}
		if (member.kind == agentxAgentSpecMember || member.kind == agentxAgentInstructionsMember) && !agents[member.agent] {
			if settings.AgentMaxCount <= len(agents) {
				return nil, agentxRefusal("archive agent count")
			}
			agents[member.agent] = true
		}
		if stream.limit.remaining < header.Size {
			return nil, stream.limit.refusal
		}
		if member.kind != agentxDirectory {
			member.size = header.Size
			if err := member.read(reader, name, stream.stage); err != nil {
				return nil, err
			}
		}
		members[name] = member
		precedingPadding = -header.Size & (agentxTarBlockSize - 1)
	}
	if err := stream.finish(); err != nil {
		return nil, err
	}
	return members, nil
}

// Decodes bounded manifest and graph arrays without first allocating an unrestricted slice.
type agentxList[T any] struct {
	limit  int
	values []T
}

// Reads one typed element at a time, keeping numeric values in their original precision.
func (self *agentxList[T]) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	token, err := decoder.ReadToken()
	if err != nil || token.Kind() != '[' {
		return agentxRefusal("definition array")
	}
	for decoder.PeekKind() != ']' {
		if self.limit <= len(self.values) {
			return agentxRefusal("definition array count")
		}
		var item T
		if err := jsonv2.UnmarshalDecode(decoder, &item, jsonv2.RejectUnknownMembers(true)); err != nil {
			return agentxRefusal("definition array member")
		}
		self.values = append(self.values, item)
	}
	_, err = decoder.ReadToken()
	return err
}

// Checks the inventory as it is decoded against the original digests measured by the reader.
type agentxInventory struct {
	members map[string]agentxMember
	checked int
}

// Uses strict object names and accepts only files actually present in the archive.
func (self *agentxInventory) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	token, err := decoder.ReadToken()
	if err != nil || token.Kind() != '{' {
		return agentxRefusal("archive file inventory")
	}
	for decoder.PeekKind() != '}' {
		name, err := decoder.ReadToken()
		if err != nil || name.Kind() != '"' {
			return agentxRefusal("archive file inventory")
		}
		member, exists := self.members[name.String()]
		if !exists || member.kind == agentxDirectory || member.kind == agentxManifestMember {
			return agentxRefusal("unlisted archive file")
		}
		var value string
		if err := jsonv2.UnmarshalDecode(decoder, &value); err != nil {
			return agentxRefusal("archive file digest")
		}
		hash, ok := agentxSha256(value)
		if !ok || hash != member.digest {
			return agentxRefusal("archive file digest")
		}
		self.checked += 1
	}
	_, err = decoder.ReadToken()
	return err
}

// Accepts only the existing manifest fields and the optional declared starting plan. Creation metadata stays in the
// original manifest.
type agentxManifest struct {
	Deadline     agentxDeadlineSeconds    `json:"deadline"`
	ItemDeadline agentxDeadlineSeconds    `json:"item_deadline"`
	QuestionWait agentxDeadlineSeconds    `json:"question_timeout"`
	Format       int                      `json:"format"`
	Id           string                   `json:"id"`
	Kind         ProgramKind              `json:"kind"`
	Name         string                   `json:"name"`
	Description  string                   `json:"description"`
	Created      jsontext.Value           `json:"created"`
	Parent       *string                  `json:"parent"`
	Source       string                   `json:"source"`
	Entry        string                   `json:"entry"`
	Inputs       agentxList[ProgramInput] `json:"inputs"`
	Files        agentxInventory          `json:"files"`
	Template     jsontext.Value           `json:"template"`
	Work         agentxWorkValue          `json:"work"`
}

// Stages the manifest's optional declared starting plan, read once more from the original manifest bytes.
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

// The archived graph may also describe how often a declared edge was seen.
type agentxEdge struct {
	ProgramEdge
	Seen uint64 `json:"seen"`
}

// Keeps ordered graph data for review, including observations outside the execution definition.
type agentxGraph struct {
	nodes []string
	edges []agentxEdge
}

// The spec file carries the definition fields other than name and instructions.
// JSON v2 treats false as nonempty. Omit disabled flags to keep format-1 member bytes stable.
type agentxAgentSpec struct {
	Reviewer      *HarnessReviewer `json:"reviewer,omitzero"`
	Task          string           `json:"task,omitempty"`
	Hedge         HarnessHedge     `json:"hedge,omitempty"`
	SingleAttempt bool             `json:"single_attempt,omitzero"`
	PlanFirst     bool             `json:"plan_first,omitzero"`
	Mentor        string           `json:"mentor,omitempty"`
	Fallback      string           `json:"fallback,omitempty"`
	Test          string           `json:"test,omitempty"`
	Model         string           `json:"model"`
	Profile       HarnessProfile   `json:"profile"`
	Tools         []string         `json:"tools"`
	Budget        *HarnessBudget   `json:"budget"`
	Role          string           `json:"role"`
}

// Lets the native decoder read exact integers after checking supplied budget amounts and observations are numbers.
var agentxUnsignedNumbers = jsonv2.UnmarshalFromFunc(func(decoder *jsontext.Decoder, _ *uint64) error {
	if decoder.PeekKind() != jsontext.KindNumber {
		return agentxRefusal("archive unsigned number")
	}
	return errors.ErrUnsupported
})

// A supplied tool list must be an array. Missing tools and a null budget retain their existing defaults.
var agentxAgentValues = jsonv2.JoinUnmarshalers(agentxUnsignedNumbers,
	jsonv2.UnmarshalFromFunc(func(decoder *jsontext.Decoder, _ *[]string) error {
		if decoder.PeekKind() != jsontext.KindBeginArray {
			return agentxRefusal("archive tools array")
		}
		return errors.ErrUnsupported
	}),
)

// Sets the input bound, the inventory of measured members and the declaration's byte bound for a strict manifest
// decode.
func newAgentxManifest(members map[string]agentxMember, settings *ProgramSettings) agentxManifest {
	return agentxManifest{
		Inputs: agentxList[ProgramInput]{limit: settings.InputMaxCount},
		Files:  agentxInventory{members: members},
		Work:   agentxWorkValue{member: members["agentx.json"], limit: settings.DeclaredWorkMaxByteCount},
	}
}

// Reads the ordinary archive manifest and checks the complete definition.
func agentxDefinition(members map[string]agentxMember, settings *ProgramSettings) (*agentxArchive, error) {
	manifest := newAgentxManifest(members, settings)
	if err := members["agentx.json"].decodeJson(&manifest, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, agentxReadError(err, "archive manifest")
	}
	return agentxCheckedDefinition(&manifest, members, settings)
}

// Admits a parsed manifest only when the inventory, graph and definition agree.
func agentxCheckedDefinition(manifest *agentxManifest, members map[string]agentxMember, settings *ProgramSettings) (*agentxArchive, error) {
	archive := &agentxArchive{memberSha256: map[string][sha256.Size]byte{}}
	if manifest.Kind == ProgramKindImport {
		return nil, agentxRefusal("import reference")
	}
	if manifest.Format != 1 {
		return nil, agentxRefusal("archive format")
	}
	// The declaration is read under the format's own bounds and kept only in its canonical form, which the execution
	// manifest below binds; an absent member leaves the definition and its digest as they were.
	plan, work, err := decodeProgramDeclaredWork(manifest.Work.raw, settings.declaredWorkSettings())
	if err != nil {
		return nil, agentxRefusal("archive declared work")
	}
	fileCount := 0
	for name, member := range members {
		switch member.kind {
		case agentxDirectory, agentxManifestMember:
			continue
		case agentxSessionMember, agentxBlobMember:
			if archive.historyByteCount == nil {
				archive.historyByteCount = new(int64)
			}
			*archive.historyByteCount += member.size
		default:
			archive.memberSha256[name] = member.digest
		}
		fileCount += 1
	}
	if manifest.Files.checked != fileCount {
		return nil, agentxRefusal("unlisted archive file")
	}
	if schedule, exists := members["schedule.json"]; exists {
		data, err := schedule.contents()
		if err != nil {
			return nil, err
		}
		metadata := jsontext.Value(data)
		if metadata.Kind() != '{' || !metadata.IsValid() {
			return nil, agentxRefusal("archive schedule metadata")
		}
		archive.schedule = data
	}
	graphJson := struct {
		Nodes agentxList[string]     `json:"nodes"`
		Edges agentxList[agentxEdge] `json:"edges"`
	}{
		Nodes: agentxList[string]{limit: settings.AgentMaxCount},
		Edges: agentxList[agentxEdge]{limit: settings.EdgeMaxCount},
	}
	if err := members["graph.json"].decodeJson(&graphJson,
		jsonv2.RejectUnknownMembers(true), jsonv2.WithUnmarshalers(agentxUnsignedNumbers)); err != nil {
		return nil, agentxReadError(err, "archive graph")
	}
	graph := agentxGraph{nodes: graphJson.Nodes.values, edges: graphJson.Edges.values}
	definition, err := agentxProgram(manifest, graph, members, settings)
	if err != nil {
		return nil, err
	}
	// A declaration needs an exact execution digest, as the writer requires. A legacy archive without one may still
	// carry a budget that digest cannot represent.
	definition.DeclaredWork = plan
	if err := definition.setDeadlineSeconds(uint64(manifest.Deadline), uint64(manifest.ItemDeadline), uint64(manifest.QuestionWait)); err != nil {
		return nil, agentxRefusal("archive deadline")
	}
	if plan != nil || manifest.Deadline != 0 || manifest.ItemDeadline != 0 || manifest.QuestionWait != 0 {
		if _, err := programManifestSha256WithWork(definition, work); err != nil {
			return nil, agentxRefusal("archive execution manifest")
		}
		archive.work = work
	}
	archive.definition = definition
	archive.graph = graph
	archive.manifest, err = members["agentx.json"].contents()
	if err != nil {
		return nil, err
	}
	return archive, nil
}

// Rebuilds the archived graph from its checked spec and instruction files.
func agentxProgram(manifest *agentxManifest, graph agentxGraph, members map[string]agentxMember, settings *ProgramSettings) (*Program, error) {
	id, err := ParseId(manifest.Id)
	if err != nil {
		return nil, agentxRefusal("archive program id")
	}
	definition := &Program{
		Id: id, Kind: manifest.Kind, Name: manifest.Name, Description: manifest.Description,
		Source: manifest.Source, Entry: manifest.Entry, Inputs: manifest.Inputs.values,
	}
	definition.Template, err = readAgentxTemplate(manifest.Template, members, settings)
	if err != nil {
		return nil, err
	}
	if manifest.Parent != nil {
		parent, err := ParseId(*manifest.Parent)
		if err != nil {
			return nil, agentxRefusal("archive program parent")
		}
		definition.Parent = &parent
	}
	agents := map[string]bool{}
	skill := DefaultSkillSettings()
	for _, name := range graph.nodes {
		if _, err := ParseAgentName(name, skill); err != nil {
			return nil, agentxRefusal("archive graph agent name")
		}
		specFile, hasSpec := members["agents/"+name+".json"]
		instructionsFile, hasInstructions := members["agents/"+name+".md"]
		if agents[name] || !hasSpec || !hasInstructions {
			return nil, agentxRefusal("archive graph agent files")
		}
		agents[name] = true
		var spec agentxAgentSpec
		if err := specFile.decodeJson(&spec,
			jsonv2.RejectUnknownMembers(true), jsonv2.WithUnmarshalers(agentxAgentValues)); err != nil {
			return nil, agentxReadError(err, "archive agent spec")
		}
		instructions, err := instructionsFile.instructions()
		if err != nil {
			return nil, err
		}
		definition.Agents = append(definition.Agents, ProgramAgent{Spec: HarnessAgentSpec{
			Hedge: spec.Hedge, Name: name, Model: spec.Model, Profile: spec.Profile, Tools: spec.Tools,
			Task: spec.Task, SingleAttempt: spec.SingleAttempt, PlanFirst: spec.PlanFirst, Mentor: spec.Mentor, Fallback: spec.Fallback, Test: spec.Test,
			Budget: spec.Budget, Instructions: instructions, Reviewer: spec.Reviewer,
		}, Role: spec.Role})
	}
	for _, member := range members {
		if member.agent != "" && !agents[member.agent] {
			return nil, agentxRefusal("archive file agent")
		}
	}
	for _, edge := range graph.edges {
		definition.Edges = append(definition.Edges, edge.ProgramEdge)
	}
	if err := definition.Validate(settings); err != nil {
		return nil, agentxRefusal("archive program definition")
	}
	return definition, nil
}

// Reads an unsigned archive to completion before handing an untrusted definition to its caller.
func readAgentxArchive(input io.Reader, settings *ProgramSettings) (*agentxArchive, error) {
	return readAgentxStagedArchive(input, settings, nil)
}

// Returns the checked definition and original archive digest, staging members when requested.
func readAgentxStagedArchive(input io.Reader, settings *ProgramSettings, stage *agentxStaging) (*agentxArchive, error) {
	return readAgentxForReview(input, settings, stage, false)
}

// The work preview and release reader require an ordinary definition.
// Only the personal review may receive a single sealed-program reference.
func readAgentxForReview(input io.Reader, settings *ProgramSettings, stage *agentxStaging, acceptReference bool) (*agentxArchive, error) {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	limits := *settings
	members, digest, err := readAgentxStagedMembersAndDigest(input, &limits, stage)
	if err != nil {
		return nil, err
	}
	if acceptReference && len(members) == 1 {
		member := members["agentx.json"]
		var header struct {
			Kind ProgramKind `json:"kind"`
		}
		if member.kind == agentxManifestMember && member.decodeJson(&header) == nil && header.Kind == ProgramKindImport {
			reference, err := readImportReferenceMembers(members)
			if err != nil {
				return nil, agentxRefusal("import reference")
			}
			return &agentxArchive{reference: reference, sourceSha256: digest}, nil
		}
	}
	archive, err := agentxDefinition(members, &limits)
	if err != nil {
		return nil, err
	}
	archive.sourceSha256 = digest
	return archive, nil
}

// Reads and verifies the bounded tar and gzip streams and hashes their original compressed bytes.
func readAgentxStagedMembersAndDigest(input io.Reader, settings *ProgramSettings, stage *agentxStaging) (map[string]agentxMember, [sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	if stage != nil {
		input = agentxContextReader{ctx: stage.ctx, reader: input}
	}
	sourceHash := sha256.New()
	compressed := &agentxByteLimit{
		reader: io.TeeReader(input, sourceHash), remaining: settings.CompressedMaxByteCount,
		refusal: "compressed archive bytes",
	}
	inflated, err := gzip.NewReader(compressed)
	if err != nil {
		return nil, digest, agentxReadError(err, "gzip header")
	}
	defer inflated.Close()
	var expanded io.Reader = inflated
	if stage != nil {
		expanded = agentxContextReader{ctx: stage.ctx, reader: inflated}
	}
	stream := &agentxTarStream{stage: stage, limit: &agentxByteLimit{
		reader: expanded, remaining: settings.ExpandedMaxByteCount, refusal: "expanded archive bytes",
	}}
	members, err := readAgentxMembers(stream, settings)
	if err != nil {
		return nil, digest, err
	}
	sourceHash.Sum(digest[:0])
	return members, digest, nil
}
