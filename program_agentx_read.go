//go:build !ios_extension && !sidecar_http

// Validates the format-1 program archive before giving import review its untrusted definition.

package sidecar

import (
	"archive/tar"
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
	definition       *Program
	graph            agentxGraph
	manifest         []byte
	schedule         []byte
	sourceSha256     [sha256.Size]byte
	memberSha256     map[string][sha256.Size]byte
	historyByteCount *int64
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
)

// Holds the original digest of one member and the payload only when it describes the definition.
type agentxMember struct {
	kind   agentxMemberKind
	agent  string
	digest [sha256.Size]byte
	size   int64
	data   []byte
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
		case "agents", "sessions", "files":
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
func (self *agentxMember) read(reader io.Reader, name string) error {
	hash := sha256.New()
	var size int64
	var err error
	switch self.kind {
	case agentxSessionMember, agentxBlobMember:
		size, err = io.Copy(hash, reader)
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
	copy(self.digest[:], hash.Sum(nil))
	if self.kind == agentxBlobMember {
		namedDigest, _ := agentxSha256(strings.TrimPrefix(name, "files/"))
		if self.digest != namedDigest {
			return agentxRefusal("blob name digest")
		}
	}
	return nil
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
			if err := member.read(reader, name); err != nil {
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

// Accepts only the existing manifest fields. Creation metadata stays in the original manifest.
type agentxManifest struct {
	Format      int                      `json:"format"`
	Id          string                   `json:"id"`
	Kind        ProgramKind              `json:"kind"`
	Name        string                   `json:"name"`
	Description string                   `json:"description"`
	Created     jsontext.Value           `json:"created"`
	Parent      *string                  `json:"parent"`
	Source      string                   `json:"source"`
	Entry       string                   `json:"entry"`
	Inputs      agentxList[ProgramInput] `json:"inputs"`
	Files       agentxInventory          `json:"files"`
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
type agentxAgentSpec struct {
	Model   string         `json:"model"`
	Profile HarnessProfile `json:"profile"`
	Tools   []string       `json:"tools"`
	Budget  *HarnessBudget `json:"budget"`
	Role    string         `json:"role"`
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

// Sets the input bound and the inventory of measured members for a strict manifest decode.
func newAgentxManifest(members map[string]agentxMember, settings *ProgramSettings) agentxManifest {
	return agentxManifest{
		Inputs: agentxList[ProgramInput]{limit: settings.InputMaxCount},
		Files:  agentxInventory{members: members},
	}
}

// Reads the ordinary archive manifest and checks the complete definition.
func agentxDefinition(members map[string]agentxMember, settings *ProgramSettings) (*agentxArchive, error) {
	manifest := newAgentxManifest(members, settings)
	if err := jsonv2.Unmarshal(members["agentx.json"].data, &manifest, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, agentxReadError(err, "archive manifest")
	}
	return agentxCheckedDefinition(&manifest, members, settings)
}

// Admits a parsed manifest only when the inventory, graph and definition agree.
func agentxCheckedDefinition(manifest *agentxManifest, members map[string]agentxMember, settings *ProgramSettings) (*agentxArchive, error) {
	archive := &agentxArchive{manifest: members["agentx.json"].data, memberSha256: map[string][sha256.Size]byte{}}
	if manifest.Format != 1 {
		return nil, agentxRefusal("archive format")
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
		metadata := jsontext.Value(schedule.data)
		if metadata.Kind() != '{' || !metadata.IsValid() {
			return nil, agentxRefusal("archive schedule metadata")
		}
		archive.schedule = schedule.data
	}
	graphJson := struct {
		Nodes agentxList[string]     `json:"nodes"`
		Edges agentxList[agentxEdge] `json:"edges"`
	}{
		Nodes: agentxList[string]{limit: settings.AgentMaxCount},
		Edges: agentxList[agentxEdge]{limit: settings.EdgeMaxCount},
	}
	if err := jsonv2.Unmarshal(members["graph.json"].data, &graphJson,
		jsonv2.RejectUnknownMembers(true), jsonv2.WithUnmarshalers(agentxUnsignedNumbers)); err != nil {
		return nil, agentxReadError(err, "archive graph")
	}
	graph := agentxGraph{nodes: graphJson.Nodes.values, edges: graphJson.Edges.values}
	definition, err := agentxProgram(manifest, graph, members, settings)
	if err != nil {
		return nil, err
	}
	archive.definition = definition
	archive.graph = graph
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
		instructions, hasInstructions := members["agents/"+name+".md"]
		if agents[name] || !hasSpec || !hasInstructions {
			return nil, agentxRefusal("archive graph agent files")
		}
		agents[name] = true
		var spec agentxAgentSpec
		if err := jsonv2.Unmarshal(specFile.data, &spec,
			jsonv2.RejectUnknownMembers(true), jsonv2.WithUnmarshalers(agentxAgentValues)); err != nil {
			return nil, agentxReadError(err, "archive agent spec")
		}
		definition.Agents = append(definition.Agents, ProgramAgent{Spec: HarnessAgentSpec{
			Name: name, Model: spec.Model, Profile: spec.Profile, Tools: spec.Tools,
			Budget: spec.Budget, Instructions: string(instructions.data),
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
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	members, digest, err := readAgentxMembersAndDigest(input, settings)
	if err != nil {
		return nil, err
	}
	archive, err := agentxDefinition(members, settings)
	if err != nil {
		return nil, err
	}
	archive.sourceSha256 = digest
	return archive, nil
}

// Reads and verifies the bounded tar and gzip streams and hashes their original compressed bytes.
func readAgentxMembersAndDigest(input io.Reader, settings *ProgramSettings) (map[string]agentxMember, [sha256.Size]byte, error) {
	var digest [sha256.Size]byte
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
	stream := &agentxTarStream{limit: &agentxByteLimit{
		reader: inflated, remaining: settings.ExpandedMaxByteCount, refusal: "expanded archive bytes",
	}}
	members, err := readAgentxMembers(stream, settings)
	if err != nil {
		return nil, digest, err
	}
	copy(digest[:], sourceHash.Sum(nil))
	return members, digest, nil
}
