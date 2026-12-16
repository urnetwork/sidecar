//go:build !ios_extension && !sidecar_http

// Exercises the baseline reader with synthetic archives made independently of a production writer.

package sidecar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// One member and the digest the fixture will advertise for it.
type agentxTestMember struct {
	header        tar.Header
	data          []byte
	listed        bool
	claimedDigest string
}

// A regular member whose actual bytes supply its digest by default.
func testAgentxFile(name, text string) agentxTestMember {
	return agentxTestMember{
		header: tar.Header{Name: name, Typeflag: tar.TypeReg, Format: tar.FormatPAX},
		data:   []byte(text), listed: true,
	}
}

// A graph with a launch and a return message, and an exact integer above the double mantissa range.
func testAgentxMembers() []agentxTestMember {
	return []agentxTestMember{
		{header: tar.Header{Name: "agents/", Typeflag: tar.TypeDir, Format: tar.FormatPAX}},
		testAgentxFile("graph.json", `{"nodes":["entry","helper"],"edges":[{"from":"entry","to":"helper","kind":"launches","seen":2},{"from":"helper","to":"entry","kind":"messages","seen":1}]}`),
		testAgentxFile("agents/entry.json", `{ "tools": ["file_read"], "budget": {"DayNanoUsd":0,"RunNanoUsd":9007199254740993}, "role":"Entry", "profile":"local", "model":"test-model" }`),
		testAgentxFile("agents/entry.md", "  Inspect the test files.\n"),
		testAgentxFile("agents/helper.json", `{"model":"test-model","profile":"enclave","tools":[],"budget":null,"role":"Helper"}`),
		testAgentxFile("agents/helper.md", "Summarize.\n"),
	}
}

// Builds the format-1 manifest against these fixture members and writes it first.
func testAgentxTar(t *testing.T, members []agentxTestMember, rewrite func([]byte) []byte) ([]byte, []byte) {
	t.Helper()
	inventory := map[string]string{}
	for _, member := range members {
		if member.listed {
			digest := member.claimedDigest
			if digest == "" {
				hash := sha256.Sum256(member.data)
				digest = hex.EncodeToString(hash[:])
			}
			inventory[member.header.Name] = digest
		}
	}
	files, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	manifest := fmt.Appendf(nil, `{
  "name": "Example", "entry": "entry", "id": "2a000000-0000-0000-0000-000000000000",
  "kind": "prompt", "format": 1, "created": "2026-12-02T00:00:00Z",
  "description": "Fixture", "parent": null, "source": "",
  "inputs": [{"name":"query","kind":"text","prompt":"What to inspect?"}],
  "files": %s
}
`, files)
	if rewrite != nil {
		manifest = rewrite(manifest)
	}
	var raw bytes.Buffer
	writer := tar.NewWriter(&raw)
	entries := append([]agentxTestMember{testAgentxFile("agentx.json", string(manifest))}, members...)
	for _, member := range entries {
		header := member.header
		header.Mode = 0o644
		header.Size = int64(len(member.data))
		if err := writer.WriteHeader(&header); err != nil {
			t.Fatalf("write test header %q: %v", header.Name, err)
		}
		if len(member.data) != 0 {
			if _, err := writer.Write(member.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return raw.Bytes(), manifest
}

// Compresses independently framed tar bytes, including malformed test inputs.
func testAgentxGzip(t *testing.T, raw []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

// A refusal returns no archive, definition or file digest.
func requireAgentxRefused(t *testing.T, label string, compressed []byte, settings *ProgramSettings, rule error) error {
	t.Helper()
	archive, err := readAgentxArchive(bytes.NewReader(compressed), settings)
	if archive != nil || !errors.Is(err, errAgentxRefused) || !errors.Is(err, rule) {
		t.Fatalf("%s: archive present %t, refusal %v, want %v", label, archive != nil, err, rule)
	}
	return err
}

// Gives review the exact manifest, archive digest, validated graph and history size.
func TestAgentxReadsBaselineArchive(t *testing.T) {
	history := "{\"type\":\"session\",\"version\":3,\"id\":\"synthetic\"}\n"
	const sessionName = "sessions/entry.jsonl"
	const advertisedSource = "https://share.example/program/example"
	blob := "synthetic attachment"
	blobHash := sha256.Sum256([]byte(blob))
	blobName := "files/" + hex.EncodeToString(blobHash[:])
	schedule := `{ "trigger": "daily 10:00", "runner": "daemon" }`
	members := append(testAgentxMembers(),
		agentxTestMember{header: tar.Header{Name: "sessions/", Typeflag: tar.TypeDir, Format: tar.FormatPAX}},
		agentxTestMember{header: tar.Header{Name: "files/", Typeflag: tar.TypeDir, Format: tar.FormatPAX}},
		testAgentxFile("schedule.json", schedule),
		testAgentxFile(sessionName, history),
		testAgentxFile(blobName, blob),
	)
	raw, originalManifest := testAgentxTar(t, members, func(manifest []byte) []byte {
		return bytes.Replace(manifest, []byte(`"source": ""`), fmt.Appendf(nil, `"source": %q`, advertisedSource), 1)
	})
	compressed := testAgentxGzip(t, raw)
	archive, err := readAgentxArchive(bytes.NewReader(compressed), nil)
	if err != nil || archive == nil || archive.definition == nil {
		t.Fatalf("valid archive: %v", err)
	}
	if archive.sourceSha256 != sha256.Sum256(compressed) || !bytes.Equal(archive.manifest, originalManifest) ||
		string(archive.schedule) != schedule || archive.historyByteCount == nil ||
		*archive.historyByteCount != int64(len(history)+len(blob)) {
		t.Fatal("review lost original bytes, source digest or history metadata")
	}
	fileCount := 0
	for _, member := range members {
		name := member.header.Name
		if !member.listed || name == sessionName || name == blobName {
			continue
		}
		if archive.memberSha256[name] != sha256.Sum256(member.data) {
			t.Fatal("review lost an original definition member digest")
		}
		fileCount += 1
	}
	if len(archive.memberSha256) != fileCount {
		t.Fatal("review retained a header or history member in its digest index")
	}
	if _, exists := archive.memberSha256[sessionName]; exists {
		t.Fatal("review retained a session member")
	}
	if _, exists := archive.memberSha256[blobName]; exists {
		t.Fatal("review retained a blob member")
	}
	wantEdges := []agentxEdge{
		{ProgramEdge: ProgramEdge{From: "entry", To: "helper", Kind: ProgramEdgeLaunches}, Seen: 2},
		{ProgramEdge: ProgramEdge{From: "helper", To: "entry", Kind: ProgramEdgeMessages}, Seen: 1},
	}
	if !slices.Equal(archive.graph.nodes, []string{"entry", "helper"}) || !slices.Equal(archive.graph.edges, wantEdges) {
		t.Fatal("review lost the graph's order, endpoints, kinds or observations")
	}
	program := archive.definition
	if program.Id != (Id{0: 0x2a}) || program.Kind != ProgramKindPrompt || program.Entry != "entry" || program.Source != advertisedSource ||
		program.Trusted || program.Favorite || program.Parent != nil || len(program.Agents) != 2 ||
		len(program.Edges) != 2 || program.Edges[1].To != "entry" || len(program.Inputs) != 1 {
		t.Fatalf("archived definition: %+v", program)
	}
	entry := program.Agents[0].Spec
	if entry.Name != "entry" || entry.Instructions != "  Inspect the test files.\n" ||
		entry.Budget == nil || entry.Budget.RunNanoUsd != 9007199254740993 ||
		entry.Budget.DayNanoUsd != 0 || entry.Budget.MonthNanoUsd != 0 || program.Agents[1].Spec.Budget != nil {
		t.Fatal("reader changed the instruction or budget bytes")
	}
}

// A new observation count changes the file and review graph while preserving the execution digest.
func TestAgentxGraphObservationsPreserveExecutionDigest(t *testing.T) {
	members := testAgentxMembers()
	members[2] = testAgentxFile("agents/entry.json", `{"model":"test-model","profile":"local","budget":null,"role":"Entry"}`)
	members[1].data = bytes.Replace(members[1].data, []byte(`,"seen":2`), nil, 1)
	raw, _ := testAgentxTar(t, members, nil)
	first, err := readAgentxArchive(bytes.NewReader(testAgentxGzip(t, raw)), nil)
	if err != nil || first == nil || len(first.graph.edges) != 2 || first.graph.edges[0].Seen != 0 {
		t.Fatalf("first observation: %v", err)
	}
	members[1].data = bytes.Replace(members[1].data, []byte(`"kind":"launches"`), []byte(`"kind":"launches","seen":9`), 1)
	raw, _ = testAgentxTar(t, members, nil)
	second, err := readAgentxArchive(bytes.NewReader(testAgentxGzip(t, raw)), nil)
	if err != nil || second == nil || len(second.graph.edges) != 2 || second.graph.edges[0].Seen != 9 {
		t.Fatalf("second observation: %v", err)
	}
	before, err := ProgramManifestSha256(first.definition)
	if err != nil {
		t.Fatal(err)
	}
	after, err := ProgramManifestSha256(second.definition)
	if err != nil || before != after || first.sourceSha256 == second.sourceSha256 ||
		first.memberSha256["graph.json"] == second.memberSha256["graph.json"] {
		t.Fatalf("observation changed the execution digest or left the archive digest unchanged: %v", err)
	}
}

// Exact limits admit a complete archive, including directory headers and aligned end padding.
func TestAgentxAcceptsExactLimits(t *testing.T) {
	members := testAgentxMembers()
	raw, _ := testAgentxTar(t, members, nil)
	raw = append(raw, make([]byte, agentxTarBlockSize)...)
	compressed := testAgentxGzip(t, raw)
	settings := DefaultProgramSettings()
	settings.CompressedMaxByteCount = int64(len(compressed))
	settings.ExpandedMaxByteCount = int64(len(raw))
	settings.EntryMaxCount = len(members) + 1
	settings.NameMaxByteCount = len("agents/helper.json")
	settings.AgentMaxCount = 2
	settings.EdgeMaxCount = 2
	settings.InputMaxCount = 1
	archive, err := readAgentxArchive(bytes.NewReader(compressed), settings)
	if err != nil || archive == nil || archive.sourceSha256 != sha256.Sum256(compressed) ||
		archive.historyByteCount != nil || archive.schedule != nil {
		t.Fatalf("archive at exact limits: %v", err)
	}
}

// The same archive refuses on either side of its byte, entry, path and graph limits.
func TestAgentxRefusesArchiveLimits(t *testing.T) {
	members := testAgentxMembers()
	raw, _ := testAgentxTar(t, members, nil)
	compressed := testAgentxGzip(t, raw)
	cases := []struct {
		name  string
		limit func(*ProgramSettings)
		rule  agentxRefusal
	}{
		{name: "compressed", limit: func(s *ProgramSettings) { s.CompressedMaxByteCount = int64(len(compressed) - 1) }, rule: "compressed archive bytes"},
		{name: "zero compressed", limit: func(s *ProgramSettings) { s.CompressedMaxByteCount = 0 }, rule: "compressed archive bytes"},
		{name: "expanded", limit: func(s *ProgramSettings) { s.ExpandedMaxByteCount = int64(len(raw) - 1) }, rule: "expanded archive bytes"},
		{name: "zero expanded", limit: func(s *ProgramSettings) { s.ExpandedMaxByteCount = 0 }, rule: "expanded archive bytes"},
		{name: "entries", limit: func(s *ProgramSettings) { s.EntryMaxCount = len(members) }, rule: "archive entry count"},
		{name: "zero entries", limit: func(s *ProgramSettings) { s.EntryMaxCount = 0 }, rule: "archive entry count"},
		{name: "name", limit: func(s *ProgramSettings) { s.NameMaxByteCount = len("agents/helper.json") - 1 }, rule: "archive path length or encoding"},
		{name: "agents", limit: func(s *ProgramSettings) { s.AgentMaxCount = 1 }, rule: "archive agent count"},
		{name: "graph edges", limit: func(s *ProgramSettings) { s.EdgeMaxCount = 1 }, rule: "definition array count"},
		{name: "inputs", limit: func(s *ProgramSettings) { s.InputMaxCount = 0 }, rule: "definition array count"},
	}
	for _, c := range cases {
		settings := DefaultProgramSettings()
		c.limit(settings)
		requireAgentxRefused(t, c.name, compressed, settings, c.rule)
	}

	settings := DefaultProgramSettings()
	settings.ExpandedMaxByteCount = agentxTarBlockSize + 1
	requireAgentxRefused(t, "declared payload exceeds expanded limit", compressed, settings, agentxRefusal("expanded archive bytes"))
	expanded := bytes.NewReader(raw)
	stream := &agentxTarStream{limit: &agentxByteLimit{
		reader: expanded, remaining: settings.ExpandedMaxByteCount, refusal: "expanded archive bytes",
	}}
	accepted, err := readAgentxMembers(stream, settings)
	if accepted != nil || !errors.Is(err, agentxRefusal("expanded archive bytes")) ||
		expanded.Len() != len(raw)-agentxTarBlockSize {
		t.Fatalf("declared payload refusal consumed more than the first header: %v", err)
	}
}

// Ordinary inventory checks refuse extra files, including the removed signature member.
func TestAgentxRefusesUnlistedFile(t *testing.T) {
	for _, member := range []agentxTestMember{
		{header: tar.Header{Name: "SIGNATURE", Typeflag: tar.TypeReg, Format: tar.FormatPAX}},
		testAgentxFile("SIGNATURE", "synthetic removed member"),
		{header: tar.Header{Name: "schedule.json", Typeflag: tar.TypeReg, Format: tar.FormatPAX}, data: []byte("{}")},
	} {
		raw, _ := testAgentxTar(t, append(testAgentxMembers(), member), nil)
		requireAgentxRefused(t, member.header.Name, testAgentxGzip(t, raw), nil, agentxRefusal("unlisted archive file"))
	}
}

// Links, non-posix payload types, ambiguous names and directories outside the layout stay private.
func TestAgentxRefusesInvalidHeaders(t *testing.T) {
	for _, header := range []tar.Header{
		{Name: "/agents/example.md", Typeflag: tar.TypeReg, Format: tar.FormatPAX},
		{Name: "agents/../example.md", Typeflag: tar.TypeReg, Format: tar.FormatPAX},
		{Name: "agents/e\u0301.md", Typeflag: tar.TypeReg, Format: tar.FormatPAX},
		{Name: "agents/entry.md", Typeflag: tar.TypeReg, Format: tar.FormatPAX},
		{Name: "agents", Typeflag: tar.TypeDir, Format: tar.FormatPAX},
		{Name: "unexpected/", Typeflag: tar.TypeDir, Format: tar.FormatPAX},
		{Name: "agents/example.md", Typeflag: tar.TypeSymlink, Linkname: "agents/entry.md", Format: tar.FormatPAX},
		{Name: "agents/example.md", Typeflag: tar.TypeLink, Linkname: "agents/entry.md", Format: tar.FormatPAX},
		{Name: "agents/example.md", Typeflag: tar.TypeChar, Format: tar.FormatPAX},
		{Name: "agents/example.md", Typeflag: tar.TypeFifo, Format: tar.FormatPAX},
	} {
		member := agentxTestMember{header: header}
		raw, _ := testAgentxTar(t, append(testAgentxMembers(), member), nil)
		err := requireAgentxRefused(t, header.Name, testAgentxGzip(t, raw), nil, errAgentxRefused)
		if strings.Contains(err.Error(), header.Name) {
			t.Fatal("refusal repeated an archive member name")
		}
	}
}

// PAX sparse metadata can appear on a regular header after the tar reader has decoded it.
func TestAgentxRefusesSparseHeader(t *testing.T) {
	member := testAgentxFile("agents/example.md", "synthetic sparse marker")
	member.header.PAXRecords = map[string]string{"ZZZ.sparse.major": "9"}
	raw, _ := testAgentxTar(t, append(testAgentxMembers(), member), nil)
	if !bytes.Contains(raw, []byte("ZZZ.sparse.major")) {
		t.Fatal("fixture lacks the extended tar header")
	}
	raw = bytes.ReplaceAll(raw, []byte("ZZZ.sparse.major"), []byte("GNU.sparse.major"))
	requireAgentxRefused(t, "pax sparse marker", testAgentxGzip(t, raw), nil, agentxRefusal("sparse archive member"))
}

// A complete manifest and graph still require the two tar end blocks and a valid gzip trailer.
func TestAgentxHandsNothingOnBeforeChecksPass(t *testing.T) {
	raw, _ := testAgentxTar(t, testAgentxMembers(), nil)
	truncatedTar := raw[:len(raw)-agentxTarBlockSize]
	requireAgentxRefused(t, "one end block", testAgentxGzip(t, truncatedTar), nil, agentxRefusal("tar end blocks"))
	truncatedTar = raw[:len(raw)-2*agentxTarBlockSize]
	requireAgentxRefused(t, "missing end blocks", testAgentxGzip(t, truncatedTar), nil, agentxRefusal("tar end blocks"))
	extraData := append(bytes.Clone(raw), 'x')
	requireAgentxRefused(t, "data after tar", testAgentxGzip(t, extraData), nil, agentxRefusal("data after the tar end"))
	trailer := testAgentxGzip(t, raw)
	trailer[len(trailer)-8] ^= 0x80
	requireAgentxRefused(t, "bad gzip checksum", trailer, nil, errAgentxRefused)
}

// The manifest inventory and the content-addressed blob name bind original payloads separately.
func TestAgentxRefusesHashMismatch(t *testing.T) {
	members := testAgentxMembers()
	members[2].claimedDigest = strings.Repeat("0", sha256.Size*2)
	raw, _ := testAgentxTar(t, members, nil)
	requireAgentxRefused(t, "member digest", testAgentxGzip(t, raw), nil, agentxRefusal("archive file digest"))

	session := testAgentxFile("sessions/entry.jsonl", "{}\n")
	session.claimedDigest = strings.Repeat("0", sha256.Size*2)
	raw, _ = testAgentxTar(t, append(testAgentxMembers(), session), nil)
	requireAgentxRefused(t, "session digest", testAgentxGzip(t, raw), nil, agentxRefusal("archive file digest"))

	blobName := "files/" + strings.Repeat("0", sha256.Size*2)
	raw, _ = testAgentxTar(t, append(testAgentxMembers(), testAgentxFile(blobName, "synthetic other content")), nil)
	requireAgentxRefused(t, "blob name digest", testAgentxGzip(t, raw), nil, agentxRefusal("blob name digest"))

	raw, _ = testAgentxTar(t, testAgentxMembers(), func(manifest []byte) []byte {
		return bytes.Replace(manifest, []byte(`"files": {`),
			[]byte(`"files": {"schedule.json":"`+strings.Repeat("0", sha256.Size*2)+`",`), 1)
	})
	requireAgentxRefused(t, "missing inventoried file", testAgentxGzip(t, raw), nil, agentxRefusal("unlisted archive file"))
}

// Typos, duplicate object names and newer format members cannot override the archived definition.
func TestAgentxRefusesAmbiguousManifest(t *testing.T) {
	cases := []struct {
		name, old, replacement string
		rule                   agentxRefusal
	}{
		{name: "duplicate id", old: `"id":`, replacement: `"\u0069d":"2a000000-0000-0000-0000-000000000000","id":`, rule: "archive manifest"},
		{name: "unknown format", old: `"format": 1`, replacement: `"format": 2`, rule: "archive format"},
		{name: "extra field", old: `"format": 1`, replacement: `"format": 1, "future": null`, rule: "archive manifest"},
		{name: "null declaration", old: `"format": 1`, replacement: `"format": 1, "work": null`, rule: "archive declared work"},
		{name: "wrong id", old: "2a000000-0000-0000-0000-000000000000", replacement: "invalid-id", rule: "archive program id"},
		{name: "missing derived parent", old: `"kind": "prompt"`, replacement: `"kind": "derived"`, rule: "archive program definition"},
	}
	for _, c := range cases {
		raw, _ := testAgentxTar(t, testAgentxMembers(), func(manifest []byte) []byte {
			return bytes.Replace(manifest, []byte(c.old), []byte(c.replacement), 1)
		})
		requireAgentxRefused(t, c.name, testAgentxGzip(t, raw), nil, c.rule)
	}
	members := testAgentxMembers()
	graphHash := sha256.Sum256(members[1].data)
	raw, _ := testAgentxTar(t, members, func(manifest []byte) []byte {
		duplicate := fmt.Appendf(nil, `"graph.json":"%x","graph.json":`, graphHash)
		return bytes.Replace(manifest, []byte(`"graph.json":`), duplicate, 1)
	})
	requireAgentxRefused(t, "duplicate inventory key", testAgentxGzip(t, raw), nil, agentxRefusal("archive file inventory"))
}

// An inventoried member still needs to belong to the graph and decode to its unambiguous definition.
func TestAgentxRefusesInvalidGraph(t *testing.T) {
	longName := strings.Repeat("a", DefaultSkillSettings().NameMaxByteCount+1)
	cases := []struct {
		name    string
		index   int
		member  agentxTestMember
		refusal agentxRefusal
	}{
		{
			name: "unknown endpoint", index: 1,
			member:  testAgentxFile("graph.json", `{"nodes":["entry","helper"],"edges":[{"from":"entry","to":"missing","kind":"launches"}]}`),
			refusal: "archive program definition",
		},
		{
			name: "repeated node", index: 1,
			member:  testAgentxFile("graph.json", `{"nodes":["entry","entry"],"edges":[]}`),
			refusal: "archive graph agent files",
		},
		{
			name: "overlength node name", index: 1,
			member:  testAgentxFile("graph.json", fmt.Sprintf(`{"nodes":[%q,"helper"],"edges":[]}`, longName)),
			refusal: "archive graph agent name",
		},
		{
			name: "negative observation", index: 1,
			member:  testAgentxFile("graph.json", `{"nodes":["entry","helper"],"edges":[{"from":"entry","to":"helper","kind":"launches","seen":-1}]}`),
			refusal: "definition array member",
		},
		{
			name: "null observation", index: 1,
			member:  testAgentxFile("graph.json", `{"nodes":["entry","helper"],"edges":[{"from":"entry","to":"helper","kind":"launches","seen":null}]}`),
			refusal: "definition array member",
		},
		{
			name: "repeated observation field", index: 1,
			member:  testAgentxFile("graph.json", `{"nodes":["entry","helper"],"edges":[{"from":"entry","to":"helper","kind":"launches","seen":1,"seen":2}]}`),
			refusal: "definition array member",
		},
		{
			name: "ambiguous budget", index: 2,
			member:  testAgentxFile("agents/entry.json", `{"model":"test-model","profile":"local","tools":[],"budget":{"RunNanoUsd":3,"RunNanoUsd":4}}`),
			refusal: "archive agent spec",
		},
		{
			name: "unknown session agent", index: -1,
			member:  testAgentxFile("sessions/unknown.jsonl", "{}\n"),
			refusal: "archive file agent",
		},
	}
	for _, c := range cases {
		members := testAgentxMembers()
		if c.index < 0 {
			members = append(members, c.member)
		} else {
			members[c.index] = c.member
		}
		raw, _ := testAgentxTar(t, members, nil)
		requireAgentxRefused(t, c.name, testAgentxGzip(t, raw), nil, c.refusal)
	}
}

// The supplied budget and tool fields must not turn the wrong JSON types into runtime defaults.
func TestAgentxRefusesAgentValueTypes(t *testing.T) {
	cases := []struct {
		name, fields string
		refusal      agentxRefusal
	}{
		{name: "null day amount", fields: `"budget":{"DayNanoUsd":null}`, refusal: "archive unsigned number"},
		{name: "null month amount", fields: `"budget":{"MonthNanoUsd":null}`, refusal: "archive unsigned number"},
		{name: "null run amount", fields: `"budget":{"RunNanoUsd":null}`, refusal: "archive unsigned number"},
		{name: "null tools", fields: `"tools":null`, refusal: "archive tools array"},
		{name: "string tools", fields: `"tools":"file_read"`, refusal: "archive tools array"},
	}
	for _, c := range cases {
		members := testAgentxMembers()
		spec := `{"model":"test-model","profile":"local",` + c.fields + `}`
		members[2] = testAgentxFile("agents/entry.json", spec)
		raw, _ := testAgentxTar(t, members, nil)
		requireAgentxRefused(t, c.name, testAgentxGzip(t, raw), nil, c.refusal)
	}
}
