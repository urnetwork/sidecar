//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

// Uses a creation time independent of the device and the test clock.
func testAgentxWrittenTime() time.Time {
	return time.Date(2026, time.December, 2, 0, 0, 0, 0, time.UTC)
}

// Checks the whole gzip member, including its metadata and trailer.
func testAgentxWrittenTar(t *testing.T, compressed []byte) []byte {
	t.Helper()
	input := bytes.NewReader(compressed)
	reader, err := gzip.NewReader(input)
	if err != nil {
		t.Fatal(err)
	}
	if reader.OS != 255 || !reader.ModTime.IsZero() || reader.Name != "" ||
		reader.Comment != "" || len(reader.Extra) != 0 {
		t.Fatal("gzip metadata varied from the fixed writer form")
	}
	reader.Multistream(false)
	raw, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if input.Len() != 0 {
		t.Fatal("bytes follow the gzip member")
	}
	return raw
}

// Verifies that the writer's output takes the ordinary complete reader path.
func testReadAgentxWrittenDefinition(t *testing.T, compressed []byte, settings *ProgramSettings) *agentxArchive {
	t.Helper()
	archive, err := readAgentxArchive(bytes.NewReader(compressed), settings)
	if err != nil || archive == nil || archive.definition == nil {
		t.Fatalf("reader refused the written definition: %v", err)
	}
	if archive.sourceSha256 != sha256.Sum256(compressed) || archive.schedule != nil ||
		archive.historyByteCount != nil || archive.definition.Trusted || archive.definition.Favorite {
		t.Fatal("definition gained other archive members or authority")
	}
	return archive
}

// Requires fixed framing and member payloads through independently repeated encodes.
func TestAgentxRoundTripByteEqual(t *testing.T) {
	program := testProgramDefinition()
	program.Trusted, program.Favorite = true, true
	created := testAgentxWrittenTime()
	first, err := encodeAgentxDefinition(program, created, nil)
	if err != nil {
		t.Fatal(err)
	}
	otherZone := time.FixedZone("fixture", -6*60*60)
	second, err := encodeAgentxDefinition(testProgramDefinition(), created.In(otherZone), DefaultProgramSettings())
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("second archive has different bytes: %v", err)
	}
	if program.Agents[0].Spec.Name != "beta" || program.Edges[0].From != "beta" {
		t.Fatal("encoding reordered the supplied definition")
	}

	raw := testAgentxWrittenTar(t, first)
	if len(raw) != 13312 || !bytes.Equal(raw[len(raw)-1024:], make([]byte, 1024)) {
		t.Fatal("unexpected expanded length or tar end blocks")
	}
	reader := tar.NewReader(bytes.NewReader(raw))
	wantMembers := []struct {
		name, hash string
		size       int64
	}{
		{name: "agentx.json", hash: "8b89e1da62dd0916f0dba72971c24a00a45ece476f2e034be03d6d93bcb059a7", size: 680},
		{name: "agents/alpha.json", hash: "33a5265d72363b091037c42282da74332240bdd364e6be323aff647401de3c92", size: 88},
		{name: "agents/alpha.md", hash: "aea4d5885f4887d02da160b2f7328593a7cfa33d8a979a3adf187c1ef70910b2", size: 14},
		{name: "agents/beta.json", hash: "34a351fe6dd7dcd487d84e131f6b86f10be4c296fdca590cf6f65cbb0ac8b324", size: 80},
		{name: "agents/beta.md", hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", size: 0},
		{name: "graph.json", hash: "b91ed807f119f72eba7fa85d1610ee002e22f124618b3a4d0d06680dc1452019", size: 148},
	}
	for _, want := range wantMembers {
		header, err := reader.Next()
		if err != nil {
			t.Fatal(err)
		}
		if header.Name != want.name || header.Typeflag != tar.TypeReg || header.Format != tar.FormatPAX ||
			header.Size != want.size || header.Mode != 0o644 || header.Uid != 0 || header.Gid != 0 ||
			header.Uname != "" || header.Gname != "" || !header.ModTime.Equal(time.Unix(0, 1)) ||
			len(header.PAXRecords) != 1 || header.PAXRecords["mtime"] != "0.000000001" {
			t.Fatalf("unexpected header for %s", want.name)
		}
		payload, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(payload)
		if hex.EncodeToString(hash[:]) != want.hash {
			t.Fatalf("unexpected payload for %s", want.name)
		}
	}
	if _, err := reader.Next(); err != io.EOF {
		t.Fatalf("tar must end after the graph: %v", err)
	}

	archive := testReadAgentxWrittenDefinition(t, first, nil)
	for _, want := range wantMembers[1:] {
		hash := archive.memberSha256[want.name]
		if hex.EncodeToString(hash[:]) != want.hash {
			t.Errorf("reader lost the inventory digest for %s", want.name)
		}
	}
	if len(archive.memberSha256) != len(wantMembers)-1 ||
		!slices.Equal(archive.graph.nodes, []string{"beta", "alpha"}) ||
		!slices.Equal(archive.graph.edges, []agentxEdge{
			{ProgramEdge: program.Edges[0]}, {ProgramEdge: program.Edges[1]},
		}) {
		t.Fatal("definition lost its inventory or graph order")
	}
	if len(archive.definition.Agents) != 2 || archive.definition.Agents[1].Spec.Instructions != "  List\nfirst  " ||
		archive.definition.Agents[0].Spec.Instructions != "" || !slices.Equal(archive.definition.Inputs, program.Inputs) {
		t.Fatal("definition lost its original instructions or inputs")
	}
	execution, err := ProgramManifestSha256(archive.definition)
	if err != nil || hex.EncodeToString(execution[:]) != "ef993cd07c23f2e35dca96caa2cb26f31ba627e073cc14bf786c1d50faf11dcb" {
		t.Fatalf("legacy execution digest changed: %x, %v", execution, err)
	}
}

// Checks the exact agent bytes for each choice and reads its flags back through the archive inventory.
func TestAgentxWriterOmitsDisabledFlags(t *testing.T) {
	const fields = `"model":"model-a","profile":"local","tools":["file_read"],"budget":null,"role":"Entry"}`
	for _, fixture := range []struct {
		singleAttempt, planFirst bool
		prefix                   string
	}{
		{prefix: `{`},
		{singleAttempt: true, prefix: `{"single_attempt":true,`},
		{planFirst: true, prefix: `{"plan_first":true,`},
		{singleAttempt: true, planFirst: true, prefix: `{"single_attempt":true,"plan_first":true,`},
	} {
		program := testProgramDefinition()
		program.Agents[1].Spec.SingleAttempt = fixture.singleAttempt
		program.Agents[1].Spec.PlanFirst = fixture.planFirst
		data, err := encodeAgentxDefinition(program, testAgentxWrittenTime(), nil)
		if err != nil {
			t.Fatalf("%s: %v", fixture.prefix, err)
		}
		archive := testReadAgentxWrittenDefinition(t, data, nil)
		want := fixture.prefix + fields
		if archive.memberSha256["agents/alpha.json"] != sha256.Sum256([]byte(want)) {
			t.Errorf("entry spec differs from %s", want)
		}
		entry := archive.definition.Agents[1].Spec
		if entry.Name != "alpha" || entry.SingleAttempt != fixture.singleAttempt || entry.PlanFirst != fixture.planFirst {
			t.Errorf("entry flags changed on import of %s", want)
		}
	}
}

// Archives written with both flags present and false still import with the default choices.
func TestAgentxReadsExplicitFalseFlags(t *testing.T) {
	members := testAgentxMembers()
	members[2] = testAgentxFile("agents/entry.json",
		`{"single_attempt":false,"plan_first":false,"model":"test-model","profile":"local","tools":[],"budget":null,"role":"Entry"}`)
	raw, _ := testAgentxTar(t, members, nil)
	archive := testReadAgentxWrittenDefinition(t, testAgentxGzip(t, raw), nil)
	entry := archive.definition.Agents[0].Spec
	if entry.Name != "entry" || entry.SingleAttempt || entry.PlanFirst {
		t.Fatal("explicit false enabled an entry flag")
	}
}

// Checks exact budget bytes and the old execution hash's independent numeric boundary.
func TestAgentxWriterPreservesBudgetPrecision(t *testing.T) {
	cases := []struct {
		name, specHash, manifestHash, executionHash string
		budget                                      HarnessBudget
	}{
		{
			name: "exact legacy value", budget: HarnessBudget{Id: Id{0x2a}, RunNanoUsd: 9007199254740994},
			specHash:      "13706302608afe4b023de9a0ea72a9cf6344b9bad7e1e03b303cbb36f76a7574",
			manifestHash:  "992f3787aaef63a5408b31ac1e07bdc863c583edfeaea8349e4dcba28420a0a7",
			executionHash: "fc4be418ea4856f37a6dd130dcb1a83b592e8e7acaa606417e2e8fd9d32b8c61",
		},
		{
			name: "archive-only values",
			budget: HarnessBudget{Id: Id{0x2a}, DayNanoUsd: 9007199254740994,
				MonthNanoUsd: math.MaxUint64, RunNanoUsd: 9007199254740993},
			specHash:     "47141877dd9c1af268577add1b98810d41954a3ac9c11c87fd5d87b4d2339b99",
			manifestHash: "7fd9841afb382f9b084d8682ec8eeb235246f554660e5b7662f6b8ad766aa32f",
		},
	}
	for _, fixture := range cases {
		program := testProgramDefinition()
		program.Agents[1].Spec.Budget = &fixture.budget
		data, err := encodeAgentxDefinition(program, testAgentxWrittenTime(), nil)
		if err != nil {
			t.Fatalf("%s: %v", fixture.name, err)
		}
		archive := testReadAgentxWrittenDefinition(t, data, nil)
		spec := archive.memberSha256["agents/alpha.json"]
		manifest := sha256.Sum256(archive.manifest)
		budget := archive.definition.Agents[1].Spec.Budget
		if hex.EncodeToString(spec[:]) != fixture.specHash || hex.EncodeToString(manifest[:]) != fixture.manifestHash ||
			budget == nil || *budget != fixture.budget || len(testAgentxWrittenTar(t, data)) != 13312 {
			t.Fatalf("%s changed a full-width budget or its archive bytes", fixture.name)
		}
		execution, err := ProgramManifestSha256(archive.definition)
		if fixture.executionHash == "" {
			if !errors.Is(err, ErrProgramInvalid) {
				t.Fatalf("%s must remain outside the legacy hash domain: %v", fixture.name, err)
			}
			continue
		}
		if err != nil || hex.EncodeToString(execution[:]) != fixture.executionHash {
			t.Fatalf("%s lost its exact wide execution value: %x, %v", fixture.name, execution, err)
		}
	}
}

// Accepts exact measured limits and exercises fail-closed tar and gzip finalization.
func TestAgentxWriterExactLimits(t *testing.T) {
	program := testProgramDefinition()
	program.Kind = ProgramKindDerived
	program.Parent = &Id{2}
	program.Source = "person supplied"
	program.Description = strings.Repeat("a", agentxQuoteChunkSize-1) + "é<>&\"\\\n\t\u2028\u2029"
	created := testAgentxWrittenTime()
	data, err := encodeAgentxDefinition(program, created, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultProgramSettings()
	settings.CompressedMaxByteCount = int64(len(data))
	settings.ExpandedMaxByteCount = int64(len(testAgentxWrittenTar(t, data)))
	settings.EntryMaxCount = 6
	settings.NameMaxByteCount = len("agents/alpha.json")
	exact, err := encodeAgentxDefinition(program, created, settings)
	if err != nil || !bytes.Equal(exact, data) {
		t.Fatalf("archive at exact limits: %v", err)
	}
	archive := testReadAgentxWrittenDefinition(t, exact, settings)
	definition := archive.definition
	if definition.Description != program.Description || definition.Kind != ProgramKindDerived ||
		definition.Parent == nil || *definition.Parent != *program.Parent || definition.Source != program.Source {
		t.Fatal("archive changed escaped text or definition metadata")
	}
	cases := []struct {
		refusal agentxRefusal
		reduce  func(*ProgramSettings)
	}{
		{refusal: "compressed archive bytes", reduce: func(limits *ProgramSettings) { limits.CompressedMaxByteCount -= 1 }},
		{refusal: "expanded archive bytes", reduce: func(limits *ProgramSettings) { limits.ExpandedMaxByteCount -= 1 }},
		{refusal: "archive entry count", reduce: func(limits *ProgramSettings) { limits.EntryMaxCount -= 1 }},
		{refusal: "archive path length or encoding", reduce: func(limits *ProgramSettings) { limits.NameMaxByteCount -= 1 }},
	}
	for _, fixture := range cases {
		limited := *settings
		fixture.reduce(&limited)
		data, err := encodeAgentxDefinition(program, created, &limited)
		if data != nil || !errors.Is(err, fixture.refusal) {
			t.Errorf("limit %s: got %d bytes, %v", fixture.refusal, len(data), err)
		}
	}
}

// Compares the bounded string measurement to the real JSON encoder across a rune boundary.
func TestAgentxWriterCountsQuotedText(t *testing.T) {
	value := strings.Repeat("a", agentxQuoteChunkSize-1) + "é<>&\"\\\x01\b\f\n\r\t\u2028\u2029"
	encoded, err := jsonv2.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	remaining := int64(len(encoded))
	if err := agentxCountQuotedText(&remaining, value); err != nil || remaining != 0 {
		t.Fatalf("quoted text did not fit its exact size: %d, %v", remaining, err)
	}
	remaining = int64(len(encoded) - 1)
	if err := agentxCountQuotedText(&remaining, value); !errors.Is(err, agentxRefusal("expanded archive bytes")) {
		t.Fatalf("escaped bytes exceeded their limit: %v", err)
	}
}

// Exercises limit precedence before Program.Validate can clone or reject the supplied tools.
func TestAgentxWriterPreflightsPayload(t *testing.T) {
	created := testAgentxWrittenTime()
	settings := DefaultProgramSettings()
	settings.ExpandedMaxByteCount = 13312
	program := testProgramDefinition()
	program.Agents[0].Spec.Tools = make([]string, 8192)
	if data, err := encodeAgentxDefinition(program, created, settings); data != nil ||
		!errors.Is(err, agentxRefusal("expanded archive bytes")) {
		t.Fatalf("tool count must refuse before agent validation: %v", err)
	}
	program = testProgramDefinition()
	program.Description = strings.Repeat("\"", 2000)
	if data, err := encodeAgentxDefinition(program, created, settings); data != nil ||
		!errors.Is(err, agentxRefusal("expanded archive bytes")) {
		t.Fatalf("quoted bytes must fit the payload budget: %v", err)
	}
}

// Checks rule-only refusals for a missing, invalid, or unencodable definition.
func TestAgentxWriterRefusesInvalidDefinition(t *testing.T) {
	const canary = "synthetic private input"
	created := testAgentxWrittenTime()
	invalid := testProgramDefinition()
	invalid.Source = canary + "\x1b"
	perRun := testProgramDefinition()
	perRun.Agents[0].Spec.MaxTurnCount = 1
	cases := []struct {
		program *Program
		created time.Time
		refusal agentxRefusal
	}{
		{program: nil, created: created, refusal: "archive program definition"},
		{program: invalid, created: created, refusal: "archive program definition"},
		{program: perRun, created: created, refusal: "archive program definition"},
		{program: testProgramDefinition(), created: time.Time{}, refusal: "archive creation time"},
		{program: testProgramDefinition(), created: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), refusal: "archive creation time"},
	}
	for _, fixture := range cases {
		data, err := encodeAgentxDefinition(fixture.program, fixture.created, nil)
		if data != nil || !errors.Is(err, fixture.refusal) || strings.Contains(err.Error(), canary) {
			t.Errorf("invalid definition did not give its rule-only refusal: %v", err)
		}
	}
}

// Keeps invalid declarations and unsupported values outside the ordinary archive reader.
func TestAgentxReaderRefusesUnsupportedWriterInputs(t *testing.T) {
	raw, _ := testAgentxTar(t, testAgentxMembers(), func(manifest []byte) []byte {
		return bytes.Replace(manifest, []byte(`"format": 1`), []byte(`"format": 1, "work": {"steps":[]}`), 1)
	})
	requireAgentxRefused(t, "declared Work without a goal", testAgentxGzip(t, raw), nil, agentxRefusal("archive declared work"))
	raw, _ = testAgentxTar(t, append(testAgentxMembers(), testAgentxFile("SIGNATURE", "synthetic")), nil)
	requireAgentxRefused(t, "signature", testAgentxGzip(t, raw), nil, agentxRefusal("unlisted archive file"))
	cases := []struct {
		name, token string
		refusal     agentxRefusal
	}{
		{name: "quoted amount", token: `"9007199254740993"`, refusal: "archive unsigned number"},
		{name: "negative amount", token: "-1", refusal: "archive agent spec"},
		{name: "overflowing amount", token: "18446744073709551616", refusal: "archive agent spec"},
	}
	for _, fixture := range cases {
		members := testAgentxMembers()
		spec := `{"model":"test-model","profile":"local","budget":{"RunNanoUsd":` + fixture.token + `}}`
		members[2] = testAgentxFile("agents/entry.json", spec)
		raw, _ := testAgentxTar(t, members, nil)
		requireAgentxRefused(t, fixture.name, testAgentxGzip(t, raw), nil, fixture.refusal)
	}
}

// Supplies a synthetic Pi v3 header independent of native session sources.
const testAgentxPreparedBetaHeader = `{"type":"session","version":3,"id":"2b000000-0000-0000-0000-000000000000","timestamp":"2026-12-02T00:00:00.000Z","cwd":""}` + "\n"

// Gives the test ownership of one prepared in-memory source.
func testAgentxPreparedBlob(t *testing.T, data []byte) *Blob {
	t.Helper()
	blob := BlobOf(data)
	t.Cleanup(func() {
		if err := blob.Close(); err != nil {
			t.Error(err)
		}
	})
	return blob
}

// Builds the independent prepared-member fixture in reverse of its tar order.
func testAgentxPreparedFixture(t *testing.T) *agentxPreparedMembers {
	t.Helper()
	const alphaHeader = `{"type":"session","version":3,"id":"2a000000-0000-0000-0000-000000000000","timestamp":"2026-12-02T00:00:00.000Z","cwd":""}` + "\n"
	const alphaMessage = `{"type":"message","id":"cafebabe","parentId":null,"timestamp":"2026-12-02T00:00:00.000Z","message":{"role":"user","content":[{"type":"text","text":"Synthetic fixture references files/70711986806f0f917dbab1ac1f9729499138d6f8669735c65a80486152abe592"}],"timestamp":1796169600000}}` + "\n"
	const betaMessage = `{"type":"message","id":"cafebabe","parentId":null,"timestamp":"2026-12-02T00:00:00.000Z","message":{"role":"user","content":[{"type":"text","text":"Synthetic fixture references files/e281bc297072edd3f4a0027a8f7fe13c16492eb8164c6240cb6447a53f047df2"}],"timestamp":1796169600000}}` + "\n"
	alphaFile := []byte("prepared attachment alpha\n")
	betaFile := []byte{0, 1, 255, 10, 13, 42}
	return &agentxPreparedMembers{
		schedule: &agentxPreparedSchedule{Trigger: "daily 10:00", Runner: "daemon"},
		sessions: []agentxPreparedSession{
			{agent: "beta", body: testAgentxPreparedBlob(t, []byte(testAgentxPreparedBetaHeader+betaMessage))},
			{agent: "alpha", body: testAgentxPreparedBlob(t, []byte(alphaHeader+alphaMessage))},
		},
		files: []agentxPreparedFile{
			{digest: sha256.Sum256(betaFile), body: testAgentxPreparedBlob(t, betaFile)},
			{digest: sha256.Sum256(alphaFile), body: testAgentxPreparedBlob(t, alphaFile)},
		},
	}
}

// Tests prepared variants against original definition content and independent archive digests.
func TestAgentxPreparedMemberVariants(t *testing.T) {
	created := testAgentxWrittenTime()
	program := testProgramDefinition()
	ordinary, err := encodeAgentxDefinition(program, created, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, manifestHash    string
		prepared              *agentxPreparedMembers
		rawSize, historyBytes int64
		schedule              string
	}{
		{
			name: "nil", manifestHash: "8b89e1da62dd0916f0dba72971c24a00a45ece476f2e034be03d6d93bcb059a7",
			rawSize: 13312,
		},
		{
			name: "empty", manifestHash: "8b89e1da62dd0916f0dba72971c24a00a45ece476f2e034be03d6d93bcb059a7",
			prepared: &agentxPreparedMembers{}, rawSize: 13312,
		},
		{
			name: "schedule only", manifestHash: "5f88ff731cc7f206eae40a8b849b30652b2e7596075a83ce35dcae7714d356ea",
			prepared: &agentxPreparedMembers{schedule: &agentxPreparedSchedule{Trigger: "daily 10:00", Runner: "daemon"}},
			rawSize:  15360, schedule: `{"trigger":"daily 10:00","runner":"daemon"}`,
		},
		{
			name: "session only", manifestHash: "6259931b185c50472ca7f62fbac703ba6cae3c5a5fbad0d64ca0a5419a76632e",
			prepared: &agentxPreparedMembers{sessions: []agentxPreparedSession{
				{agent: "beta", body: testAgentxPreparedBlob(t, []byte(testAgentxPreparedBetaHeader))},
			}},
			rawSize: 15360, historyBytes: 123,
		},
	}
	for _, fixture := range cases {
		data, err := encodeAgentxPreparedDefinition(program, created, fixture.prepared, nil)
		if err != nil {
			t.Fatalf("%s: %v", fixture.name, err)
		}
		if fixture.rawSize == 13312 && !bytes.Equal(data, ordinary) {
			t.Fatalf("%s changed ordinary archive bytes", fixture.name)
		}
		archive, err := readAgentxArchive(bytes.NewReader(data), nil)
		if err != nil || archive == nil || archive.definition == nil {
			t.Fatalf("%s failed to reopen: %v", fixture.name, err)
		}
		hash := sha256.Sum256(archive.manifest)
		if int64(len(testAgentxWrittenTar(t, data))) != fixture.rawSize ||
			archive.sourceSha256 != sha256.Sum256(data) || hex.EncodeToString(hash[:]) != fixture.manifestHash ||
			string(archive.schedule) != fixture.schedule || archive.definition.Trusted || archive.definition.Favorite {
			t.Fatalf("%s changed its archive evidence or authority", fixture.name)
		}
		if fixture.historyBytes == 0 && archive.historyByteCount != nil ||
			fixture.historyBytes != 0 && (archive.historyByteCount == nil || *archive.historyByteCount != fixture.historyBytes) {
			t.Fatalf("%s changed its history byte count", fixture.name)
		}
		digest, err := ProgramManifestSha256(archive.definition)
		if err != nil || hex.EncodeToString(digest[:]) != "ef993cd07c23f2e35dca96caa2cb26f31ba627e073cc14bf786c1d50faf11dcb" {
			t.Fatalf("%s changed the definition digest: %v", fixture.name, err)
		}
	}
}

// Checks deterministic member order, raw payload hashes and the ordinary reader's history boundary.
func TestAgentxPreparedMembersRoundTrip(t *testing.T) {
	created := testAgentxWrittenTime()
	program := testProgramDefinition()
	prepared := testAgentxPreparedFixture(t)
	sessions, files := slices.Clone(prepared.sessions), slices.Clone(prepared.files)
	data, err := encodeAgentxPreparedDefinition(program, created, prepared, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sessions, prepared.sessions) || !slices.Equal(files, prepared.files) {
		t.Fatal("encoder reordered the borrowed descriptors")
	}
	slices.Reverse(sessions)
	slices.Reverse(files)
	reordered := &agentxPreparedMembers{schedule: prepared.schedule, sessions: sessions, files: files}
	again, err := encodeAgentxPreparedDefinition(program, created, reordered, nil)
	if err != nil || !bytes.Equal(data, again) {
		t.Fatalf("prepared order changed the output: %v", err)
	}
	raw := testAgentxWrittenTar(t, data)
	if len(raw) != 24064 || !bytes.Equal(raw[len(raw)-1024:], make([]byte, 1024)) {
		t.Fatal("unexpected expanded archive length or end blocks")
	}
	reader := tar.NewReader(bytes.NewReader(raw))
	want := []struct {
		name, hash string
		size       int64
	}{
		{name: "agentx.json", hash: "a1b15693b803a230e4bb65168ff4117374455510af91958ed9d7d7587fa2f3ed", size: 1222},
		{name: "agents/alpha.json", hash: "33a5265d72363b091037c42282da74332240bdd364e6be323aff647401de3c92", size: 88},
		{name: "agents/alpha.md", hash: "aea4d5885f4887d02da160b2f7328593a7cfa33d8a979a3adf187c1ef70910b2", size: 14},
		{name: "agents/beta.json", hash: "34a351fe6dd7dcd487d84e131f6b86f10be4c296fdca590cf6f65cbb0ac8b324", size: 80},
		{name: "agents/beta.md", hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", size: 0},
		{name: "graph.json", hash: "b91ed807f119f72eba7fa85d1610ee002e22f124618b3a4d0d06680dc1452019", size: 148},
		{name: "schedule.json", hash: "77a603b4f7e7a840d7f0bde56d1847e4d7cffe78d93c6acddb5255fae01685db", size: 43},
		{name: "sessions/alpha.jsonl", hash: "4d2111a29826f4cb4461b097a7a1b5c6f863d3d5beb5f6ba02a6dfc9f76d8dbf", size: 402},
		{name: "sessions/beta.jsonl", hash: "df6219e40bd4a4ab6fc997fddb6a3de3e110c08e1b869d053faa5b29e1245692", size: 402},
		{name: "files/70711986806f0f917dbab1ac1f9729499138d6f8669735c65a80486152abe592", hash: "70711986806f0f917dbab1ac1f9729499138d6f8669735c65a80486152abe592", size: 26},
		{name: "files/e281bc297072edd3f4a0027a8f7fe13c16492eb8164c6240cb6447a53f047df2", hash: "e281bc297072edd3f4a0027a8f7fe13c16492eb8164c6240cb6447a53f047df2", size: 6},
	}
	for _, fixture := range want {
		header, err := reader.Next()
		if err != nil {
			t.Fatal(err)
		}
		if header.Name != fixture.name || header.Size != fixture.size || header.Typeflag != tar.TypeReg ||
			header.Format != tar.FormatPAX || header.Mode != 0o644 || header.Uid != 0 || header.Gid != 0 ||
			!header.ModTime.Equal(time.Unix(0, 1)) || len(header.PAXRecords) != 1 ||
			header.PAXRecords["mtime"] != "0.000000001" {
			t.Fatalf("unexpected framing for %s", fixture.name)
		}
		payload, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(payload)
		if hex.EncodeToString(hash[:]) != fixture.hash {
			t.Fatalf("unexpected payload for %s", fixture.name)
		}
	}
	if _, err := reader.Next(); err != io.EOF {
		t.Fatalf("tar ended after the prepared members: %v", err)
	}

	archive, err := readAgentxArchive(bytes.NewReader(data), nil)
	if err != nil || archive == nil || archive.definition == nil {
		t.Fatalf("prepared archive failed to reopen: %v", err)
	}
	if archive.sourceSha256 != sha256.Sum256(data) ||
		string(archive.schedule) != `{"trigger":"daily 10:00","runner":"daemon"}` ||
		archive.historyByteCount == nil || *archive.historyByteCount != 836 ||
		len(archive.memberSha256) != 6 || archive.definition.Trusted || archive.definition.Favorite ||
		bytes.Contains(archive.manifest, []byte("Synthetic fixture references")) ||
		len(archive.definition.Agents) != 2 || archive.definition.Agents[1].Spec.Instructions != "  List\nfirst  " ||
		!slices.Equal(archive.definition.Edges, program.Edges) {
		t.Fatal("reader lost archive evidence or admitted history as definition content")
	}
	for _, fixture := range want[7:] {
		if _, exists := archive.memberSha256[fixture.name]; exists {
			t.Errorf("history member %s remained in the definition digest index", fixture.name)
		}
	}
	digest, err := ProgramManifestSha256(archive.definition)
	if err != nil || hex.EncodeToString(digest[:]) != "ef993cd07c23f2e35dca96caa2cb26f31ba627e073cc14bf786c1d50faf11dcb" {
		t.Fatalf("prepared history changed the legacy execution digest: %v", err)
	}
	for _, session := range prepared.sessions {
		testAgentxBorrowedBlobOpen(t, session.body)
	}
	for _, file := range prepared.files {
		testAgentxBorrowedBlobOpen(t, file.body)
	}
}

// Checks a borrowed Blob is still open after the encoder returns.
func testAgentxBorrowedBlobOpen(t *testing.T, body *Blob) {
	t.Helper()
	var end [1]byte
	if n, err := body.ReadAt(end[:], body.Size()); n != 0 || err != io.EOF {
		t.Fatalf("borrowed source must remain open: %d, %v", n, err)
	}
}

// Checks actual emitted archive limits, including tar end blocks and the gzip trailer.
func TestAgentxPreparedMembersExactLimits(t *testing.T) {
	created := testAgentxWrittenTime()
	program := testProgramDefinition()
	prepared := testAgentxPreparedFixture(t)
	ordinary, err := encodeAgentxPreparedDefinition(program, created, prepared, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultProgramSettings()
	settings.ExpandedMaxByteCount = int64(len(testAgentxWrittenTar(t, ordinary)))
	settings.CompressedMaxByteCount = int64(len(ordinary))
	settings.EntryMaxCount = 11
	settings.NameMaxByteCount = len("files/") + hex.EncodedLen(sha256.Size)
	exact, err := encodeAgentxPreparedDefinition(program, created, prepared, settings)
	if err != nil || !bytes.Equal(exact, ordinary) {
		t.Fatalf("prepared archive at exact caps: %v", err)
	}
	if _, err := readAgentxArchive(bytes.NewReader(exact), settings); err != nil {
		t.Fatalf("reader refused the exact prepared archive caps: %v", err)
	}
	cases := []struct {
		refusal agentxRefusal
		reduce  func(*ProgramSettings)
	}{
		{refusal: "compressed archive bytes", reduce: func(settings *ProgramSettings) { settings.CompressedMaxByteCount -= 1 }},
		{refusal: "expanded archive bytes", reduce: func(settings *ProgramSettings) { settings.ExpandedMaxByteCount -= 1 }},
		{refusal: "archive entry count", reduce: func(settings *ProgramSettings) { settings.EntryMaxCount -= 1 }},
		{refusal: "archive path length or encoding", reduce: func(settings *ProgramSettings) { settings.NameMaxByteCount -= 1 }},
	}
	for _, fixture := range cases {
		limited := *settings
		fixture.reduce(&limited)
		data, err := encodeAgentxPreparedDefinition(program, created, prepared, &limited)
		if data != nil || !errors.Is(err, fixture.refusal) {
			t.Errorf("%s leaked a partial archive or lost its refusal: %v", fixture.refusal, err)
		}
	}
}

// Uses a closed source to distinguish aggregate preflight from a failure during Blob I/O.
func TestAgentxPreparedMembersPreflightBeforeReads(t *testing.T) {
	program := testProgramDefinition()
	program.Agents[1].Spec.Instructions = strings.Repeat("x", 768)
	closed := testAgentxPreparedBlob(t, make([]byte, 512))
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	prepared := &agentxPreparedMembers{sessions: []agentxPreparedSession{{agent: "alpha", body: closed}}}
	settings := DefaultProgramSettings()
	settings.ExpandedMaxByteCount = 2*agentxTarBlockSize + 7*3*agentxTarBlockSize + 1024
	if _, _, err := agentxDefinitionAllowance(testProgramDefinition(), prepared, nil, settings); err != nil {
		t.Fatalf("prepared size must independently fit the preflight: %v", err)
	}
	withoutSession := *settings
	withoutSession.ExpandedMaxByteCount -= 3 * agentxTarBlockSize
	if _, _, err := agentxDefinitionAllowance(program, &agentxPreparedMembers{}, nil, &withoutSession); err != nil {
		t.Fatalf("the definition must independently fit the same payload allowance: %v", err)
	}
	data, err := encodeAgentxPreparedDefinition(program, testAgentxWrittenTime(), prepared, settings)
	if data != nil || !errors.Is(err, agentxRefusal("expanded archive bytes")) {
		t.Fatalf("the combined preflight should refuse before reading a closed source: %v", err)
	}
}

// Refuses invalid prepared identities, metadata and source shapes before handing back an archive.
func TestAgentxPreparedMembersRefuseInvalidSources(t *testing.T) {
	const canary = "private synthetic input"
	session := agentxPreparedSession{agent: "beta", body: testAgentxPreparedBlob(t, []byte(testAgentxPreparedBetaHeader))}
	fileBytes := []byte(canary)
	file := agentxPreparedFile{digest: sha256.Sum256(fileBytes), body: testAgentxPreparedBlob(t, fileBytes)}
	empty := testAgentxPreparedBlob(t, nil)
	cases := []struct {
		name     string
		prepared agentxPreparedMembers
		refusal  agentxRefusal
	}{
		{name: "schedule", prepared: agentxPreparedMembers{schedule: &agentxPreparedSchedule{Trigger: canary + "\n", Runner: "daemon"}},
			refusal: "archive schedule metadata"},
		{name: "unknown agent", prepared: agentxPreparedMembers{sessions: []agentxPreparedSession{{agent: canary, body: session.body}}},
			refusal: "archive file agent"},
		{name: "duplicate session", prepared: agentxPreparedMembers{sessions: []agentxPreparedSession{session, session}},
			refusal: "duplicate archive path"},
		{name: "nil session", prepared: agentxPreparedMembers{sessions: []agentxPreparedSession{{agent: "beta"}}},
			refusal: "archive prepared session"},
		{name: "empty session", prepared: agentxPreparedMembers{sessions: []agentxPreparedSession{{agent: "beta", body: empty}}},
			refusal: "archive prepared session"},
		{name: "orphan file", prepared: agentxPreparedMembers{files: []agentxPreparedFile{file}},
			refusal: "archive file sessions"},
		{name: "nil file", prepared: agentxPreparedMembers{sessions: []agentxPreparedSession{session}, files: []agentxPreparedFile{{digest: file.digest}}},
			refusal: "archive prepared file"},
		{name: "duplicate file", prepared: agentxPreparedMembers{sessions: []agentxPreparedSession{session}, files: []agentxPreparedFile{file, file}},
			refusal: "duplicate archive path"},
		{name: "wrong file digest", prepared: agentxPreparedMembers{sessions: []agentxPreparedSession{session}, files: []agentxPreparedFile{{body: file.body}}},
			refusal: "blob name digest"},
	}
	for _, fixture := range cases {
		data, err := encodeAgentxPreparedDefinition(testProgramDefinition(), testAgentxWrittenTime(), &fixture.prepared, nil)
		if data != nil || !errors.Is(err, fixture.refusal) || strings.Contains(err.Error(), canary) {
			t.Errorf("%s did not give its rule-only refusal: %v", fixture.name, err)
		}
	}
	testAgentxBorrowedBlobOpen(t, session.body)
	testAgentxBorrowedBlobOpen(t, file.body)
}

// Distinguishes the same zero-size attachment before and after its owner closes it.
func TestAgentxPreparedMembersCheckEmptyBlobLiveness(t *testing.T) {
	empty := testAgentxPreparedBlob(t, nil)
	session := testAgentxPreparedBlob(t, []byte(testAgentxPreparedBetaHeader))
	prepared := &agentxPreparedMembers{
		sessions: []agentxPreparedSession{{agent: "beta", body: session}},
		files:    []agentxPreparedFile{{digest: sha256.Sum256(nil), body: empty}},
	}
	program, created := testProgramDefinition(), testAgentxWrittenTime()
	data, err := encodeAgentxPreparedDefinition(program, created, prepared, nil)
	if err != nil || data == nil {
		t.Fatalf("open empty attachment: %v", err)
	}
	archive, err := readAgentxArchive(bytes.NewReader(data), nil)
	if err != nil || archive == nil || archive.historyByteCount == nil || *archive.historyByteCount != session.Size() {
		t.Fatalf("open empty attachment failed reader checks: %v", err)
	}
	if err := empty.Close(); err != nil {
		t.Fatal(err)
	}
	data, err = encodeAgentxPreparedDefinition(program, created, prepared, nil)
	if data != nil || !errors.Is(err, agentxRefusal("archive prepared member payload")) {
		t.Fatalf("closed empty attachment escaped its endpoint check: %v", err)
	}
	testAgentxBorrowedBlobOpen(t, session)
}

// Emits a synthetic terminal read and records whether the traversal closed it.
type agentxPreparedTestReader struct {
	data   []byte
	err    error
	closed bool
}

// Supplies bytes and their terminal result in the same read.
func (self *agentxPreparedTestReader) Read(p []byte) (int, error) {
	count := copy(p, self.data)
	self.data = self.data[count:]
	return count, self.err
}

// Records that the encoder released the traversal reader.
func (self *agentxPreparedTestReader) Close() error {
	self.closed = true
	return nil
}

// Refuses changes between inventory and tar, short reads, and non-EOF errors with final data.
func TestAgentxPreparedMembersVerifyBothTraversals(t *testing.T) {
	data := []byte("prepared")
	body := testAgentxPreparedBlob(t, data)
	member := agentxWrittenMember{name: "sessions/beta.jsonl", size: body.Size(), prepared: body}
	digest, err := member.copyPrepared(io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	member.preparedDigest = digest
	// Simulate the bytes changing after the inventory pass without concurrent access.
	data[0] = 'P'
	if archive, err := writeAgentxMembers([]agentxWrittenMember{member}, DefaultProgramSettings()); archive != nil ||
		!errors.Is(err, agentxRefusal("archive member digest")) {
		t.Fatalf("changed bytes passed the tar traversal: %v", err)
	}
	testAgentxBorrowedBlobOpen(t, body)

	fault := errors.New("private synthetic read error")
	cases := []struct {
		name, value string
		err         error
		size        int64
		wantRefusal bool
	}{
		{name: "exact", value: "123", err: io.EOF, size: 3},
		{name: "short", value: "1", err: io.EOF, size: 3, wantRefusal: true},
		{name: "final data and error", value: "123", err: fault, size: 3, wantRefusal: true},
	}
	for _, fixture := range cases {
		reader := &agentxPreparedTestReader{data: []byte(fixture.value), err: fixture.err}
		digest, err := copyAgentxPreparedPayload(io.Discard, reader, fixture.size)
		if fixture.wantRefusal {
			if !errors.Is(err, agentxRefusal("archive prepared member payload")) ||
				strings.Contains(err.Error(), fault.Error()) || digest != ([sha256.Size]byte{}) {
				t.Errorf("%s lost its rule-only refusal: %v", fixture.name, err)
			}
		} else if err != nil || digest != sha256.Sum256([]byte(fixture.value)) {
			t.Errorf("%s lost its complete digest: %v", fixture.name, err)
		}
		if !reader.closed {
			t.Errorf("%s left the traversal reader open", fixture.name)
		}
	}
}

// Keeps schedule display text printable while preserving printable Unicode bytes.
func TestAgentxPreparedSchedulePrintableText(t *testing.T) {
	program, created := testProgramDefinition(), testAgentxWrittenTime()
	for _, schedule := range []agentxPreparedSchedule{
		{Trigger: "daily 10:00", Runner: "\u202e"},
		{Trigger: "daily \u206610:00", Runner: "daemon"},
	} {
		prepared := &agentxPreparedMembers{schedule: &schedule}
		data, err := encodeAgentxPreparedDefinition(program, created, prepared, nil)
		if data != nil || !errors.Is(err, agentxRefusal("archive schedule metadata")) {
			t.Errorf("schedule display control escaped its rule-only refusal: %v", err)
		}
	}

	const trigger = "tous les jours a\u0300 10:00"
	const runner = "Équipe 東京"
	prepared := &agentxPreparedMembers{schedule: &agentxPreparedSchedule{Trigger: trigger, Runner: runner}}
	data, err := encodeAgentxPreparedDefinition(program, created, prepared, nil)
	if err != nil {
		t.Fatalf("printable schedule text: %v", err)
	}
	archive, err := readAgentxArchive(bytes.NewReader(data), nil)
	want := `{"trigger":"` + trigger + `","runner":"` + runner + `"}`
	if err != nil || archive == nil || archive.definition == nil || archive.definition.Trusted ||
		string(archive.schedule) != want {
		t.Fatalf("printable schedule metadata did not round-trip exactly: %v", err)
	}
}
