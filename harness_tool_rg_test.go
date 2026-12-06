//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"
)

type harnessRgTestRouter struct{ InferRouter }

func harnessRgTestAgent(t *testing.T, workspace *harnessWorkspace, settings *HarnessSettings) *harnessAgent {
	t.Helper()
	harness, err := NewHarness(&HarnessArgs{
		Router:   &harnessRgTestRouter{},
		Settings: settings,
		Tools:    map[string]*HarnessToolSpec{HarnessToolRg: HarnessRgToolSpec()},
	})
	if err != nil {
		t.Fatal(err)
	}
	set, err := newHarnessToolSet(harness.settings, harness.Tools(), HarnessProfileLocal, []string{HarnessToolRg}, "", 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &harnessAgent{
		harness: harness, profile: HarnessProfileLocal, workspace: workspace, toolSet: set,
	}
}

func harnessRgTestCall(t *testing.T, agent *harnessAgent, argv ...string) *harnessCallResult {
	t.Helper()
	input, err := json.Marshal(map[string][]string{"args": argv})
	if err != nil {
		t.Fatal(err)
	}
	call := &HarnessPiToolCall{Id: "rg-test", Name: HarnessToolRg, Arguments: input}
	result := agent.runCall(context.Background(), nil, call)
	if result.isError || result.untrusted || !result.builtIn {
		t.Fatalf("rg call did not return a trusted built-in result: %+v", result)
	}
	return result
}

func harnessRgTestStatus(t *testing.T, result *harnessCallResult, wantExit int, wantStop string) {
	t.Helper()
	var status struct {
		ExitCode *int   `json:"exit_code"`
		Stop     string `json:"stop"`
	}
	if err := json.Unmarshal(result.details, &status); err != nil || status.ExitCode == nil ||
		*status.ExitCode != wantExit || status.Stop != wantStop {
		t.Fatalf("rg details = %s, want exit %d and stop %q", result.details, wantExit, wantStop)
	}
}

func TestHarnessRgOptInRegistry(t *testing.T) {
	if _, present := harnessToolSpecs[HarnessToolRg]; present {
		t.Fatal("workspace rg is in the default Harness registry")
	}
	agent := harnessRgTestAgent(t, nil, nil)
	tool, spec, ok := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
	if !ok || !spec.BuiltIn || tool.Name() != HarnessToolRg || tool.Tier() != HarnessToolTierRead ||
		tool.Mode() != HarnessToolParallel || !json.Valid(tool.Schema()) {
		t.Fatalf("rg registration is not a local R/parallel tool: %v %v", tool, spec)
	}
	call := &HarnessPiToolCall{Name: HarnessToolRg}
	if agent.callWrites(call) || agent.batchSequential([]*HarnessPiToolCall{call}) {
		t.Fatal("the normal call scheduler classifies rg as a writer or sequential")
	}
	if _, err := newHarnessToolSet(agent.harness.settings, agent.harness.Tools(), HarnessProfileEnclave,
		[]string{HarnessToolRg}, "", 2048); !errors.Is(err, ErrHarnessToolOutsideProfile) {
		t.Fatalf("enclave admission returned %v", err)
	}
}

// The shared line renderer matches the pinned -C1 two-file probe with UTF-8 BOM.
// Receipt 668eadbbf5ab2dc00b978247805339b3335a6a0a30b9db0f477a4b7bae2d2dd8.
func TestHarnessRgWorkspaceInvocation(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".hidden":     "needle\n",
		".rgignore":   "excluded\n",
		"a.txt":       "one\nneedle\nthree\n",
		"excluded":    "needle\n",
		"flags.txt":   "-c\n",
		"sub/b.txt":   "\xef\xbb\xbfneedle\nlast\n",
		"sub/binary":  "needle\x00hidden\n",
		"sub/encoded": "\xff\xfea\x00",
		"-":           "needle workspace\n",
		"-c":          "literal path\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const missing = "rg: missing.txt: IO error for operation on missing.txt: No such file or directory (os error 2)\nexit 2\n"
	for _, fixture := range []struct {
		name string
		argv []string
		text string
		exit int
	}{
		{"direct file", []string{"-nF", "needle", "a.txt"}, "2:needle\n", 0},
		{"multiline pattern", []string{"-Ue", "one\nneedle", "a.txt"}, "one\nneedle\n", 0},
		{"list with missing path", []string{"--files", "a.txt", "missing.txt"}, "a.txt\n" + missing, 2},
		{"multiple files", []string{"-nF", "needle", "a.txt", "./sub/b.txt"}, "a.txt:2:needle\n./sub/b.txt:1:needle\n", 0},
		{"context", []string{"-nC1", "needle", "a.txt", "sub/b.txt"}, "a.txt-1-one\na.txt:2:needle\na.txt-3-three\n--\nsub/b.txt:1:needle\nsub/b.txt-2-last\n", 0},
		{"list without body reads", []string{"--files"}, "-\n-c\na.txt\nflags.txt\nsub/b.txt\nsub/binary\nsub/encoded\n", 0},
		{"explicit ignored file", []string{"--files", "excluded"}, "excluded\n", 0},
		{"visible ignored and hidden", []string{"--files", "--hidden", "--no-ignore"}, "-\n-c\n.hidden\n.rgignore\na.txt\nexcluded\nflags.txt\nsub/b.txt\nsub/binary\nsub/encoded\n", 0},
		{"literal flag argument", []string{"-nFe", "-c", "flags.txt"}, "1:-c\n", 0},
		{"literal flag path", []string{"--files", "--", "-c"}, "-c\n", 0},
		{"literal dash path", []string{"needle", "./-"}, "needle workspace\n", 0},
		{"list literal dash path", []string{"--files", "./-"}, "./-\n", 0},
		{"dash pattern", []string{"-", "flags.txt"}, "-c\n", 0},
		{"no match", []string{"absent", "a.txt"}, "exit 1 (no match)\n", 1},
		{"max count zero", []string{"-m0", "needle", "missing.txt"}, "exit 1 (no match)\n", 1},
		{"binary refusal", []string{"needle", "sub/binary"}, "rg: sub/binary: binary search is unavailable in workspace rg\nexit 2\n", 2},
		{"encoded input", []string{"a", "sub/encoded"}, "a\n", 0},
	} {
		result := harnessRgTestCall(t, agent, fixture.argv...)
		if result.text != fixture.text {
			t.Errorf("%s: rg %q = %q, want %q", fixture.name, fixture.argv, result.text, fixture.text)
		}
		harnessRgTestStatus(t, result, fixture.exit, "")
	}

	partial := harnessRgTestCall(t, agent, "needle", "missing.txt", "a.txt")
	if partial.text != "a.txt:needle\n"+missing {
		t.Fatalf("rg did not retain stdout ahead of the path error: %q", partial.text)
	}
	harnessRgTestStatus(t, partial, 2, "")
}

func TestHarnessRgWholeCallPreflight(t *testing.T) {
	// A call with no workspace would fail if a refusal attempted to resolve its authority.
	// The stdin sentinel and literal dash path were checked against ripgrep 15.2.0.
	// Receipt ba4ffaece74f582cbc3fb8cdad872eb2db55dfb192e3fbd6cebad40324443232.
	agent := harnessRgTestAgent(t, nil, nil)
	for _, fixture := range []struct {
		argv []string
		text string
	}{
		{[]string{"--files", "ur://net/repo"}, "EVS paths require EVS search"},
		{[]string{"needle", "a.txt", "ur://net/repo"}, "EVS paths require EVS search"},
		{[]string{"--files", "ur://net/repo", "a.txt"}, "EVS paths require EVS search"},
		{[]string{"needle", "a.txt", "-"}, "standard input is unavailable"},
		{[]string{"--files", "-", "a.txt"}, "standard input is unavailable"},
		{[]string{"needle", "--", "-"}, "standard input is unavailable"},
		{[]string{"--files", "a.txt", "../escape"}, "a .. component"},
		{[]string{"--files", "a.txt", ""}, "an empty path"},
		{[]string{"-nc", "--files", "a.txt"}, `not supported by ur rg workspace: "-c"`},
		{[]string{"--files", "-g*.go", "a.txt"}, `not supported by ur rg workspace: "-g"`},
		{[]string{"--files", "--ur-untrusted=include", "a.txt"}, `not supported by ur rg workspace: "--ur-untrusted"`},
		{[]string{"--files", "-L", "a.txt"}, `not supported by ur rg workspace: "-L"`},
		{[]string{"["}, "regex parse error"},
	} {
		result := harnessRgTestCall(t, agent, fixture.argv...)
		if !strings.Contains(result.text, fixture.text) {
			t.Errorf("rg %q = %q, want %q", fixture.argv, result.text, fixture.text)
		}
		harnessRgTestStatus(t, result, 2, "")
	}

	// The matching -U invocation is covered above. Receipt 71e7e3126e57852334f1f049160ff542bce480462e53e67cf01af2c6af07c354.
	const multilineAdvice = "rg: the literal \"\\n\" is not allowed in a regex\n\n" +
		"Consider enabling multiline mode with the --multiline flag (or -U for short).\n" +
		"When multiline mode is enabled, new line characters can be matched.\n"
	failure := harnessRgTestCall(t, agent, "-e", "one\nneedle", "a.txt")
	if failure.text != multilineAdvice+"exit 2\n" {
		t.Fatalf("rg newline diagnostic = %q", failure.text)
	}
	harnessRgTestStatus(t, failure, 2, "")

	settings := DefaultHarnessSettings()
	settings.OutputByteCount = harnessRgResultFooterBytes + len(multilineAdvice) - 1
	capped := harnessRgTestCall(t, harnessRgTestAgent(t, nil, settings), "-e", "one\nneedle", "a.txt")
	if capped.text != harnessRgStopPrefix+harnessRgOutputLimit+harnessRgStopSuffix+"exit 2\n" {
		t.Fatalf("rg emitted a partial or oversized newline diagnostic: %q", capped.text)
	}
	harnessRgTestStatus(t, capped, 2, harnessRgOutputLimit)

	help := harnessRgTestCall(t, agent, "--help")
	if !strings.Contains(help.text, "--fixed-strings") || !strings.Contains(help.text, "--files") ||
		!strings.Contains(help.text, "Use ./-") || !strings.Contains(help.text, "UTF-16 byte-order marks") ||
		strings.Contains(help.text, "--count") || strings.Contains(help.text, "--ur-untrusted") || strings.Contains(help.text, "ur://") {
		t.Fatalf("rg help advertises options outside the workspace preview: %q", help.text)
	}
	harnessRgTestStatus(t, help, 0, "")
	const versionText = "ur rg workspace (ripgrep 15.2.0 reference)\n"
	settings.OutputByteCount = len(versionText)
	version := harnessRgTestCall(t, harnessRgTestAgent(t, nil, settings), "-V")
	if version.text != versionText {
		t.Fatalf("rg version at its exact output limit = %q", version.text)
	}
	harnessRgTestStatus(t, version, 0, "")

	settings.OutputByteCount--
	versionCall := &HarnessPiToolCall{Name: HarnessToolRg, Arguments: []byte(`{"args":["-V"]}`)}
	oversized := harnessRgTestAgent(t, nil, settings).runCall(context.Background(), nil, versionCall)
	if !oversized.isError || oversized.text != errHarnessDesignTooLarge.Error() {
		t.Fatalf("rg oversized version output was not refused: %+v", oversized)
	}

	for _, input := range []string{`{}`, `{"args":null}`, `{"args":[null]}`, `{"args":[1]}`, `{"args":[],"other":true}`, `{"args":[],"args":[]}`, `{"args":[]} {}`} {
		result := agent.runCall(context.Background(), nil, &HarnessPiToolCall{Name: HarnessToolRg, Arguments: []byte(input)})
		if !result.isError || !strings.Contains(result.text, "args") {
			t.Errorf("rg accepted malformed tool arguments %q: %+v", input, result)
		}
	}
	result := agent.runCall(context.Background(), nil, &HarnessPiToolCall{Name: HarnessToolRg, Arguments: []byte(`{"args":["--files"]}`)})
	if !result.isError || !strings.Contains(result.text, "no workspace") {
		t.Fatalf("rg accepted a search without workspace authority: %+v", result)
	}
}

func TestHarnessRgOutputLimitStopsBeforeNextOperand(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"a": "needle\n"})
	for _, fixture := range []struct {
		argv       []string
		usable     int
		firstBytes string
	}{
		{[]string{"needle", "a", "missing"}, len("a:needle\n"), "a:needle\n"},
		{[]string{"needle", "a", "missing"}, len("a:needle\n") - 1, ""},
		{[]string{"--files", "a", "missing"}, len("a\n"), "a\n"},
		{[]string{"--files", "a", "missing"}, len("a\n") - 1, ""},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + fixture.usable
		result := harnessRgTestCall(t, harnessRgTestAgent(t, workspace, settings), fixture.argv...)
		want := fixture.firstBytes + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix
		if result.text != want || len(result.text) > settings.OutputByteCount {
			t.Errorf("rg %q at %d bytes = %q, want %q", fixture.argv, settings.OutputByteCount, result.text, want)
		}
		harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)
	}
}

func TestHarnessRgReadLimitStopsBeforeNextOperand(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"plain": "needle\n", "binary": "needle\x00"})
	for _, fixture := range []struct {
		file   string
		limit  int64
		prefix string
		exit   int
	}{
		{"plain", 7, "plain:needle\n", 0},
		{"plain", 6, "", 1},
		{"binary", 7, "rg: binary: binary search is unavailable in workspace rg\n", 2},
	} {
		agent := harnessRgTestAgent(t, workspace, nil)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = fixture.limit
		result := harnessRgTestCall(t, agent, "needle", fixture.file, "missing")
		if !strings.HasPrefix(result.text, fixture.prefix+harnessRgStopPrefix+harnessRgReadLimit+harnessRgStopSuffix) ||
			strings.Contains(result.text, "missing") {
			t.Errorf("rg read stop at %d bytes for %s = %q", fixture.limit, fixture.file, result.text)
		}
		harnessRgTestStatus(t, result, fixture.exit, harnessRgReadLimit)
	}
}

// Encodes fixture code units and any incomplete tail behind the requested BOM.
func harnessRgTestUTF16(order binary.ByteOrder, units []uint16, tail string) string {
	input := make([]byte, 2*(len(units)+1))
	order.PutUint16(input, 0xfeff)
	for index, unit := range units {
		order.PutUint16(input[2*(index+1):], unit)
	}
	return string(input) + tail
}

// Matches the BOM and malformed-sequence oracle through the ordinary Harness call and model result.
// Receipts a023fda5eebd44e6dc75e44808d2982479518b817eaee521d427d3118b92d845
// and a45a4ec5b669f23029ed80868f737877bac2640976d47ee76d4c9d21632d796b.
func TestHarnessRgWorkspaceEncodingReference(t *testing.T) {
	orders := []struct {
		name  string
		order binary.ByteOrder
	}{
		{"be", binary.BigEndian},
		{"le", binary.LittleEndian},
	}
	utf16Cases := []struct {
		name  string
		units []uint16
		tail  string
		text  string
	}{
		{name: "odd", tail: "\xff", text: "�\n"},
		{name: "high", units: []uint16{0xd800}, text: "�\n"},
		{name: "high-odd", units: []uint16{0xd800}, tail: "\xff", text: "�\n"},
		{name: "low-odd", units: []uint16{0xdc00}, tail: "\xff", text: "��\n"},
		{name: "low-low", units: []uint16{0xdc00, 0xdc01}, text: "��\n"},
		{name: "low-high-low", units: []uint16{0xdc00, 0xd83d, 0xde00}, text: "�😀\n"},
		{name: "high-high-low", units: []uint16{0xd800, 0xd83d, 0xde00}, text: "�😀\n"},
		{name: "high-ascii", units: []uint16{0xd800, 'A'}, text: "�A\n"},
		{name: "two-bom", units: []uint16{0xfeff, 'A'}, text: "A\n"},
		{name: "three-bom", units: []uint16{0xfeff, 0xfeff, 'A'}, text: "\ufeffA\n"},
		{name: "opposite-second-bom", units: []uint16{0xfffe, 'A'}, text: "\ufffeA\n"},
		{name: "bom-after-line", units: []uint16{'A', '\n', 0xfeff, 'B'}, text: "A\n\ufeffB\n"},
		{name: "only-bom"},
		{name: "two-bom-only", units: []uint16{0xfeff}},
	}
	files := map[string]string{
		"utf8-double-bom": "\ufeff\ufeffneedle\n",
		"utf8-raw-octets": "\ufeffneedle\xff\xfe\n",
		"raw-octets":      "needle\xff\xfe\n",
		"decoded-nul":     harnessRgTestUTF16(binary.LittleEndian, []uint16{'a', 0, '\n'}, ""),
	}
	for _, endian := range orders {
		files["encoded/"+endian.name] = harnessRgTestUTF16(endian.order, utf16.Encode([]rune("one\r\nneedle café 😀\r\nlast\n")), "")
		for _, cell := range utf16Cases {
			files[endian.name+"-"+cell.name] = harnessRgTestUTF16(endian.order, cell.units, cell.tail)
		}
	}
	agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, files), nil)
	for _, endian := range orders {
		for _, cell := range utf16Cases {
			path := endian.name + "-" + cell.name
			result := harnessRgTestCall(t, agent, "^", path)
			want, status := cell.text, 0
			if want == "" {
				want, status = harnessRgNoMatch, 1
			}
			if result.text != want || result.message(0, true).Text() != want {
				t.Errorf("rg UTF-16 %s = %q, want %q", path, result.text, want)
			}
			harnessRgTestStatus(t, result, status, "")
		}
	}
	for _, cell := range []struct {
		argv []string
		text string
		wire string
		exit int
	}{
		{argv: []string{"-nF", "needle", "encoded/be"}, text: "2:needle café 😀\r\n"},
		{argv: []string{"-nF", "needle", "encoded/le"}, text: "2:needle café 😀\r\n"},
		{argv: []string{"-noF", "café 😀", "encoded"}, text: "encoded/be:2:café 😀\nencoded/le:2:café 😀\n"},
		{argv: []string{"-F", "needle", "utf8-double-bom"}, text: "\ufeffneedle\n"},
		{argv: []string{"-F", "needle", "utf8-raw-octets"}, text: "needle\xff\xfe\n", wire: "needle��\n"},
		{argv: []string{"-F", "needle", "raw-octets"}, text: "needle\xff\xfe\n", wire: "needle��\n"},
		{argv: []string{"a", "decoded-nul"}, text: "rg: decoded-nul: binary search is unavailable in workspace rg\nexit 2\n", exit: 2},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		wire := cell.wire
		if wire == "" {
			wire = cell.text
		}
		if result.text != cell.text || result.message(0, true).Text() != wire {
			t.Errorf("rg %q produced %q (model text %q), want %q (%q)", cell.argv, result.text,
				result.message(0, true).Text(), cell.text, wire)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// The body grant measures UTF-16 bytes, while the result cap measures a complete UTF-8 output record.
func TestHarnessRgWorkspaceEncodingBudgets(t *testing.T) {
	const decoded = "€€€€\n"
	raw := harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune(decoded)), "")
	const record = "wide:" + decoded
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"wide": raw})
	for _, cell := range []struct {
		readByteCount   int64
		recordByteCount int
		prefix          string
		stop            string
		exit            int
	}{
		{int64(len(raw)), len(record) + 1, record, harnessRgReadLimit, 0},
		{int64(len(raw)) - 1, len(record) + 1, "", harnessRgReadLimit, 1},
		{int64(len(raw)) + 1, len(record), record, harnessRgOutputLimit, 0},
		{int64(len(raw)) + 1, len(record) - 1, "", harnessRgOutputLimit, 0},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.recordByteCount
		agent := harnessRgTestAgent(t, workspace, settings)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = cell.readByteCount
		result := harnessRgTestCall(t, agent, "€", "wide", "missing")
		want := cell.prefix + harnessRgStopPrefix + cell.stop + harnessRgStopSuffix
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		wire := result.message(0, true).Text()
		if result.text != want || wire != want || len(wire) > settings.OutputByteCount {
			t.Errorf("rg at %d read and %d record bytes = %q (model text %q), want %q",
				cell.readByteCount, cell.recordByteCount, result.text, wire, want)
		}
		harnessRgTestStatus(t, result, cell.exit, cell.stop)
	}
}

// Expansion, including a replacement for the odd tail, fits the decoder's first allocation.
// UTF-8 input continues to borrow the original file buffer.
func TestHarnessRgWorkspaceEncodingAllocation(t *testing.T) {
	for _, cell := range []struct {
		name string
		unit uint16
		text string
	}{
		{"three-byte scalar", 0x20ac, "€"},
		{"unpaired low surrogate", 0xdc00, "�"},
	} {
		units := make([]uint16, 4096)
		for index := range units {
			units[index] = cell.unit
		}
		input := []byte(harnessRgTestUTF16(binary.LittleEndian, units, "\xff"))
		want := strings.Repeat(cell.text, len(units)) + "�"
		var decoded []byte
		var err error
		allocations := testing.AllocsPerRun(10, func() {
			decoded, err = harnessRgDecodeText(input)
		})
		if err != nil || string(decoded) != want {
			t.Errorf("%s expansion produced %d bytes and error %v", cell.name, len(decoded), err)
		}
		if allocations != 1 {
			t.Errorf("%s expansion used %g allocations, want 1", cell.name, allocations)
		}
	}

	bom := []byte("\ufeffraw\xff")
	raw := bom[3:]
	for _, input := range [][]byte{raw, bom} {
		decoded, err := harnessRgDecodeText(input)
		if err != nil || len(decoded) != len(raw) || &decoded[0] != &raw[0] {
			t.Fatalf("UTF-8 input did not reuse the raw text bytes: %q, %v", decoded, err)
		}
	}
}

// Raw pipe bytes are retained internally. Each complete result must fit in the Harness model text.
func TestHarnessRgWorkspaceInvalidUTF8OutputBudget(t *testing.T) {
	badBytes := strings.Repeat("\xff", 128)
	const valid = "€�😀"
	rawLine := "x" + badBytes + valid + "\n"
	modelLine := "x" + strings.Repeat("�", len(badBytes)) + valid + "\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"raw": "\ufeff" + rawLine})
	rawRecord := "raw:" + rawLine
	modelRecord := "raw:" + modelLine
	tail := harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix
	for _, cell := range []struct {
		budget int
		raw    string
		model  string
	}{
		{len(modelRecord), rawRecord + tail, modelRecord + tail},
		{len(modelRecord) - 1, tail, tail},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.budget
		result := harnessRgTestCall(t, harnessRgTestAgent(t, workspace, settings), "x", "raw", "missing")
		model := result.message(0, true).Text()
		if result.text != cell.raw || model != cell.model || len(model) > settings.OutputByteCount {
			t.Errorf("rg at %d record bytes produced %q (model %q), want %q (%q)",
				cell.budget, result.text, model, cell.raw, cell.model)
		}
		harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)
	}
}
