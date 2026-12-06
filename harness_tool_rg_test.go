//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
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
		{"explicit binary", []string{"needle", "sub/binary"}, "binary file matches (found \"\\0\" byte around offset 6)\n", 0},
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
		{[]string{"-a", "needle", "a.txt"}, `not supported by ur rg workspace: "-a"`},
		{[]string{"--text", "needle", "a.txt"}, `not supported by ur rg workspace: "--text"`},
		{[]string{"--binary", "needle", "a.txt"}, `not supported by ur rg workspace: "--binary"`},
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

// Preserves matches from the last admitted body and stops before the next operand.
// Binary warning oracle 359a7a0ed04c854b17b777ccabc30cbee0c55c0f148f1cbdabd86f7a544b6070.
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
		{"binary", 7, `binary: binary file matches (found "\0" byte around offset 6)` + "\n", 0},
		{"binary", 6, "", 1},
	} {
		agent := harnessRgTestAgent(t, workspace, nil)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = fixture.limit
		result := harnessRgTestCall(t, agent, "needle", fixture.file, "missing")
		want := fixture.prefix + harnessRgStopPrefix + harnessRgReadLimit + harnessRgStopSuffix
		if fixture.exit == 1 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg read stop at %d bytes for %s = %q, want %q", fixture.limit, fixture.file, result.text, want)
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
		{argv: []string{"a", "decoded-nul"}, text: `binary file matches (found "\0" byte around offset 1)` + "\n"},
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

// Verifies stdout, stderr and status for Darwin ripgrep 15.2.0 line-buffer searches.
// Oracle receipts 531ebcb0ef63259c416ea8ed8ffbfa9f9ec999e568f5aa016e3f0f785dda3bf6
// eb9a68699e1da211d56a603323afdccf767d381a361263e084f11f18580c96d6,
// and 6e1ce7b3e5134023a0843618df308ae088e85ab819cc951166f8d885dfc4ec2b.
func TestHarnessRgWorkspaceBinaryLineReference(t *testing.T) {
	early := "pre\nhit early\nnext\x00hit after\nlast\x00end\n"
	late := "pre\nhit early\n" + strings.Repeat("quiet\n", 12000) + "next\x00hit after\nlast\x00end\n"
	atOffset := func(offset int) string {
		const first = "hit first\n"
		padding := offset - len(first)
		return first + strings.Repeat("q\n", padding/2) + strings.Repeat("q", padding%2) + "\x00hit last\n"
	}
	grown := strings.Repeat("q", 65536) + "\n"
	files := map[string]string{
		"early/data":          early,
		"late/data":           late,
		"miss/data":           "pre\nnext\x00else\nlast\x00end\n",
		"clean/data":          "pre\nhit clean\nlast\n",
		"raw-peek/data":       "x\nx\x00later\n",
		"bom-peek/data":       "\ufeffx\nx\x00later\n",
		"offset-65535/data":   atOffset(65535),
		"offset-65536/data":   atOffset(65536),
		"bom-late/data":       "\ufeff" + atOffset(72000),
		"raw-late/data":       atOffset(72000),
		"large-clean":         grown,
		"large-cap/data":      atOffset(72000),
		"edge-run/one":        grown,
		"edge-run/two":        atOffset(72000),
		"early-first/data":    "hit\nafter\x00hit\n",
		"after/data":          strings.Repeat("q\n", 32763) + "hit\n" + strings.Repeat("q\n", 4) + "quiet\x00hit after\n",
		"raw-long-first/data": "hit before " + strings.Repeat("x", 131100) + "\x00hit after\n",
	}
	workspace := rgWalkWorkspaceFixture(t, files)
	agent := harnessRgTestAgent(t, workspace, nil)
	convert := func(offset string) string {
		return `binary file matches (found "\0" byte around offset ` + offset + ")\n"
	}
	quit := func(path, offset string) string {
		return path + `: WARNING: stopped searching binary file after match (found "\0" byte around offset ` + offset + ")\n"
	}
	for _, cell := range []struct {
		argv   []string
		stdout string
		exit   int
	}{
		{[]string{"hit", "early"}, "", 1},
		{[]string{"hit", "early/data"}, convert("18"), 0},
		{[]string{"^hit after", "early/data"}, convert("18"), 0},
		{[]string{"hit", "miss/data"}, "", 1},
		{[]string{"hit", "late"}, "late/data:hit early\n" + quit("late/data", "72018"), 0},
		{[]string{"hit", "late/data"}, "hit early\n" + convert("72018"), 0},
		{[]string{"-B2", "-n", "hit", "early/data"}, "", 1},
		{[]string{"-B2", "-n", "hit", "late/data"}, "1-pre\n2:hit early\n--\n" + convert("72018"), 0},
		{[]string{"-no", "hit", "late"}, "late/data:2:hit\n" + quit("late/data", "72018"), 0},
		{[]string{"-m1", "hit", "late"}, "late/data:hit early\n", 0},
		{[]string{"-m1", "hit", "late/data"}, "hit early\n", 0},
		{[]string{"-m1", "hit", "early/data"}, convert("18"), 0},
		{[]string{"-m1", "-A5", "hit", "after"}, "after/data:hit\nafter/data-q\nafter/data-q\nafter/data-q\n" + quit("after/data", "65543"), 0},
		{[]string{"-m1", "-A5", "hit", "after/data"}, "hit\nq\nq\nq\n" + convert("65543"), 0},
		{[]string{"-U", "hit", "late"}, "late/data:hit early\n" + quit("late/data", "72018"), 0},
		{[]string{"hit", "early/data", "clean/data", "late/data"}, "early/data: " + convert("18") + "clean/data:hit clean\nlate/data:hit early\nlate/data: " + convert("72018"), 0},
		{[]string{"hit", "early", "clean/data", "late/data"}, "clean/data:hit clean\nlate/data:hit early\nlate/data: " + convert("72018"), 0},
		{[]string{"-C1", "hit", "early-first/data", "raw-late/data", "early-first/data"}, "early-first/data: " + convert("9") + "--\nraw-late/data:hit first\nraw-late/data-q\n--\nraw-late/data: " + convert("72000") + "early-first/data: " + convert("9"), 0},
		{[]string{"hit", "offset-65535"}, "", 1},
		{[]string{"hit", "offset-65535/data"}, convert("65535"), 0},
		{[]string{"hit", "offset-65536"}, "offset-65536/data:hit first\n" + quit("offset-65536/data", "65536"), 0},
		{[]string{"hit", "offset-65536/data"}, "hit first\n" + convert("65536"), 0},
		{[]string{"hit", "raw-long-first"}, "", 1},
		{[]string{"hit", "raw-long-first/data"}, convert("131111"), 0},
		{[]string{"hit", "bom-late"}, "bom-late/data:hit first\n" + quit("bom-late/data", "72000"), 0},
		{[]string{"hit", "bom-late/data"}, "hit first\n" + convert("72000"), 0},
		{[]string{"x", "raw-peek"}, "raw-peek/data:x\n" + quit("raw-peek/data", "3"), 0},
		{[]string{"x", "raw-peek/data"}, "x\n" + convert("3"), 0},
		{[]string{"x", "bom-peek"}, "", 1},
		{[]string{"x", "bom-peek/data"}, convert("3"), 0},
		{[]string{"hit", "large-cap"}, "large-cap/data:hit first\n" + quit("large-cap/data", "72000"), 0},
		{[]string{"hit", "large-clean", "large-cap"}, "", 1},
		{[]string{"hit", "large-clean", "large-cap/data"}, "large-cap/data: " + convert("72000"), 0},
		{[]string{"hit", "edge-run"}, "", 1},
		{[]string{"--files", "early", "late/data", "miss"}, "early/data\nlate/data\nmiss/data\n", 0},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		want := cell.stdout
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg %q = %q, want %q with no stderr", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}

	multiline := harnessRgTestCall(t, agent, "-U", "hit first\nq", "raw-late")
	const want = "raw-late/data:hit first\nraw-late/data:q\n"
	if multiline.text != want {
		t.Errorf("rg reported an unmatched NUL outside the multiline selection: %q", multiline.text)
	}
	harnessRgTestStatus(t, multiline, 0, "")
}

// Warnings are complete stdout records and the only file bytes charged are the authorized raw body.
func TestHarnessRgWorkspaceBinaryLineBudgets(t *testing.T) {
	const binary = "hit\x00after\n"
	const warning = "data: binary file matches (found \"\\0\" byte around offset 3)\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"data": binary})
	for _, cell := range []struct {
		readByteCount   int64
		recordByteCount int
		stdout          string
		stop            string
		exit            int
	}{
		{int64(len(binary)) + 1, len(warning), warning, harnessRgOutputLimit, 0},
		{int64(len(binary)) + 1, len(warning) - 1, "", harnessRgOutputLimit, 0},
		{int64(len(binary)), len(warning) + 1, warning, harnessRgReadLimit, 0},
		{int64(len(binary)) - 1, len(warning) + 1, "", harnessRgReadLimit, 1},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + cell.recordByteCount
		agent := harnessRgTestAgent(t, workspace, settings)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = cell.readByteCount
		result := harnessRgTestCall(t, agent, "hit", "data", "missing")
		want := cell.stdout + harnessRgStopPrefix + cell.stop + harnessRgStopSuffix
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		if result.text != want || len(result.message(0, true).Text()) > settings.OutputByteCount {
			t.Errorf("rg with %d read and %d output bytes = %q, want %q",
				cell.readByteCount, cell.recordByteCount, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, cell.stop)
	}
}

// Anchors keep the compiler's whole-file semantics even when a clean file could grow the line buffer.
// Oracle 37b27e0cc29cbbbb8d5a042ba086a253777d1e7b0febe2af260850a9f8060d45.
func TestHarnessRgWorkspaceBinaryAnchorEligibility(t *testing.T) {
	filler := strings.Repeat("quiet\n", 12000)
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"big":          "quiet\nneedle\n" + filler,
		"other":        "side context\n",
		"first":        "needle\n",
		"only-last":    "quiet\nneedle",
		"first-binary": "needle\n" + filler + "\x00tail\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		argv []string
		text string
		exit int
	}{
		{[]string{"-nU", `\Aneedle`, "big"}, harnessRgNoMatch, 1},
		{[]string{"-nU", `\Aneedle`, "big", "other"}, harnessRgNoMatch, 1},
		{[]string{"-nU", `\Aneedle`, "big", "first"}, "first:1:needle\n", 0},
		{[]string{"-nU", `^needle$`, "big", "other"}, "big:2:needle\n", 0},
		{[]string{"-nU", `needle\z`, "big", "only-last"}, "only-last:2:needle\n", 0},
		{[]string{"-nU", `\bneedle\b`, "first-binary"}, "1:needle\nbinary file matches (found \"\\0\" byte around offset 72007)\n", 0},
		{[]string{"-nU", `\Aneedle`, "first-binary"}, "1:needle\n", 0},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if result.text != cell.text {
			t.Errorf("rg %q = %q, want %q", cell.argv, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

type harnessRgRollTestContext struct {
	context.Context
	cancel       context.CancelFunc
	cancelAfter  int
	statusChecks int
}

// Cancels on a fixed progress check without timing or another goroutine.
func (self *harnessRgRollTestContext) Err() error {
	self.statusChecks++
	if self.statusChecks == self.cancelAfter {
		self.cancel()
	}
	return self.Context.Err()
}

// Keeps a large context while admitting tiny fills and can stop during a large discard.
func TestHarnessRgWorkspaceBinaryLargeBeforeContext(t *testing.T) {
	const before = 32766
	const binaryOffset = 1024 * 1024
	text := []byte(strings.Repeat("q\n", binaryOffset/2) + "\x00")
	capacity := harnessRgReferenceLineBufferBytes
	buffer := harnessRgLineBuffer{
		text: text, capacity: &capacity, firstRead: 3, binaryAt: binaryOffset, keepContext: true,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bounded := &harnessRgRollTestContext{Context: ctx, cancel: cancel, cancelAfter: 4 * len(text)}
	for buffer.roll(bounded, before, 0) {
		if _, ok := buffer.fill(bounded); !ok {
			break
		}
	}
	if ctx.Err() != nil || !buffer.binarySeen || buffer.readEnd != len(text) ||
		buffer.lineEnd != binaryOffset || buffer.start != binaryOffset-2*(before+1) ||
		buffer.retainedLines != before+1 || capacity != harnessRgReferenceLineBufferBytes {
		t.Fatalf("unexpected retained context or fill work after %d checks: start %d line end %d read end %d lines %d capacity %d",
			bounded.statusChecks, buffer.start, buffer.lineEnd, buffer.readEnd, buffer.retainedLines, capacity)
	}

	fresh := harnessRgLineBuffer{text: text, capacity: &capacity, binaryAt: binaryOffset, keepContext: true}
	span, ok := fresh.fill(context.Background())
	if !ok || span.End != harnessRgReferenceLineBufferBytes {
		t.Fatalf("initial fill = %+v, %t", span, ok)
	}
	rolling, stopRolling := context.WithCancel(context.Background())
	defer stopRolling()
	interrupt := &harnessRgRollTestContext{Context: rolling, cancel: stopRolling, cancelAfter: 8}
	if fresh.roll(interrupt, before, span.End) || rolling.Err() != context.Canceled ||
		fresh.start == 0 || fresh.start >= span.End {
		t.Fatalf("rolled to %d of %d on cancellation after %d checks", fresh.start, span.End, interrupt.statusChecks)
	}
}

// Decoder frames affect the retained line-buffer size used by the next sorted file.
// Receipt fb2ce3d63a7a0a62ff125cd597e36e365a3d22c749bae1fb1654f963631f8f82.
func TestHarnessRgWorkspaceBinaryAfterLargeUTF16(t *testing.T) {
	const first = "needle first\n"
	const offset = 72000
	left := offset - len(first)
	binaryText := first + strings.Repeat("q\n", left/2) + strings.Repeat("q", left%2) + "\x00needle after\n"
	wide := func(text string, order binary.ByteOrder) string {
		return harnessRgTestUTF16(order, utf16.Encode([]rune(text)), "")
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"wide-long/data":        wide(strings.Repeat("q", 65536)+"\n", binary.BigEndian),
		"wide-lines/data":       wide(strings.Repeat("q\n", 33000), binary.BigEndian),
		"wide-match-stop/data":  wide("needle before\n"+strings.Repeat("q", 65536)+"\n", binary.LittleEndian),
		"wide-binary-long/data": wide(strings.Repeat("q", 65536)+"\x00needle later\n", binary.LittleEndian),
		"raw-late/data":         binaryText,
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const walk = "raw-late/data:needle first\n" +
		`raw-late/data: WARNING: stopped searching binary file after match (found "\0" byte around offset 72000)` + "\n"
	const explicit = `raw-late/data: binary file matches (found "\0" byte around offset 72000)` + "\n"
	const wideExplicit = `wide-binary-long/data: binary file matches (found "\0" byte around offset 65536)` + "\n"
	for _, cell := range []struct {
		argv []string
		text string
		exit int
	}{
		{[]string{"needle", "raw-late"}, walk, 0},
		{[]string{"needle", "wide-lines/data", "raw-late"}, walk, 0},
		{[]string{"needle", "wide-long/data", "raw-late"}, harnessRgNoMatch, 1},
		{[]string{"needle", "wide-long/data", "raw-late/data"}, explicit, 0},
		{[]string{"needle", "raw-late", "wide-long/data"}, walk, 0},
		{[]string{"-m1", "needle", "wide-match-stop/data", "raw-late"}, "wide-match-stop/data:needle before\nraw-late/data:needle first\n", 0},
		{[]string{"needle", "wide-binary-long/data", "raw-late/data"}, wideExplicit + explicit, 0},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		if result.text != cell.text {
			t.Errorf("rg mixed line fills for %q returned %q, want %q", cell.argv, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// Verifies the true multiline probe and the exact scope of selected and context span checks.
// Receipts 7a71203c250711d65bfb6c21126f5defc174da97f8599b104cf59167bc076fb9
// and e441d1f6c609eae6dcbb8fca30134accf90ef35627fa6695737eaa4e78ad07e0.
func TestHarnessRgWorkspaceTrueMultilineBinaryReference(t *testing.T) {
	filler := strings.Repeat("q\n", 36000)
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"early/data":            "quiet\nneedle\nsecond\nq\x00q\n",
		"early-first/data":      "needle\nsecond\nq\x00q\n",
		"late-gap/data":         "needle\nsecond\n" + filler + "q\x00q\nneedle\nsecond\n",
		"late-selected/data":    "needle\nsecond\n" + filler + "text\x00needle\nsecond\n",
		"late-second-only/data": filler + "text\x00needle\nsecond\n",
		"late-context/data":     filler + "q\x00q\nneedle\nsecond\n",
		"late-after/data":       filler + "needle\nsecond\nq\x00q\n",
		"late-group/data":       filler + "needle\nsecond\nneedle\nsecond\x00text\n",
		"second-nul/data":       filler + "q\x00q\ntext\x00needle\nsecond\n",
		"inverted/data":         "before\n" + strings.Repeat("Q", 65537) + "\nneedle\nsecond\nx\x00z\nlast\n",
		"utf16-true/data": harnessRgTestUTF16(binary.BigEndian,
			utf16.Encode([]rune(filler+"q\x00q\nneedle\nsecond\n")), ""),
		"utf16-early/data": harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune("quiet\nneedle\nsecond\nq\x00q\n")), ""),
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	const needle = "needle\nsecond"
	convert := func(offset string) string {
		return `binary file matches (found "\0" byte around offset ` + offset + ")\n"
	}
	quit := func(path, offset string) string {
		return path + `: WARNING: stopped searching binary file after match (found "\0" byte around offset ` + offset + ")\n"
	}
	for _, cell := range []struct {
		argv   []string
		stdout string
		exit   int
	}{
		{[]string{"-nU", needle, "early"}, "", 1},
		{[]string{"-nU", needle, "early/data"}, convert("21"), 0},
		{[]string{"-nU", "-C1", needle, "early/data"}, "", 1},
		{[]string{"-nU", "-C1", needle, "early-first/data"}, convert("15"), 0},
		{[]string{"-nU", needle, "late-gap"}, "late-gap/data:1:needle\nlate-gap/data:2:second\nlate-gap/data:36004:needle\nlate-gap/data:36005:second\n", 0},
		{[]string{"-noU", needle, "late-gap/data"}, "1:needle\n2:second\n36004:needle\n36005:second\n", 0},
		{[]string{"-nU", needle, "late-selected/data"}, "1:needle\n2:second\n" + convert("72018"), 0},
		{[]string{"-noU", needle, "late-selected"}, "late-selected/data:1:needle\nlate-selected/data:2:second\n" + quit("late-selected/data", "72018"), 0},
		{[]string{"-nUm1", needle, "late-selected/data"}, "1:needle\n2:second\n", 0},
		{[]string{"-nU", needle, "late-second-only"}, "", 1},
		{[]string{"-nU", needle, "late-second-only/data"}, convert("72004"), 0},
		{[]string{"-nU", needle, "late-context/data"}, "36002:needle\n36003:second\n", 0},
		{[]string{"-nU", "-C1", needle, "late-context"}, "", 1},
		{[]string{"-nU", "-C1", needle, "late-context/data"}, "", 1},
		{[]string{"-nU", "-C1", needle, "late-after"}, "late-after/data-36000-q\nlate-after/data:36001:needle\nlate-after/data:36002:second\n" + quit("late-after/data", "72015"), 0},
		{[]string{"-nUm1", "-A1", needle, "late-after/data"}, "36001:needle\n36002:second\n" + convert("72015"), 0},
		{[]string{"-nU", needle, "late-group"}, "", 1},
		{[]string{"-nU", needle, "late-group/data"}, convert("72027"), 0},
		{[]string{"-nU", needle, "second-nul/data"}, convert("72008"), 0},
		{[]string{"-nvU", "(?m)^Q.*$|needle\nsecond", "inverted/data"}, "1:before\n" + convert("65560"), 0},
		{[]string{"-nvU", "(?m)^Q.*$|needle\nsecond", "inverted"}, "inverted/data:1:before\n" + quit("inverted/data", "65560"), 0},
		{[]string{"-nU", needle, "utf16-true"}, "utf16-true/data:36002:needle\nutf16-true/data:36003:second\n", 0},
		{[]string{"-nU", "-C1", needle, "utf16-true/data"}, "", 1},
		{[]string{"-nU", needle, "utf16-early"}, "", 1},
		{[]string{"-nU", needle, "utf16-early/data"}, convert("21"), 0},
		{[]string{"-nU", "-C1", needle, "utf16-early/data"}, "", 1},
	} {
		result := harnessRgTestCall(t, agent, cell.argv...)
		want := cell.stdout
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg %q produced %q, want %q with no stderr", cell.argv, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// The probe measures decoded UTF-8 bytes even if their UTF-16 source occupied more than 64 KiB.
// Receipt 6825b4647ec31ac03285e5d0a46523a9ad345536846d09d73b04c89ae2d970b0.
func TestHarnessRgWorkspaceTrueMultilineDecodedProbe(t *testing.T) {
	const prefix = "é😀\nneedle\nsecond\n"
	files := make(map[string]string)
	for _, offset := range []int{65535, 65536} {
		left := offset - len(prefix)
		text := prefix + strings.Repeat("q\n", left/2) + strings.Repeat("q", left%2) + "\x00q\n"
		path := fmt.Sprintf("edge-%d/data", offset)
		files[path] = harnessRgTestUTF16(binary.LittleEndian, utf16.Encode([]rune(text)), "")
	}
	agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, files), nil)
	for _, cell := range []struct {
		path string
		text string
		exit int
	}{
		{"edge-65535", harnessRgNoMatch, 1},
		{"edge-65535/data", `binary file matches (found "\0" byte around offset 65535)` + "\n", 0},
		{"edge-65536", "edge-65536/data:2:needle\nedge-65536/data:3:second\n", 0},
		{"edge-65536/data", "2:needle\n3:second\n", 0},
	} {
		result := harnessRgTestCall(t, agent, "-nU", "needle\nsecond", cell.path)
		if result.text != cell.text {
			t.Errorf("decoded probe for %s returned %q, want %q", cell.path, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, cell.exit, "")
	}
}

// An unobserved NUL elsewhere does not change the cap for complete records in a selected group.
// Receipt 2d292424b3ff2ab7c9c9cb45b29614098c5321195b345e351a691f04391522b6.
func TestHarnessRgWorkspaceTrueMultilineBinaryRecordBudget(t *testing.T) {
	const pattern = "needle\nsecond"
	first := strings.Repeat("q\n", 36000) + pattern + "\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"text": first + "qqq\n",
		"data": first + "q\x00q\n",
	})
	const record = "36001:needle\n"
	settings := DefaultHarnessSettings()
	settings.OutputByteCount = harnessRgResultFooterBytes + len(record)
	agent := harnessRgTestAgent(t, workspace, settings)
	for _, path := range []string{"text", "data"} {
		result := harnessRgTestCall(t, agent, "-nU", pattern, path)
		want := record + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix
		if result.text != want || len(result.message(0, true).Text()) > settings.OutputByteCount {
			t.Errorf("rg on %s at one record emitted %q, want %q", path, result.text, want)
		}
		harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)
	}
}

// Only-matching rediscovery still applies to selections made by multiline inversion.
// Receipt f4ef6cb036a20896cca3670560a204eb27721a96dd4594c661c5bf727c9186a9.
func TestHarnessRgWorkspaceTrueMultilineBinaryInvertedOnlyMatching(t *testing.T) {
	const text = "x\npre a\nb\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"clean":       text,
		"binary/data": text + strings.Repeat("q", 65536) + "\x00\n",
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		path string
		text string
	}{
		{"clean", "2:a\n3:b\n"},
		{"binary/data", "2:a\n3:b\n" + `binary file matches (found "\0" byte around offset 65546)` + "\n"},
		{"binary", "binary/data:2:a\nbinary/data:3:b\n" + `binary/data: WARNING: stopped searching binary file after match (found "\0" byte around offset 65546)` + "\n"},
	} {
		result := harnessRgTestCall(t, agent, "-Unvom1", "x|a\nb", cell.path)
		if result.text != cell.text {
			t.Errorf("inverted only-matching rg on %s produced %q, want %q", cell.path, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, 0, "")
	}
}

// Settles the selected group and its after-context before searching a long nonmatching tail.
// Receipt e2593a82b73a5432d8899bfb83abf882b77924395337b5a46d6b8a256b464afe.
func TestHarnessRgWorkspaceTrueMultilineBinaryStopsBeforeTail(t *testing.T) {
	tail := strings.Repeat("x", 70000) + "\x00"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"late":    "hit\ncontext\n" + tail,
		"limited": "hit\nsecond\n" + tail,
	})
	const stdout = "1:hit\n2-context\n"
	settings := DefaultHarnessSettings()
	settings.OutputByteCount = harnessRgResultFooterBytes + len(stdout)
	agent := harnessRgTestAgent(t, workspace, settings)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	scanCtx := &rgPrintLineTestScanContext{Context: ctx, cancel: cancel, checksLeft: 1024}
	call := &HarnessPiToolCall{
		Id: "rg-frontier", Name: HarnessToolRg,
		Arguments: []byte(`{"args":["-UnoA1","hit|\nq","late"]}`),
	}
	result := agent.runCall(scanCtx, nil, call)
	want := stdout + harnessRgStopPrefix + harnessRgOutputLimit + harnessRgStopSuffix
	if result.isError || ctx.Err() != nil || result.text != want {
		t.Fatalf("rg at the exact frontier cap produced %q with context error %v, want %q", result.text, ctx.Err(), want)
	}
	harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)

	quotaCtx, cancelQuota := context.WithCancel(t.Context())
	defer cancelQuota()
	quotaScan := &rgPrintLineTestScanContext{Context: quotaCtx, cancel: cancelQuota, checksLeft: 1024}
	quotaCall := &HarnessPiToolCall{
		Id: "rg-frontier-quota", Name: HarnessToolRg,
		Arguments: []byte(`{"args":["-Unom2","-A1","hit|\nq","late"]}`),
	}
	result = agent.runCall(quotaScan, nil, quotaCall)
	if result.isError || quotaCtx.Err() != nil || result.text != want {
		t.Fatalf("rg at the exact frontier cap with a finite match quota produced %q with context error %v, want %q",
			result.text, quotaCtx.Err(), want)
	}
	harnessRgTestStatus(t, result, 0, harnessRgOutputLimit)

	open := harnessRgTestAgent(t, workspace, nil)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	scanCtx = &rgPrintLineTestScanContext{Context: ctx, cancel: cancel, checksLeft: 1024}
	if result := open.runCall(scanCtx, nil, call); !result.isError || !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("the uncapped control did not reach the late cancellation: %+v, %v", result, ctx.Err())
	}

	limited := harnessRgTestCall(t, open, "-Uno", "-m1", "-A1", "hit|second|\nq", "limited")
	if want := "1:hit\n2:second\n"; limited.text != want {
		t.Errorf("rg after its match quota produced %q, want %q", limited.text, want)
	}
	harnessRgTestStatus(t, limited, 0, "")
}

// A later raw hit can reclassify the preceding group's owed context under the -m quota.
// Receipts 8a0bd7eac458c8765bf57426d7310728c71d954d16dcd1821bcf9a4060db0de8
// 5883caede2c88ac5bb9b1d027cd8f34ac3eeccc78e7ac7f1c5ea6f186cd6094f,
// and 6420e855267707766fa43e1bbc4619bcd27caab8d9f3346e9ec0733b43d4877c.
func TestHarnessRgWorkspaceTrueMultilineBinaryContextQuota(t *testing.T) {
	const prefix = "hit\ncontext\nspacer\nhit\n"
	tail := strings.Repeat("x", 70000) + "\x00\n"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"two":   prefix + tail,
		"three": prefix + "spacer\nhit\n" + tail,
		"four":  "hit\ncontext\ngap\nhit\ncontext\ngap\nhit\ngap\nhit\n" + tail,
	})
	agent := harnessRgTestAgent(t, workspace, nil)
	for _, cell := range []struct {
		flag string
		path string
		text string
	}{
		{"-Unm2", "two", "1:hit\n2:context\n--\n4:hit\n" +
			`binary file matches (found "\0" byte around offset 70023)` + "\n"},
		{"-Unm3", "two", "1:hit\n2-context\n--\n4:hit\n" +
			`binary file matches (found "\0" byte around offset 70023)` + "\n"},
		{"-Unm3", "three", "1:hit\n2:context\n--\n4:hit\n5-spacer\n6:hit\n" +
			`binary file matches (found "\0" byte around offset 70034)` + "\n"},
		{"-Unm4", "three", "1:hit\n2-context\n--\n4:hit\n5-spacer\n6:hit\n" +
			`binary file matches (found "\0" byte around offset 70034)` + "\n"},
		{"-Unm4", "four", "1:hit\n2-context\n--\n4:hit\n5:context\n--\n7:hit\n8-gap\n9:hit\n" +
			`binary file matches (found "\0" byte around offset 70044)` + "\n"},
		{"-Unm5", "four", "1:hit\n2-context\n--\n4:hit\n5-context\n--\n7:hit\n8-gap\n9:hit\n" +
			`binary file matches (found "\0" byte around offset 70044)` + "\n"},
	} {
		result := harnessRgTestCall(t, agent, cell.flag, "-A1", "hit|\\Acontext|\nq", cell.path)
		if result.text != cell.text {
			t.Errorf("rg %s on %s returned %q, want %q", cell.flag, cell.path, result.text, cell.text)
		}
		harnessRgTestStatus(t, result, 0, "")
	}
}

// A capped before-context record keeps the match status only for an eligible selection.
// Receipts c64ee5fcb686a00b218629f2b3353dcf53494b93ee83088a501d7dbb648eca38
// and bd9b193868c229d497aa3e21c94d27064b09ac0b53cc7f8126164b1f7c5fa792.
func TestHarnessRgWorkspaceTrueMultilineContextCapStatus(t *testing.T) {
	const prefix = "ctx\nhit\nmore\n"
	tail := strings.Repeat("x", 70000)
	lines := strings.Repeat("x\n", 35000)
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		"clean":         prefix + tail + "\n",
		"unobserved":    prefix + tail + "\x00\n",
		"selected/data": lines + "ctx\nhit\x00more\n",
		"d/data":        lines + "ctxA\nctx\x00B\nhit\n",
		"outside/data":  lines + "other\x00\nctxA\nctx B\nhit\n",
	})
	for _, cell := range []struct {
		flag             string
		path             string
		text             string
		extraResultBytes int
		exit             int
	}{
		{"-UnB1", "clean", "1-ctx\n", 0, 0},
		{"-UnB1", "unobserved", "1-ctx\n", 0, 0},
		{"-UnB1", "selected", "selected/data-35001-ctx\n", 0, 1},
		{"-UnB2", "d", "d/data-35001-ctxA\n", 0, 1},
		{"-UnB2", "d", "d/data-35001-ctxA\n", 1, 1},
		{"-UnB2", "outside", "outside/data-35002-ctxA\n", 0, 0},
	} {
		settings := DefaultHarnessSettings()
		settings.OutputByteCount = harnessRgResultFooterBytes + len(cell.text) + cell.extraResultBytes
		agent := harnessRgTestAgent(t, workspace, settings)
		result := harnessRgTestCall(t, agent, cell.flag, "hit|\nq", cell.path)
		want, stop := cell.text, ""
		if cell.extraResultBytes == 0 {
			stop = harnessRgOutputLimit
			want += harnessRgStopPrefix + stop + harnessRgStopSuffix
		}
		if cell.exit == 1 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg capped before-context on %s with %d extra bytes produced %q, want %q",
				cell.path, cell.extraResultBytes, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, stop)
	}
}

// Tests the first two raw decoder frames, a repeated BOM and code units spanning frames.
// Receipt fb2ce3d63a7a0a62ff125cd597e36e365a3d22c749bae1fb1654f963631f8f82.
func TestHarnessRgWorkspaceUTF16BinaryFrames(t *testing.T) {
	type fixture struct {
		name        string
		rawUnits    []uint16
		offset      int
		printsFirst bool
	}
	padded := func(units int, filler string) []uint16 {
		const first = "needle\n"
		left := units - len(first)
		return utf16.Encode([]rune(first + strings.Repeat(filler+"\n", left/2) + strings.Repeat(filler, left%2)))
	}
	after := utf16.Encode([]rune("\x00needle after\n"))
	frames := []fixture{
		{"ascii-first", padded(4095, "q"), 4095, false},
		{"ascii-second", padded(4096, "q"), 4096, true},
		{"ascii-third", padded(8192, "q"), 8192, true},
		{"bom-first", append([]uint16{0xfeff}, padded(4094, "q")...), 4094, false},
		{"bom-second", append([]uint16{0xfeff}, padded(4095, "q")...), 4095, true},
		{"euro-first", padded(4095, "€"), 8183, false},
		{"euro-second", padded(4096, "€"), 8186, true},
		{"pair-across", append(padded(4095, "q"), 0xd83d, 0xde00, '\n', 'q'), 4101, true},
		{"high-first", append(padded(4094, "q"), 0xd800), 4097, false},
		{"high-second", append(padded(4095, "q"), 0xd800), 4098, true},
	}
	files := make(map[string]string)
	orders := map[string]binary.ByteOrder{"le": binary.LittleEndian, "be": binary.BigEndian}
	for name, order := range orders {
		for _, frame := range frames {
			files[name+"-"+frame.name+"/data"] = harnessRgTestUTF16(order, append(frame.rawUnits, after...), "")
		}
	}
	agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, files), nil)
	for name := range orders {
		for _, frame := range frames {
			folder := name + "-" + frame.name
			file := folder + "/data"
			tail := fmt.Sprintf(` (found "\0" byte around offset %d)`+"\n", frame.offset)
			explicit := harnessRgTestCall(t, agent, "-n", "needle", file)
			explicitText := "binary file matches" + tail
			if frame.printsFirst {
				explicitText = "1:needle\n" + explicitText
			}
			if explicit.text != explicitText {
				t.Errorf("explicit %s produced %q, want %q", file, explicit.text, explicitText)
			}
			harnessRgTestStatus(t, explicit, 0, "")

			walked := harnessRgTestCall(t, agent, "-n", "needle", folder)
			walkedText, exit := harnessRgNoMatch, 1
			if frame.printsFirst {
				walkedText = file + ":1:needle\n" + file + ": WARNING: stopped searching binary file after match" + tail
				exit = 0
			}
			if walked.text != walkedText {
				t.Errorf("walk %s produced %q, want %q", file, walked.text, walkedText)
			}
			harnessRgTestStatus(t, walked, exit, "")
		}
	}
}

// Tests tiny decoder fills after a retained long line and both complete and partial replacement bytes.
// Receipt 10d65f9d3629540d2ed4b77a4b20e011c4a63c889f1289d2ccf579850cfd9bff.
func TestHarnessRgWorkspaceUTF16TinyFrames(t *testing.T) {
	longLine := func(extra int) string {
		return strings.Repeat("¢", extra) + strings.Repeat("q", 61440-extra-1) + "\n"
	}
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		cells := []struct {
			name   string
			extra  int
			token  string
			prefix string
			offset int
		}{
			{"ascii", 4094, "h", "2:h\n", 65537},
			{"bmp-admitted", 4093, "é", "2:é\n", 65537},
			{"bmp-withheld", 4094, "é", "", 65538},
			{"surrogate", 4095, "😀", "", 65541},
		}
		files := make(map[string]string)
		for _, cell := range cells {
			text := longLine(cell.extra) + cell.token + "\nq\x00q\n"
			files[cell.name] = harnessRgTestUTF16(order, utf16.Encode([]rune(text)), "")
		}
		for room := 1; room <= 3; room++ {
			units := utf16.Encode([]rune(longLine(4096 - room)))
			files[fmt.Sprintf("eof-%d", room)] = harnessRgTestUTF16(order, append(units, 0xd800), "\xff")
		}
		agent := harnessRgTestAgent(t, rgWalkWorkspaceFixture(t, files), nil)
		for _, cell := range cells {
			result := harnessRgTestCall(t, agent, "-nF", "-A1", cell.token, cell.name)
			want := cell.prefix + fmt.Sprintf(`binary file matches (found "\0" byte around offset %d)`+"\n", cell.offset)
			if result.text != want {
				t.Errorf("%s tiny %s produced %q, want %q", order, cell.name, result.text, want)
			}
			harnessRgTestStatus(t, result, 0, "")
		}
		for room := 1; room <= 3; room++ {
			path := fmt.Sprintf("eof-%d", room)
			unicode := harnessRgTestCall(t, agent, "-nF", "-A1", "�", path)
			raw := harnessRgTestCall(t, agent, "-nv", "-A1", "^.*$", path)
			unicodeText, rawText, modelText := harnessRgNoMatch, "2:"+"�"[:room]+"\n", "2:"+strings.Repeat("�", room)+"\n"
			unicodeExit, rawExit := 1, 0
			if room == 3 {
				unicodeText, rawText, modelText = "2:�\n", harnessRgNoMatch, harnessRgNoMatch
				unicodeExit, rawExit = 0, 1
			}
			if unicode.text != unicodeText || raw.text != rawText || raw.message(0, true).Text() != modelText {
				t.Errorf("%s tiny EOF at %d bytes returned %q with Unicode search and %q raw, want %q and %q",
					order, room, unicode.text, raw.text, unicodeText, rawText)
			}
			harnessRgTestStatus(t, unicode, unicodeExit, "")
			harnessRgTestStatus(t, raw, rawExit, "")
		}
	}
}

// A partial surrogate at EOF is decoded only after its whole raw file has been admitted.
func TestHarnessRgWorkspaceUTF16MixedRawGrants(t *testing.T) {
	units := append(utf16.Encode([]rune("needle 😀")), 0xd800)
	wide := harnessRgTestUTF16(binary.BigEndian, units, "\xff")
	const raw = "needle\x00"
	workspace := rgWalkWorkspaceFixture(t, map[string]string{"wide": wide, "raw": raw})
	const wideRecord = "wide:1:needle 😀�\n"
	const warning = `raw: binary file matches (found "\0" byte around offset 6)` + "\n"
	for _, cell := range []struct {
		grant int
		text  string
		exit  int
	}{
		{len(wide) + len(raw), wideRecord + warning, 0},
		{len(wide) + len(raw) - 1, wideRecord, 0},
		{len(wide), wideRecord, 0},
		{len(wide) - 1, "", 1},
	} {
		agent := harnessRgTestAgent(t, workspace, nil)
		tool, _, _ := agent.harness.Tools().Tool(HarnessToolRg, HarnessProfileLocal)
		tool.(*harnessRgTool).search.readByteCount = int64(cell.grant)
		result := harnessRgTestCall(t, agent, "-nF", "needle", "wide", "raw", "missing")
		want := cell.text + harnessRgStopPrefix + harnessRgReadLimit + harnessRgStopSuffix
		if cell.exit != 0 {
			want += harnessRgNoMatch
		}
		if result.text != want {
			t.Errorf("rg at %d raw bytes produced %q, want %q", cell.grant, result.text, want)
		}
		harnessRgTestStatus(t, result, cell.exit, harnessRgReadLimit)
	}
}
