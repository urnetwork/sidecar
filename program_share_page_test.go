//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// Direct fixtures for the declared-work partial, using the real frozen archive reader.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/urnetwork/sidecar/protocol"
)

// Builds a synthetic archive with history that a declared-steps partial must never display.
func testProgramShareArchive(t *testing.T, work string) []byte {
	t.Helper()
	members := testAgentxPreviewMembers()
	members = append(members, testAgentxFile("sessions/entry.jsonl", `{"work":{"goal":"private synthetic session marker"}}`+"\n"))
	raw, _ := testAgentxTar(t, members, func(manifest []byte) []byte {
		if work == "" {
			return manifest
		}
		return testAgentxAppendManifestFields(manifest, `"work":`+work)
	})
	return testAgentxGzip(t, raw)
}

// Only the frozen record's archive binding is in scope for this partial.
func testProgramShareBinding(archive []byte) *protocol.ProgramShareBody {
	digest := sha256.Sum256(archive)
	return &protocol.ProgramShareBody{AgentxSha256: digest[:], AgentxSize: uint64(len(archive))}
}

// Renders the archive under a share record bound to its exact bytes, with the default settings.
func testRenderProgramShareWork(archive []byte) (string, error) {
	var markup strings.Builder
	err := renderProgramShareDeclaredSteps(&markup, testProgramShareBinding(archive), bytes.NewReader(archive), nil)
	return markup.String(), err
}

// Supplies a mixed ordered plan with three priority rows and all four folded states at 13 steps.
func testProgramShareWorkSteps(stepCount int) string {
	states := [...]string{"done", "pending", "blocked", "todo", "in_progress", "failed", "skipped", "todo", "todo", "completed", "blocked", "todo", "done"}
	var work strings.Builder
	work.WriteString(`{"goal":"Review synthetic records","steps":[`)
	for index := range stepCount {
		if index != 0 {
			work.WriteByte(',')
		}
		state := "todo"
		if index < len(states) {
			state = states[index]
		}
		fmt.Fprintf(&work, `{"id":"step-%d","title":"Synthetic step %d","state":"%s"`, index+1, index+1, state)
		if state == "blocked" {
			work.WriteString(`,"note":"Waiting for the synthetic sample"`)
		}
		work.WriteByte('}')
	}
	work.WriteString(`]}`)
	return work.String()
}

// Finds the fragment's only section without a serving route or page shell.
func testProgramShareWorkSection(t *testing.T, markup string) *html.Node {
	t.Helper()
	context := &html.Node{Type: html.ElementNode, Data: "main", DataAtom: atom.Main}
	nodes, err := html.ParseFragment(strings.NewReader(markup), context)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range nodes {
		if node.Type == html.ElementNode && node.DataAtom == atom.Section {
			return node
		}
	}
	t.Fatal("missing declared steps section")
	return nil
}

// Selects direct children so a nested disclosure cannot hide a list's missing rows.
func testProgramShareWorkChildren(parent *html.Node, element atom.Atom) []*html.Node {
	var nodes []*html.Node
	for node := parent.FirstChild; node != nil; node = node.NextSibling {
		if node.Type == html.ElementNode && node.DataAtom == element {
			nodes = append(nodes, node)
		}
	}
	return nodes
}

// Reads the original ordinal from each visible or folded row in list order.
func testProgramShareStepOrdinals(t *testing.T, list *html.Node) []int {
	t.Helper()
	var ordinals []int
	for _, row := range testProgramShareWorkChildren(list, atom.Li) {
		ordinal := 0
		for _, attr := range row.Attr {
			if attr.Key == "value" {
				ordinal, _ = strconv.Atoi(attr.Val)
			}
		}
		if ordinal <= 0 {
			t.Fatal("missing or invalid declared step ordinal")
		}
		if !slices.Contains(row.Attr, html.Attribute{Key: "tabindex", Val: "-1"}) {
			t.Fatal("a declared step must take transferred focus without adding a tab stop")
		}
		ordinals = append(ordinals, ordinal)
	}
	return ordinals
}

// An archive with legacy work absence contributes zero bytes, even if it contains sessions.
func TestProgramShareDeclaredStepsOmitLegacy(t *testing.T) {
	markup, err := testRenderProgramShareWork(testProgramShareArchive(t, ""))
	if err != nil || markup != "" {
		t.Fatalf("legacy declaration rendered %q, %v", markup, err)
	}
}

// Changing only gzip's timestamp preserves the complete tar, declaration and rendered text.
// Each file must still be bound to its own compressed digest, including the legacy case.
func TestProgramShareDeclaredStepsBindFrozenBytes(t *testing.T) {
	for _, work := range []string{testProgramShareWorkSteps(3), ""} {
		original := testProgramShareArchive(t, work)
		changed := bytes.Clone(original)
		changed[4] ^= 1
		first, err := testRenderProgramShareWork(original)
		if err != nil || (first == "") != (work == "") {
			t.Fatalf("original declaration rendered %q, %v", first, err)
		}
		if second, err := testRenderProgramShareWork(changed); err != nil || second != first {
			t.Fatalf("timestamp changed the declaration, %v", err)
		}
		var markup strings.Builder
		err = renderProgramShareDeclaredSteps(&markup, testProgramShareBinding(original), bytes.NewReader(changed), nil)
		if markup.Len() != 0 || !errors.Is(err, agentxRefusal("frozen share archive")) {
			t.Fatalf("substituted archive rendered %q, %v", markup.String(), err)
		}
	}
}

func TestProgramShareDeclaredStepsRequireBinding(t *testing.T) {
	archive := testProgramShareArchive(t, testProgramShareWorkSteps(3))
	valid := testProgramShareBinding(archive)
	for _, share := range []*protocol.ProgramShareBody{
		nil,
		{AgentxSize: valid.AgentxSize},
		{AgentxSize: valid.AgentxSize, AgentxSha256: valid.AgentxSha256[:sha256.Size-1]},
		{AgentxSize: valid.AgentxSize, AgentxSha256: append(bytes.Clone(valid.AgentxSha256), 0)},
		{AgentxSize: valid.AgentxSize, AgentxSha256: valid.AgentxSha256, RevokedMillis: 1},
		{AgentxSha256: valid.AgentxSha256},
		{AgentxSize: ^uint64(0), AgentxSha256: valid.AgentxSha256},
	} {
		input := bytes.NewReader(archive)
		var markup strings.Builder
		err := renderProgramShareDeclaredSteps(&markup, share, input, nil)
		if markup.Len() != 0 || input.Len() != len(archive) || !errors.Is(err, agentxRefusal("frozen share archive")) {
			t.Fatalf("invalid binding read %d bytes and rendered %q, %v", len(archive)-input.Len(), markup.String(), err)
		}
	}
}

func TestProgramShareDeclaredStepsBoundArchiveSize(t *testing.T) {
	archive := testProgramShareArchive(t, testProgramShareWorkSteps(3))
	valid := testProgramShareBinding(archive)
	settings := DefaultProgramSettings()
	settings.CompressedMaxByteCount = int64(len(archive))
	var markup strings.Builder
	err := renderProgramShareDeclaredSteps(&markup, valid, bytes.NewReader(archive), settings)
	if err != nil || markup.Len() == 0 {
		t.Fatalf("exact archive limit, %v", err)
	}
	settings.CompressedMaxByteCount--
	input := bytes.NewReader(archive)
	markup.Reset()
	err = renderProgramShareDeclaredSteps(&markup, valid, input, settings)
	if input.Len() != len(archive) || markup.Len() != 0 || !errors.Is(err, agentxRefusal("frozen share archive")) {
		t.Fatalf("excess declared size read %d bytes and rendered %q, %v", len(archive)-input.Len(), markup.String(), err)
	}

	for _, test := range []struct {
		name string
		size uint64
		data []byte
	}{
		{name: "size too small", size: valid.AgentxSize - 1, data: archive},
		{name: "size too large", size: valid.AgentxSize + 1, data: archive},
		{name: "truncated", size: valid.AgentxSize, data: archive[:len(archive)-1]},
		{name: "trailing byte", size: valid.AgentxSize, data: append(bytes.Clone(archive), 0)},
	} {
		share := &protocol.ProgramShareBody{AgentxSize: test.size, AgentxSha256: valid.AgentxSha256}
		markup.Reset()
		err := renderProgramShareDeclaredSteps(&markup, share, bytes.NewReader(test.data), nil)
		if markup.Len() != 0 || !errors.Is(err, errAgentxRefused) {
			t.Fatalf("%s rendered %q, %v", test.name, markup.String(), err)
		}
	}
}

// A present goal with zero steps renders its heading and any actual open-ended flag.
func TestProgramShareDeclaredStepsEmptyGoal(t *testing.T) {
	for _, openEnded := range []bool{false, true} {
		work := fmt.Sprintf(`{"goal":"Keep checking","open_ended":%t,"steps":[]}`, openEnded)
		markup, err := testRenderProgramShareWork(testProgramShareArchive(t, work))
		if err != nil || !strings.Contains(markup, "Declared steps") ||
			!strings.Contains(markup, "Keep checking") || !strings.Contains(markup, "No steps declared") ||
			strings.Contains(markup, "Open-ended") != openEnded || strings.Contains(markup, "<ol") {
			t.Fatalf("empty declaration: %q, %v", markup, err)
		}
	}
}

// Archive prose remains inert and declared counts retain every digit.
func TestProgramShareDeclaredStepsEscapeFrozenText(t *testing.T) {
	const work = `{"goal":"<em>Review</em> & verify","steps":[` +
		`{"id":"private-step-identifier","title":"See https://example.test/report?a=1&b=2","state":"blocked","note":"Read <strong>this</strong> \"first\"",` +
		`"count":{"done":"9007199254740993","total":"9223372036854775807","unit":"<b>files</b>"}},` +
		`{"id":"other","title":"Check batch","state":"todo","count":{"done":"0","total":"12000"}}]}`
	archive := testProgramShareArchive(t, work)
	markup, err := testRenderProgramShareWork(archive)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"&lt;em&gt;Review&lt;/em&gt; &amp; verify", "https://example.test/report?a=1&amp;b=2",
		"Read &lt;strong&gt;this&lt;/strong&gt; &#34;first&#34;", "9007199254740993 of 9223372036854775807 <bdi>&lt;b&gt;files&lt;/b&gt;</bdi>",
		"0 of 12000</p>", ">Blocked</span>", ">To do</span>",
	} {
		if !strings.Contains(markup, want) {
			t.Errorf("declaration missing %q", want)
		}
	}
	for _, forbidden := range []string{"<em>", "<strong>", "<b>", "href=", "src=", "<progress", "private-step-identifier", "private synthetic session marker"} {
		if strings.Contains(markup, forbidden) {
			t.Errorf("declaration exposed %q", forbidden)
		}
	}
	if _, err := testRenderProgramShareWork(testProgramShareArchive(t, `{"goal":"Someone else's newer declaration"}`)); err != nil {
		t.Fatal(err)
	}
	if renderedAgain, err := testRenderProgramShareWork(archive); err != nil || renderedAgain != markup {
		t.Fatal("another archive changed the rendered frozen declaration", err)
	}
}

// The wide list always matches declaration order, with no compact branch for a small plan.
func TestProgramShareDeclaredStepsOrderedTiers(t *testing.T) {
	for _, stepCount := range []int{1, 12, 13, 100} {
		markup, err := testRenderProgramShareWork(testProgramShareArchive(t, testProgramShareWorkSteps(stepCount)))
		if err != nil {
			t.Fatal(err)
		}
		section := testProgramShareWorkSection(t, markup)
		orderedLists := testProgramShareWorkChildren(section, atom.Ol)
		if len(orderedLists) != 1 {
			t.Fatalf("%d steps: want one whole ordered list", stepCount)
		}
		ordinals := testProgramShareStepOrdinals(t, orderedLists[0])
		if len(ordinals) != stepCount {
			t.Fatalf("%d steps: got %d ordered rows", stepCount, len(ordinals))
		}
		for index, ordinal := range ordinals {
			if ordinal != index+1 {
				t.Fatalf("%d steps: row %d is ordinal %d", stepCount, index+1, ordinal)
			}
		}
		compactViews := testProgramShareWorkChildren(section, atom.Div)
		if stepCount <= 12 && len(compactViews) != 0 || stepCount > 12 && len(compactViews) != 1 {
			t.Fatalf("%d steps: incorrect compact view", stepCount)
		}
	}
}

// Compact rows keep their declaration ordinals and native, independently closed disclosures.
func TestProgramShareDeclaredStepsCompactTiers(t *testing.T) {
	for _, stepCount := range []int{13, 100} {
		markup, err := testRenderProgramShareWork(testProgramShareArchive(t, testProgramShareWorkSteps(stepCount)))
		if err != nil {
			t.Fatal(err)
		}
		section := testProgramShareWorkSection(t, markup)
		compactViews := testProgramShareWorkChildren(section, atom.Div)
		if len(compactViews) != 1 || !slices.ContainsFunc(compactViews[0].Attr, func(attr html.Attribute) bool { return attr.Key == "hidden" }) {
			t.Fatalf("%d steps: compact view should be hidden without its stylesheet", stepCount)
		}
		compact := compactViews[0]
		visibleLists := testProgramShareWorkChildren(compact, atom.Ol)
		if len(visibleLists) != 1 || !slices.Equal(testProgramShareStepOrdinals(t, visibleLists[0]), []int{3, 5, 11, 2, 4, 8}) {
			t.Fatalf("%d steps: priority rows are out of order", stepCount)
		}
		pending := []int{9, 12}
		for ordinal := 14; ordinal <= stepCount; ordinal++ {
			pending = append(pending, ordinal)
		}
		groups := testProgramShareWorkChildren(compact, atom.Details)
		expectedGroups := []struct {
			label    string
			ordinals []int
		}{
			{label: fmt.Sprintf("To do (%d)", len(pending)), ordinals: pending},
			{label: "Done (3)", ordinals: []int{1, 10, 13}},
			{label: "Failed (1)", ordinals: []int{6}},
			{label: "Skipped (1)", ordinals: []int{7}},
		}
		if len(groups) != len(expectedGroups) {
			t.Fatalf("%d steps: got %d disclosure groups", stepCount, len(groups))
		}
		for index, group := range groups {
			if slices.ContainsFunc(group.Attr, func(attr html.Attribute) bool { return attr.Key == "open" || attr.Key == "name" }) {
				t.Fatalf("%d steps: disclosure %d is open or grouped with another disclosure", stepCount, index+1)
			}
			want := expectedGroups[index]
			summaries := testProgramShareWorkChildren(group, atom.Summary)
			lists := testProgramShareWorkChildren(group, atom.Ol)
			if len(summaries) != 1 || summaries[0].FirstChild == nil || summaries[0].FirstChild.Data != want.label ||
				len(lists) != 1 || !slices.Equal(testProgramShareStepOrdinals(t, lists[0]), want.ordinals) {
				t.Fatalf("%d steps: incorrect disclosure for %s", stepCount, want.label)
			}
		}
	}
}

// The plain list's length and the compact layout's to-do rows come from the settings, not from the page.
func TestProgramShareDeclaredStepsSettingsSetTiers(t *testing.T) {
	archive := testProgramShareArchive(t, testProgramShareWorkSteps(4))
	render := func(listMaxCount int, todoCount int) *html.Node {
		settings := DefaultProgramSettings()
		settings.ShareStepListMaxCount = listMaxCount
		settings.ShareCompactTodoCount = todoCount
		var markup strings.Builder
		if err := renderProgramShareDeclaredSteps(&markup, testProgramShareBinding(archive), bytes.NewReader(archive), settings); err != nil {
			t.Fatal(err)
		}
		return testProgramShareWorkSection(t, markup.String())
	}

	if compactViews := testProgramShareWorkChildren(render(4, 3), atom.Div); len(compactViews) != 0 {
		t.Fatal("a declaration at the list limit should have no compact layout")
	}
	for _, test := range []struct {
		todoCount int
		visible   []int
		todo      []int
	}{
		{todoCount: 0, visible: []int{3}, todo: []int{2, 4}},
		{todoCount: 1, visible: []int{3, 2}, todo: []int{4}},
		{todoCount: 2, visible: []int{3, 2, 4}, todo: nil},
	} {
		compactViews := testProgramShareWorkChildren(render(3, test.todoCount), atom.Div)
		if len(compactViews) != 1 {
			t.Fatalf("to-do count %d: a declaration over the list limit should have one compact layout", test.todoCount)
		}
		visibleLists := testProgramShareWorkChildren(compactViews[0], atom.Ol)
		if len(visibleLists) != 1 || !slices.Equal(testProgramShareStepOrdinals(t, visibleLists[0]), test.visible) {
			t.Fatalf("to-do count %d: wrong visible rows", test.todoCount)
		}
		var todo []int
		for _, group := range testProgramShareWorkChildren(compactViews[0], atom.Details) {
			summaries := testProgramShareWorkChildren(group, atom.Summary)
			lists := testProgramShareWorkChildren(group, atom.Ol)
			if len(summaries) == 1 && summaries[0].FirstChild != nil && strings.HasPrefix(summaries[0].FirstChild.Data, "To do ") && len(lists) == 1 {
				todo = testProgramShareStepOrdinals(t, lists[0])
			}
		}
		if !slices.Equal(todo, test.todo) {
			t.Fatalf("to-do count %d: folded to-do rows %v, want %v", test.todoCount, todo, test.todo)
		}
	}
}

// The frozen reader refuses malformed or oversized declarations before any rendering.
func TestProgramShareDeclaredStepsRefuseInvalidArchiveWork(t *testing.T) {
	for _, work := range []string{
		`null`, `{"goal":"Invalid","steps":[{"id":"too-many","title":"Invalid count","state":"done","count":{"done":"2","total":"1"}}]}`,
		testProgramShareWorkSteps(101),
	} {
		markup, err := testRenderProgramShareWork(testProgramShareArchive(t, work))
		if markup != "" || !errors.Is(err, agentxRefusal("archive declared work")) {
			t.Fatalf("invalid declaration produced %q, %v", markup, err)
		}
	}
}

// Every text of a person's or an import's is one text of the page wherever it stands: it ends no element, starts none
// and leaves no attribute, and the script reads the graph as it is. The page's own links stay under the share's path.
func TestProgramSharePagesEscapeEveryText(t *testing.T) {
	const hostile = `</title></script><b title="x">'&amp;`
	public := programSharePublicView{
		Id: "share", Name: hostile, Description: hostile, AgentCount: 1, SharedAt: hostile, NetworkName: hostile, MembersOnly: true,
	}
	imported := public
	imported.Import = &programShareImportView{Source: hostile, Commit: hostile}
	steps := []programShareStepView{{
		Ordinal: 1, Title: hostile, State: AgentWorkTodo, Note: hostile, Count: &AgentWorkCount{Done: 1, Total: 2, Unit: hostile},
	}}
	var declared programPageMarkup
	declared.putDeclaredSteps(&programShareDeclaredStepsView{
		Goal: hostile, Steps: steps,
		Compact: &programShareCompactSteps{VisibleSteps: steps, Groups: []programShareStepGroup{{State: AgentWorkTodo, Steps: steps}}},
	})
	graph := programShareGraph{
		Agents: []programShareGraphAgent{{Name: hostile, Role: hostile, Model: hostile, Entry: true}},
		Edges:  []programShareGraphEdge{{From: hostile, To: hostile, Kind: hostile, Seen: 3}},
	}
	graphPage, err := renderProgramShareGraph(&programShareGraphView{programSharePublicView: public, Graph: graph, History: true, StepsMarkup: declared.String()})
	if err != nil {
		t.Fatal(err)
	}
	importedPage, err := renderProgramShareGraph(&programShareGraphView{programSharePublicView: imported})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		page string
		// how many of the page's texts are the hostile one
		textCount int
		graph     bool
	}{
		{name: "public", page: renderProgramSharePublic(&public), textCount: 6},
		{name: "public import", page: renderProgramSharePublic(&imported), textCount: 6},
		{name: "graph", page: graphPage, textCount: 21, graph: true},
		{name: "graph import", page: importedPage, textCount: 7},
	} {
		document, err := html.Parse(strings.NewReader(test.page))
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		textCount, graphCount := 0, 0
		for node := range document.Descendants() {
			if node.Type == html.TextNode && strings.TrimSpace(node.Data) == hostile {
				textCount += 1
			}
			if node.Type != html.ElementNode {
				continue
			}
			if node.DataAtom == atom.B {
				t.Errorf("%s: a text became an element", test.name)
			}
			for _, attr := range node.Attr {
				if (attr.Key == "href" || attr.Key == "src") && !strings.HasPrefix(attr.Val, "/share/") {
					t.Errorf("%s: %s leads to %q", test.name, attr.Key, attr.Val)
				}
				if attr.Key == "datetime" && attr.Val != hostile {
					t.Errorf("%s: the day's attribute is %q", test.name, attr.Val)
				}
				if attr.Key == "id" && attr.Val == "program-share-graph-data" {
					graphCount += 1
					var read programShareGraph
					if err := json.Unmarshal([]byte(node.FirstChild.Data), &read); err != nil || !slices.Equal(read.Agents, graph.Agents) || !slices.Equal(read.Edges, graph.Edges) {
						t.Errorf("%s: the script reads %v, %v", test.name, read, err)
					}
				}
			}
		}
		if textCount != test.textCount || (graphCount == 1) != test.graph {
			t.Errorf("%s has the text %d times and %d graphs:\n%s", test.name, textCount, graphCount, test.page)
		}
	}
}
