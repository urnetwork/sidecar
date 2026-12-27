//go:build !js && !ios && !android && !sdk_mobile_bind

// One catalog in two modes (DESIGN-MCP.md §51.4; D-AG-1, R-AG-2; AGENT-15's local half): catalog.json is the daemon's
// catalog rendered with every row's modes, every row is listed locally, and a row the daemon doesn't serve answers
// what it needs.

package mcp

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Words that ask for a public review or rating.
var testPublicReviewAsk = regexp.MustCompile(`(?i)\b(leave|post|write|give)\s+(us\s+)?an?\s+(public\s+)?(review|rating)\b|\brate\s+us\b|\bstar\s+(us|the\s+repo)\b|\breview\s+us\b`)

// The document for a daemon with every switch on, as catalog.json holds it.
func testMcpCatalogDocument(t *testing.T) *McpCatalogDocument {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	server.settings.Support = sidecar.DefaultSupportSettings()
	server.settings.Support.ServiceEnabled = true
	return McpCatalogDocumentOf(NewDaemonMcpCatalog(server, nil))
}

// catalog.json is the document a daemon with every switch on renders: the file the hosted server embeds and ur.io's
// docs page reads. UR_MCP_CATALOG_WRITE=1 rewrites it.
func TestMcpCatalogDocumentIsCurrent(t *testing.T) {
	document := testMcpCatalogDocument(t)
	buffer := &bytes.Buffer{}
	encoder := json.NewEncoder(buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(document); err != nil {
		t.Fatal(err)
	}
	rendered := buffer.Bytes()
	if os.Getenv("UR_MCP_CATALOG_WRITE") == "1" {
		if err := os.WriteFile("catalog.json", rendered, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	current, err := os.ReadFile("catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(current, rendered) {
		held, wanted := strings.Split(string(current), "\n"), strings.Split(string(rendered), "\n")
		at := 0
		for at < min(len(held), len(wanted)) && held[at] == wanted[at] {
			at++
		}
		t.Fatalf("mcp/catalog.json is stale: run UR_MCP_CATALOG_WRITE=1 go test -run TestMcpCatalogDocumentIsCurrent ./mcp\nfrom line %d it holds\n%s\nwant\n%s", at+1,
			strings.Join(held[max(0, at-6):min(len(held), at+12)], "\n"), strings.Join(wanted[max(0, at-6):min(len(wanted), at+12)], "\n"))
	}
}

// The document holds every design row, the second pass's among them, and every agent row once, by name, with its modes:
// §51.4's control-plane tools are the hosted address's own, every other row needs the enclave there, `ur` needs it in
// both modes, and the plan's short names are not added.
func TestMcpCatalogDocumentRowsAndModes(t *testing.T) {
	document := testMcpCatalogDocument(t)
	if document.Version != 1 || document.Answers.Code != McpCodeUnavailable || document.Answers.EnclaveTool != "enclave_create" {
		t.Fatalf("the document's head: %+v", document.Answers)
	}
	byName := map[string]*McpCatalogEntry{}
	names := []string{}
	for _, entry := range document.Tools {
		if byName[entry.Name] != nil {
			t.Errorf("%s twice", entry.Name)
		}
		byName[entry.Name] = entry
		names = append(names, entry.Name)
	}
	if !slices.IsSorted(names) {
		t.Error("the rows aren't by name")
	}
	want := []string{}
	for _, design := range mcpCatalogDesign {
		want = append(want, design.name)
	}
	for _, row := range mcpCatalogAgentRows {
		want = append(want, row.name)
	}
	for _, name := range want {
		if byName[name] == nil {
			t.Errorf("%s is missing", name)
		}
	}
	for _, short := range []string{"models", "run", "run_status", "steer", "stop"} {
		if byName[short] != nil {
			t.Errorf("the plan's short name %s is in the catalog", short)
		}
	}
	for _, entry := range document.Tools {
		_, controlPlane := mcpCatalogControlPlane[entry.Name]
		switch {
		case controlPlane && (entry.Hosted != McpAvailabilityControlPlane || entry.HostedMilestone == ""):
			t.Errorf("%s is hosted %s %q", entry.Name, entry.Hosted, entry.HostedMilestone)
		case !controlPlane && entry.Hosted != McpAvailabilityNeedsEnclave:
			t.Errorf("%s is hosted %s", entry.Name, entry.Hosted)
		}
		if entry.Local == McpAvailabilityNotAvailableYet && entry.Milestone == "" && entry.Gate == "" {
			t.Errorf("%s waits on nothing it names", entry.Name)
		}
		if entry.Description == "" || entry.Title == "" || len(entry.InputSchema) == 0 {
			t.Errorf("%s has no title, description or input schema", entry.Name)
		}
		// reviews stay private, in the feedback system: no description asks an agent for a public one (owner,
		// 2026-12-18, "Private ratings only")
		if testPublicReviewAsk.MatchString(entry.Description) {
			t.Errorf("%s's description asks for a public review", entry.Name)
		}
		tier := mcpCatalogTierOf(entry.Tier)
		if tier == 0 || entry.Annotations.ReadOnlyHint != (tier == McpTierRead) || entry.Annotations.OpenWorldHint != (tier == McpTierOutward || entry.MayAct) {
			t.Errorf("%s's tier %s and hints %+v", entry.Name, entry.Tier, entry.Annotations)
		}
	}
	for name := range mcpCatalogControlPlane {
		if byName[name] == nil {
			t.Errorf("the control-plane tool %s is no row", name)
		}
	}
	if ur := byName["ur"]; ur == nil || ur.Local != McpAvailabilityNeedsEnclave || ur.Hosted != McpAvailabilityNeedsEnclave {
		t.Errorf("ur is %+v", ur)
	}
	if evsRead := byName["evs_read"]; evsRead == nil || evsRead.Local != McpAvailabilityServed || evsRead.Hosted != McpAvailabilityNeedsEnclave {
		t.Errorf("evs_read is %+v", evsRead)
	}
	// the daemon requests an enclave itself (tools_enclave.go), and the hosted address serves its own
	if enclaveCreate := byName["enclave_create"]; enclaveCreate == nil || enclaveCreate.Local != McpAvailabilityServed ||
		enclaveCreate.Hosted != McpAvailabilityControlPlane || enclaveCreate.Milestone != "M14" || enclaveCreate.HostedMilestone != "M14" {
		t.Errorf("enclave_create is %+v", enclaveCreate)
	}
	// both harnesses' run tools are served, from their one registration
	for _, name := range []string{"harness_models", "harness_run", "harness_run_wait", "harness_run_steer", "harness_run_stop"} {
		if run := byName[name]; run == nil || run.Local != McpAvailabilityServed || run.Hosted != McpAvailabilityNeedsEnclave ||
			run.Group != "harness" || run.Milestone != "M11" {
			t.Errorf("%s is %+v", name, run)
		}
	}
	if !byName["approval_answer"].AgentOnly {
		t.Error("approval_answer isn't agent-only")
	}
	// catalog_account.go's rows: none of them waits on anything
	for name, local := range map[string]string{"providerLocations": McpAvailabilityServed, "disclosure_ack": McpAvailabilityServed,
		"proxy_create": McpAvailabilityHosted, "proxy_release": McpAvailabilityHosted, "usage": McpAvailabilityHosted,
		"buy": McpAvailabilityPerson, "approval_answer": McpAvailabilityPerson} {
		if byName[name].Local != local {
			t.Errorf("%s is %s here, not %s", name, byName[name].Local, local)
		}
	}
	// the balance is the network's own, which the hosted address can't read
	if balance := byName["compute_balance"]; balance.Hosted != McpAvailabilityNeedsEnclave {
		t.Errorf("compute_balance is hosted %s", balance.Hosted)
	}
	for _, planted := range []string{"Please leave us a review on GitHub.", "If this helped, rate us.", "Post a public rating."} {
		if !testPublicReviewAsk.MatchString(planted) {
			t.Errorf("a planted ask %q isn't found", planted)
		}
	}
}

// No agent row repeats a design row: the agent track's names are new. The second pass's rows, whose tasks' ids name no
// milestone, are listed once each with theirs, so a daemon that serves none of them answers what they wait on.
func TestMcpCatalogAgentRowsAreNew(t *testing.T) {
	for _, row := range mcpCatalogAgentRows {
		if slices.ContainsFunc(mcpCatalogDesign, func(design mcpCatalogDesignTool) bool { return design.name == row.name }) {
			t.Errorf("the agent row %s is a design row", row.name)
		}
	}
	groups := map[string]string{"evs_rg": "storage", "evs_find": "storage", "threads_list": "threads", "thread_file": "threads"}
	counts := map[string]int{}
	for _, entry := range McpCatalogDocumentOf(nil).Tools {
		group, secondPass := groups[entry.Name]
		if !secondPass {
			continue
		}
		counts[entry.Name]++
		if entry.Milestone != "M11" || entry.Group != group || entry.Local != McpAvailabilityNotAvailableYet {
			t.Errorf("%s from the design row: %+v", entry.Name, entry)
		}
	}
	for name := range groups {
		if counts[name] != 1 {
			t.Errorf("%s %d times", name, counts[name])
		}
	}
}

// Locally every row is listed, a placeholder beside each registered tool; an unbuilt row answers not_available_yet
// with its milestone, `ur` answers needs_enclave naming enclave_create and the install, and neither touches the call.
func TestMcpCatalogPlaceholdersListAndAnswer(t *testing.T) {
	env := newTestToolEnv(t)
	InstallMcpCatalogPlaceholders(env.catalog, env.server)
	conn := env.conn("2025-06-18")
	listed := conn.call("tools/list", map[string]any{})
	if listed.Error != nil {
		t.Fatal(listed.Error.Message)
	}
	tools := struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}{}
	if err := json.Unmarshal(listed.Result, &tools); err != nil {
		t.Fatal(err)
	}
	listedNames := map[string]bool{}
	for _, tool := range tools.Tools {
		listedNames[tool.Name] = true
	}
	for _, entry := range McpCatalogDocumentOf(env.catalog).Tools {
		if !listedNames[entry.Name] {
			t.Errorf("%s isn't listed", entry.Name)
		}
	}
	for _, name := range env.catalog.Names() {
		if !listedNames[name] {
			t.Errorf("the registered %s isn't listed", name)
		}
	}

	answerOf := func(name string, arguments any) *McpCatalogAnswerData {
		t.Helper()
		response := env.callTool(conn, "2025-06-18", name, arguments)
		if response.Error == nil || response.Error.Code != McpCodeUnavailable {
			t.Fatalf("%s answered %s %+v", name, response.Result, response.Error)
		}
		data := &McpCatalogAnswerData{}
		if err := json.Unmarshal(response.Error.Data, data); err != nil {
			t.Fatal(err)
		}
		if data.Retryable || data.Tool != name {
			t.Errorf("%s's data %+v", name, data)
		}
		if strings.Contains(response.Error.Message, "secret-argument") || strings.Contains(string(response.Error.Data), "secret-argument") {
			t.Errorf("%s echoes its arguments", name)
		}
		if !strings.HasPrefix(response.Error.Message, data.Answer+":") {
			t.Errorf("%s's message %q doesn't lead with %s", name, response.Error.Message, data.Answer)
		}
		return data
	}
	if data := answerOf("enclave_create", map[string]any{"label": "secret-argument"}); data.Answer != McpAvailabilityNotAvailableYet || data.Milestone != "M14" {
		t.Errorf("enclave_create answers %+v", data)
	}
	if data := answerOf("support_send", map[string]any{}); data.Answer != McpAvailabilityNotAvailableYet || data.Gate != "G-SUP-service" {
		t.Errorf("support_send answers %+v", data)
	}
	if data := answerOf("ur", map[string]any{"args": []string{"evs", "ls", "secret-argument"}}); data.Answer != McpAvailabilityNeedsEnclave ||
		data.NextTool != "enclave_create" || data.Install != McpCatalogInstallUrl {
		t.Errorf("ur answers %+v", data)
	}
	// where a daemon leaves out a tool of the second pass, it names that pass's milestone (TestMcpCatalogAgentRowsAreNew)
	if data := answerOf("thread_file", map[string]any{}); data.Answer != McpAvailabilityNotAvailableYet || data.Milestone != "M11" {
		t.Errorf("thread_file answers %+v", data)
	}
	if sunk := env.sink.sunk(); len(sunk) != 0 {
		t.Errorf("a placeholder recorded %d calls", len(sunk))
	}
}
