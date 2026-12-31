//go:build !js && !ios && !android && !sdk_mobile_bind

// CSURF-M11-02's MCP rows: DESIGN-COMPUTE §15.2's tools in §16.5's table, each registered or listed unbuilt, a compute
// tool registered and still listed passing as CONTRACTS C-29 lets it while a §16.5 tool so registered fails, every
// registered compute tool held to its row whether listed or not, none taking uses, and nothing in the table or the
// daemon's catalog that buys, redeems, renews, refunds, infers, fetches, asks for a connection or acknowledges a
// disclosure (§14.3, Q-FETCH-5, Q-CONN-12, D-CSURF-1), or names a program (D-PROG-2, Q-PROG-8; PROG-M13-06).

package mcp

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The compute registrations that have passed the C-29 review.
var testReviewedComputeMcpNames = []string{
	mcpToolComputeBalance, mcpToolComputeSpend,
	sidecar.HarnessToolGoBuild, sidecar.HarnessToolGoRun,
	sidecar.HarnessToolThreadsList, sidecar.HarnessToolThreadFile,
	sidecar.AgentToolRegister, sidecar.AgentToolSummary, sidecar.AgentToolList, sidecar.AgentToolFind,
	sidecar.AgentToolSend, sidecar.AgentToolBroadcast, sidecar.AgentToolInbox, sidecar.AgentToolClose,
	mcpToolWebSearch, sidecar.ListenersToolName,
	sidecar.CalendarToolList, sidecar.CalendarToolAdd, sidecar.CalendarToolUpdate, sidecar.CalendarToolDelete,
}

// The daemon registers the reviewed compute tools at their design rows. With the support switch on, support's three
// join and the catalog check still passes.
func TestComputeRowsPassTheCatalogCheck(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	catalog := NewDaemonMcpCatalog(server, nil)
	if err := checkMcpCatalog(catalog); err != nil {
		t.Fatal(err)
	}
	names := catalog.Names()
	for _, name := range testReviewedComputeMcpNames {
		if !slices.Contains(names, name) {
			t.Errorf("%s has its row and is not registered", name)
		}
		if slices.Contains(mcpCatalogUnbuilt, name) {
			t.Errorf("%s is registered and still listed unbuilt after review", name)
		}
	}

	server.settings.Support = sidecar.DefaultSupportSettings()
	server.settings.Support.ServiceEnabled = true
	switchedOn := NewDaemonMcpCatalog(server, nil)
	if err := checkMcpCatalog(switchedOn); err != nil {
		t.Fatalf("with the support switch on: %v", err)
	}
	for _, name := range []string{"support_send", "support_list", "support_read"} {
		if !slices.Contains(switchedOn.Names(), name) {
			t.Errorf("%s is not registered with the switch on", name)
		}
	}
}

// Each compute row takes no uses (owner decision 613), names its owner, and is W where it may act. The unreviewed
// rows stay listed unbuilt, and the §16.5 rows stay outside C-29's exception.
func TestComputeRowsTakeNoUsesAndStayListed(t *testing.T) {
	computeCount := 0
	for _, design := range mcpCatalogDesign {
		if !design.compute {
			continue
		}
		computeCount += 1
		if design.multiUse {
			t.Errorf("%s takes uses", design.name)
		}
		if design.owner == "" {
			t.Errorf("%s has no owner", design.name)
		}
		if design.mayAct && design.tier != McpTierWrite {
			t.Errorf("%s may act at %s", design.name, design.tier)
		}
		wantUnbuilt := !slices.Contains(testReviewedComputeMcpNames, design.name)
		if slices.Contains(mcpCatalogUnbuilt, design.name) != wantUnbuilt {
			t.Errorf("%s should be listed unbuilt: %t", design.name, wantUnbuilt)
		}
	}
	// §15.2's thirty-two tools include both open-thread tools, alongside support's three, skill_read, skill_find, and go_build
	// and go_run, with which an agent of any harness builds and runs a Go app of its own (§58.6).
	if computeCount != 39 {
		t.Errorf("%d compute rows", computeCount)
	}
	for _, name := range []string{"evs_write", "mail_send", "search", "directory_request", "run_restore"} {
		index := slices.IndexFunc(mcpCatalogDesign, func(design mcpCatalogDesignTool) bool { return design.name == name })
		if index < 0 || mcpCatalogDesign[index].compute {
			t.Errorf("%s is no §16.5 row or is a compute row", name)
		}
	}
}

// Words a tool's name may not hold (§15.2's closing rules): no tool buys, checks out, renews, refunds, redeems or
// takes a promotion code (§14.3), raises a budget, which is the Harness's alone (§7.5), infers or lists models, which
// external harnesses get through the gateway, fetches (Q-FETCH-5), or acknowledges a disclosure or terms (D-CSURF-1,
// §21.9).
var testComputeMcpForbiddenWords = []string{
	"buy", "checkout", "purchase", "renew", "refund", "redeem", "promo", "promotion", "raise",
	"infer", "inference", "model", "models", "fetch",
	"ack", "acknowledge", "disclosure", "disclosures", "terms", "accept",
}

// Names §15.2 rules out whole: an agent's connection_request, which only a person in the apps or at the terminal answers
// (Q-CONN-12).
var testComputeMcpForbiddenNames = []string{"connection_request", "web_fetch", "models_list"}

// Names §15.2 itself gives, which a forbidden word in them does not rule out: harness_models lists connected
// harnesses' offers and Team members' grants for harness_run, whole tasks, never a model to infer on, so the gateway
// stays the only model list external harnesses get (entry 29 item 6; DESIGN-MCP.md §51.11).
var testComputeMcpDesignedNames = []string{"harness_models"}

// The name's findings against the forbidden words and names, by its _ separated words.
func testComputeMcpForbiddenFindings(names []string) []string {
	findings := []string{}
	for _, name := range names {
		if slices.Contains(testComputeMcpDesignedNames, name) {
			continue
		}
		if slices.Contains(testComputeMcpForbiddenNames, name) {
			findings = append(findings, name)
			continue
		}
		for _, word := range strings.Split(name, "_") {
			if slices.Contains(testComputeMcpForbiddenWords, word) {
				findings = append(findings, name+" ("+word+")")
			}
		}
	}
	return findings
}

// Neither the design table nor the daemon's catalog, with every switch on, holds a tool that buys, redeems, infers,
// fetches, asks for a connection or acknowledges; a planted row of each kind is found.
func TestComputeMcpDesignHasNoBuyOrAckTool(t *testing.T) {
	designNames := []string{}
	for _, design := range mcpCatalogDesign {
		designNames = append(designNames, design.name)
	}
	if findings := testComputeMcpForbiddenFindings(designNames); len(findings) != 0 {
		t.Errorf("the design table holds %v", findings)
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	server.settings.Support = sidecar.DefaultSupportSettings()
	server.settings.Support.ServiceEnabled = true
	if findings := testComputeMcpForbiddenFindings(NewDaemonMcpCatalog(server, nil).Names()); len(findings) != 0 {
		t.Errorf("the daemon's catalog holds %v", findings)
	}
	planted := []string{
		"compute_buy", "compute_checkout", "compute_auto_renew", "compute_refund", "compute_redeem", "promo_apply",
		"compute_budget_raise", "models_list", "infer", "web_fetch", "connection_request", "disclosure_ack",
		"compute_terms_accept", "harness_models_list", "harness_model", "other_harness_models",
	}
	findings := testComputeMcpForbiddenFindings(planted)
	for _, name := range planted {
		if !slices.ContainsFunc(findings, func(finding string) bool { return strings.HasPrefix(finding, name) }) {
			t.Errorf("a planted %s is not found: %v", name, findings)
		}
	}
}

// C-29 for §15.2's rows alone: a compute tool registered and still listed passes, one neither registered nor listed
// fails naming its owner, one registered at another tier fails though listed, and a §16.5 tool registered and still
// listed fails as before.
func TestComputeRowsMayStayListedOnceRegistered(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	none := func(call *McpCall, in *testToolIn) ([]McpAccess, error) { return nil, nil }
	echo := func(ctx context.Context, call *McpCall, in *testToolIn, result *McpResult) (*testToolOut, error) {
		return &testToolOut{}, nil
	}
	design := []mcpCatalogDesignTool{
		{name: "compute_listed", tier: McpTierRead, owner: "PLANTED-1", compute: true},
		{name: "compute_missing", tier: McpTierRead, owner: "PLANTED-2", compute: true},
		{name: "compute_wrong_tier", tier: McpTierOutward, owner: "PLANTED-3", compute: true},
		{name: "plain_listed", tier: McpTierRead, owner: "PLANTED-4"},
	}
	unbuilt := []string{"compute_listed", "compute_wrong_tier", "plain_listed"}

	catalog := NewMcpCatalog(server.settings.Mcp, clock, nil)
	AddTool(catalog, &McpToolSpec[testToolIn]{Name: "compute_listed", Tier: McpTierRead, Description: "reads", Access: none}, echo)
	AddTool(catalog, &McpToolSpec[testToolIn]{Name: "compute_wrong_tier", Tier: McpTierWrite, Description: "writes", Access: none}, echo)
	AddTool(catalog, &McpToolSpec[testToolIn]{Name: "plain_listed", Tier: McpTierRead, Description: "reads", Access: none}, echo)
	err := checkMcpCatalogAgainst(catalog, design, unbuilt)
	if err == nil {
		t.Fatal("the planted catalog passes")
	}
	for _, want := range []string{
		"compute_missing (PLANTED-2) is neither registered nor listed unbuilt",
		"compute_wrong_tier is not O with its hints",
		"plain_listed is registered and still listed unbuilt",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("no %q in %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "compute_listed") || strings.Contains(err.Error(), "compute_wrong_tier is registered") {
		t.Errorf("a compute tool registered and still listed fails: %v", err)
	}

	// the same tools with the compute ones registered right, listed or not, pass
	right := NewMcpCatalog(server.settings.Mcp, clock, nil)
	AddTool(right, &McpToolSpec[testToolIn]{Name: "compute_listed", Tier: McpTierRead, Description: "reads", Access: none}, echo)
	AddTool(right, &McpToolSpec[testToolIn]{Name: "compute_missing", Tier: McpTierRead, Description: "reads", Access: none}, echo)
	AddTool(right, &McpToolSpec[testToolIn]{Name: "compute_wrong_tier", Tier: McpTierOutward, Description: "acts", Access: none}, echo)
	AddTool(right, &McpToolSpec[testToolIn]{Name: "plain_listed", Tier: McpTierRead, Description: "reads", Access: none}, echo)
	if err := checkMcpCatalogAgainst(right, design, []string{"compute_listed", "compute_wrong_tier"}); err != nil {
		t.Errorf("a right catalog: %v", err)
	}
}

// The words that name a program in a tool's name.
var testComputeMcpProgramWords = []string{"program", "programs", "agentx"}

// The names among names that name a program: no MCP tool lists, runs, exports, imports, trusts, shares or schedules one,
// or changes it at all, the program editor's own tools included, which are its Harness agent's alone (PROG-M13-09).
func testComputeMcpProgramFindings(names []string) []string {
	findings := []string{}
	for _, name := range names {
		words := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '_' || r == '-' || r == '.' })
		if slices.ContainsFunc(words, func(word string) bool { return slices.Contains(testComputeMcpProgramWords, word) }) {
			findings = append(findings, name)
		}
	}
	return findings
}

// Neither the design table nor the daemon's catalog, with every switch on, holds a tool that names a program, since
// the person's programs are theirs to list, run, export, import, trust, share and schedule on their own devices (D-PROG-2,
// Q-PROG-8; DESIGN-COMPUTE §29.6); a planted tool of each kind is found.
func TestComputeMcpDesignHasNoProgramTool(t *testing.T) {
	designNames := []string{}
	for _, design := range mcpCatalogDesign {
		designNames = append(designNames, design.name)
	}
	if findings := testComputeMcpProgramFindings(designNames); len(findings) != 0 {
		t.Errorf("the design table holds %v", findings)
	}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	server.settings.Support = sidecar.DefaultSupportSettings()
	server.settings.Support.ServiceEnabled = true
	if findings := testComputeMcpProgramFindings(NewDaemonMcpCatalog(server, nil).Names()); len(findings) != 0 {
		t.Errorf("the daemon's catalog holds %v", findings)
	}
	planted := []string{
		"programs", "program_list", "program_show", "program_run", "program_stop", "program_keep", "program_favorite", "program_export",
		"agentx_import", "program_trust", "program_share", "program_unshare", "program_schedule", "program_unschedule",
		"program_manifest", "program_history", "program_propose",
	}
	if findings := testComputeMcpProgramFindings(planted); !slices.Equal(findings, planted) {
		t.Errorf("planted %v, found %v", planted, findings)
	}
	if findings := testComputeMcpProgramFindings([]string{"evs_list", "agents_list", "harness_runs"}); len(findings) != 0 {
		t.Errorf("tools that name no program are found: %v", findings)
	}
}
