//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_testhooks

// SKL-20. Every tool of the daemon's catalog is held to the one written form of each thing, over the made-up data of the
// tool's own tests, and what each tool answers is handed to each one that takes such a thing. Tests that install the test
// hooks can't run inside another, so a build with them has no part in it.

package mcp

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The tests whose calls show the tools' answers. A tool that none of them calls fails TestEveryToolAnswersInTheOneForm.
var testAnsweringTests = []func(t *testing.T){
	TestEvsToolsTakeEveryNameOfAPlace, TestEvsHistoryNamesEachState, TestPreviewNeverDrops, TestEvsFindCatalogTrust, TestEvsRgPinnedTaint,
	TestEvsReposUrlAndMode, TestEvsWriteIsHeldToThePushItRead, TestMcpEvsWriteQueuesWithAQueueId, TestAgentConfigWriteIsOutward,
	TestTeamToolsSchemasAtEveryVersion, TestRecordToolsSchemasAtEveryVersion, TestRecordQueryOpensAHit,
	TestBridgeToolsSchemasAtEveryVersion, TestMcpServiceCallWritesKind26,
	TestDirectoryListIncludeTaintsFirst, TestDirectoryRequestAnswersPendingOrApprovalPending, TestDirectoryRequestsViews,
	TestDnsToolsSchemasAtEveryVersion, TestMcpEnclaveExecDispatch, TestHarnessModelsIsOneList, TestHarnessRunHandsATaskToSidecarsHarness,
	TestMcpListenersListIncludeTaintsFirst, TestMailMemberMailReadsAsMember, TestMailReadOpensAMailHit, TestMailReadAtEveryVersion, TestMailAliasDeleteAndList,
	TestAliasCreatedOnceUnderRetry, TestRecipientsIncludeBcc, TestDryRunThenApply, TestSearchToolsValidateAtEveryVersion,
	TestSkillReadMcpAnswersWithoutANetwork, TestSocketToolsSchemasAtEveryVersion, TestTlsToolsSchemasAtEveryVersion,
	TestMcpWebSearchUntrustedAndTaints, TestGoAppMcpTakesEveryNameOfAFolder,
}

// The tools that no made-up data here gives an answer, each with its reason. Those of testAnsweredByHarness answer with a
// value of package sidecar's, which TestEveryHarnessToolAnswersInTheOneForm holds as the Harness's tool of the name gives it.
var (
	testAnsweredByHarness = []string{
		sidecar.AgentToolRegister, sidecar.AgentToolSummary, sidecar.AgentToolList, sidecar.AgentToolFind, sidecar.AgentToolSend, sidecar.AgentToolBroadcast,
		sidecar.AgentToolInbox, sidecar.AgentToolClose, mcpToolComputeBalance, mcpToolComputeSpend, mcpToolSkillFind,
		"support_send", "support_list", "support_read", sidecar.HarnessToolThreadsList, sidecar.HarnessToolThreadFile,
		sidecar.CalendarToolList, sidecar.CalendarToolAdd, sidecar.CalendarToolUpdate, sidecar.CalendarToolDelete,
	}
	testUnansweredTools = map[string]string{
		"enclave_list":   "a name, a machine, a provider and a state, and none of these things",
		"enclave_status": "a name, a machine, a provider and a state, and none of these things",
		"enclave_create": "a status and an approval's id, as each tool that waits for the person",
		"enclave_start":  "a status and an approval's id, as each tool that waits for the person",
		"enclave_delete": "whether it was asked for",
		"enclave_stop":   "whether it was asked for",
	}
)

// Whether no answer of the tool name is looked for here.
func testUnanswered(t *testing.T, name string) bool {
	t.Helper()
	if slices.Contains(testAnsweredByHarness, name) {
		if !sidecar.HarnessToolRegistered(name) {
			t.Errorf("%s is no tool of the Harness, so nothing holds its answer", name)
		}
		return true
	}
	return testUnansweredTools[name] != ""
}

// The answered calls of the tests that show each tool's answer, made anew.
func testAnswersOfTools(t *testing.T) []*testAnsweredCall {
	t.Helper()
	keep := func(kept bool) []*testAnsweredCall {
		testAnsweredCalls.stateLock.Lock()
		defer testAnsweredCalls.stateLock.Unlock()
		calls := testAnsweredCalls.calls
		testAnsweredCalls.kept, testAnsweredCalls.calls = kept, nil
		return calls
	}
	keep(true)
	defer keep(false)
	for _, test := range testAnsweringTests {
		test(t)
	}
	return keep(false)
}

// Each tool of the catalog answers here at least once, and testMcpConn.holdAnswer holds each answer, so a new tool that has
// no answer here fails, and so does one that writes a thing in another way.
func TestEveryToolAnswersInTheOneForm(t *testing.T) {
	answered := map[string]bool{}
	for _, call := range testAnswersOfTools(t) {
		answered[call.tool] = true
	}
	env := newTestEvsRepoEnv(t)
	tools := NewDaemonMcpCatalog(env.server, nil).tools
	for _, name := range slices.Sorted(maps.Keys(tools)) {
		if excepted := testUnanswered(t, name); answered[name] == excepted {
			t.Errorf("%s: answered %t, though excepted %t. A tool needs a test among testAnsweringTests that calls it", name, answered[name], excepted)
		}
	}
	for _, name := range append(slices.Collect(maps.Keys(testUnansweredTools)), testAnsweredByHarness...) {
		if tools[name] == nil {
			t.Errorf("%s is no tool", name)
		}
	}
	if unused := testMcpToolForms.Unused(); len(unused) != 0 {
		t.Errorf("no answer needs these exceptions: %q", unused)
	}
}

// The members of a call that take a time.
var testTimeMembers = []string{"since", "until", "start", "end"}

// What a member of a tool's call takes of the things that tools answer with, by its name and its declaration: "" for none
// that is looked for.
func testThingOf(member string, schema *jsonschema.Schema, takesRepo bool) string {
	switch {
	case schema != nil && !slices.Contains(append(schema.Types, schema.Type), "string") && !slices.Contains(append(schema.Types, schema.Type), "array"):
		// as mail_read's start, a place in a message
		return ""
	case member == "repo", member == "repos":
		return "repo"
	case member == "path":
		// a path beside no repository is one of a folder on this computer
		if takesRepo {
			return "path"
		}
		return ""
	case slices.Contains(testTimeMembers, member):
		return "time"
	case member == "sponsor":
		return "member"
	case strings.HasSuffix(member, "_id"), slices.Contains([]string{"thread", "run", "entry", "approval", "member"}, member):
		return strings.TrimPrefix(strings.TrimSuffix(member, "_id"), "base_")
	}
	return ""
}

// Whether the member of a call of tool that takes kind takes thing: a repository by each of its names, and a folder where
// the tool looks through one.
func testTakes(tool string, kind string, thing sidecartest.ToolThing) bool {
	switch thing.Kind {
	case "url":
		return kind == "repo"
	case "folder":
		return kind == "repo" || kind == "path" && slices.Contains([]string{"evs_list", "evs_find", "evs_rg"}, tool)
	}
	return thing.Kind == kind
}

// What one tool answers, each tool that takes such a thing takes as it is: a repository, a file, an address, an id and a
// time, put in the place of what the tool's own call had there.
func TestWhatOneToolAnswersTheOthersTake(t *testing.T) {
	calls := testAnswersOfTools(t)
	servers, serverCalls := []*McpServer{}, map[*McpServer][]*testAnsweredCall{}
	for _, call := range calls {
		if serverCalls[call.server] == nil {
			servers = append(servers, call.server)
		}
		serverCalls[call.server] = append(serverCalls[call.server], call)
	}
	catalog := NewDaemonMcpCatalog(newTestEvsRepoEnv(t).server, nil)
	taken := map[string]int{}
	for _, server := range servers {
		things := []sidecartest.ToolThing{}
		for _, call := range serverCalls[server] {
			for _, thing := range sidecartest.ToolThings(call.answer) {
				if thing.Kind == "id" && call.tool == "evs_repos" {
					// a repository's own
					thing.Kind = "url"
				}
				if !slices.Contains(things, thing) {
					things = append(things, thing)
				}
			}
		}
		asked := map[string]bool{}
		for _, call := range serverCalls[server] {
			tool := catalog.tools[call.tool]
			if tool == nil || tool.tier == McpTierOutward || call.arguments["hit"] != nil {
				// what is asked of the person is taken as it is written and not asked again here, and a hit stands for the
				// rest of its call
				continue
			}
			members := slices.Collect(maps.Keys(tool.tool.InputSchema.(*jsonschema.Schema).Properties))
			members = append(members, sidecar.ToolArgumentsUndeclared(call.tool)...)
			slices.Sort(members)
			for _, member := range members {
				kind := testThingOf(member, tool.tool.InputSchema.(*jsonschema.Schema).Properties[member], slices.Contains(members, "repo"))
				if kind == "" {
					continue
				}
				given, conn := 0, (*testMcpConn)(nil)
				for _, thing := range things {
					if !testTakes(call.tool, kind, thing) || given == 3 {
						continue
					}
					given += 1
					arguments := maps.Clone(call.arguments)
					if arguments == nil {
						arguments = map[string]any{}
					}
					arguments[member] = thing.Value
					// what goes with it: a path has its repository in it, a push made a version, and a queued change and a
					// preview are of their own kind of call
					switch member {
					case "path":
						delete(arguments, "repo")
					case "base_push_id":
						arguments["base_version"] = 1
					case "base_queue_id":
						arguments["base_version"] = 0
					case "preview_id":
						arguments["dry_run"] = false
					}
					encoded, _ := json.Marshal(arguments)
					if asked[call.tool+string(encoded)] {
						continue
					}
					asked[call.tool+string(encoded)] = true
					if conn == nil {
						// a session of its own: one may write only so often
						conn = startTestMcpConn(t, server, call.hello)
						conn.initialize("2025-11-25")
					}
					response := conn.callTool(call.tool, arguments)
					taken[call.tool+" "+member] += 1
					if response.Error != nil && response.Error.Code == McpCodeInvalidArguments {
						t.Errorf("%s refuses %s %q, which a tool answered: %s", call.tool, member, thing.Value, response.Error.Message)
					}
				}
			}
		}
	}
	// each member that takes one of them has met one
	for _, name := range slices.Sorted(maps.Keys(catalog.tools)) {
		if testUnanswered(t, name) || catalog.tools[name].tier == McpTierOutward {
			continue
		}
		properties := catalog.tools[name].tool.InputSchema.(*jsonschema.Schema).Properties
		for _, member := range slices.Sorted(maps.Keys(properties)) {
			if testThingOf(member, properties[member], properties["repo"] != nil) != "" && taken[name+" "+member] == 0 && testUntakenMembers[name+" "+member] == "" {
				t.Errorf("%s %s was handed nothing that a tool answers", name, member)
			}
		}
	}
}

// The members that no answer of the made-up data fits, each with its reason.
var testUntakenMembers = map[string]string{
	"directory_list repo":     "the made-up directory names no repository",
	"record_append action_id": "no act of the made-up record has an answer that names it",
	"run_restore run_id":      "the made-up run is the session's own, which no answer names",
}
