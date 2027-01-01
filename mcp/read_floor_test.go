//go:build !js && !ios && !android && !sdk_mobile_bind

// D-FL-2 at actual tools/call dispatch and at the resource reader, including changes during a read.

package mcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The currently observed rule. A failed read is distinct from a verified absence of restrictions.
func (self *fakeMcpToolNetwork) McpModelFloor(ctx context.Context, networkId sidecar.Id) (sidecar.ComputeModelRule, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.floorRule, self.floorErr
}

func (self *fakeMcpToolNetwork) McpRestoreFloor(ctx context.Context, networkId sidecar.Id) (sidecar.ComputeModelRule, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.floorHeld {
		return self.floorRule, nil
	}
	return self.floorRule, self.floorErr
}

// Has the device hold the rule it last verified, or not.
func (self *fakeMcpToolNetwork) holdReadFloor(isHeld bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.floorHeld = isHeld
}

// Only the process the test's grant names holds it.
func (self *fakeMcpToolNetwork) McpReadGrant(process sidecar.ProcessIdentity, harness string) (sidecar.Id, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if process != self.floorProcess || harness != sidecartest.FakeHarnessClaudeCode && harness != "" {
		return sidecar.Id{}, errMcpFloorUnknown
	}
	return self.floorGrant, nil
}

func (self *fakeMcpToolNetwork) setReadFloor(rule sidecar.ComputeModelRule, process sidecar.ProcessIdentity, grantId sidecar.Id, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.floorRule, self.floorErr = rule, err
	self.floorProcess, self.floorGrant = process, grantId
}

// The T2 repo fixture has an installed policy with no floor and no gateway.
func (self *testAgentEvsNetwork) McpModelFloor(ctx context.Context, networkId sidecar.Id) (sidecar.ComputeModelRule, error) {
	return "", nil
}

func (self *testAgentEvsNetwork) McpReadGrant(process sidecar.ProcessIdentity, harness string) (sidecar.Id, error) {
	return sidecar.Id{}, errMcpFloorUnknown
}

// The local policy, the original process start and the grant must all agree, through delivery.
func TestMcpReadFloorOnAGatewayHarness(t *testing.T) {
	const version = "2025-06-18"
	env := newTestToolEnv(t)
	conn := env.conn(version)
	read := func() *testMcpResponse {
		return env.callTool(conn, version, "test_read", testToolIn{Text: "private result"})
	}
	testEnvelopeOf(t, read())
	harness := env.claude.Process().Identity
	grant := sidecar.NewId()
	// what this device last verified is for a restore alone
	env.tools.holdReadFloor(true)
	env.tools.setReadFloor("", harness, grant, errors.New("unreadable"))
	wantMcpError(t, read(), McpCodeRefused, "cannot verify")
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.Id{}, nil)
	wantMcpError(t, read(), McpCodeRefused, "turn Not private on")
	lines := env.server.ReadRefusals(context.Background(), env.networkId)
	if len(lines) != 1 || !strings.Contains(lines[0], "claude relay") || !strings.Contains(lines[0], "turn Not private on") || strings.Contains(lines[0], "private result") {
		t.Fatalf("missing or unsafe refusal %v", lines)
	}
	reused := harness
	reused.StartMillis += 1
	env.tools.setReadFloor(sidecar.ComputeModelRuleFloor, reused, grant, nil)
	wantMcpError(t, read(), McpCodeRefused, "Your team")
	env.tools.setReadFloor(sidecar.ComputeModelRuleFloor, harness, grant, nil)
	testEnvelopeOf(t, read())
	if lines := env.server.ReadRefusals(context.Background(), env.networkId); len(lines) != 0 {
		t.Fatalf("still refused with a current grant %v", lines)
	}
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, grant, nil)
	testEnvelopeOf(t, read())
	env.claude.Exit()
	wantMcpError(t, read(), McpCodeRefused, "model_refused")
}

// DESIGN §8.5: a computer that only an Admin let in cannot read its person's model settings. Its agent and its
// person's ur status both name the approval it waits for, never a try again in a moment, and the read goes once it came.
func TestMcpReadFloorNamesTheApprovalTheDeviceWaitsFor(t *testing.T) {
	const version = "2025-06-18"
	env := newTestToolEnv(t)
	conn := env.conn(version)
	harness := env.claude.Process().Identity
	env.tools.setReadFloor("", harness, sidecar.NewId(), fmt.Errorf("the models key: %w", sidecar.ErrDeviceUnconsented))
	response := env.callTool(conn, version, "test_read", testToolIn{Text: "private result"})
	wantMcpError(t, response, McpCodeRefused, "has not confirmed it as theirs: they approve it under Approvals")
	lines := env.server.ReadRefusals(context.Background(), env.networkId)
	if len(lines) != 1 || !strings.Contains(lines[0], "claude relay") || !strings.Contains(lines[0], "ur approve") ||
		strings.Contains(lines[0], "Try again") || strings.Contains(lines[0], "private result") {
		t.Fatalf("ur status names %v", lines)
	}
	env.tools.setReadFloor("", harness, sidecar.NewId(), nil)
	testEnvelopeOf(t, env.callTool(conn, version, "test_read", testToolIn{Text: "result"}))
}

// A valid initial observation lets the tool run. Replacing the grant before it returns cannot forward the body.
func TestMcpReadFloorRechecksAfterTool(t *testing.T) {
	var env *testToolEnv
	const canary = "private-result-7463"
	env = newTestToolEnvWith(t, func(catalog *McpCatalog) {
		AddTool(catalog, &McpToolSpec[testToolIn]{
			Name: "change_grant", Tier: McpTierRead, Description: "replace the test grant",
			Access: func(call *McpCall, in *testToolIn) ([]McpAccess, error) { return nil, nil },
		}, func(ctx context.Context, call *McpCall, in *testToolIn, result *McpResult) (*testToolOut, error) {
			env.tools.setReadFloor(sidecar.ComputeModelRuleFloor, env.claude.Process().Identity, sidecar.NewId(), nil)
			return &testToolOut{Text: canary}, nil
		})
	})
	const version = "2025-06-18"
	env.tools.setReadFloor(sidecar.ComputeModelRuleFloor, env.claude.Process().Identity, sidecar.NewId(), nil)
	response := env.callTool(env.conn(version), version, "change_grant", testToolIn{Text: "test"})
	wantMcpError(t, response, McpCodeRefused, "cannot verify")
	if bytes.Contains(response.Result, []byte(canary)) || bytes.Contains(response.Error.Data, []byte(canary)) {
		t.Fatal("a result crossed a changed grant")
	}
}

// A resource under the floor needs the same current grant. Revocation during a read discards the entire envelope.
func TestMcpResourceFloorRechecksAtDelivery(t *testing.T) {
	env := newTestToolEnv(t)
	env.conn("2025-06-18")
	sessions := env.server.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("got %d sessions", len(sessions))
	}
	call := &McpCall{NetworkId: env.networkId, Network: env.tools, Session: sessions[0]}
	harness := env.claude.Process().Identity
	count := 0
	revoke := false
	read := func(ctx context.Context, call *McpCall, uri string, variables map[string]string, result *McpResult) (any, error) {
		count += 1
		if revoke {
			env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.Id{}, nil)
		}
		return &testToolOut{Text: "private resource"}, nil
	}
	family := &mcpResourceFamily{spec: &McpResourceSpec{Read: read}}
	check := func(wantError error, wantCount int) {
		t.Helper()
		answer, err := mcpReadResource(context.Background(), family, call, "ur://test/record", nil)
		if err != wantError || count != wantCount || (answer == "") != (wantError != nil) {
			t.Fatalf("read %d times with body %v and error %v", count, answer != "", err)
		}
	}
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.Id{}, nil)
	check(errMcpFloorPerson, 0)
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.NewId(), nil)
	check(nil, 1)
	revoke = true
	check(errMcpFloorPerson, 2)
	check(errMcpFloorPerson, 2)
}

// FL-4 and FL-5. A write remains subject to its own checks. Neither read path can return that file off the gateway.
func TestMcpReadFloorKeepsEvsWriteAndBothReadPaths(t *testing.T) {
	const version = "2025-11-25"
	env := newTestEvsToolEnv(t)
	conn := env.conn(version)
	process := env.claude.Process().Identity
	env.tools.setReadFloor(sidecar.ComputeModelRuleFloor, process, sidecar.Id{}, nil)
	own := env.tools.identity.SidecarId
	env.evs.repos[env.general].keepAs = &own
	const path = "private.md"
	const content = "synthetic team note"
	testViewData(t, env.callTool(conn, version, "evs_write", map[string]any{
		"repo": env.general.String(), "path": path, "content": content, "base_version": 0,
	}), &mcpEvsWriteOut{})
	read := func() *testMcpResponse {
		return env.callTool(conn, version, "evs_read", map[string]any{"repo": env.general.String(), "path": path})
	}
	uri := McpEvsUri(env.general, path)
	resource := func() *testMcpResponse {
		return conn.call("resources/read", map[string]any{"uri": uri})
	}
	for _, response := range []*testMcpResponse{read(), resource()} {
		wantMcpError(t, response, McpCodeRefused, "Your team allows models in a TEE or on your device")
		if bytes.Contains(response.Result, []byte(content)) || bytes.Contains(response.Error.Data, []byte(content)) {
			t.Fatal("file escaped the team floor")
		}
	}
	env.tools.setReadFloor(sidecar.ComputeModelRuleFloor, process, sidecar.NewId(), nil)
	data := &mcpEvsReadOut{}
	testViewData(t, read(), data)
	if data.Content != content || !bytes.Contains(testResourceEnvelope(t, resource(), uri).Data, []byte(content)) {
		t.Fatal("a gateway session could not read its file")
	}
	env.tools.setReadFloor("", process, sidecar.Id{}, nil)
	testViewData(t, read(), &mcpEvsReadOut{})
}

// FL-4. No call to the search reader or access to a message while a harness has no gateway binding.
func TestMcpReadFloorKeepsMailAndSearchPrivate(t *testing.T) {
	const version = "2025-06-18"
	mail := newTestMailToolEnv(t)
	_, message := mail.message("sender@outside.example", "note", "synthetic mail", false)
	inbox := mail.conn(version)
	mailRead := func() *testMcpResponse {
		return mail.callTool(inbox, version, "mail_read", map[string]any{"id": testMailIdOf(message)})
	}
	process := mail.claude.Process().Identity
	mail.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, process, sidecar.Id{}, nil)
	wantMcpError(t, mailRead(), McpCodeRefused, "Not private is off. Start it with ur claude")
	mail.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, process, sidecar.NewId(), nil)
	if response := mailRead(); response.Error != nil || !bytes.Contains(response.Result, []byte("synthetic mail")) {
		t.Fatal("the gateway message was unavailable")
	}
	search := &testMcpSearch{}
	env := newTestSearchToolEnv(t, search)
	conn := env.conn(version)
	find := func() *testMcpResponse {
		return env.callTool(conn, version, "search", map[string]any{"query": "limiter"})
	}
	process = env.claude.Process().Identity
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, process, sidecar.Id{}, nil)
	wantMcpError(t, find(), McpCodeRefused, "model_refused")
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, process, sidecar.NewId(), nil)
	testEnvelopeOf(t, find())
	search.stateLock.Lock()
	defer search.stateLock.Unlock()
	if len(search.args) != 1 {
		t.Fatalf("search called %d times", len(search.args))
	}
}

// An enclave whose command ends as the floor or the session's grant changes.
type testMcpFloorCommandNetwork struct {
	*testMcpEnclaveCommandNetwork
	after func()
}

func (self *testMcpFloorCommandNetwork) HumanBash(ctx context.Context, params *sidecar.HumanBashParams, run, agent sidecar.Id) (*sidecar.HumanBashResult, error) {
	out, err := self.testMcpEnclaveCommandNetwork.HumanBash(ctx, params, run, agent)
	if self.after != nil {
		self.after()
	}
	return out, err
}

// enclave_exec's output is the network's files and data, so TEE only refuses it to a session without the gateway's
// handle in both its forms, before any command runs, and serves it to one with the handle.
func TestMcpFloorHoldsAnEnclaveCommandsOutput(t *testing.T) {
	env := newTestToolEnvWith(t, addEnclaveTools)
	host := &testMcpEnclaveCommandNetwork{fakeMcpToolNetwork: env.tools, id: env.networkId}
	env.daemon.hostNetwork(env.networkId, host)
	const version = "2026-07-28"
	conn := env.conn(version)
	harness := env.claude.Process().Identity
	isolated := sidecar.HumanBashParams{Command: "cat notes.md"}
	for _, args := range []any{isolated, map[string]any{"name": "studio", "command": "cat notes.md"}} {
		env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.Id{}, nil)
		wantMcpError(t, env.callTool(conn, version, "enclave_exec", args), McpCodeRefused, "turn Not private on")
		env.tools.setReadFloor(sidecar.ComputeModelRuleFloor, harness, sidecar.Id{}, nil)
		wantMcpError(t, env.callTool(conn, version, "enclave_exec", args), McpCodeRefused, "Your team")
		env.tools.setReadFloor("", harness, sidecar.NewId(), errors.New("unreadable"))
		wantMcpError(t, env.callTool(conn, version, "enclave_exec", args), McpCodeRefused, "cannot verify")
	}
	host.check(t, env.runId, 0, 0, sidecar.HumanBashParams{})
	if env.network.runs.Tainted(env.runId) {
		t.Fatal("a refused command tainted its run")
	}
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.NewId(), nil)
	testEnvelopeOf(t, env.callTool(conn, version, "enclave_exec", isolated))
	host.check(t, env.runId, 1, 0, isolated)
}

// A command that ran while its session lost the gateway's handle prints nothing to it, and the answer says that it ran,
// so that its agent does not send it again. One that never ran keeps its own refusal.
func TestMcpFloorChangedWhileACommandRan(t *testing.T) {
	env := newTestToolEnvWith(t, addEnclaveTools)
	harness := env.claude.Process().Identity
	host := &testMcpFloorCommandNetwork{
		testMcpEnclaveCommandNetwork: &testMcpEnclaveCommandNetwork{fakeMcpToolNetwork: env.tools, id: env.networkId},
		after: func() {
			env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.Id{}, nil)
		},
	}
	env.daemon.hostNetwork(env.networkId, host)
	const version = "2026-07-28"
	conn := env.conn(version)
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.NewId(), nil)
	ran := sidecar.HumanBashParams{Command: "make deploy"}
	response := env.callTool(conn, version, "enclave_exec", ran)
	wantMcpError(t, response, McpCodeRefused, "the command ran")
	if strings.Contains(response.Error.Message, "Try again") || bytes.Contains(response.Result, []byte(McpUntrustedBegin)) ||
		bytes.Contains(response.Error.Data, []byte(McpUntrustedBegin)) {
		t.Fatalf("a command that ran answered %s %+v", response.Result, response.Error)
	}
	host.check(t, env.runId, 1, 0, ran)
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.NewId(), nil)
	wantMcpError(t, env.callTool(conn, version, "enclave_exec", sidecar.HumanBashParams{Command: "decline"}), McpCodeUnavailable, "declined")
}

// The connected services' stand-in, whose read ends as the floor changes.
type testMcpFloorServiceTools struct {
	*testMcpServiceTools
	after func()
}

func (self *testMcpFloorServiceTools) Call(ctx context.Context, env *sidecar.ServiceToolEnv, raw []byte) (*sidecar.HarnessToolResult, error) {
	answer, err := self.testMcpServiceTools.Call(ctx, env, raw)
	if self.after != nil {
		self.after()
	}
	return answer, err
}

// What a connected service answers a read is the person's own mail or calendar, so the floor refuses it, unread, to a
// session without the gateway's handle, whatever the service's own model rule. A write keeps its own gate: it still
// waits for the person's approval, and its answer names only what it did.
func TestMcpFloorHoldsAServicesAnswer(t *testing.T) {
	env, _, tools := newTestMcpServiceEnv(t, &sidecar.ServiceDefinition{ModelRule: sidecar.ServiceModelAny})
	floored := &testMcpFloorServiceTools{testMcpServiceTools: tools}
	mcpServiceToolsOf = func(call *McpCall) (mcpServiceTools, error) { return floored, nil }
	const version = "2025-06-18"
	conn := env.conn(version)
	harness := env.claude.Process().Identity
	read := map[string]any{"connection": "personal", "method": "GET", "path": "/calendar/v3/users/me/calendarList"}
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.Id{}, nil)
	wantMcpError(t, env.callTool(conn, version, sidecar.ServiceToolCall, read), McpCodeRefused, "turn Not private on")
	if tools.readCount != 0 || env.network.runs.Tainted(env.runId) {
		t.Fatalf("a refused read was made %d times", tools.readCount)
	}
	written := testEnvelopeOf(t, env.callTool(conn, version, sidecar.ServiceToolCall, map[string]any{"connection": "personal",
		"method": "POST", "path": "/calendar/v3/calendars/primary/events", "body": map[string]any{"summary": "Lunch with Bo"}}))
	if !bytes.Contains(written.Data, []byte(mcpServiceStatusApprovalPending)) {
		t.Fatalf("a write under the floor answered %s", written.Data)
	}
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.NewId(), nil)
	testEnvelopeOf(t, env.callTool(conn, version, sidecar.ServiceToolCall, read))
	floored.after = func() {
		env.tools.setReadFloor(sidecar.ComputeModelRuleFloor, harness, sidecar.Id{}, nil)
	}
	response := env.callTool(conn, version, sidecar.ServiceToolCall, read)
	wantMcpError(t, response, McpCodeRefused, "Your team")
	if tools.readCount != 2 || bytes.Contains(response.Result, []byte(McpUntrustedBegin)) {
		t.Fatalf("read %d times and answered %s", tools.readCount, response.Result)
	}
}

// The network as the daemon hands it to a hook, *sidecar.Sidecar there: it has a Harness, whose threads the test's own
// opening stands for, and answers no policy. The tools' view of it, which does, is the daemon's.
type testMcpHookThreadNetwork struct {
	*fakeMcpNetwork
}

func (self *testMcpHookThreadNetwork) Harness() (*sidecar.Harness, error) {
	return nil, sidecar.ErrHarnessThreadsUnavailable
}

// The open threads a session starts with are what threads_list reads, so its SessionStart hook hands them under the
// floor only to a harness that holds the gateway's handle, and never reads them for another.
func TestMcpFloorHoldsASessionsOpenThreads(t *testing.T) {
	env := newTestToolEnv(t)
	network := &testMcpHookThreadNetwork{fakeMcpNetwork: env.tools.fakeMcpNetwork}
	for _, given := range []any{network, &sidecar.Sidecar{}} {
		if _, ok := given.(McpToolNetwork); ok {
			t.Fatalf("a hook's %T answers the policy itself", given)
		}
	}
	const threads = "1 open thread here: renew the certificate"
	readCount, taintCount := 0, 0
	during := func() {}
	opened := hookThreadOpening
	hookThreadOpening = func(ctx context.Context, host ingestThreadHost, source sidecar.ThreadSource, limit int) (*sidecar.ThreadOpening, error) {
		readCount += 1
		during()
		return &sidecar.ThreadOpening{Count: 1, Context: threads}, nil
	}
	t.Cleanup(func() { hookThreadOpening = opened })
	run := &ingestRun{networkId: env.networkId, runId: env.runId,
		state: &ingestRunState{ThreadFolder: t.TempDir(), Harness: claudeHookHarness, SessionId: "tool session"}}
	event := &HookEvent{Harness: claudeHookHarness, HarnessEvent: "SessionStart", Kind: HookEventSessionStart, SessionId: "tool session",
		attached: &attachedRecordTarget{
			ingest: &Ingest{runs: map[restorePointKey]*ingestRun{{networkId: env.networkId, runId: env.runId}: run}},
			run:    run,
			taint: func(context.Context) error {
				taintCount += 1
				return nil
			},
			private: func(context.Context) error { return nil },
		}}
	pid := int64(env.claude.ShellChild("ur").Identity.Pid)
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeHook, Version: sidecar.Version, Harness: claudeHookHarness, Pid: pid, PeerPid: pid}
	caller := env.server.binder.callerProcessOf(hello)
	harness := env.claude.Process().Identity
	check := func(when string, given bool, reads int, taints int) {
		t.Helper()
		reply := env.server.contextAtHook(t.Context(), hello, network, env.networkId, caller, event, env.server.settings.Ingest.HookContextByteCount)
		if given != (reply != nil) || given && reply.Text != threads {
			t.Fatalf("%s: the session starts with %+v", when, reply)
		}
		if readCount != reads || taintCount != taints {
			t.Fatalf("%s: read %d times and tainted %d times, want %d and %d", when, readCount, taintCount, reads, taints)
		}
	}
	check("no floor", true, 1, 1)
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.Id{}, nil)
	check("TEE only", false, 1, 1)
	env.tools.setReadFloor(sidecar.ComputeModelRuleFloor, harness, sidecar.Id{}, nil)
	check("a Team's floor", false, 1, 1)
	env.tools.setReadFloor("", harness, sidecar.NewId(), errors.New("unreadable"))
	check("a rule not known", false, 1, 1)
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.NewId(), nil)
	check("TEE only through the gateway", true, 2, 2)
	during = func() {
		env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.Id{}, nil)
	}
	check("the handle lost while the threads were read", false, 3, 3)
}

// Every R tool the daemon lists and every ur:// resource it serves is refused to a session on the person's own plan,
// whatever family it belongs to (DESIGN-COMPUTE §47.6), before its arguments or its URI are looked at. Only skill_read
// answers, which gives the release's own text.
func TestMcpFloorHoldsEveryReadToolAndResource(t *testing.T) {
	const version = "2025-11-25"
	env := newTestEvsRepoEnv(t)
	env.server.settings.Support = sidecar.DefaultSupportSettings()
	env.server.settings.Support.ServiceEnabled = true
	catalog := NewDaemonMcpCatalog(env.server, nil)
	catalog.Install(env.server)
	resources := NewDaemonMcpResources(t.Context(), env.server)
	resources.Install()
	conn := env.conn(version)
	process := env.claude.Process().Identity
	uris := map[string]string{
		"ur://acl/grants": "", mcpSupportResourceUri: "", "ur://approval/{id}": McpApprovalUri(sidecar.NewId()),
		"ur://evs/{repo}/{+path}": McpEvsUri(env.general, "notes.md"), "ur://mail/{alias}": "ur://mail/dana",
		"ur://mail/{repo}/{month}/{message}": "ur://mail/" + env.general.String() + "/2026-12/" + sidecar.NewId().String(),
		"ur://record/{log}":                  "ur://record/" + sidecar.NewId().String(),
		"ur://record/{log}/{entry}":          "ur://record/" + sidecar.NewId().String() + "/" + sidecar.NewId().String(),
	}
	for _, floor := range []struct {
		rule sidecar.ComputeModelRule
		why  string
	}{{sidecar.ComputeModelRuleTeeOnly, "Not private is off"}, {sidecar.ComputeModelRuleFloor, "Your team allows models in a TEE or on your device"}} {
		env.tools.setReadFloor(floor.rule, process, sidecar.Id{}, nil)
		released := []string{}
		for _, tool := range catalog.sorted() {
			if tool.tier != McpTierRead {
				continue
			}
			if tool.release {
				released = append(released, tool.tool.Name)
				continue
			}
			response := env.callTool(conn, version, tool.tool.Name, map[string]any{})
			if response.Error == nil || response.Error.Code != McpCodeRefused || !strings.Contains(response.Error.Message, floor.why) {
				t.Errorf("%s under %s answered %s %+v", tool.tool.Name, floor.rule, response.Result, response.Error)
			}
		}
		if len(released) != 1 || released[0] != sidecar.HarnessToolSkillRead {
			t.Errorf("under %s these tools answer without the floor: %v", floor.rule, released)
		}
		for _, template := range resources.Templates() {
			uri, known := uris[template]
			if !known {
				t.Errorf("the resource family %s has no URI here", template)
				continue
			}
			if uri == "" {
				uri = template
			}
			response := conn.call("resources/read", map[string]any{"uri": uri})
			if response.Error == nil || response.Error.Code != McpCodeRefused || !strings.Contains(response.Error.Message, floor.why) {
				t.Errorf("%s under %s answered %s %+v", uri, floor.rule, response.Result, response.Error)
			}
		}
	}
}
