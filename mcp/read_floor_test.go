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
	env.tools.setReadFloor("", harness, grant, errors.New("unreadable"))
	wantMcpError(t, read(), McpCodeRefused, "cannot verify")
	env.tools.setReadFloor(sidecar.ComputeModelRuleTeeOnly, harness, sidecar.Id{}, nil)
	wantMcpError(t, read(), McpCodeRefused, "turn TEE only off")
	lines := env.server.ReadRefusals(context.Background(), env.networkId)
	if len(lines) != 1 || !strings.Contains(lines[0], "claude relay") || !strings.Contains(lines[0], "turn TEE only off") || strings.Contains(lines[0], "private result") {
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
	wantMcpError(t, mailRead(), McpCodeRefused, "TEE only is on. Start it with ur claude")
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
