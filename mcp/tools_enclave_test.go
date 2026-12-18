//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The actual MCP call path refuses before resolving a target. A
// process can neither answer the person's dialog nor request one.
func TestMcpEnclaveStopRefusedTainted(t *testing.T) {
	env := newTestToolEnvWith(t, addEnclaveTools)
	const version = "2026-07-28"
	conn := env.conn(version)
	if err := env.network.runs.Taint(t.Context(), env.runId, sidecar.RunTaintWebTool); err != nil {
		t.Fatal(err)
	}
	reply := env.callTool(conn, version, "enclave_stop", map[string]any{"name": "studio"})
	if reply.Error == nil || reply.Error.Code != McpCodeRefused || !strings.Contains(reply.Error.Message, "ur enclave stop") || !strings.Contains(reply.Error.Message, "app") {
		t.Fatal("missing stop refusal", reply.Error)
	}
}

// An approved provider name is the only variable that can enter
// the local remediation. No selected URL, label or unvalidated option.
func TestMcpEnclaveDisclosureRequired(t *testing.T) {
	for _, id := range []string{"enclave:cathedral", "enclave:bad;option", "mail:ignored"} {
		refusal := mcpEnclaveError(&sidecar.DisclosureRequiredError{Id: id, Scope: sidecar.ComputeDisclosureScopePerson})
		var reply *McpError
		if !errors.As(refusal, &reply) || reply.Code != McpCodeRefused || reply.Retryable || !strings.HasPrefix(reply.Message, "disclosure_required") ||
			strings.Contains(reply.Message, "bad;option") || strings.Contains(reply.Message, "ur disclosures ack enclave:cathedral") != (id == "enclave:cathedral") {
			t.Fatal(refusal)
		}
	}
}

// A synthetic core presents the same complete command through the
// real daemon authorization adapter, which remains pending.
func TestMcpEnclaveExecKind24WhenEgressNotNone(t *testing.T) {
	env := newTestToolEnvWith(t, addEnclaveTools)
	gate := &testMcpServiceGate{approvalId: sidecar.NewId()}
	if err := env.network.runs.Taint(t.Context(), env.runId, sidecar.RunTaintWebTool); err != nil {
		t.Fatal(err)
	}
	agent := sidecar.NewId()
	call := &McpCall{Network: &testMcpServiceNetwork{fakeMcpToolNetwork: env.tools, gate: gate}, NetworkId: env.networkId, RunId: env.runId,
		Session: &McpSession{networkIdAgentIds: map[sidecar.Id]sidecar.Id{env.networkId: agent}}}
	fields := &protocol.SendFields{Text: `{"command":"synthetic","timeout":120}`, Cwd: "/fixture", Stdin: "test", TargetMemberId: sidecar.NewId().Bytes()}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(b)
	stored, err := sidecar.NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(sidecar.SidecarActionTaintedSend),
		Tool: "enclave_exec", Subject: sidecar.NewId().Bytes(), Send: fields, BodySha256: digest[:], TaintReasons: []string{string(sidecar.RunTaintWebTool)},
		Enclave:    &protocol.EnclaveFields{EnclaveId: sidecar.NewId().Bytes(), Name: "studio", Incarnation: 1, Shape: "cpu-1", Provider: "cathedral"},
		EgressMode: uint32(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO), Auto: sidecar.SafetyAutoFields(sidecar.SidecarActionTaintedSend, &sidecar.SafetyAutoFacts{Text: fields.Text}, nil)})
	if err != nil {
		t.Fatal(err)
	}
	req := &sidecar.HarnessAuthorizeRequest{Kind: sidecar.SidecarActionTaintedSend, Action: stored, Uses: 1, Effect: &testMcpServiceEffect{}, PolicyRisk: sidecar.SidecarRiskNormal, AgentAskedRisk: sidecar.SidecarRiskNormal}
	_, err = mcpEnclaveCommandApproval(t.Context(), call, req)
	var pending *sidecar.ApprovalPendingError
	actions := gate.filed()
	if !errors.As(err, &pending) || len(actions) != 1 || actions[0].Kind != sidecar.SidecarActionTaintedSend || actions[0].AgentId == nil ||
		*actions[0].AgentId != agent || !bytes.Equal(actions[0].Canonical, stored.Bytes) {
		t.Fatal("missing gate", err)
	}
	req.Uses++
	if _, err := mcpEnclaveCommandApproval(t.Context(), call, req); err == nil || len(gate.filed()) != 1 {
		t.Fatal("repeat grant")
	}
	create := env.catalog.tools["enclave_create"]
	raw, err := json.Marshal(create.tool.InputSchema)
	if err != nil || bytes.Contains(raw, []byte("role")) || create.tier != McpTierOutward || !env.catalog.tools["enclave_exec"].mayAct {
		t.Fatal("tool declaration", err)
	}
}
