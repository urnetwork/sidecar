//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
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

// A name no enclave has, one that two have and an approval that did not come reach the agent in their own words, which
// hold no name.
func TestMcpEnclaveRefusalsReachTheAgent(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int64
		part string
	}{
		{err: sidecar.ErrEnclaveNameMissing, code: McpCodeInvalidArguments, part: "enclave_list names them"},
		{err: sidecar.ErrEnclaveNameAmbiguous, code: McpCodeFailedPrecondition, part: "more than one enclave has that name"},
		{err: sidecar.ErrApprovalDenied, code: McpCodeRefused, part: "not_approved"},
		{err: sidecar.ErrApprovalCancelled, code: McpCodeRefused, part: "not_approved"},
		{err: sidecar.ErrApprovalExpired, code: McpCodeRefused, part: "not_approved"},
		{err: sidecar.ErrApprovalSpent, code: McpCodeRefused, part: "not_approved"},
	} {
		answer := mcpWireError(mcpEnclaveError(fmt.Errorf("enclave studio: %w", c.err)))
		code, retryable := mcpErrorCode(t, answer)
		if code != c.code || retryable || !strings.Contains(answer.Error(), c.part) || strings.Contains(answer.Error(), "studio") {
			t.Errorf("%v answers %d, retryable %t: %q", c.err, code, retryable, answer)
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

// One live connection, one pending id and one current argument set.
// A missing, concurrent or disconnected wait never becomes a create.
func TestMcpEnclavePendingLaunch(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	server.settings.Mcp.SessionCallCount = 1
	start := func() *McpSession {
		return server.newSession(&sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp})
	}
	id, network, run := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	s := start()
	intent := sha256.Sum256([]byte("studio"))
	proof := &sidecar.EnclaveToolPending{}
	pending, err := s.beginEnclaveLaunch(sidecar.Id{}, network, run, intent)
	if pending != nil || err != nil {
		t.Fatal(err)
	}
	if !s.finishEnclaveLaunch(id, &mcpEnclaveWait{network: network, run: run, intent: intent, pending: proof}) {
		t.Fatal("wait not installed")
	}
	refuse := func(session *McpSession, key, n, r sidecar.Id, hash [sha256.Size]byte) {
		t.Helper()
		if _, err := session.beginEnclaveLaunch(key, n, r, hash); !errors.Is(err, sidecar.ErrApprovalRefused) {
			t.Fatal("used a different session or request", err)
		}
	}
	refuse(start(), id, network, run, intent)
	refuse(s, id, network, sidecar.NewId(), intent)
	refuse(s, id, sidecar.NewId(), run, intent)
	refuse(s, id, network, run, sha256.Sum256([]byte("other")))
	refuse(s, sidecar.NewId(), network, run, intent)
	refuse(s, sidecar.Id{}, network, run, intent)
	pending, err = s.beginEnclaveLaunch(id, network, run, intent)
	if pending != proof || err != nil {
		t.Fatal("lost exact wait", err)
	}
	refuse(s, id, network, run, intent)
	s.close()
	if s.finishEnclaveLaunch(id, &mcpEnclaveWait{network: network, run: run, intent: intent, pending: proof}) {
		t.Fatal("revived disconnected session")
	}
	refuse(s, id, network, run, intent)
	refuse(s, sidecar.Id{}, network, run, intent)
}

// Addition of the exact restriction preserves the argument digest.
// Missing restrictions are allowed on new calls only. A supplied
// empty restriction or a different reserve choice cannot match.
func TestMcpEnclavePendingArguments(t *testing.T) {
	var create, resume, changed mcpEnclaveCreate
	id := sidecar.NewId().String()
	if json.Unmarshal([]byte(`{"name":"studio","shape":"cpu-1"}`), &create) != nil ||
		json.Unmarshal([]byte(`{"shape":"cpu-1","approval_id":"`+id+`","name":"studio"}`), &resume) != nil ||
		json.Unmarshal([]byte(`{"shape":"cpu-1","approval_id":"`+id+`","name":"studio","reserve_month":false}`), &changed) != nil ||
		create.intent != resume.intent || create.intent == changed.intent || resume.ApprovalId != id || resume.Name != "studio" {
		t.Fatal("lost invocation fields")
	}
	var digits mcpEnclaveCreate
	if err := json.Unmarshal([]byte(`{"shape":"cpu-1","approval_id":"`+sidecar.ToolIdDigits(id)+`","name":"studio"}`), &digits); err != nil || digits.intent != create.intent {
		t.Fatal("the approval's id without dashes", err)
	}
	for _, bad := range []string{`""`, `"invalid"`, `null`} {
		var in mcpEnclaveStart
		if json.Unmarshal([]byte(`{"name":"studio","approval_id":`+bad+`}`), &in) == nil {
			t.Fatal("accepted bad restriction", bad)
		}
	}
}
