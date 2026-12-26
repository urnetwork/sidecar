//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Confirm both registrations and all accepted input names. A new operation,
// an answer capability or a choice of acting identity is a review change.
func TestAttachedToolsRegisterWithAdmission(t *testing.T) {
	catalog := NewDaemonMcpCatalog(newTestMcpServer(newFakeMcpDaemon(), sidecartest.NewFakeClock(sidecartest.DefaultClockStart())), nil)
	if err := checkMcpCatalog(catalog); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"harness_models":    {"model"},
		"harness_run":       {"harness", "model", "task", "effort", "on", "when_busy", "dir", "read_only"},
		"harness_run_wait":  {"run", "timeout", "timeout_ms"},
		"harness_run_steer": {"run", "text", "mode"},
		"harness_run_stop":  {"run"},
	}
	for _, registered := range catalog.sorted() {
		name := registered.tool.Name
		if !strings.HasPrefix(name, "harness_") {
			continue
		}
		fields, ok := want[name]
		if !ok {
			t.Fatal("unexpected session operation", name)
		}
		delete(want, name)
		read := name == "harness_models" || name == "harness_run_wait"
		acts := name == "harness_run" || name == "harness_run_steer"
		if registered.multiUse || registered.mayAct != acts || (registered.tier == McpTierRead) != read ||
			registered.tool.Annotations == nil || registered.tool.Annotations.ReadOnlyHint != read || !slices.Contains(mcpCatalogUnbuilt, name) {
			t.Fatalf("wrong scope or review state for %s", name)
		}
		schema, ok := registered.tool.InputSchema.(*jsonschema.Schema)
		if !ok || len(schema.Properties) != len(fields)+1 {
			t.Fatal(name, "schema")
		}
		for _, field := range append(fields, mcpNetworkArgumentName) {
			if schema.Properties[field] == nil {
				t.Fatal(name, field)
			}
		}
	}
	if len(want) > 0 {
		t.Fatal("missing registrations", want)
	}
	if _, err := mcpAttachedAuthorize(t.Context(), &McpCall{}, &sidecar.HarnessAuthorizeRequest{}); !errors.Is(err, sidecar.ErrAgentSendOutward) {
		t.Fatal("unbound approval", err)
	}
}

// A tool network whose gate answers every action with one outcome.
type testMcpRecordedNetwork struct {
	*fakeMcpToolNetwork
	outcome *sidecar.SidecarOutcome
}

func (self *testMcpRecordedNetwork) Authorize(ctx context.Context, action *sidecar.SidecarAction, decision *bridge.Signed) error {
	action.Outcome = self.outcome
	return nil
}

// Every way a tool files an action through the gate puts into its result that the action was done before the call, with
// when; an action done in the call says nothing of it.
func TestMcpResultSaysWhenItsActionWasDoneBefore(t *testing.T) {
	stored := &sidecar.StoredCanonicalAction{Bytes: []byte("a task"), Action: &protocol.CanonicalAction{
		Kind: uint32(sidecar.SidecarActionTaintedSend), DeviceAction: &protocol.DeviceActionFields{Tool: "harness_run_steer"}}}
	request := &sidecar.HarnessAuthorizeRequest{Kind: sidecar.SidecarActionTaintedSend, Action: stored, Uses: 1, Effect: &testMcpServiceEffect{},
		PolicyRisk: sidecar.SidecarRiskNormal, AgentAskedRisk: sidecar.SidecarRiskNormal}
	at := time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)
	for name, authorize := range map[string]func(call *McpCall) (*sidecar.SidecarOutcome, error){
		"attached": func(call *McpCall) (*sidecar.SidecarOutcome, error) {
			return mcpAttachedAuthorize(t.Context(), call, request)
		},
		"harness": func(call *McpCall) (*sidecar.SidecarOutcome, error) {
			return mcpHarnessAuthorize(call)(t.Context(), request)
		},
		"calendar": func(call *McpCall) (*sidecar.SidecarOutcome, error) {
			return mcpCalendarAuthorize(t.Context(), call, request)
		},
		"service": func(call *McpCall) (*sidecar.SidecarOutcome, error) {
			return mcpServiceAuthorize(t.Context(), call, request)
		},
	} {
		for want, recorded := range map[string]time.Time{"": {}, "2026-12-26T15:04:05Z": at} {
			outcome := &sidecar.SidecarOutcome{State: sidecar.ApprovalOutcomeDone, RecordedTime: recorded}
			call := &McpCall{RunId: sidecar.NewId(), Network: &testMcpRecordedNetwork{outcome: outcome}}
			if got, err := authorize(call); err != nil || got != outcome {
				t.Fatalf("%s: %+v, %v", name, got, err)
			}
			envelope, err := newMcpResult(call).envelope([]byte("{}"), 0)
			if err != nil || envelope.DoneBefore != want {
				t.Errorf("%s: the result says done before %q, not %q: %v", name, envelope.DoneBefore, want, err)
			}
		}
	}
}

// A tool that can act declares done_before in its result, and no other tool does.
func TestMcpToolsThatActDeclareDoneBefore(t *testing.T) {
	catalog := NewDaemonMcpCatalog(newTestMcpServer(newFakeMcpDaemon(), sidecartest.NewFakeClock(sidecartest.DefaultClockStart())), nil)
	for _, registered := range catalog.sorted() {
		schema, ok := registered.tool.OutputSchema.(*jsonschema.Schema)
		if !ok {
			t.Fatal(registered.tool.Name, "schema")
		}
		acts := registered.mayAct || registered.tier == McpTierOutward
		if declared := schema.Properties["done_before"] != nil; declared != acts {
			t.Errorf("%s: acts %t, done_before declared %t", registered.tool.Name, acts, declared)
		}
	}
}
