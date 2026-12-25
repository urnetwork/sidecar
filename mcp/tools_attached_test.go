//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/urnetwork/sidecar"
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
