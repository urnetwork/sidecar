//go:build sidecar_testhooks && (darwin || linux) && !ios && !android && !ios_extension && !sdk_mobile_bind

package mcp

import (
	"encoding/json"

	"github.com/urnetwork/sidecar"
)

const (
	copilotHookHarness        = "copilot"
	copilotHookConfigVersion  = 1
	copilotHookAdapterVersion = 1
)

// The version 1 configuration's hooks (DESIGN §16.7). The design names the events in configuration only.
var copilotHookEvents = []string{
	"sessionStart",
	"userPromptSubmitted",
	"preToolUse",
	"postToolUse",
	"permissionRequest",
	"notification",
	"agentStop",
	"sessionEnd",
}

// The design gives no fields for event or session binding and names no transcript (QD-1592).
// The preToolUse ask response also awaits its wire format.
type copilotHookAdapter struct{}

var _ HookAdapter = (*copilotHookAdapter)(nil)

func (self *copilotHookAdapter) Harness() string { return copilotHookHarness }
func (self *copilotHookAdapter) Version() int    { return copilotHookAdapterVersion }

func (self *copilotHookAdapter) ReportsSessionStart() bool { return true }

// Checks input framing. An unbindable payload is ineligible for capture and approval evidence (QD-1590).
func (self *copilotHookAdapter) Parse(payload []byte, ingest *sidecar.SidecarIngestSettings) (*HookEvent, error) {
	if ingest == nil || int64(len(payload)) > ingest.PayloadByteCount {
		return nil, hookPayloadError("payload size")
	}
	if !json.Valid(payload) {
		return nil, hookPayloadError("json")
	}
	root, err := harnessParseJson(payload, ingest.HarnessConfigDepthCount)
	if err != nil || root == nil || root.kind != harnessJsonObject {
		return nil, hookPayloadError("json object")
	}
	return nil, hookPayloadError("event and session binding schema")
}
