//go:build !js && !ios && !android && !sdk_mobile_bind

// Antigravity's design-stage hook adapter (DESIGN §16.7, DESIGN-COMPUTE §7.12, QD-1592). The event discriminator
// and answer envelope await a locally specified schema. An unbindable input uses the daemon's process coverage
// gap, and no local answer is registered.

package mcp

import (
	"encoding/json"
	"slices"

	"github.com/urnetwork/sidecar"
)

const agyHookHarness = "agy"
const agyHookAdapterVersion = 1
const agyPreToolUse = "PreToolUse"

// The six command hooks named in the design.
var agyHookEvents = []string{"SessionStart", "PreInvocation", agyPreToolUse, "PostToolUse", "PostInvocation", "Stop"}

func init() {
	registerMcpHarness(mcpHarness{
		hook:              &agyHookAdapter{},
		installRefusal:    agyInstallRefusal,
		relayNamesHarness: true,
	})
}

// Reads the locally documented portion of an Antigravity payload.
type agyHookAdapter struct{}

func (self *agyHookAdapter) Harness() string { return agyHookHarness }
func (self *agyHookAdapter) Version() int    { return agyHookAdapterVersion }

// The design names SessionStart.
func (self *agyHookAdapter) ReportsSessionStart() bool { return true }

func (self *agyHookAdapter) Parse(payload []byte, ingest *sidecar.SidecarIngestSettings) (*HookEvent, error) {
	if _, err := readAgyHookInput(payload, ingest.HarnessConfigDepthCount); err != nil {
		return nil, err
	}
	return nil, hookPayloadError("event discriminator")
}

// The named transcript field and the conversation identifier named for SessionStart.
type agyHookInput struct {
	transcriptPath string
	conversationId string
}

// Reads exact field names with the existing bounded JSON reader. The known fields are single JSON strings.
func readAgyHookInput(payload []byte, maxDepth int) (agyHookInput, error) {
	if !json.Valid(payload) {
		return agyHookInput{}, hookPayloadError("json")
	}
	root, err := harnessParseJson(payload, maxDepth)
	if err != nil || root == nil || root.kind != harnessJsonObject {
		return agyHookInput{}, hookPayloadError("json object")
	}
	transcript, err := root.member("transcriptPath")
	if err != nil || transcript == nil || transcript.value.kind != harnessJsonString {
		return agyHookInput{}, hookPayloadError("transcriptPath")
	}
	input := agyHookInput{transcriptPath: transcript.value.text}
	conversation, err := root.member("conversationId")
	if err != nil || conversation != nil && conversation.value.kind != harnessJsonString {
		return agyHookInput{}, hookPayloadError("conversationId")
	}
	if conversation != nil {
		input.conversationId = conversation.value.text
	}
	return input, nil
}

// The decision specified for normalized event and tool names. Encoding it requires the vendor's answer envelope.
func agyHookDecision(eventName string, toolServer string, toolName string) string {
	if eventName == agyPreToolUse && toolServer == urMcpServerName && slices.ContainsFunc(mcpCatalogDesign, func(tool mcpCatalogDesignTool) bool {
		return tool.name == toolName && tool.tier == McpTierOutward
	}) {
		return "force_ask"
	}
	return ""
}
