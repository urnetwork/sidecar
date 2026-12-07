//go:build !js && !ios && !android && !sdk_mobile_bind

// Gemini CLI's design-only hook adapter (QD-1592). The session and event identifiers and answer encoding are
// unspecified. The adapter cannot bind or answer an event and has no registry entry.

package mcp

import (
	"encoding/json"

	"github.com/urnetwork/sidecar"
)

// Gemini CLI's proposed hook identifier.
const geminiHookHarness = "gemini"

// Hook event names from §16.7, separate from their still unspecified representation in a payload or config.
var geminiDesignHookEvents = []string{
	"SessionStart", "BeforeAgent", "BeforeModel", "BeforeTool",
	"AfterTool", "AfterModel", "AfterAgent", "SessionEnd",
}

// The field of a Gemini hook payload named in §16.7.
type geminiHookDraftPayload struct {
	TranscriptPath string `json:"transcript_path"`
}

// Reads the documented field as data without opening a transcript or interpreting other fields.
func readGeminiHookDraft(payload []byte) (*geminiHookDraftPayload, error) {
	var decoded *geminiHookDraftPayload
	if err := json.Unmarshal(payload, &decoded); err != nil || decoded == nil {
		return nil, hookPayloadError("json")
	}
	return decoded, nil
}

// The unregistered design revision of Gemini CLI's hook adapter.
type geminiHookDraftAdapter struct{}

// The proposed hook identifier.
func (*geminiHookDraftAdapter) Harness() string { return geminiHookHarness }

// Version zero denotes the design revision.
func (*geminiHookDraftAdapter) Version() int { return 0 }

// Gemini CLI names a session-start hook in §16.7.
func (*geminiHookDraftAdapter) ReportsSessionStart() bool { return true }

// Refuses attribution so a future admitted hook uses the ordinary unbound-payload coverage path.
func (*geminiHookDraftAdapter) Parse(payload []byte, _ *sidecar.SidecarIngestSettings) (*HookEvent, error) {
	if _, err := readGeminiHookDraft(payload); err != nil {
		return nil, err
	}
	return nil, hookPayloadError("Gemini session and event identity schema is unavailable")
}

var _ HookAdapter = (*geminiHookDraftAdapter)(nil)
