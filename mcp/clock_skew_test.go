//go:build !js && !ios && !android && !sdk_mobile_bind

// A skewed clock named in MCP's answers (DESIGN-MCP.md §51.27; D-AG-36): an unavailable or failed answer carries
// clock_skew with the offset and the apps' approved fix beside its own data, its code and message unchanged; a clock
// not known to be wrong, another code and the catalog's own answers carry none.

package mcp

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/urnetwork/sidecar"
)

func TestMcpAnswersNameASkewedClock(t *testing.T) {
	wrong := sidecar.DeviceClockSkew{Known: true, Wrong: true, DeviceAheadMillis: (8 * time.Hour).Milliseconds()}
	unavailable := errMcpSupportUnavailable.wire()
	named := mcpWithClockSkewOf(unavailable, wrong, "linux")
	wire, ok := named.(*jsonrpc.Error)
	if !ok || wire.Code != McpCodeUnavailable || wire.Message != unavailable.Message {
		t.Fatalf("the answer: %+v", named)
	}
	data := struct {
		Retryable bool          `json:"retryable"`
		ClockSkew *McpClockSkew `json:"clock_skew"`
	}{}
	if err := json.Unmarshal(wire.Data, &data); err != nil {
		t.Fatal(err)
	}
	if !data.Retryable || data.ClockSkew == nil || data.ClockSkew.DeviceAheadMillis != wrong.DeviceAheadMillis ||
		len(data.ClockSkew.Fix) != 2 || data.ClockSkew.Fix[0] != "This device's clock is 8 hours ahead. Turn on setting the date and time automatically, then connect again." ||
		data.ClockSkew.Fix[1] != sidecar.DeviceClockDualBootText {
		t.Fatalf("the data: %s", wire.Data)
	}

	if got := mcpWithClockSkewOf(unavailable, sidecar.DeviceClockSkew{Known: true, DeviceAheadMillis: 1000}, "linux"); got != error(unavailable) {
		t.Errorf("a right clock is named: %+v", got)
	}
	refused := errMcpHarnessUnknownRun.wire()
	if got := mcpWithClockSkewOf(refused, wrong, "linux"); got != error(refused) {
		t.Errorf("a refusal is named: %+v", got)
	}
	answer := mcpHarnessNotAvailableYet(mcpToolHarnessRun, "M14")
	if got := mcpWithClockSkewOf(answer, wrong, "linux"); got != answer {
		t.Errorf("the catalog's answer is named: %+v", got)
	}
}
