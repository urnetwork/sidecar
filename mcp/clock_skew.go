//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A skewed device clock named in MCP's answers (DESIGN-MCP.md §51.27: "An MCP answer names clock_skew, with the measured
// offset and the fix"; CO-174, D-AG-36): while the device's measure has its clock wrong (the root's device_clock.go), a
// tool's answer that the call couldn't be served now, or failed, carries clock_skew in its data beside what it says:
//
//	{"clock_skew": {"device_ahead_ms": <device minus platform>, "fix": [the apps' approved words]}}
//
// The answer's code and constant message stay as they were, so an agent's handling of them is unchanged and nothing it
// already reads is hidden; the fix is urnetwork/localizations' device_clock_ahead or device_clock_behind with the
// duration in words, and on Linux and Windows device_clock_fix_dual_boot, never words of sidecar's own. A clock not
// known to be wrong adds nothing. The catalog's own answers (needs_enclave, not_available_yet) are about the catalog,
// not the platform, and carry none.

package mcp

import (
	"encoding/json"
	"errors"
	"runtime"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/urnetwork/sidecar"
)

// The data member that names a skewed clock.
const McpClockSkewMember = "clock_skew"

// What clock_skew carries.
type McpClockSkew struct {
	DeviceAheadMillis int64    `json:"device_ahead_ms"`
	Fix               []string `json:"fix"`
}

// err, a wire error, with clock_skew in its data where the device clock is wrong and err says the call couldn't be
// served now or failed; else err as it was.
func mcpWithClockSkew(err error) error {
	return mcpWithClockSkewOf(err, sidecar.CurrentDeviceClockSkew(), runtime.GOOS)
}

func mcpWithClockSkewOf(err error, skew sidecar.DeviceClockSkew, goos string) error {
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) || (wire.Code != McpCodeUnavailable && wire.Code != McpCodeFailed) {
		return err
	}
	fix := sidecar.DeviceClockMessages(skew, goos)
	if len(fix) == 0 {
		return err
	}
	data := map[string]json.RawMessage{}
	if 0 < len(wire.Data) && json.Unmarshal(wire.Data, &data) != nil {
		return err
	}
	if _, catalogAnswer := data["answer"]; catalogAnswer {
		return err
	}
	encoded, encodeErr := json.Marshal(&McpClockSkew{DeviceAheadMillis: skew.DeviceAheadMillis, Fix: fix})
	if encodeErr != nil {
		return err
	}
	data[McpClockSkewMember] = encoded
	joined, encodeErr := json.Marshal(data)
	if encodeErr != nil {
		return err
	}
	return &jsonrpc.Error{Code: wire.Code, Message: wire.Message, Data: joined}
}
