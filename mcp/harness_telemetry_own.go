//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A person's or a company's own telemetry of Claude Code stays (§16.18's harness OpenTelemetry; QD-822): Claude Code has
// one logs exporter, so ur's settings in its place would end theirs. Where its settings, or the environment it is
// started from, name any of an exporter's variables with other values than an install of ur writes, the install leaves
// them all, draws no pair, and says that the model calls are not recorded.
//
// Package-level functions are safe for concurrent use.

package mcp

import (
	"encoding/hex"
	"strings"
)

// What an install that leaves the person's own exporter says, one line.
const HarnessTelemetryOwnNote = "Claude Code has telemetry settings of its own, which stay as they are, so ur doesn't record its model calls."

// The variable that turns Claude Code's telemetry on, or off.
const claudeTelemetryEnableName = "CLAUDE_CODE_ENABLE_TELEMETRY"

// Whether env holds an exporter's settings that no install of ur wrote: Claude Code's telemetry turned on or off, or an
// exporter of OpenTelemetry's named. An install's are told by their endpoint on the loopback address and by their
// bearer, whichever pair they name.
func HarnessExporterOwn(env map[string]string) bool {
	set := false
	for name := range env {
		if name == claudeTelemetryEnableName || (strings.HasPrefix(name, "OTEL_") && strings.Contains(name, "EXPORTER")) {
			set = true
		}
	}
	if !set {
		return false
	}
	token, bearer := strings.CutPrefix(env["OTEL_EXPORTER_OTLP_HEADERS"], "Authorization="+harnessTelemetryBearerScheme)
	digits, err := hex.DecodeString(token)
	return !bearer || err != nil || len(digits) == 0 || !strings.HasPrefix(env["OTEL_EXPORTER_OTLP_ENDPOINT"], "http://"+harnessTelemetryHost+":")
}

// Whether a planned file as it stands holds an exporter of the person's own: its env block's variables, where the
// file is one ur would write its exporter's into.
func harnessFileExporterOwn(file *harnessFile, content []byte, maxDepth int) (bool, error) {
	hooks, ok := file.kind.(*harnessHooksFile)
	if !ok || !hooks.exporterEnv || len(content) == 0 {
		return false, nil
	}
	root, err := harnessParseJson(content, maxDepth)
	if err != nil {
		return false, err
	}
	variables := root.get("env")
	if variables == nil || variables.kind != harnessJsonObject {
		// the plan's own edit refuses an env that is no object
		return false, nil
	}
	env := map[string]string{}
	for _, member := range variables.members {
		value, err := harnessJsonValue(content, member.value)
		if err != nil {
			return false, err
		}
		text, _ := value.(string)
		env[member.key] = text
	}
	return HarnessExporterOwn(env), nil
}
