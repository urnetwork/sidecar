//go:build !ios_extension && !sidecar_http

// The approvals key of the member's harness config (DESIGN-COMPUTE §27.10): auto or ask. Every leg that reads the file
// holds it against the versions passed over (models_member_unconfirmed.go), the page's Worker too, which decides nothing.

package sidecar

import (
	"encoding/json"
	"errors"
)

const (
	harnessApprovalsKey    = "approvals"
	safetyApprovalModeAuto = "auto"
	safetyApprovalModeAsk  = "ask"
)

// Parses exactly one switch in the format shared by the vault and the SDK.
func parseSafetyApprovalMode(raw []byte) (string, error) {
	object, err := parseHarnessJsonObject(raw, 0, len(raw))
	if err != nil || len(object.members) != 1 || object.members[0].key != "mode" {
		return "", errors.New("approvals needs one mode")
	}
	field := object.members[0]
	var mode string
	if err := json.Unmarshal(raw[field.valueStart:field.valueEnd], &mode); err != nil ||
		(mode != safetyApprovalModeAsk && mode != safetyApprovalModeAuto) {
		return "", errors.New("approvals mode must be ask or auto")
	}
	return mode, nil
}
