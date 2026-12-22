// Program approval kinds and the generic version-5 device action shape they share (QD-1675).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// Releases a frozen program through the owner's share page (DESIGN-COMPUTE §29.11).
	SidecarActionProgramShare SidecarActionKind = 28
	// Gives standing approval to a program's schedule (DESIGN-COMPUTE §29.10).
	SidecarActionProgramSchedule SidecarActionKind = 29
	// Evidence that this use rests on a schedule's own approval.
	ApprovalChannelStanding = protocol.ApprovalChannel_APPROVAL_CHANNEL_STANDING

	canonicalActionFieldDeviceAction = 90
)

// Holds a device action to what its approver sees and the hash of the body the effect takes (QD-1675).
func approvalDeviceActionCheck(action *protocol.DeviceActionFields, settings *CanonicalActionSettings) error {
	if strings.TrimSpace(action.GetTool()) == "" || strings.TrimSpace(action.GetTarget()) == "" ||
		strings.TrimSpace(action.GetTitle()) == "" {
		return fmt.Errorf("%w: a device action needs a tool, target and title", ErrCanonicalActionInvalid)
	}
	if len(action.GetBody()) > settings.DeviceActionBodyMaxByteCount {
		return fmt.Errorf("%w: a device action body of %d bytes", ErrCanonicalActionInvalid, len(action.GetBody()))
	}
	digest := sha256.Sum256(action.GetBody())
	if !bytes.Equal(action.GetBodySha256(), digest[:]) {
		return fmt.Errorf("%w: device action body_sha256 does not match its body", ErrCanonicalActionInvalid)
	}
	if slices.Contains(action.GetTaintReasons(), "") {
		return fmt.Errorf("%w: an empty taint reason", ErrCanonicalActionInvalid)
	}
	return nil
}

// Holds the stored action to one occurrence of each of the three fields. Protobuf merges repeated messages, and
// reflection omits scalars explicitly encoded with their default value.
func approvalDeviceActionStoredCheck(stored []byte) error {
	fields := map[protowire.Number]bool{}
	for len(stored) != 0 {
		number, _, size := protowire.ConsumeField(stored)
		if size < 0 {
			return fmt.Errorf("%w: device action: %v", ErrCanonicalActionInvalid, protowire.ParseError(size))
		}
		switch number {
		case canonicalActionFieldKind, canonicalActionFieldVersion, canonicalActionFieldDeviceAction:
		default:
			return fmt.Errorf("%w: field %d on a device action", ErrCanonicalActionInvalid, number)
		}
		if fields[number] {
			return fmt.Errorf("%w: repeated field %d on a device action", ErrCanonicalActionInvalid, number)
		}
		fields[number] = true
		stored = stored[size:]
	}
	return nil
}

// The approval renderer shows these fields in this order, each as untrusted
// text. The task itself is the entire body, leaving all 32 KiB available.
var approvalHarnessLabels = []string{
	"Harness", "Device", "Session", "Project", "Agent", "Model", "Effort", "Mode",
	"When busy", "Directory", "Read only", "Run", "Permissions", "Route review",
}

// The title every reviewed task's action stores, a part of its signed bytes: approvals signed over these words exist, so
// they stay as they are. A person reads approvalHarnessReviewWords in their place (DESIGN-MCP.md §51.13).
const approvalHarnessReviewTitle = "Task for an attached session"

// What a card shows for approvalHarnessReviewTitle.
const approvalHarnessReviewWords = "Task for a connected harness"

// Check the device-only kind-24 variant. Rule 17 is mandatory, including
// when the classifier would otherwise accept the run. No ordinary agent
// send can stand in for this action or supply a second recipient.
func approvalHarnessReviewCheck(action *protocol.CanonicalAction) error {
	invalid := fmt.Errorf("%w: incomplete connected harness review", ErrCanonicalActionInvalid)
	auto, device := action.GetAuto(), action.GetDeviceAction()
	if auto.GetBasis() != approvalComputeAutoBasisTaint || !slices.Contains(auto.GetRules(), approvalComputeAutoRuleHarnessRun) ||
		device.GetTitle() != approvalHarnessReviewTitle || len(device.GetTaintReasons()) == 0 ||
		!utf8.Valid(device.GetBody()) || len(bytes.TrimSpace(device.GetBody())) == 0 || bytes.IndexByte(device.GetBody(), 0) >= 0 ||
		len(device.GetLines()) != len(approvalHarnessLabels) {
		return invalid
	}
	if err := approvalComputeAutoCheck(SidecarActionTaintedSend, auto); err != nil {
		return err
	}
	fields := map[string]string{}
	for i, label := range approvalHarnessLabels {
		value, ok := strings.CutPrefix(device.GetLines()[i], label+" = ")
		if !ok || strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\x00\r\n") {
			return invalid
		}
		fields[label] = value
	}
	host, session, ok := strings.Cut(device.GetTarget(), "/")
	if !ok || len(host) != 2*recordIdByteCount || strings.Trim(host, "0123456789abcdef") != "" ||
		strings.Contains(session, "/") || session != fields["Session"] {
		return invalid
	}
	binary := fields["Harness"]
	model, known := strings.CutPrefix(fields["Model"], "harness/"+binary+"/")
	if !slices.Contains([]string{"claude", "codex", "agy", "grok", "gemini", "copilot"}, binary) || !known || model == "" || strings.Contains(model, "/") {
		return invalid
	}
	digest := fields["Route review"]
	if len(digest) != 2*sha256.Size || strings.Trim(digest, "0123456789abcdef") != "" {
		return invalid
	}
	if !slices.Contains([]string{"true", "false"}, fields["Read only"]) || !slices.Contains([]string{"auto", "queue", "new_session"}, fields["When busy"]) {
		return invalid
	}
	switch device.GetTool() {
	case "harness_run", "ur run":
		if fields["Mode"] != "1 request" || fields["Run"] != "new" {
			return invalid
		}
	case "harness_run_steer", "ur run steer":
		id := fields["Run"]
		if len(id) != 2*recordIdByteCount || strings.Trim(id, "0123456789abcdef") != "" ||
			!slices.Contains([]string{"2 steer", "3 follow_up"}, fields["Mode"]) {
			return invalid
		}
	default:
		return invalid
	}
	return nil
}

// Count the stored fields before protobuf can merge two different reviews.
// The only repeated values of DeviceActionFields are lines and taint reasons.
func approvalHarnessReviewStored(stored []byte) error {
	invalid := fmt.Errorf("%w: ambiguous stored connected harness review", ErrCanonicalActionInvalid)
	seen := map[protowire.Number]bool{}
	for len(stored) > 0 {
		number, kind, tag := protowire.ConsumeTag(stored)
		if tag < 0 || seen[number] {
			return invalid
		}
		seen[number] = true
		stored = stored[tag:]
		size := protowire.ConsumeFieldValue(number, kind, stored)
		if size < 0 {
			return invalid
		}
		switch number {
		case canonicalActionFieldKind, canonicalActionFieldVersion:
			if kind != protowire.VarintType {
				return invalid
			}
		case canonicalActionFieldDeviceAction, canonicalActionFieldAuto:
			if kind != protowire.BytesType {
				return invalid
			}
			body, n := protowire.ConsumeBytes(stored)
			if n < 0 {
				return invalid
			}
			nested := map[protowire.Number]bool{}
			for len(body) > 0 {
				field, _, used := protowire.ConsumeField(body)
				repeated := number == canonicalActionFieldDeviceAction && (field == 4 || field == 7)
				if used < 0 || nested[field] && !repeated {
					return invalid
				}
				nested[field] = true
				body = body[used:]
			}
		default:
			return invalid
		}
		stored = stored[size:]
	}
	return nil
}
