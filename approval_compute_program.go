// Program approval kinds and the generic version-5 device action shape they share (QD-1675).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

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
