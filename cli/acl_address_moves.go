// What ur says of the addresses of a Team's devices where its roles have ranges (sidecar's TeamAddressMovesAnswer; §17.4's
// Role ranges): whether an address moves with its device's role, who has to update first, and, before a change's
// question, that the save lets addresses move for good and which devices move by it. ur acl role, ur acl push and every
// change ur acl makes by edits say the same.

package cli

import (
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The lines, none where there is nothing to say. planned is a change's plan, whose save lets addresses move where every
// device is ready.
func (self *urTeamNames) addressMoveLines(moves *sidecar.TeamAddressMovesAnswer, planned bool) []string {
	if moves == nil {
		return nil
	}
	lines := []string{}
	add := func(format string, args ...any) {
		lines = append(lines, sidecar.ApprovalPrintable(fmt.Sprintf(format, args...)))
	}
	stay := false
	switch {
	case moves.State == sidecar.TeamAddressMovesOn:
	case moves.State == sidecar.TeamAddressMovesReady && planned:
		add("From this save on, a device's address moves with its role. That can't be turned off again.")
	case moves.State == sidecar.TeamAddressMovesReady:
		add("A device keeps the address it has until the next change of a role, which lets addresses move with roles.")
	case len(moves.Devices) == 0:
		stay = true
		add("A device keeps the address it has. Addresses move with roles once an Owner or Admin changes a role and every device of the team is up to date.")
	default:
		stay = true
		devices := make([]string, 0, len(moves.Devices)+1)
		for _, sidecarId := range moves.Devices {
			devices = append(devices, self.device(sidecarId))
		}
		if moves.DevicesMore {
			devices = append(devices, "and more")
		}
		add("A device keeps the address it has until these are updated: %s", strings.Join(devices, ", "))
	}
	if !planned || len(moves.Moving) == 0 {
		return lines
	}
	if stay {
		add("By these rules other addresses are due, and nothing moves yet:")
	} else {
		add("These devices change their address, and their connections start again:")
	}
	for _, move := range moves.Moving {
		if move == nil {
			continue
		}
		to := "an address outside the roles' ranges"
		if move.Range != "" {
			to = "an address in " + move.Range
		}
		line := fmt.Sprintf("  %s: %s to %s", self.device(move.SidecarId), move.Address, to)
		if move.Waits && !stay {
			line += ", once it can have one"
		}
		add("%s", line)
	}
	if more := moves.MovingCount - len(moves.Moving); 0 < more {
		add("  and %d more", more)
	}
	return lines
}

// What a role's list of devices adds to one whose address lies outside the role's range.
func urAclOutsideRangeText(moves *sidecar.TeamAddressMovesAnswer) string {
	if moves != nil && moves.State == sidecar.TeamAddressMovesOn {
		return "its address is from before the role had its range, and moves once the device is on and the range has room"
	}
	return "its address is from before the role had its range"
}

// Prints them.
func (self *urCli) printAclAddressMoves(names *urTeamNames, moves *sidecar.TeamAddressMovesAnswer, planned bool) {
	for _, line := range names.addressMoveLines(moves, planned) {
		self.printf("%s\n", line)
	}
}
