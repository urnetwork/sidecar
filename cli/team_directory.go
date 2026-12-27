// The Team's member list as the server keeps it (GET /network/members), a page a command (QD-1162): each page past the
// first is a command of its own, which the person allows in the browser as they did the first, and whose body names the
// member_id it reads after and nothing else, so nobody's address leaves this computer.
//
// It's the second source of whose address is whose. The access policy's own table is written by whoever may edit the
// rules, so an act that gives somebody a role or a right names the address from here, and the core refuses it where the
// two differ (sidecar.ErrSidecarAddressDiffers).

package cli

import (
	"context"
	"errors"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// One person of the list.
type urTeamMember struct {
	MemberId sidecar.Id `json:"member_id"`
	Email    string     `json:"email"`
	Pending  bool       `json:"pending"`
}

// Reads the list page by page into found, until enough says that nothing more is wanted, the list ends or the settings'
// AclMemberPageCount is read. next is told of each further page before its authorization. True where more follow. Each
// sign-in must be for network, the one whose people the caller asks about (cmd_admin_same_network.go).
func (self *urCli) readTeamMembers(ctx context.Context, options docopt.Opts, network *urAdminNetwork, found func(member *urTeamMember) error, enough func() bool, next func(pages int, after sidecar.Id)) (bool, error) {
	after := sidecar.Id{}
	more := false
	for page := 0; page < self.settings.AclMemberPageCount; page += 1 {
		if 0 < page {
			next(page, after)
		}
		command, err := urAdminMembersPageCommand(after)
		if err != nil {
			return false, err
		}
		roster := struct {
			Members []*urTeamMember `json:"members"`
			More    bool            `json:"more"`
		}{}
		if err := urAdminRunOn(ctx, self, options, command, network, &roster); err != nil {
			return false, err
		}
		for _, member := range roster.Members {
			// a zero id included: none sorts after the cursor, and a page read again holds the cursor's own
			if member == nil || member.MemberId.Cmp(after) <= 0 {
				return false, errors.New("the member directory answered a page out of member_id order")
			}
			after = member.MemberId
			member.Email = strings.ToLower(member.Email)
			if err := found(member); err != nil {
				return false, err
			}
		}
		more = roster.More
		if enough() || !more {
			break
		}
		if len(roster.Members) == 0 {
			return false, errors.New("the member directory said more members follow a page that held none")
		}
	}
	return more, nil
}
