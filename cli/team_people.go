// People whom a command names, by the server's member list (team_directory.go).

package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

type urTeamPeople struct {
	// of the addresses that were asked for, in their order
	memberIds []sidecar.Id
	// the list's address of each person found, "" where it has none; nobody who isn't in the list
	addresses map[sidecar.Id]string
}

// Who a member_id or an address is. A member_id is taken as it stands, an address is found by the list.
func urTeamMemberOf(text string) (memberId sidecar.Id, email string, err error) {
	if memberId, err := sidecar.ParseId(text); err == nil {
		return memberId, "", nil
	}
	if !strings.Contains(text, "@") {
		return sidecar.Id{}, "", fmt.Errorf("a person is named by an address or a member_id: %q", text)
	}
	return sidecar.Id{}, strings.ToLower(text), nil
}

// Reads the server's list for the people whom emails name, and for the addresses of ids and of others. One of the first two
// who isn't in the list, or whose address it has twice, is refused; one of others may be gone from it. The list is that of
// the network that --network names, or that this folder or the daemon chooses, and a sign-in for another reads none.
func (self *urCli) readTeamPeople(ctx context.Context, options docopt.Opts, emails []string, ids []sidecar.Id, others []sidecar.Id) (*urTeamPeople, error) {
	people := &urTeamPeople{addresses: map[sidecar.Id]string{}}
	byEmail := map[string]sidecar.Id{}
	missing := func() []string {
		left := []string{}
		for _, email := range emails {
			if _, found := byEmail[email]; !found {
				left = append(left, email)
			}
		}
		for _, id := range ids {
			if _, found := people.addresses[id]; !found {
				left = append(left, "member "+id.String())
			}
		}
		return left
	}
	found := func() bool {
		return len(missing()) == 0 && !slices.ContainsFunc(others, func(id sidecar.Id) bool {
			_, found := people.addresses[id]
			return !found
		})
	}
	if found() {
		return people, nil
	}
	network, err := self.adminNetwork(ctx, urOptionString(options, "--network"), true)
	if err != nil {
		return nil, err
	}
	self.printf("Your browser asks for a yes first: the team's member list says whose address is whose. Sign in to this team there.\n")
	more, err := self.readTeamMembers(ctx, options, network, func(member *urTeamMember) error {
		// somebody who isn't let in yet is named by member_id alone, as a waiting change names them
		named := !member.Pending && slices.Contains(emails, member.Email)
		if !named && !slices.Contains(ids, member.MemberId) && !slices.Contains(others, member.MemberId) {
			return nil
		}
		if named {
			if _, twice := byEmail[member.Email]; twice {
				return fmt.Errorf("the member list has more than one person with the address %s", sidecar.ApprovalPrintable(member.Email))
			}
			byEmail[member.Email] = member.MemberId
		}
		people.addresses[member.MemberId] = member.Email
		return nil
	}, found, func(pages int, after sidecar.Id) {
		self.printf("not everybody is on the first %d pages of the list: the next one needs a yes of its own\n", pages)
	})
	if err != nil {
		return nil, err
	}
	if left := missing(); len(left) != 0 {
		who := sidecar.ApprovalPrintable(strings.Join(left, ", "))
		if more {
			return nil, fmt.Errorf("not found on the %d pages of the member list that ur reads: %s", self.settings.AclMemberPageCount, who)
		}
		return nil, fmt.Errorf("not in the team that you signed in to in the browser, or not let in yet: %s", who)
	}
	for _, email := range emails {
		people.memberIds = append(people.memberIds, byEmail[email])
	}
	return people, nil
}

// How somebody is named: by the server's list where it was read for them, and by the rules' own table only where it
// wasn't, which is then said, since anybody who edits the rules could have written that. addresses is nil where no list was
// read. The member id always stands beside the name.
func (self *urTeamNames) asked(memberId sidecar.Id, addresses map[sidecar.Id]string) string {
	who := ", member " + memberId.String()
	switch address, found := addresses[memberId]; {
	case address != "":
		return address + who
	case found:
		return "somebody with no address in the member list" + who
	case addresses != nil:
		return "somebody who isn't in the member list" + who
	case self.emails[memberId] != "":
		return self.emails[memberId] + " by the access rules" + who
	}
	return "member " + memberId.String()
}
