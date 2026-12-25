//go:build !ios_extension && !sidecar_http

// Whom an act that gives somebody more names (owner decision 1290; the access reader's X10). The question shows a person
// by the address of the server's member list, while the act names a member id, and the access policy's own table says
// which address belongs to which id. Neither side alone may put one person in another's place, so an act that gives a
// role or a right carries the address that was shown, and it is refused where the policy says otherwise:
//
//	not said          refused: the caller didn't say whom it showed
//	no address        goes on where the policy has none for this person either, and the plan says so; refused where it
//	                  has one, since then only the policy names this person
//	an address        refused where the policy gives it to somebody else, or gives this person only others
//
// Addresses are compared as the policy's table keeps them, in small letters. Taking a role or a right needs none.

package sidecar

import (
	"errors"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The access policy gives the address that was shown to somebody else, or gives this person another.
	ErrSidecarAddressDiffers = errors.New("the access rules have another address for this person than the one shown")
	// The act gives a person more, and doesn't say which address was shown for them.
	ErrSidecarAddressUnsaid = errors.New("the change doesn't say which address was shown for the person")
)

// The addresses the policy's table gives a member, in order; more than one says that it names them twice.
func (self *TeamAccessView) memberAddresses(memberId Id) []string {
	addresses := []string{}
	for address, addressId := range self.compiler.memberIds {
		if addressId == memberId {
			addresses = append(addresses, address)
		}
	}
	slices.Sort(addresses)
	return addresses
}

// The file header's rule for one person. Returns the address as it goes into a plan, empty for a person who has none.
func (self *TeamAccessView) checkAddress(memberId Id, addresses map[Id]string) (string, error) {
	said, found := addresses[memberId]
	if !found {
		return "", ErrSidecarAddressUnsaid
	}
	address, held := strings.ToLower(strings.TrimSpace(said)), self.memberAddresses(memberId)
	if address == "" {
		if len(held) != 0 {
			return "", ErrSidecarAddressDiffers
		}
		return "", nil
	}
	for known, knownId := range self.compiler.memberIds {
		if strings.ToLower(known) == address && knownId != memberId {
			return "", ErrSidecarAddressDiffers
		}
	}
	if len(held) != 0 && !slices.ContainsFunc(held, func(known string) bool { return strings.ToLower(known) == address }) {
		return "", ErrSidecarAddressDiffers
	}
	return address, nil
}

// checkAddress for each of memberIds, whom an act gives more. ErrTeamAccessNotHeld and its kin where this device can't
// read the policy's table: then nothing is given.
func (self *Sidecar) checkTeamAddresses(memberIds []Id, addresses map[Id]string) (map[Id]string, error) {
	checked := map[Id]string{}
	if len(memberIds) == 0 {
		return checked, nil
	}
	view, err := self.teamAccessView()
	if err != nil {
		return nil, err
	}
	for _, memberId := range memberIds {
		if checked[memberId], err = view.checkAddress(memberId, addresses); err != nil {
			return nil, err
		}
	}
	return checked, nil
}

// Whether a member may do more with the role after than with the one before: a right it adds, a vote among the Owners and
// Admins, or what an Owner alone may do.
func configRoleGivesMore(before bridge.MemberRole, after bridge.MemberRole) bool {
	return bridge.BuiltInRights(after)&^bridge.BuiltInRights(before) != 0 ||
		configAdminSignerRole(after) && !configAdminSignerRole(before) ||
		after == bridge.MemberRole_MEMBER_ROLE_OWNER && before != after ||
		configRoleInAdminSet(after) && !configRoleInAdminSet(before)
}
