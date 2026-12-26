//go:build !ios_extension && !sidecar_http

// A person's access to the Team ended at once while they stay in it, or given back, from a browser (owner decision 1446,
// DESIGN §7.10). A removal that has to wait for the Team's admins offers it. The server does it alone and the log says
// nothing of it, so this device signs nothing. As a browser's removal (config_member_remove_browser.go) it goes out with
// the person's own sign-in, by a page this device doesn't trust: whom it is about, their role and whether this device's
// person may are read in the verified log, and the browser's key says yes each time, before anything is sent. Who may is
// who may remove them.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An access that ends or comes back, as its person is asked about it.
type MemberSuspension struct {
	MemberId Id
	// The access ends; else it comes back.
	Suspends bool
	Role     bridge.MemberRole
	// The address the page said for them, and whether the access policy's own table gives it to them.
	Address     string
	AddressHeld bool

	networkId Id
}

// Names all that the person is asked, for their yes.
func (self *MemberSuspension) Digest() string {
	suspensionHash := sha256.New()
	suspensionHash.Write([]byte("ur member suspension 1"))
	suspensionHash.Write(self.networkId.Bytes())
	suspensionHash.Write(self.MemberId.Bytes())
	for _, is := range []bool{self.Suspends, self.AddressHeld} {
		if is {
			suspensionHash.Write([]byte{1})
		} else {
			suspensionHash.Write([]byte{0})
		}
	}
	suspensionHash.Write(binary.BigEndian.AppendUint32(nil, uint32(self.Role)))
	suspensionHash.Write([]byte(self.Address))
	return hex.EncodeToString(suspensionHash.Sum(nil))
}

// What ending memberId's access does, or giving it back, whom the page calls address, "" where it knows none. It refuses
// whom PlanMemberRemoval refuses, by the same errors, and answers ErrMemberPlanNoMember for somebody whom nobody let in.
func (self *Sidecar) PlanMemberSuspension(memberId Id, address string, suspends bool) (*MemberSuspension, error) {
	identity, state, err := self.personActState(memberId)
	if err != nil {
		return nil, err
	}
	member := state.members[memberId]
	if member == nil {
		return nil, ErrMemberPlanNoMember
	}
	suspension := &MemberSuspension{MemberId: memberId, Suspends: suspends, Role: member.GetRole(), networkId: identity.NetworkId}
	if suspension.Address, suspension.AddressHeld, err = self.personAsked(memberId, address); err != nil {
		return nil, err
	}
	return suspension, nil
}

// Whose access ends or comes back, by the address that the signed policy has for them and not by the page's, the role they
// hold in the Team, and what they lose.
func (self *Sidecar) memberSuspensionFacts(shown *MemberSuspension) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		if shown.Suspends {
			facts.part(HarnessSaveWordMemberSuspended, "a person's access to the Team ends for now")
		} else {
			facts.part(HarnessSaveWordMemberRestored, "a person gets their access to the Team back")
		}
		facts.person(self.factsView(), shown.MemberId).role(HarnessSaveFactRole, teamAccessRoleName(shown.Role))
		if shown.Suspends {
			facts.word(ApprovalLineDetails, ApprovalLineDetails, HarnessSaveWordAccessEnds, "it ends now, on all their devices, and can be given back")
		}
	})
}

// Ends the access of the person of shown, or gives it back, as its digest names it: the browser's key confirms it, and then
// ask has the server do it, whose error is the answer. ErrMemberPlanChanged where it is about something else by now, before
// anything is sent.
func (self *Sidecar) SuspendMember(ctx context.Context, shown *MemberSuspension, ask func(ctx context.Context) error) error {
	digest := shown.Digest()
	still := func() error {
		now, err := self.PlanMemberSuspension(shown.MemberId, shown.Address, shown.Suspends)
		if err == nil && now.Digest() != digest {
			return ErrMemberPlanChanged
		}
		return err
	}
	if err := still(); err != nil {
		return err
	}
	if err := self.confirmTeamAct(ctx, []byte("ur member suspension 1 "+digest), func() []*ApprovalLine { return self.memberSuspensionFacts(shown) }); err != nil {
		return err
	}
	// their role or this person's can move while the key is asked
	if err := still(); err != nil {
		return err
	}
	return ask(ctx)
}
