//go:build !ios_extension && !sidecar_http

// A person's removal from a browser (DESIGN §7.5, §7.10): the same two halves as an app's, the server's denial and the
// MemberRevoke, by a device that holds no sign-in. The page sends the denial with the person's own, so this device trusts
// neither the page nor the server for whom it removes:
//
//	plan     PlanMemberRemoval reads the verified log alone: who the person is, their role, what their removal ends, how
//	         many sign, and whether this device's person may. The address is the page's word, held to the access policy's
//	         table (identity_team_address.go): one that the table gives to somebody else is refused, and one it doesn't
//	         have says so
//	keys     a removal that would take a shared inbox's keys or the Team record's along, or what was moved into a repo, is
//	         held as an app's is, until the person says yes to that too (config_inbox_keys.go)
//	order    the browser's key says yes to the statements themselves, each time; then the plan is read once more; then
//	         this device signs, what api asks for (identity_member_act.go) and the MemberRevoke, which it keeps to itself;
//	         then the denial goes out with the first; then the second is filed. Without the yes nothing is signed or sent
//	owed     what was asked of the server is kept first. A browser that closes between the denial and the filing finds
//	         it at its next start (MemberRemovalsOwed), and so does one that never heard the answer. It is asked and signed
//	         as any removal is, with another yes: the server then says that the person is gone already
//	left     so is one that somebody else began, or the company's directory: the page passes on whom the server lists
//	         (MemberRemovalsLeft)
//
// A person whom the log doesn't hold yet, who joined and whom nobody let in, has nothing to file there: what api asks for
// is all that is signed.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The server was asked, and nobody knows whether it did it. What a caller's request answers wraps it.
	ErrMemberAnswerUnknown = errors.New("it isn't known whether the server did this")
	// The server denied the person, and this device's signature is still missing.
	ErrMemberRemovalOwed = errors.New("the person has no access any more, and their removal still has to be signed")
)

// One an asked removal, by the member's id.
const (
	memberRemovalOwedPrefix  = "member-removal/"
	memberRemovalOwedVersion = 1
)

// A removal as its person is asked about it.
type MemberRemoval struct {
	MemberId Id
	// What it signs; nil for a person whom the log doesn't hold, who has nothing to sign.
	Plan *MemberRevokePlan
	// The address the page said for them, and whether the access policy's own table gives it to them.
	Address     string
	AddressHeld bool

	networkId Id
}

// Names all that the person is asked, for their yes: another plan or another address is another removal. The keys that it
// may take along are no part of it, since one that comes in meanwhile makes it no other removal: they have a yes of their
// own.
func (self *MemberRemoval) Digest() string {
	planId, held := "", byte(0)
	if self.Plan != nil {
		planId = self.Plan.PlanId()
	}
	if self.AddressHeld {
		held = 1
	}
	removalHash := sha256.New()
	removalHash.Write([]byte("ur member removal 1"))
	removalHash.Write(self.networkId.Bytes())
	removalHash.Write(self.MemberId.Bytes())
	for _, text := range []string{planId, self.Address} {
		removalHash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(text))))
		removalHash.Write([]byte(text))
	}
	removalHash.Write([]byte{held})
	return hex.EncodeToString(removalHash.Sum(nil))
}

// What keeps signerMemberId's device signerId from removing memberId: the log's own rule for one signature
// (configCheckMemberRevoke), and the server's, which has somebody who manages the Team removed by an Owner alone. nil
// for nothing.
func (self *ConfigState) removalRefusal(signerId Id, signerMemberId Id, memberId Id, timeMs int64) error {
	signers := []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: signerId}}
	member, signer := self.members[memberId], self.members[signerMemberId]
	if signer == nil || signerMemberId == memberId {
		return ErrSidecarApprovalAuthority
	}
	if self.memberManages(memberId) {
		owners := 0
		for _, other := range self.members {
			if other.GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER {
				owners += 1
			}
		}
		switch {
		case !configRoleAdmitsMembers(signer.GetRole()):
			return ErrSidecarApprovalAuthority
		case member.GetRole() == bridge.MemberRole_MEMBER_ROLE_OWNER && owners == 1:
			return ErrSidecarRoleLastOwner
		case signer.GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER:
			return ErrSidecarRoleOwner
		case len(self.countedAt(signers, ConfigTargets{MemberIds: []Id{memberId}}, timeMs)) == 0:
			return ErrSidecarApprovalAuthority
		}
		return nil
	}
	if _, may := self.anyMemberDevice(signers, timeMs, func(_ Id, ownId Id, _ bridge.MemberRole) bool {
		if member == nil {
			// nobody let them in: whoever may let a person in may refuse them too
			return self.roleGives(ownId, memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
		}
		return self.roleRemoves(ownId, memberId)
	}); !may {
		return ErrSidecarApprovalAuthority
	}
	return nil
}

// What removing memberId does, whom the page calls address, "" where it knows none: then the access policy's is shown,
// where it has one. ErrSidecarApprovalAuthority where
// this device's person may not remove them, ErrSidecarRoleOwner where only an Owner may, ErrSidecarRoleLastOwner for the
// last one, and ErrSidecarAddressDiffers where the access policy calls them something else. Its plan names the shared
// inboxes whose keys may go with them, having waited a moment for those on their way to this device.
func (self *Sidecar) PlanMemberRemoval(ctx context.Context, memberId Id, address string) (*MemberRemoval, error) {
	removal, err := self.planMemberRemoval(memberId, address)
	if err != nil || removal.Plan == nil {
		return removal, err
	}
	planId := removal.Plan.PlanId()
	if removal.Plan, err = self.PlanMemberRevokeWithKeys(ctx, memberId); err != nil {
		return nil, err
	}
	if removal.Plan.PlanId() != planId {
		return nil, ErrMemberPlanChanged
	}
	return removal, nil
}

// PlanMemberRemoval as the log alone tells it, with no word on the keys.
func (self *Sidecar) planMemberRemoval(memberId Id, address string) (*MemberRemoval, error) {
	identity, state, err := self.personActState(memberId)
	if err != nil {
		return nil, err
	}
	removal := &MemberRemoval{MemberId: memberId, networkId: identity.NetworkId}
	if removal.Address, removal.AddressHeld, err = self.personAsked(memberId, address); err != nil {
		return nil, err
	}
	if state.members[memberId] != nil {
		if removal.Plan, err = self.PlanMemberRevoke(memberId); err != nil {
			return nil, err
		}
	}
	return removal, nil
}

// This device, and the log as it verified it, where its person may remove memberId.
func (self *Sidecar) personActState(memberId Id) (*SidecarIdentity, *ConfigState, error) {
	identity := self.currentIdentity()
	own, held := self.OwnMemberId()
	if identity == nil || !held {
		return nil, nil, ErrSidecarApprovalAuthority
	}
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, nil, err
	}
	if err := state.removalRefusal(identity.SidecarId, own, memberId, max(state.timeMs, self.statementTime().UnixMilli())); err != nil {
		return nil, nil, err
	}
	return identity, state, nil
}

// The address that a question about memberId shows, whom the page calls address, and whether the access policy's own table
// gives it to them.
func (self *Sidecar) personAsked(memberId Id, address string) (string, bool, error) {
	if address != sidecarClaimText(address, sidecarAdmissionEmailCharacterCount) {
		// the question would show another text than the one that is checked
		return "", false, ErrSidecarAddressDiffers
	}
	view, err := self.teamAccessView()
	if err != nil {
		return "", false, err
	}
	known := view.memberAddresses(memberId)
	if address == "" && len(known) != 0 {
		// the page lists no such person any more, and the question names them by the policy
		address = known[0]
	}
	if address, err = view.checkAddress(memberId, map[Id]string{memberId: address}); err != nil {
		return "", false, err
	}
	return address, slices.ContainsFunc(known, func(each string) bool { return strings.EqualFold(each, address) }), nil
}

// Removes the person of shown as its digest names it: the browser's key confirms it, this device signs, deny has the server
// deny them with statement, what the server asks for, and the MemberRevoke is filed. deny answers nil once they are denied,
// also where they were before, and wraps ErrMemberAnswerUnknown where nobody knows; any other error says that nothing was
// done. ErrMemberPlanChanged where the removal does something else by now, before anything is signed.
// ErrMemberRemovalOwed where the denial stands and the MemberRevoke doesn't. A removal that would lose the keys of a shared
// inbox is an *InboxKeysError, with nothing asked or signed, unless loseInboxes says that the person read which ones shown
// names and removes them all the same. The MemberRevocation is nil for a person who had nothing to file.
func (self *Sidecar) RemoveMember(ctx context.Context, shown *MemberRemoval, loseInboxes bool, check SidecarPresenceCheck,
	deny func(ctx context.Context, statement []byte) error) (*MemberRevocation, error) {
	digest := shown.Digest()
	still := func() (*MemberRemoval, error) {
		removal, err := self.planMemberRemoval(shown.MemberId, shown.Address)
		if err == nil && removal.Digest() != digest {
			return nil, ErrMemberPlanChanged
		}
		return removal, err
	}
	removal, err := still()
	if err != nil {
		return nil, err
	}
	if removal.Plan != nil {
		if removal.Plan, err = self.confirmedMemberRevoke(ctx, &MemberRemoveArgs{
			MemberId: removal.MemberId, PlanId: removal.Plan.PlanId(), Origin: SidecarActConfirmed, LoseInboxes: loseInboxes,
		}); err != nil {
			return nil, err
		}
		if loseInboxes {
			// only what they read is lost
			plan, err := self.PlanMemberRevokeWithKeys(ctx, removal.MemberId)
			if err != nil {
				return nil, err
			}
			if plan.PlanId() != removal.Plan.PlanId() || !inboxKeysWithin(plan.Inboxes, shown.Plan.Inboxes) {
				return nil, ErrMemberPlanChanged
			}
			removal.Plan = plan
		}
	}
	held, err := self.holdMemberRemoval(ctx, removal.MemberId, removal.Plan, check, func() error {
		// they can be let in, or this person's role move, while the key is asked
		_, err := still()
		return err
	})
	if err != nil {
		return nil, err
	}
	if removal.Plan == nil {
		return nil, deny(ctx, held.Statement)
	}
	if err := self.keepRemovalOwed(removal); err != nil {
		return nil, err
	}
	if err := deny(ctx, held.Statement); err != nil {
		if !errors.Is(err, ErrMemberAnswerUnknown) {
			return nil, errors.Join(err, self.dropRemovalOwed(removal.MemberId))
		}
		return nil, err
	}
	revocation, err := held.File(ctx)
	if err != nil && !errors.Is(err, ErrSidecarActPending) {
		return nil, fmt.Errorf("%w: %w", ErrMemberRemovalOwed, err)
	}
	// signed and kept, so the statement goes again by itself: nothing is owed any more
	if dropErr := self.dropRemovalOwed(removal.MemberId); dropErr != nil {
		self.log.Warningf("[config]a signed removal is still listed as owed: %s", dropErr)
	}
	return revocation, nil
}

// A removal the server was asked for whose signature is missing, as it is kept: whom, as the person was asked.
type memberRemovalOwed struct {
	Version   int    `json:"version"`
	NetworkId Id     `json:"network_id"`
	MemberId  Id     `json:"member_id"`
	Address   string `json:"address,omitempty"`
	AskedAtMs int64  `json:"asked_at_ms"`
}

// A person whose removal this device asked the server for and nobody signed yet.
type MemberRemovalOwed struct {
	MemberId Id
	Address  string
	AskedAt  time.Time
}

// Keeps removal before the server is asked for it, so that a closed page can still sign it later.
func (self *Sidecar) keepRemovalOwed(removal *MemberRemoval) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	record, err := json.Marshal(&memberRemovalOwed{
		Version: memberRemovalOwedVersion, NetworkId: removal.networkId, MemberId: removal.MemberId, Address: removal.Address,
		AskedAtMs: self.clock.Now().UnixMilli(),
	})
	if err != nil {
		return err
	}
	return secrets.Put(memberRemovalOwedPrefix+removal.MemberId.String(), record)
}

// Forgets memberId's removal: it is signed, or the server refused it.
func (self *Sidecar) dropRemovalOwed(memberId Id) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	return secrets.Delete(memberRemovalOwedPrefix + memberId.String())
}

// Whether a proposal to remove memberId waits for further signatures.
func (self *ConfigState) removalProposed(memberId Id) bool {
	for _, proposal := range self.proposals {
		if !proposal.open(self.timeMs) || proposal.statement == nil {
			continue
		}
		if revoke, ok := proposal.statement.body.(*bridge.MemberRevoke); ok && configIdOrZero(revoke.GetMemberId()) == memberId {
			return true
		}
	}
	return false
}

// Whose removal still has to be signed though this device didn't begin it: another device did, or the company's directory
// turned them off. The log holds them, and serverMemberIds, the Team's whole list as the server answers it, doesn't. In id
// order, without this person and without one whose removal somebody proposed. The list comes by the page, so it only says
// whom to ask about: PlanMemberRemoval reads from the log who they are, and the person confirms each.
func (self *Sidecar) MemberRemovalsLeft(serverMemberIds []Id) ([]Id, error) {
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, err
	}
	if len(serverMemberIds) == 0 {
		// no Team has nobody in it, so this is no list
		return []Id{}, nil
	}
	own, _ := self.OwnMemberId()
	return slices.DeleteFunc(state.UnsignedMemberRemovals(serverMemberIds), func(memberId Id) bool {
		return memberId == own || state.removalProposed(memberId)
	}), nil
}

// The removals this device asked the server for and nobody signed, oldest first. One whose person the log no longer
// holds, or whose removal somebody proposed since, is forgotten here.
func (self *Sidecar) MemberRemovalsOwed() ([]*MemberRemovalOwed, error) {
	identity, secrets := self.currentIdentity(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	names, err := secrets.List(memberRemovalOwedPrefix)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	state, err := self.memberRevokeState()
	if err != nil {
		return nil, err
	}
	owed := []*MemberRemovalOwed{}
	for _, name := range names {
		record, err := secrets.Get(name)
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		kept := &memberRemovalOwed{}
		if json.Unmarshal(record, kept) != nil || kept.Version != memberRemovalOwedVersion || memberRemovalOwedPrefix+kept.MemberId.String() != name {
			return nil, fmt.Errorf("%w: a removal's record", ErrSidecarStoreFailed)
		}
		if kept.NetworkId != identity.NetworkId {
			continue
		}
		if state.members[kept.MemberId] == nil || state.removalProposed(kept.MemberId) {
			if err := secrets.Delete(name); err != nil {
				return nil, err
			}
			continue
		}
		owed = append(owed, &MemberRemovalOwed{MemberId: kept.MemberId, Address: kept.Address, AskedAt: time.UnixMilli(kept.AskedAtMs)})
	}
	slices.SortStableFunc(owed, func(a *MemberRemovalOwed, b *MemberRemovalOwed) int { return a.AskedAt.Compare(b.AskedAt) })
	return owed, nil
}
