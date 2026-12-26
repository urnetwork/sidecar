//go:build !ios_extension && !sidecar_http

// An invite made from a browser (DESIGN §7.5): this device holds no sign-in to ask the server with, and the page that has
// one gets no secret.
//
//	may      who may invite as what is the log's word (CheckMemberInvite), and the server decides again
//	yes      the browser's key confirms the address, the role and the days, each time, before anything is sent
//	ask      the caller's page asks the server, whose answer is the bearer. It lets nobody's device in: the join secret
//	         that this device adds and seals does, and the link with both is for the person who invites, never the page
//	kept     what was asked is kept first (sidecarMemberInviteAsk), until the link was handed over. A browser that closes
//	         before leaves an invite on the server that nobody can finish, since nobody has its link: the next start names
//	         it (MemberInviteUnfinished), and the person invites again or lets it be. The server's half ends by itself
//
// The address and the role that a later approval shows and signs are the ones confirmed here, whatever the page asked the
// server for (KeepMemberInvite).

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// The invite this device asked for and handed no link over of: one at a time.
	sidecarMemberInviteAskName    = "member-invite-ask"
	sidecarMemberInviteAskVersion = 1
)

// The invite as it is asked for: whom, as what, and for how long.
type MemberInviteAsk struct {
	Email      string
	Role       bridge.MemberRole
	ExpireDays int
}

// A MemberInviteAsk as this device keeps it until its link is handed over.
type sidecarMemberInviteAsk struct {
	Version    int    `json:"version"`
	NetworkId  Id     `json:"network_id"`
	Email      string `json:"email"`
	Role       int32  `json:"role"`
	ExpireDays int    `json:"expire_days"`
	// Once this device sealed its join secret.
	InviteId *Id `json:"invite_id,omitempty"`
}

// Refuses an ask that this device's person may not make, or that no question could show as it is:
// ErrSidecarApprovalAuthority for a role they may not invite as, ErrSidecarRoleOwner for one that an Owner alone
// invites as, ErrMemberInviteMalformed for no address or no time.
func (self *Sidecar) CheckMemberInvite(ask *MemberInviteAsk) error {
	if ask == nil || ask.Email != sidecarClaimText(ask.Email, sidecarAdmissionEmailCharacterCount) || strings.Contains(ask.Email, " ") ||
		!strings.Contains(ask.Email, "@") || ask.ExpireDays < 1 || int(DefaultMemberInviteSettings().MaxAge/(24*time.Hour)) < ask.ExpireDays ||
		ask.Role == bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED || bridge.MemberRole_name[int32(ask.Role)] == "" {
		return ErrMemberInviteMalformed
	}
	if err := self.CheckMemberInviteRole(ask.Role); err != nil {
		return err
	}
	switch ask.Role {
	case bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN:
		own, held := self.OwnMemberId()
		state, err := self.memberRevokeState()
		if err != nil {
			return err
		}
		if !held || state.Member(own).GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER {
			return ErrSidecarRoleOwner
		}
	}
	return nil
}

// The whole of the ask, for the person's yes.
func (self *MemberInviteAsk) content() []byte {
	content := []byte("ur member invite 1 ")
	content = binary.BigEndian.AppendUint32(content, uint32(self.Role))
	content = binary.BigEndian.AppendUint32(content, uint32(self.ExpireDays))
	return append(content, self.Email...)
}

// Makes the invite of ask: the browser's key confirms it, request has the server make it and answers its bearer and its
// end, and this device seals what lets the person's device in. Answers the whole link, a secret on its way to the
// invited person alone, which the caller shows once and then says so (MemberInviteHandedOver). request wraps
// ErrMemberAnswerUnknown where nobody knows whether the invite was made; any other error of its says that none was.
func (self *Sidecar) MakeMemberInvite(ctx context.Context, ask *MemberInviteAsk, request func(ctx context.Context) (bearer string, expireAt time.Time, err error)) (string, error) {
	if err := self.CheckMemberInvite(ask); err != nil {
		return "", err
	}
	asked := *ask
	gate, err := self.openHarnessSave(&harnessSaving{save: HarnessSaveTeamInvite, content: asked.content(),
		facts: harnessSaveFact(func(facts *harnessSaveFacts) {
			facts.part(HarnessSaveWordMemberInvited, "a person is invited").address(asked.Email).role(HarnessSaveFactRole, teamAccessRoleName(asked.Role))
			facts.number(HarnessSaveFactDays, HarnessSaveFactDays, int64(asked.ExpireDays))
			self.networkFact(facts)
		})})
	if err != nil {
		return "", err
	}
	if gate.waits(nil) {
		if err := gate.confirm(ctx, Id{}); err != nil {
			return "", err
		}
	}
	// their role can move while they are asked, and a device that could let nobody in asks for no invite
	if err := self.CheckMemberInvite(&asked); err != nil {
		return "", err
	}
	inviter, err := self.Inviter()
	if err != nil {
		return "", err
	}
	// an earlier one that nobody can finish ends here
	if err := self.EndMemberInviteUnfinished(); err != nil {
		return "", err
	}
	if err := self.putMemberInviteAsk(&asked, nil); err != nil {
		return "", err
	}
	bearer, expireAt, err := request(ctx)
	if err != nil {
		if !errors.Is(err, ErrMemberAnswerUnknown) {
			return "", errors.Join(err, self.EndMemberInviteUnfinished())
		}
		return "", err
	}
	link, err := inviter.Link(bearer)
	if err != nil {
		return "", fmt.Errorf("%w: the answer held no invite", ErrMemberAnswerUnknown)
	}
	invite, err := ParseMemberInvite(link, nil)
	if err != nil {
		return "", err
	}
	inviteId := invite.InviteId()
	invite.Erase()
	if err := self.KeepMemberInvite(link, asked.Email, asked.Role, expireAt); err != nil {
		return "", err
	}
	if err := self.putMemberInviteAsk(&asked, &inviteId); err != nil {
		return "", err
	}
	return link, nil
}

// Keeps ask in the place of the one before it, with inviteId once its join secret is sealed.
func (self *Sidecar) putMemberInviteAsk(ask *MemberInviteAsk, inviteId *Id) error {
	identity, secrets := self.currentIdentity(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return ErrSidecarNoIdentity
	}
	record, err := json.Marshal(&sidecarMemberInviteAsk{
		Version: sidecarMemberInviteAskVersion, NetworkId: identity.NetworkId, Email: ask.Email, Role: int32(ask.Role), ExpireDays: ask.ExpireDays,
		InviteId: inviteId,
	})
	if err != nil {
		return err
	}
	return secrets.Put(sidecarMemberInviteAskName, record)
}

// The kept ask, nil for none.
func (self *Sidecar) memberInviteAsk() (*sidecarMemberInviteAsk, error) {
	identity, secrets := self.currentIdentity(), self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	record, err := secrets.Get(sidecarMemberInviteAskName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	kept := &sidecarMemberInviteAsk{}
	if json.Unmarshal(record, kept) != nil || kept.Version != sidecarMemberInviteAskVersion || kept.NetworkId != identity.NetworkId {
		return nil, fmt.Errorf("%w: an asked invite's record", ErrSidecarStoreFailed)
	}
	return kept, nil
}

// The invite this device asked for and handed no link over of, nil for none. While one is being made it is that one.
func (self *Sidecar) MemberInviteUnfinished() (*MemberInviteAsk, error) {
	kept, err := self.memberInviteAsk()
	if err != nil || kept == nil {
		return nil, err
	}
	return &MemberInviteAsk{Email: kept.Email, Role: bridge.MemberRole(kept.Role), ExpireDays: kept.ExpireDays}, nil
}

// The person has the link: nothing of the invite is unfinished any more, and what lets their device in stays kept.
func (self *Sidecar) MemberInviteHandedOver() error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	return secrets.Delete(sidecarMemberInviteAskName)
}

// Ends the invite whose link nobody got, with what was sealed for it: no device is let in by it from here on.
func (self *Sidecar) EndMemberInviteUnfinished() error {
	kept, err := self.memberInviteAsk()
	if err != nil || kept == nil {
		return err
	}
	if kept.InviteId != nil {
		if err := self.ForgetMemberInvite(*kept.InviteId); err != nil {
			return err
		}
	}
	return self.MemberInviteHandedOver()
}

// Names the whole ask, for the person's yes to it before it is made.
func (self *MemberInviteAsk) Digest() string {
	digest := sha256.Sum256(self.content())
	return hex.EncodeToString(digest[:])
}
