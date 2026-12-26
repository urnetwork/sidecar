//go:build !ios_extension

package sidecar

// page_approval_recovery.go -- a recovery (§7.9) among an open page's cards: the alarms of one that waits, of a recovery
// sign-in that changed and of a device that got in unseen, and what the card of the admission that one began says of it.
//
// Who may decide is identity_approvals.go's to say. A page offers less than that, never more:
//
//	to stop one       as the person's other devices do: with the browser's key where the log asks for it, and without one
//	                  in a browser that holds none, since stopping protects
//	to let one on     the browser's key always, the admission's signature and the alarm put away alike
//	to anybody else   nothing: a person who may not stop it is shown it and decides nothing

import (
	"context"
	"fmt"
	"slices"
)

// What a card says of the recovery it is about, in the key origin's own sheet too, from the network's state.
type PageApprovalRecovery struct {
	// What becomes of it and who can stop it, by ApprovalRecovery.Meanings' ids, the time left to GetsInMillis.
	Notes []string `json:"notes"`
	// When it began, and when its device gets in at the earliest, unix milliseconds; 0 where none is known.
	StartedMillis int64 `json:"started_millis,omitempty"`
	GetsInMillis  int64 `json:"gets_in_millis,omitempty"`
	// Whose it is: this person's own, or the address of whom, "" where none is known.
	Mine        bool   `json:"mine,omitempty"`
	MemberEmail string `json:"member_email,omitempty"`
	// The name that the device gives itself, which nobody checked.
	DeviceName string `json:"device_name,omitempty"`
}

// Whether a card of kind is approved by letting it run its course, which signs nothing and compares no number.
func pageApprovalLetsRun(kind string) bool {
	return kind == SidecarApprovalRecoveryWindow
}

// What a recovery's device says of itself, by approval id, and the address of a member, "" where none is known.
type pageRecoveryClaims struct {
	deviceNames map[Id]string
	email       func(memberId Id) string
}

// What is said of each of pending that is about a recovery, by its approval id.
func (self *PageApprovalChannel) pageRecoveries(ctx context.Context, pending []*SidecarApprovalItem) map[Id]*PageApprovalRecovery {
	recoveries := map[Id]*PageApprovalRecovery{}
	for _, item := range pending {
		switch item.Kind {
		case SidecarApprovalRecoveryWindow, SidecarApprovalRecoveryRebind, SidecarApprovalRecoveryUnseen:
			recoveries[item.ApprovalId] = &PageApprovalRecovery{}
		case SidecarApprovalAdmission:
			if !item.ActivatesAfter.IsZero() {
				recoveries[item.ApprovalId] = &PageApprovalRecovery{}
			}
		}
	}
	if len(recoveries) == 0 {
		return recoveries
	}
	// all of them at once, as the page's own list asks, since a device that is left out is asked for again
	claims := self.recoveryClaims(ctx, pending)
	ownMemberId := self.ownMemberId()
	window := sidecarAuthorityRecoverySettings(self.sidecar.authority()).Window
	for _, item := range pending {
		recovery := recoveries[item.ApprovalId]
		if recovery == nil {
			continue
		}
		if item.MemberId != nil && *item.MemberId != (Id{}) {
			recovery.Mine = *item.MemberId == ownMemberId
			if !recovery.Mine {
				recovery.MemberEmail = claims.email(*item.MemberId)
			}
		}
		recovery.DeviceName = claims.deviceNames[item.ApprovalId]
		says := &ApprovalRecovery{Kind: item.Kind, StopBy: item.StopBy, Alone: item.Alone, Mine: recovery.Mine,
			DenyAsksSignature: item.DenyAsksSignature && slices.Contains(item.Decisions, SidecarDecisionDeny)}
		if !item.ActivatesAfter.IsZero() {
			recovery.GetsInMillis = item.ActivatesAfter.UnixMilli()
			recovery.StartedMillis = item.ActivatesAfter.Add(-window).UnixMilli()
			says.ActivatesAfterMs = recovery.GetsInMillis
		}
		recovery.Notes = []string{}
		for _, note := range says.Meanings() {
			recovery.Notes = append(recovery.Notes, note.Id)
		}
	}
	return recoveries
}

// The member this device is of, as the authority in force admits it, which the approvals ask as well: no id for a tagged
// device, one that is revoked or not admitted yet, and where no authority is in force.
func (self *PageApprovalChannel) ownMemberId() Id {
	// none once the follower closed or refused the log, which may be while a list waits for names
	identity, authority := self.sidecar.currentIdentity(), self.sidecar.authority()
	if identity == nil || authority == nil {
		return Id{}
	}
	own := authority.Admission(identity.SidecarId)
	if own == nil || own.Row == nil || own.Row.GetRevokedAt() != 0 || len(own.TagIds) != 0 {
		return Id{}
	}
	return own.MemberId
}

// Puts recovery on its card with what a page offers of the decisions that the card has. False for a card that this person
// decides nothing of.
func (self *PageApprovalChannel) recoveryCard(card *PageApprovalItem, recovery *PageApprovalRecovery) bool {
	card.Recovery = recovery
	if card.Kind == SidecarApprovalRecoveryWindow && !slices.Contains(card.Decisions, SidecarDecisionDeny) {
		return false
	}
	if card.recoveryKeyed(SidecarDecisionApprove) && slices.Contains(card.Decisions, SidecarDecisionApprove) {
		_, card.Presence = self.presenceState()
		if card.Presence != PagePresenceReady {
			card.Decisions = slices.DeleteFunc(card.Decisions, func(decision string) bool { return decision == SidecarDecisionApprove })
		}
	}
	return 0 < len(card.Decisions)
}

// Whether decision lets a recovery on, which takes the browser's key.
func (self *PageApprovalItem) recoveryKeyed(decision string) bool {
	return self.Recovery != nil && decision == SidecarDecisionApprove
}

// Nil once the browser's key confirmed that a recovery goes on, nothing of which is signed without it. An admission's
// signature asks the key itself; an alarm that is put away signs nothing, so the key is asked here.
func (self *PageApprovalChannel) recoveryMayGoOn(kind string, check SidecarPresenceCheck) error {
	if check == nil {
		return fmt.Errorf("%w: a page lets a recovery on with the browser's key alone", ErrSidecarActPresence)
	}
	if pageApprovalLetsRun(kind) {
		return self.unlockBy(check)
	}
	return nil
}
