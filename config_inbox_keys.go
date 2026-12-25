// The keys of the shared inboxes a removal takes along (§5.6's "first explain what will be lost", §10.6's late
// delivery, §14.7). gkm serves a device its own deliveries alone, and only a device that holds a repo's key can hand it
// to another, so once the last device holding a group's or the admin inbox's key is revoked nobody reads that inbox's
// mail again. The log says who may read an inbox, never who holds its key, so before a removal is signed this device
// looks for the key itself wherever it goes on reading the inbox:
//
//	here     it goes on reading the inbox and holds the key: nothing is lost, and the plan names no row
//	waiting  it goes on reading the inbox and holds no key yet, as just after an admin's role was given: whoever holds
//	         the key hands it on once online, and the removed devices may be the only ones that do
//	nobody   no device that stays reads the inbox
//	others   only other people's devices go on reading it: this one is served nothing of theirs, so it cannot tell
//
// A member's removal waits InboxKeyWait for the keys on their way, then is held for a waiting or a nobody row, before
// the server is asked to deny anything, unless the person removes the member all the same having read what is lost. An
// others row is only shown. A device signing itself out holds the keys, so it first hands them on, and its review names
// each inbox no other device is known to hold the keys of as unhanded (identity_logout_review.go). A role that ends an
// Owner's or Admin's reading of the admin inbox takes its keys along as a removal does, and is held the same way
// (config_member_role.go). The revocation of a person's own lost or stolen device is never held, since each minute it
// stands is the finder's: its plan names the rows, and confirming the plan confirms them.
//
// What the leaving devices moved into a repo from another store goes the same way (§11.13.1's vouch row): a device that
// starts later takes it on the word of a repo admin that stands, so another one signs for it before they are gone. A repo
// where that can't be is a row here too, Moved, so that every review and its confirmation carry it:
//
//	waiting  only this device may sign for it, and it has not verified what was moved in, or could not ask the store
//	nobody   no device that stays may sign for it
//	others   another device may, and does so by itself once it sees the removal
//	unread   no device that stays may, and this one doesn't read the repo, so it can't tell whether anything was moved in

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Where the keys of an inbox stand once a removal lands (this file's head).
const (
	InboxKeysWaiting = "waiting"
	InboxKeysNobody  = "nobody"
	InboxKeysOthers  = "others"
	// A sign-out's alone: others read the inbox, and none of them is known to hold its keys.
	InboxKeysUnhanded = "unhanded"
	// A moved repo's alone: this device doesn't read it, and nobody who stays may sign for it.
	InboxKeysUnread = "unread"

	inboxKeysHere = "here"
)

// A removal is held: a shared inbox would lose its keys with the devices it revokes.
var ErrInboxKeysLost = errors.New("the removal is held: the keys of a shared inbox, or what was moved into a repo, would be lost")

// One shared inbox a removal may lose the keys of.
type InboxKeys struct {
	RepoId Id
	// The inbox's kind, group or admin.
	Inbox protocol.RepoInbox
	// InboxKeysWaiting, InboxKeysNobody or InboxKeysOthers; of a moved repo InboxKeysUnread too.
	Keys string
	// The row is of what was moved into the repo, no inbox's keys: Inbox is none.
	Moved bool
	// The moved repo's name where this device knows it, for the person alone: no error carries it.
	Name string
}

// Whether a member's removal is held for it.
func (self *InboxKeys) Holds() bool {
	return self.Keys == InboxKeysWaiting || self.Keys == InboxKeysNobody
}

// The inbox's kind as a reply and a person's text carry it.
func (self *InboxKeys) Kind() string {
	if self.Moved {
		return "moved"
	}
	if self.Inbox == protocol.RepoInbox_REPO_INBOX_ADMIN {
		return "admin"
	}
	return "group"
}

// What the removal does to the inbox and what to do first, for the person who decides.
func (self *InboxKeys) Notice() string {
	if self.Moved {
		return self.movedNotice()
	}
	name := fmt.Sprintf("the %s inbox %s", self.Kind(), self.RepoId)
	switch self.Keys {
	case InboxKeysWaiting:
		return name + ": its keys have not reached this device yet, or the key server did not answer, and its mail may become unreadable for everyone: keep a device that reads it online until they have, then try again"
	case InboxKeysNobody:
		return name + ": nobody else reads it, and its mail becomes unreadable for everyone: add somebody to it first"
	}
	if self.Keys == InboxKeysUnhanded {
		return name + ": no other device is known to hold its keys, and its mail may become unreadable for everyone: keep this device signed in until somebody else reads its mail"
	}
	return name + ": this device does not read it, so it cannot tell whether those who still do have its keys: ask one of them first"
}

// Notice of a moved repo.
func (self *InboxKeys) movedNotice() string {
	name := fmt.Sprintf("the repo %s", self.RepoId)
	if self.Name != "" {
		name = fmt.Sprintf("the repo %q (%s)", self.Name, self.RepoId)
	}
	lost := "what was moved into it can no longer be read on a device that starts or joins later"
	switch self.Keys {
	case InboxKeysWaiting:
		return name + ": this device has not read what was moved into it yet, and nobody else can sign for that: open the repo here, then try again, or " + lost
	case InboxKeysNobody:
		return name + ": nobody who stays can sign for what was moved into it, and " + lost + ": make another device its admin first"
	case InboxKeysUnread:
		return name + ": nobody who stays administers it, and this device doesn't read it, so it can't tell whether anything was moved into it: if so, " + lost + ": ask somebody who reads it first"
	}
	return name + ": another device that administers it signs for what was moved into it, by itself once it is online: keep one on until then, or " + lost
}

// The inboxes that hold a removal.
type InboxKeysError struct {
	Inboxes []*InboxKeys
}

// ErrInboxKeysLost's words, then each inbox's notice.
func (self *InboxKeysError) Error() string {
	notices := []string{}
	for _, inbox := range self.Inboxes {
		unnamed := *inbox
		unnamed.Name = ""
		notices = append(notices, unnamed.Notice())
	}
	return fmt.Sprintf("%s: %s", ErrInboxKeysLost, strings.Join(notices, "; "))
}

// So that errors.Is finds ErrInboxKeysLost.
func (self *InboxKeysError) Unwrap() error {
	return ErrInboxKeysLost
}

// The error that holds a removal for inboxes; nil when none of them holds it.
func inboxKeysHold(inboxes []*InboxKeys) error {
	held := []*InboxKeys{}
	for _, inbox := range inboxes {
		if inbox.Holds() {
			held = append(held, inbox)
		}
	}
	if len(held) == 0 {
		return nil
	}
	return &InboxKeysError{Inboxes: held}
}

// The shared inboxes that lose a reader when revokedIds are revoked, and with them the member memberId where a removal
// ends the member, nil for a device alone, as ownId sees them: inboxKeysHere stands for each it goes on reading, whose
// key is still to be looked for. In id order.
func (self *ConfigState) inboxesLosingDevices(revokedIds []Id, memberId *Id, ownId Id) []*InboxKeys {
	memberIds := []Id{}
	if memberId != nil {
		memberIds = append(memberIds, *memberId)
	}
	return self.inboxesLosing(revokedIds, memberIds, ownId)
}

// inboxesLosingDevices for the devices and recovery keys of several members.
func (self *ConfigState) inboxesLosing(revokedIds []Id, memberIds []Id, ownId Id) []*InboxKeys {
	at := time.UnixMilli(self.timeMs)
	inboxes := []*InboxKeys{}
	for _, repoId := range configShrinkRepoIds(self) {
		repo := self.Repo(repoId)
		if !AclRepoIsInbox(repo) || !aclRepoRowStands(repo) {
			continue
		}
		holders, err := KeyHolders(self, repoId, at)
		if err != nil {
			continue
		}
		inbox := &InboxKeys{RepoId: repoId, Inbox: repo.GetInbox(), Keys: InboxKeysNobody}
		revoked := false
		for _, holder := range holders {
			// a Delegation hands nothing on to a person, so it is no reader here
			if holder.Kind != GkmHolderLeaf && holder.Kind != GkmHolderRecovery {
				continue
			}
			holderId, err := IdFromBytes(holder.Id)
			if err != nil {
				continue
			}
			switch {
			case holder.Kind == GkmHolderLeaf && slices.Contains(revokedIds, holderId):
				revoked = true
			case holder.Kind == GkmHolderRecovery && slices.Contains(memberIds, holderId):
			case holder.Kind == GkmHolderLeaf && holderId == ownId:
				inbox.Keys = inboxKeysHere
			case inbox.Keys == InboxKeysNobody:
				inbox.Keys = InboxKeysOthers
			}
		}
		if revoked {
			inboxes = append(inboxes, inbox)
		}
	}
	slices.SortFunc(inboxes, func(a *InboxKeys, b *InboxKeys) int { return a.RepoId.Cmp(b.RepoId) })
	return inboxes
}

// The admin inbox where memberIds stop reading it by no longer being an Owner or Admin, as inboxesLosingDevices tells it.
func (self *ConfigState) inboxesLosingAdmin(ownId Id, memberIds ...Id) []*InboxKeys {
	deviceIds := []Id{}
	for _, memberId := range memberIds {
		deviceIds = append(deviceIds, self.standingDeviceIds(memberId)...)
	}
	return slices.DeleteFunc(self.inboxesLosing(deviceIds, memberIds, ownId), func(inbox *InboxKeys) bool {
		return inbox.Inbox != protocol.RepoInbox_REPO_INBOX_ADMIN
	})
}

// The inboxes an open proposal's removal, or its role changes together, take along, as inboxesLosingDevices tells them.
func (self *ConfigState) inboxesLosingMoves(proposal *MemberProposal, ownId Id) []*InboxKeys {
	if proposal.removes != nil {
		return self.inboxesLosingDevices(self.standingDeviceIds(*proposal.removes), proposal.removes, ownId)
	}
	memberIds := []Id{}
	for _, move := range proposal.Moves {
		if configRoleAdmitsMembers(move.Role) && !configRoleAdmitsMembers(move.NewRole) {
			memberIds = append(memberIds, move.MemberId)
		}
	}
	return self.inboxesLosingAdmin(ownId, memberIds...)
}

// memberId's untagged devices that no entry has revoked.
func (self *ConfigState) standingDeviceIds(memberId Id) []Id {
	deviceIds := []Id{}
	for _, sidecarId := range self.SidecarIds() {
		row := self.sidecars[sidecarId]
		if rowMemberId, untagged := configRowMember(row); untagged && rowMemberId == memberId && row.GetRevokedAt() == 0 {
			deviceIds = append(deviceIds, sidecarId)
		}
	}
	return deviceIds
}

// The inboxes whose keys revoking revokedIds may lose, and the repos they moved something into that would lose it, after
// waiting up to timeout for those on their way here; not positive looks once. Where ctx ends first, its error comes with
// all that may be lost as far as this device could tell.
func (self *Sidecar) inboxKeysAfter(ctx context.Context, state *ConfigState, revokedIds []Id, memberId *Id, timeout time.Duration) ([]*InboxKeys, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	inboxes, err := self.inboxKeysLost(ctx, state.inboxesLosingDevices(revokedIds, memberId, identity.SidecarId), timeout)
	moved, movedErr := self.movedReposAfter(ctx, state, state.movedRemoval(revokedIds, memberId))
	if err == nil {
		err = movedErr
	}
	return append(inboxes, moved...), err
}

// Those of inboxes whose keys may be lost, once this device looked for the key of each it goes on reading, up to timeout,
// or once for inboxKeyLook where that is not positive. A look that gets no answer ends with the wait, so a key server out
// of reach never keeps the plan of a removal, or of a stolen device's revocation, from the person. Where ctx ends first,
// its error comes with those no look has settled among them.
func (self *Sidecar) inboxKeysLost(ctx context.Context, inboxes []*InboxKeys, timeout time.Duration) ([]*InboxKeys, error) {
	settings := self.inboxKeySettings()
	poll, bound := settings.inboxKeyPoll, timeout
	if bound <= 0 {
		bound = settings.inboxKeyLook
	}
	lookCtx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	var ended <-chan time.Time
	if 0 < timeout && 0 < poll {
		ended = self.clock.After(timeout)
	}
	for {
		waiting := self.lookForInboxKeys(lookCtx, inboxes)
		if waiting && ctx.Err() != nil {
			return inboxesNotHere(inboxes), ctx.Err()
		}
		if waiting && ended != nil && lookCtx.Err() == nil {
			select {
			case <-ended:
				ended = nil
			case <-self.clock.After(poll):
			case <-ctx.Done():
				return inboxesNotHere(inboxes), ctx.Err()
			}
			continue
		}
		return inboxesNotHere(inboxes), nil
	}
}

// Looks once for the key of each of inboxes this device goes on reading, and says whether any is not here yet.
func (self *Sidecar) lookForInboxKeys(ctx context.Context, inboxes []*InboxKeys) bool {
	keyHeld := func() func(ctx context.Context, repoId Id) error {
		self.revokePlans.stateLock.Lock()
		defer self.revokePlans.stateLock.Unlock()
		return self.revokePlans.inboxKeyHeld
	}()
	if keyHeld == nil {
		keyHeld = self.inboxKeyHeld
	}
	waiting := false
	for _, inbox := range inboxes {
		if inbox.Keys != inboxKeysHere && inbox.Keys != InboxKeysWaiting {
			continue
		}
		inbox.Keys = inboxKeysHere
		if err := keyHeld(ctx, inbox.RepoId); err != nil {
			inbox.Keys, waiting = InboxKeysWaiting, true
		}
	}
	return waiting
}

// Those of inboxes whose keys may be lost, their keys looked for.
func inboxesNotHere(inboxes []*InboxKeys) []*InboxKeys {
	return slices.DeleteFunc(inboxes, func(inbox *InboxKeys) bool { return inbox.Keys == inboxKeysHere })
}

// How long a member's removal waits for the keys on their way here.
func (self *Sidecar) inboxKeyWait() time.Duration {
	return self.inboxKeySettings().inboxKeyWait
}

// The limits a look for an inbox's keys keeps to.
func (self *Sidecar) inboxKeySettings() sidecarRevokePlanSettings {
	self.revokePlans.stateLock.Lock()
	defer self.revokePlans.stateLock.Unlock()
	if self.revokePlans.settings == nil {
		self.revokePlans.settings = defaultSidecarRevokePlanSettings()
	}
	return *self.revokePlans.settings
}
