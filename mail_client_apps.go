//go:build !ios_extension

// The apps' calls on MailClient beside mail_client.go's (§15.7, §15.8, §15.9, §18.5; UI-HANDOFF.md section 5.4's
// sdk-mail-wiring): what the sdk's Burner surface and ur daemon's methods for a remote-mode app share, so both
// backends answer alike.
//
//	groups    Groups lists every group address mailcfg holds, with its members, its repo, and whether this device may
//	          change its record, which a group's Add, Remove and Delete need: a repo admin of the group's repo
//	          (§15.8's later versions)
//	remove    RemoveGroupMember (`ur id group-rm`): the member leaves the group's mailcfg record, then a RepoRevoke
//	          ends the member's reader grant of the group's repo, since a group repo's readers are its members
//	          (§15.7). The record goes first, then the revocation, then the group writer publishes a drop key that
//	          covers any holder change. A repeated call finishes any remaining step. Existing copies stay with the
//	          reader, while GKM's new generation excludes the removed devices
//	admin     AdminInbox tells how far the network's admin@ inbox is, whether this device reads it and may make it, and
//	          CreateAdminInbox (`ur id admin-create`) makes, finishes, moves or repairs it, a person's confirmed act
//	          (mail_repos_admin.go)
//	people    People lists the network's members at the verified state, each with its role, whether it is this
//	          device's member, and the id, agent and admin addresses whose records deliver to its mailbox. Names are
//	          not the core's: the server's member rows hold them
//	vault     VaultEntry reads one entry and UpdateVaultEntry changes only the fields its update names, inside the
//	          vault's own compare-and-swap (MailVault.UpdateVaultEntry), so a field the caller never read, the TOTP
//	          secret above all, stays as the newest version holds it, and a racing device's change to another field
//	          stands. A rotated password's update also writes the old one into the entry's notes under its date
//	          (§15.8). The vault's readers are its own: only the owner's consented devices (§8.5)
//	remote    on a Community device whose store holds no mail repos (mail_remote.go's place; D-SDK-41; STORAGE-814.md
//	          T63) these are the receiver's: a device paired with it lists the groups and people and reads and
//	          updates vault entries through it, and removes group members there, each act never queued and
//	          the receiver away answering EVS_HOLDER_OFFLINE; an unpaired one answers MAIL_ON_RECEIVER. An update
//	          crosses as the fields it names, so the receiver's own compare-and-swap keeps the rest
//
// Nothing here logs an address, a member id, a password or a secret (I-7, I-13). On every leg but the extension's.

package sidecar

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One group address as the apps show it.
type MailGroup struct {
	// <LocalPart>@<net>.<root>, as mailcfg spells it.
	Address   string
	LocalPart string
	// The group's repo, which holds its mail once for every member.
	RepoId Id
	// The members its record names, in id order; empty for a group no reader honors, whose record is not read.
	MemberIds []Id
	// Whether a receiver takes its mail: its creator's grant stands.
	Known bool
	// Whether this device may change the group's record, so add and remove its members and delete it: a repo admin of
	// the group's repo.
	Manages bool
}

// One member of the network as the apps list the network's people.
type MailPerson struct {
	MemberId Id
	Role     bridge.MemberRole
	// This device's own member.
	Me bool
	// The id, agent and admin addresses whose records deliver to the member's mailbox, by address; none for a member
	// with no mailbox yet.
	Addresses []string
}

// What UpdateVaultEntry changes of one entry. A field left nil keeps what the entry's newest version holds.
type MailVaultEntryUpdate struct {
	// The entry to change; zero makes a new one under 16 random bytes.
	EntryId  Id
	Address  *string
	Title    *string
	Username *string
	// A new password, the one it replaces joining password_history (MailVault's put row).
	Password *string
	// The new password rotates the site's: the one it replaces is also written into the entry's notes, on a line of its
	// own under today's date (§15.8), for the person to read where they look for the site.
	Rotate bool
	Notes  *string
	// Every URL of the entry, in place of the ones it holds.
	Urls *[]string
	// A new one-time auth, every field set (mail_totp.go); ClearTotp removes the one held. Neither keeps it.
	Totp      *protocol.VaultTotp
	ClearTotp bool
}

// Every group address the network's mailcfg holds, by address (the file header's groups row).
func (self *MailClient) Groups(ctx context.Context) ([]*MailGroup, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.groups(ctx)
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	lookups, err := config.Addresses()
	if err != nil {
		return nil, err
	}
	groups := []*MailGroup{}
	for _, lookup := range lookups {
		if lookup.Kind != protocol.MailAddressKind_MAIL_ADDRESS_GROUP {
			continue
		}
		localPart, _, _ := strings.Cut(lookup.Address, "@")
		memberIds := slices.Clone(lookup.MemberIds)
		slices.SortFunc(memberIds, Id.Cmp)
		groups = append(groups, &MailGroup{
			Address:   lookup.Address,
			LocalPart: localPart,
			RepoId:    lookup.MailboxRepoId,
			MemberIds: memberIds,
			Known:     lookup.Known,
			Manages:   config.mayChange(lookup.MailboxRepoId),
		})
	}
	return groups, nil
}

// The network's admin@ inbox (the file header's admin row): how far it is, whether this device reads its mail, and whether
// this device may make or finish it. ErrMailNoConfig while the network has no mail. A device paired with the receiver
// reads the record there, reads its mail as it reads the rest, and makes nothing.
func (self *MailClient) AdminInbox(ctx context.Context) (*MailAdminInbox, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		lookups, err := remote.aliases(ctx)
		if err != nil {
			return nil, err
		}
		inbox := &MailAdminInbox{State: MailAdminInboxAbsent}
		for _, lookup := range lookups {
			if lookup.Kind != protocol.MailAddressKind_MAIL_ADDRESS_ADMIN {
				continue
			}
			inbox.Address = lookup.Address
			if lookup.Known {
				inbox.State, inbox.RepoId, inbox.Reads = MailAdminInboxStanding, lookup.MailboxRepoId, true
			}
		}
		return inbox, nil
	}
	repos, _, err := self.mailRepos()
	if err != nil {
		return nil, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	inbox, err := repos.AdminInbox(ctx, config)
	if err != nil {
		return nil, err
	}
	state, err := repos.verifiedState()
	if err != nil {
		return nil, err
	}
	inbox.Reads = inbox.RepoId != (Id{}) &&
		state.EvsAccess(AclSidecarSubject(self.sidecarId), inbox.RepoId, AclTokenAudienceEvs, self.clock.Now()).Rights.Has(AclEvsRead)
	return inbox, nil
}

// Makes the network's admin@ inbox (`ur id admin-create`), or finishes, moves or repairs the one that stands, args
// confirmed by a person; its statements are filed by fileStatement, as EnableFiledBy's are, nil for the binding's own.
// *ApprovalPendingError while the record waits for a decision, and the same call again finishes it.
func (self *MailClient) CreateAdminInbox(ctx context.Context, args *MailCreateAdminInboxArgs, fileStatement EvsFileStatementFunction) (*MailAddressLookup, error) {
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return nil, err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return nil, ErrMailRemoteAdminInbox
	}
	repos, _, err := self.mailRepos()
	if err != nil {
		return nil, err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return nil, err
	}
	defer self.lookAgain()
	return repos.FiledBy(fileStatement).CreateAdminInbox(ctx, config, args)
}

// Removes a member from a group (the file header's remove row): by a device that may change the group's record and
// administers its repo, ErrMailConfigNotOwner otherwise with nothing written or filed.
func (self *MailClient) RemoveGroupMember(ctx context.Context, group string, memberId Id) error {
	return self.removeGroupMember(ctx, group, nil, memberId, nil)
}

// Removes a member and their reader grant for the selected group.
func (self *MailClient) RemoveGroupMemberForRepo(ctx context.Context, group string, expectedGroupRepoId Id, memberId Id) error {
	return self.removeGroupMember(ctx, group, &expectedGroupRepoId, memberId, nil)
}

// Runs removal with the member's mail configuration and optional selected repo, its revocation filed by fileStatement,
// nil for the binding's own.
func (self *MailClient) removeGroupMember(ctx context.Context, group string, expectedGroupRepoId *Id, memberId Id, fileStatement EvsFileStatementFunction) error {
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return err
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return err
		}
		return remote.groupMemberAct(ctx, MailRemoteCallGroupMemberRemove, group, expectedGroupRepoId, memberId)
	}
	repos, _, err := self.mailRepos()
	if err != nil {
		return err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return err
	}
	defer self.lookAgain()
	return repos.FiledBy(fileStatement).removeGroupMember(ctx, config, group, expectedGroupRepoId, memberId)
}

// Removes the group membership record, revokes its reader grant and finishes the
// group key rotation when the set of holders shrinks. The same removal may be
// retried after any step. ErrMailConfigNotOwner from a device that may not change
// the record, and ErrMailReposAbsent where the repo is not a standing group inbox.
func (self *MailRepos) RemoveGroupMember(ctx context.Context, config *MailConfig, localPart string, memberId Id) error {
	return self.removeGroupMember(ctx, config, localPart, nil, memberId)
}

// Uses one repo for both the membership write and its revocation.
func (self *MailRepos) removeGroupMember(ctx context.Context, config *MailConfig, localPart string, expectedGroupRepoId *Id, memberId Id) error {
	groupRepoId, _, err := self.groupRepoForMembership(ctx, config, localPart, expectedGroupRepoId, memberId)
	if err != nil {
		return err
	}
	if err := self.holdForGroupKey(ctx, groupRepoId, memberId); err != nil {
		return err
	}
	if err := config.removeGroupMember(ctx, localPart, &groupRepoId, memberId); err != nil {
		return err
	}
	state, err := self.verifiedState()
	if err != nil {
		return err
	}
	repo := state.Repo(groupRepoId)
	if mailRepoGrantStands(repo, memberId, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER) {
		revoke := &protocol.RepoRevoke{RepoId: groupRepoId.Bytes(), Subject: memberId.Bytes()}
		testHookBarrier("mail.repos.group_remove.revoke.before", "")
		err := self.fileStatement(ctx, bridge.SignedType_SIGNED_REPO_REVOKE, revoke)
		testHookBarrier("mail.repos.group_remove.revoke.after", "")
		if err != nil {
			return fmt.Errorf("mail repos: RepoRevoke: %w", err)
		}
	}
	// The grant may already be gone when a removal is retried after a failed rotation.
	return self.finishMailGroupRemoval(ctx, groupRepoId, memberId)
}

// Holds the removal of a reader, before anything is written, while this device holds no key of the group: the reader's
// devices may hold the only one, and a device without it can't rotate it away from them either. An *InboxKeysError. A
// device that does not administer the group is left to the refusal it gets for that.
func (self *MailRepos) holdForGroupKey(ctx context.Context, repoId Id, memberId Id) error {
	state, err := self.verifiedState()
	if err != nil {
		return err
	}
	repo := state.Repo(repoId)
	if self.gkm == nil || !state.RepoAdminCounts(repoId, self.sidecarId) ||
		!mailRepoGrantStands(repo, memberId, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER) {
		return nil
	}
	if _, err := self.gkm.CurrentRepoKey(ctx, repoId); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &InboxKeysError{Inboxes: []*InboxKeys{{RepoId: repoId, Inbox: repo.GetInbox(), Keys: InboxKeysWaiting}}}
	}
	return nil
}

// SMTP deposits wait for a drop key that covers the signed revocation. The
// group admin is a writer and can advance GKM even when no mail is ready to ingest.
func (self *MailRepos) finishMailGroupRemoval(ctx context.Context, repoId Id, memberId Id) error {
	state, err := self.verifiedState()
	if err != nil {
		return err
	}
	repo := state.Repo(repoId)
	if mailRepoGrantStands(repo, memberId, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER) {
		return fmt.Errorf("mail repos: waiting for the signed reader revocation: %w", ErrGkmWait)
	}
	shrinkAt := repo.GetHoldersShrunkAt()
	if shrinkAt == 0 {
		return nil
	}
	if self.gkm == nil {
		return fmt.Errorf("mail repos: group drop key rotation pending: %w", ErrGkmUnavailable)
	}
	current, err := self.gkm.CurrentRepoKey(ctx, repoId)
	if err == nil && current != nil && current.Auth().GetVersion() >= shrinkAt {
		return nil
	}
	key, err := self.gkm.EnsureWritable(ctx, repoId)
	if err != nil {
		return fmt.Errorf("mail repos: group drop key rotation pending: %w", err)
	}
	if key == nil || key.Auth().GetVersion() < shrinkAt {
		return fmt.Errorf("mail repos: group drop key rotation pending at pin %d: %w", shrinkAt, ErrGkmWait)
	}
	return nil
}

// The network's members at the verified state, by member id (the file header's people row). A network with no
// mailcfg yet lists its members with no addresses, and so does a device that has no key of the mailcfg yet, whose
// Aliases says why: who may turn mail on is not the mailcfg's to say, and it may be what was not finished.
func (self *MailClient) People(ctx context.Context) ([]*MailPerson, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.people(ctx)
	}
	repos, state, err := self.mailRepos()
	if err != nil {
		return nil, err
	}
	view := state.View()
	if view == nil {
		return nil, ErrMailUnbound
	}
	addressesByMailbox := map[Id][]string{}
	config, err := self.syncedConfig(ctx)
	switch {
	case err == nil:
		lookups, err := config.Addresses()
		if err != nil {
			return nil, err
		}
		for _, lookup := range lookups {
			switch lookup.Kind {
			case protocol.MailAddressKind_MAIL_ADDRESS_ID, protocol.MailAddressKind_MAIL_ADDRESS_AGENT, protocol.MailAddressKind_MAIL_ADDRESS_ADMIN:
				addressesByMailbox[lookup.MailboxRepoId] = append(addressesByMailbox[lookup.MailboxRepoId], lookup.Address)
			}
		}
	case errors.Is(err, ErrMailNoConfig), errors.Is(err, ErrGkmKeyMissing):
	default:
		return nil, err
	}
	me, _ := mailMemberOf(state, self.sidecarId)
	people := []*MailPerson{}
	for _, memberId := range mailPeopleIds(view) {
		row := view.Member(memberId)
		if row == nil {
			continue
		}
		person := &MailPerson{MemberId: memberId, Role: row.GetRole(), Me: memberId == me, Addresses: []string{}}
		if mailboxId, ok := repos.Mailbox(memberId); ok {
			person.Addresses = slices.Clone(addressesByMailbox[mailboxId])
			slices.Sort(person.Addresses)
		}
		people = append(people, person)
	}
	return people, nil
}

// The members view names, in id order: its own list where it keeps one (ConfigState's), else the members its
// untagged admissions name.
func mailPeopleIds(view AclAuthView) []Id {
	if lister, ok := view.(interface{ MemberIds() []Id }); ok {
		return lister.MemberIds()
	}
	held := map[Id]bool{}
	for _, sidecarId := range view.SidecarIds() {
		if sidecar := view.Sidecar(sidecarId); sidecar != nil && sidecar.MemberId != (Id{}) {
			held[sidecar.MemberId] = true
		}
	}
	memberIds := make([]Id, 0, len(held))
	for memberId := range held {
		memberIds = append(memberIds, memberId)
	}
	slices.SortFunc(memberIds, Id.Cmp)
	return memberIds
}

// The entry at entryId (MailVault.VaultEntry): ErrMailVaultEntryAbsent where none stands.
func (self *MailClient) VaultEntry(ctx context.Context, entryId Id) (*protocol.VaultEntry, error) {
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.vaultEntry(ctx, entryId)
	}
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.VaultEntry(ctx, entryId)
}

// Changes only what update names of its entry, or makes a new one (the file header's vault row). The entry as
// written.
func (self *MailClient) UpdateVaultEntry(ctx context.Context, update *MailVaultEntryUpdate) (*protocol.VaultEntry, error) {
	if update == nil {
		return nil, fmt.Errorf("%w: no update", ErrMailVaultEntryInvalid)
	}
	if update.ClearTotp && update.Totp != nil {
		return nil, fmt.Errorf("%w: a one-time auth both set and cleared", ErrMailVaultEntryInvalid)
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return nil, err
		}
		return remote.updateVaultEntry(ctx, update)
	}
	vault, err := self.Vault()
	if err != nil {
		return nil, err
	}
	return vault.UpdateVaultEntry(ctx, update.EntryId, func(current *protocol.VaultEntry) (*protocol.VaultEntry, error) {
		next := &protocol.VaultEntry{}
		if current != nil {
			next = proto.Clone(current).(*protocol.VaultEntry)
		}
		for _, field := range []struct {
			value  *string
			target *string
		}{
			{value: update.Address, target: &next.Address},
			{value: update.Title, target: &next.Title},
			{value: update.Username, target: &next.Username},
			{value: update.Password, target: &next.Password},
			{value: update.Notes, target: &next.Notes},
		} {
			if field.value != nil {
				*field.target = *field.value
			}
		}
		if previous := current.GetPassword(); update.Rotate && previous != "" && previous != next.Password {
			next.Notes = mailVaultRotatedNotes(next.Notes, previous, self.clock.Now())
		}
		if update.Urls != nil {
			next.Urls = slices.Clone(*update.Urls)
		}
		switch {
		case update.ClearTotp:
			next.Totp = nil
		case update.Totp != nil:
			next.Totp = proto.Clone(update.Totp).(*protocol.VaultTotp)
		}
		return next, nil
	})
}

// notes with a rotation's line under them: the day, and the password the site no longer takes.
func mailVaultRotatedNotes(notes string, previous string, now time.Time) string {
	line := now.Format(time.DateOnly) + " old password: " + previous
	if notes == "" {
		return line
	}
	return strings.TrimRight(notes, "\n") + "\n" + line
}

// Writes what change makes of the entry at entryId's newest version, nil for none, as PutVaultEntry writes its
// caller's fields (the file header's put row), each attempt reading the entry again so a racing writer's version is
// what change sees: zero entryId makes a new entry under 16 random bytes. The entry as written.
func (self *MailVault) UpdateVaultEntry(ctx context.Context, entryId Id, change func(current *protocol.VaultEntry) (*protocol.VaultEntry, error)) (*protocol.VaultEntry, error) {
	if err := self.consented(); err != nil {
		return nil, err
	}
	if change == nil {
		return nil, fmt.Errorf("%w: no change", ErrMailVaultEntryInvalid)
	}
	if entryId == (Id{}) {
		// never fails: since Go 1.24 a broken system generator crashes the program instead
		cryptorand.Read(entryId[:])
	}
	for attempt := 0; ; attempt += 1 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		current, version, err := self.openEntry(ctx, entryId)
		switch {
		case errors.Is(err, errMailVaultEntryTrashed):
			return nil, err
		case errors.Is(err, ErrMailVaultEntryAbsent):
			current, version = nil, 0
		case err != nil:
			return nil, err
		}
		var currentCopy *protocol.VaultEntry
		if current != nil {
			// without the passkey's private key, which merge keeps from current whatever change answers
			currentCopy = proto.Clone(mailVaultAnswerOf(current)).(*protocol.VaultEntry)
		}
		changed, err := change(currentCopy)
		if err != nil {
			return nil, err
		}
		if changed == nil {
			return nil, fmt.Errorf("%w: no entry", ErrMailVaultEntryInvalid)
		}
		changed.EntryId = entryId.Bytes()
		update, err := mailVaultCheckedUpdate(changed)
		if err != nil {
			return nil, err
		}
		next := self.merge(current, update)
		if current != nil && mailVaultSameButUpdated(current, next) {
			return mailVaultAnswerOf(current), nil
		}
		_, err = self.writeEntry(ctx, next, version)
		if err == nil {
			self.indexEntry(current, next)
			return mailVaultAnswerOf(next), nil
		}
		if !mailStoreConflictOn(err, MailVaultPath(entryId)) || self.settings.WriteRetryCount <= attempt {
			return nil, err
		}
	}
}

// The groups as the receiver lists them (MailClient.Groups), Manages as the receiver may change each.
func (self *mailRemoteCall) groups(ctx context.Context) ([]*MailGroup, error) {
	reply, err := self.read(ctx, MailRemoteCallGroups, struct{}{}, "")
	if err != nil {
		return nil, err
	}
	groups := []*MailGroup{}
	if err := mailRemoteReplyInto(reply, &groups); err != nil {
		return nil, err
	}
	return groups, nil
}

// The network's people as the receiver reads them (MailClient.People): Me is the receiver's member, which a pairing
// admits this device under (storage_pair.go).
func (self *mailRemoteCall) people(ctx context.Context) ([]*MailPerson, error) {
	reply, err := self.read(ctx, MailRemoteCallPeople, struct{}{}, "")
	if err != nil {
		return nil, err
	}
	people := []*MailPerson{}
	if err := mailRemoteReplyInto(reply, &people); err != nil {
		return nil, err
	}
	return people, nil
}

// A member added to or removed from a group by the receiver, for the repo selected where expectedGroupRepoId names
// one: an act, never queued, a confirmed command on this device as it is where the mail is local.
func (self *mailRemoteCall) groupMemberAct(ctx context.Context, call string, group string, expectedGroupRepoId *Id, memberId Id) error {
	if group == "" || memberId == (Id{}) {
		return fmt.Errorf("%w: no group or member", ErrMailClientInvalid)
	}
	request := &mailRemoteGroupMemberRequest{Group: group, MemberId: memberId}
	if expectedGroupRepoId != nil {
		repoId := *expectedGroupRepoId
		request.ExpectedRepoId = &repoId
	}
	reply, err := self.act(ctx, call, request)
	if err != nil {
		return err
	}
	return reply.Close()
}

// update made by the receiver (MailClient.UpdateVaultEntry), crossing as the fields it names: an act, never queued.
func (self *mailRemoteCall) updateVaultEntry(ctx context.Context, update *MailVaultEntryUpdate) (*protocol.VaultEntry, error) {
	request, err := mailRemoteVaultUpdateRequestOf(update)
	if err != nil {
		return nil, err
	}
	return self.vaultWrite(ctx, MailRemoteCallVaultUpdate, request)
}
