//go:build !ios_extension

// The network's admin@ inbox (§15.8's Admin row, §15.7, §8.8; D-KEYS-17; MAIL-5): the one address every network owes the
// Internet, postmaster@ and abuse@ being aliases of it (RFC 5321 §4.5.1, RFC 2142), which a reader resolves to its
// record without records of their own.
//
//	who       a person makes it, in one confirmed act, and nothing makes it by itself: on a personal network a
//	          consented device of the network's Owner that may write, on a Team a config writer's device of an Owner or
//	          Admin. Its address is public, so its record passes §5.4's gate as every address's does (I-8), and while
//	          a person's decision is awaited the act answers the approval and is finished by the same act again
//	personal  the record delivers to the Owner's mailbox, the repo a server takes the network mail key from
//	          (AclState.NetworkMailKeyRepo)
//	Team      the record delivers to one general repo whose signed RepoCreate.inbox is admin, once a network (§8.8).
//	          tag:mail deposits there, autogroup:admin reads it, and nobody else is granted anything: it is announced
//	          with requests closed, and a rule over every repo (evs:*) does not reach it. The repo and its grants go first
//	          and the record last, so mail is never taken for a repo that cannot hold it
//	moved     a personal network that became a Team has a record that delivers to its Owner's mailbox, which no later
//	          version of a record may change (mailConfigChangeAllowed). The Owner's device removes it and makes the new
//	          one, two outward actions, once the Team's inbox stands; another Admin's device is refused, since the
//	          record is not its to remove
//	repair    the act again finishes one cut short, whichever device began it, files a grant that is missing, and
//	          removes the RepoAdmin row of every device whose member is no Owner or Admin any more. The row counts for
//	          nothing from the position the role changed (aclRepoState.administeredBy), so only admins read the inbox
//	          meanwhile (Q-UI-5); where the creator's was the last, no device files the inbox's mail or changes its
//	          record until this act makes one of an Owner's or Admin's its repo admin
//
// The repo's random id and how far its creation got are kept in the device's sealed store until the act is done, as a
// group's are (mail_repos_group.go). Nothing here logs an address (I-13). On every leg but the extension's.

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The admin inbox is a person's act: no caller makes it without their yes.
	ErrMailAdminInboxUnconfirmed = errors.New("mail repos: the admin inbox needs confirmation")
	// This device is none that may make the network's admin inbox: a personal network's is its Owner's, a Team's an Owner's
	// or Admin's device that writes the network's config.
	ErrMailAdminInboxAuthority = errors.New("mail repos: the admin inbox is the network's Owner's or Admins' to make")
	// The Team's one admin inbox is deleted. A second is never made (§8.8), so it is restored or stays gone.
	ErrMailAdminInboxDeleted = errors.New("mail repos: the network's admin inbox is deleted")

	// A Team scope's zone holds no admin address: the Team's own is the network's one.
	errMailAdminInboxScope = fmt.Errorf("%w: a Team scope has no admin inbox", ErrMailReposInvalid)
)

// What a Team's directory announces the admin inbox under, and what its sealed journal is kept under.
const (
	mailAdminInboxDisplayName = "admin"
	mailAdminInboxJournalName = "mail-admin-create"
)

// How far a network's admin inbox is, in a word an app shows.
type MailAdminInboxState string

const (
	// No reader takes mail for admin@, and nothing of the inbox stands.
	MailAdminInboxAbsent MailAdminInboxState = "absent"
	// Part of it stands: the act again finishes it, moves it to the Team's inbox, or repairs who reads it.
	MailAdminInboxUnfinished MailAdminInboxState = "unfinished"
	// admin@, postmaster@ and abuse@ take mail.
	MailAdminInboxStanding MailAdminInboxState = "standing"
)

// A network's admin inbox as this device sees it.
type MailAdminInbox struct {
	// admin@<net>.<root>, "" in a Team scope's zone, which has none.
	Address string
	State   MailAdminInboxState
	// The repo its mail goes to: the Owner's mailbox or the Team's admin inbox. The zero id while no reader takes it.
	RepoId Id
	// This device reads its mail.
	Reads bool
	// The act would run on this device and has something to do.
	MayCreate bool
}

// What CreateAdminInbox takes.
type MailCreateAdminInboxArgs struct {
	// A person confirmed the act on /dev/tty or in an app's UI (§5.8).
	Confirmed bool
	Action    MailConfigActionArgs
}

// The network's one admin-marked repo, standing or deleted: the log holds at most one (checkRepoCreate, indexRepos).
func mailAdminInboxRepo(state *AclState) (Id, *protocol.AclRepo, bool) {
	for _, repoId := range state.RepoIds() {
		if repo := state.Repo(repoId); repo.GetInbox() == protocol.RepoInbox_REPO_INBOX_ADMIN && AclRepoIsInbox(repo) {
			return repoId, repo, true
		}
	}
	return Id{}, nil, false
}

// Whether sidecarId is an untagged device of an Owner or Admin: the subjects autogroup:admin's reader grant names.
func mailAdminDevice(state *AclState, sidecarId Id) bool {
	memberId, ok := mailMemberOf(state, sidecarId)
	return ok && state.memberAdmin(memberId)
}

// The standing repo admins of a Team's admin inbox whose member is no Owner or Admin now, and whether any other stands.
func mailAdminInboxStaleAdmins(state *AclState, repo *protocol.AclRepo) ([]Id, bool) {
	staleIds := []Id{}
	kept := false
	for _, admin := range repo.GetAdmins() {
		if !AclRepoAdminStands(admin) {
			continue
		}
		adminId, err := IdFromBytes(admin.GetSidecarId())
		switch {
		case err != nil:
		case mailAdminDevice(state, adminId):
			kept = true
		default:
			staleIds = append(staleIds, adminId)
		}
	}
	return staleIds, kept
}

// The path name of the network's admin record.
func mailAdminRecordName(config *MailConfig) (*mailConfigName, MailZone, error) {
	zone, _, err := config.zone()
	if err != nil {
		return nil, MailZone{}, err
	}
	if zone.Scope != "" {
		// a Team scope's addresses are its member's own (§15.8's Scoped row)
		return nil, MailZone{}, errMailAdminInboxScope
	}
	name, ok := mailConfigAddressName(zone, mailAdminLocalParts[0]+"@"+zone.Domain())
	if !ok {
		return nil, MailZone{}, ErrMailReposInvalid
	}
	return name, zone, nil
}

// The admin inbox at the newest verified state and mailcfg, its Reads left to the caller, which holds the clock.
func (self *MailRepos) AdminInbox(ctx context.Context, config *MailConfig) (*MailAdminInbox, error) {
	if config == nil {
		return nil, fmt.Errorf("%w: no mailcfg", ErrMailReposInvalid)
	}
	state, err := self.verifiedState()
	if err != nil {
		return nil, err
	}
	name, zone, err := mailAdminRecordName(config)
	switch {
	case errors.Is(err, errMailAdminInboxScope):
		return &MailAdminInbox{State: MailAdminInboxAbsent}, nil
	case err != nil:
		return nil, err
	}
	replay, err := config.refresh(ctx, name)
	if err != nil {
		return nil, err
	}
	inbox := &MailAdminInbox{Address: mailAdminLocalParts[0] + "@" + zone.Domain(), State: MailAdminInboxAbsent}
	repoId, found := state.NetworkMailKeyRepo()
	lookup := config.lookupOf(name, replay.record)
	taken := lookup.Known && lookup.Kind == protocol.MailAddressKind_MAIL_ADDRESS_ADMIN
	if taken {
		inbox.RepoId = lookup.MailboxRepoId
	}
	reached := found && taken && lookup.MailboxRepoId == repoId
	// whether the record that stands elsewhere is this device's to remove
	movable := replay.record == nil || lookup.Known && lookup.MailboxRepoId == repoId || config.mayChange(replay.record.mailboxRepoId)
	if !state.teamNetwork() {
		switch {
		case reached:
			inbox.State = MailAdminInboxStanding
		case taken:
			inbox.State = MailAdminInboxUnfinished
		}
		inbox.MayCreate = inbox.State != MailAdminInboxStanding && movable && self.ownerAdminMailbox(state) == nil
		return inbox, nil
	}
	_, repo, made := mailAdminInboxRepo(state)
	switch {
	case reached && self.teamAdminInboxWhole(state, repo):
		inbox.State = MailAdminInboxStanding
	case taken, made && mailRepoStands(repo):
		inbox.State = MailAdminInboxUnfinished
	}
	deleted := made && !mailRepoStands(repo)
	inbox.MayCreate = inbox.State != MailAdminInboxStanding && movable && !deleted && self.teamAdminInboxMaker(state)
	return inbox, nil
}

// Whether a Team's admin inbox has both its grants and no repo admin who is no Owner or Admin any more. A device that cannot
// name tag:mail now cannot tell the deposit grant, and says nothing is missing.
func (self *MailRepos) teamAdminInboxWhole(state *AclState, repo *protocol.AclRepo) bool {
	if staleIds, _ := mailAdminInboxStaleAdmins(state, repo); 0 < len(staleIds) {
		return false
	}
	if !mailRepoGrantStands(repo, AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN), protocol.RepoGrantRole_REPO_GRANT_ROLE_READER) {
		return false
	}
	depositSubject, err := self.groupDepositSubject(state)
	return err != nil || mailRepoGrantStands(repo, depositSubject, protocol.RepoGrantRole_REPO_GRANT_ROLE_DEPOSIT)
}

// Whether this device may make a Team's admin inbox: it writes the network's config, which §8.8 asks of the RepoCreate,
// and its member is an Owner or Admin, so its creator is one of the inbox's readers.
func (self *MailRepos) teamAdminInboxMaker(state *AclState) bool {
	return self.configWriter(state) && mailAdminDevice(state, self.sidecarId) && state.ApprovalCapable(self.sidecarId)
}

// On a personal network, nil where this device may point admin@ at the Owner's mailbox: the mailbox stands, and this is a
// consented device of its owner that may write.
func (self *MailRepos) ownerAdminMailbox(state *AclState) error {
	mailboxId, ok := state.NetworkMailKeyRepo()
	if !ok {
		return fmt.Errorf("%w: the Owner's mailbox", ErrMailReposAbsent)
	}
	ownerMemberId, err := IdFromBytes(state.Repo(mailboxId).GetOwnerMemberId())
	if err != nil || !self.consentedWriter(state, ownerMemberId) {
		return ErrMailAdminInboxAuthority
	}
	return nil
}

// Makes the network's admin inbox, or finishes, moves or repairs the one that stands (the file header). A call with
// nothing to do files and writes nothing. *ApprovalPendingError while the record waits for a person's decision.
func (self *MailRepos) CreateAdminInbox(ctx context.Context, config *MailConfig, args *MailCreateAdminInboxArgs) (*MailAddressLookup, error) {
	if config == nil || args == nil {
		return nil, fmt.Errorf("%w: no admin inbox", ErrMailReposInvalid)
	}
	if !args.Confirmed {
		return nil, ErrMailAdminInboxUnconfirmed
	}
	select {
	case self.createToken <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-self.createToken }()
	state, err := self.verifiedState()
	if err != nil {
		return nil, err
	}
	name, _, err := mailAdminRecordName(config)
	if err != nil {
		return nil, err
	}
	if !state.teamNetwork() {
		if err := self.ownerAdminMailbox(state); err != nil {
			return nil, err
		}
		mailboxId, _ := state.NetworkMailKeyRepo()
		return self.pointAdminRecord(ctx, config, name, mailboxId, &args.Action)
	}
	if !self.teamAdminInboxMaker(state) {
		return nil, ErrMailAdminInboxAuthority
	}
	repoId, finish, err := self.ensureTeamAdminInbox(ctx, config, state)
	if err != nil {
		return nil, err
	}
	lookup, err := self.pointAdminRecord(ctx, config, name, repoId, &args.Action)
	if err != nil {
		return nil, err
	}
	return lookup, finish()
}

// The Team's admin inbox, made or taken up again, with its grants filed and its stale admins removed; and what forgets
// this device's journal of it once the record stands too.
func (self *MailRepos) ensureTeamAdminInbox(ctx context.Context, config *MailConfig, state *AclState) (Id, func() error, error) {
	if self.fileStatement == nil {
		return Id{}, nil, ErrMailReposNoState
	}
	if _, err := self.groupDepositSubject(state); err != nil {
		return Id{}, nil, err
	}
	repoId, repo, found := mailAdminInboxRepo(state)
	if found && !mailRepoStands(repo) {
		return Id{}, nil, ErrMailAdminInboxDeleted
	}
	configRepo := self.evs.Repo(config.store.RepoId())
	journalName := mailAdminInboxJournalName + "/" + configRepo.RepoId().String()
	creation := &mailGroupCreation{}
	pending, err := configRepo.readStoreJson(journalName, creation)
	if err != nil {
		return Id{}, nil, err
	}
	switch {
	case found && !(pending && creation.RepoId == repoId):
		// another device's, or one this device finished before. Its own that holds no key was cut short, its journal lost
		creation = &mailGroupCreation{RepoId: repoId, DisplayName: mailAdminInboxDisplayName, Activated: true}
		if self.created(repo) {
			if creation.Activated, err = self.holdsKey(ctx, repoId); err != nil {
				return Id{}, nil, err
			}
		}
	case !found && !pending:
		creation.RepoId = NewEvsRepoId()
		creation.DisplayName = mailAdminInboxDisplayName
		if err := configRepo.writeStoreJson(journalName, creation); err != nil {
			return Id{}, nil, err
		}
		pending = true
	}
	if creation.RepoId == (Id{}) {
		return Id{}, nil, ErrSidecarStoreFailed
	}
	if !creation.Activated {
		create := &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_ADMIN,
			DisplayName: creation.DisplayName, Confirmed: true, FileStatement: self.createStatement}
		if found {
			create.ResumeRepoId = &creation.RepoId
		} else {
			create.proposedRepoId = &creation.RepoId
		}
		if _, err := self.evs.CreateRepo(ctx, create); err != nil {
			return Id{}, nil, err
		}
		creation.Activated = true
		if err := configRepo.writeStoreJson(journalName, creation); err != nil {
			return Id{}, nil, err
		}
		pending = true
	}
	// the creation may span a change of the verified head
	if state, err = self.verifiedState(); err != nil {
		return Id{}, nil, err
	}
	repo = state.Repo(creation.RepoId)
	if repo.GetInbox() != protocol.RepoInbox_REPO_INBOX_ADMIN || !mailRepoStands(repo) {
		return Id{}, nil, ErrMailReposAbsent
	}
	if err := self.repairTeamAdminInbox(ctx, state, creation.RepoId, repo); err != nil {
		return Id{}, nil, err
	}
	return creation.RepoId, func() error {
		if !pending {
			return nil
		}
		return configRepo.client.args.Store.Remove(journalName)
	}, nil
}

// Files what the admin inbox at state lacks: tag:mail's deposit grant, autogroup:admin's reader grant, and the end of
// each repo admin whose member is no Owner or Admin any more, this device taking its place first where it was the last.
func (self *MailRepos) repairTeamAdminInbox(ctx context.Context, state *AclState, repoId Id, repo *protocol.AclRepo) error {
	depositSubject, err := self.groupDepositSubject(state)
	if err != nil {
		return err
	}
	grants := []*protocol.RepoGrant{
		{RepoId: repoId.Bytes(), Subject: depositSubject.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_DEPOSIT},
		{RepoId: repoId.Bytes(), Subject: AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN).Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER},
	}
	for _, grant := range grants {
		subject, err := IdFromBytes(grant.GetSubject())
		if err != nil {
			return err
		}
		if mailRepoGrantStands(repo, subject, grant.GetRole()) {
			continue
		}
		if err := self.fileStatement(ctx, bridge.SignedType_SIGNED_REPO_GRANT, grant); err != nil {
			return fmt.Errorf("mail repos: RepoGrant: %w", err)
		}
	}
	staleIds, kept := mailAdminInboxStaleAdmins(state, repo)
	if len(staleIds) == 0 {
		return nil
	}
	changes := []*protocol.RepoAdmin{}
	if !kept {
		changes = append(changes, &protocol.RepoAdmin{RepoId: repoId.Bytes(), SidecarId: self.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD})
	}
	for _, staleId := range staleIds {
		changes = append(changes, &protocol.RepoAdmin{RepoId: repoId.Bytes(), SidecarId: staleId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE})
	}
	for _, change := range changes {
		if err := self.fileStatement(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, change); err != nil {
			return fmt.Errorf("mail repos: RepoAdmin: %w", err)
		}
	}
	return nil
}

// The admin record delivering to repoId: the one that stands, or a new one through the gate, one that delivers elsewhere
// or that no reader honors removed first through the gate too. ErrMailConfigNotOwner where that one is not this device's
// to remove.
func (self *MailRepos) pointAdminRecord(ctx context.Context, config *MailConfig, name *mailConfigName, repoId Id, action *MailConfigActionArgs) (*MailAddressLookup, error) {
	replay, err := config.refresh(ctx, name)
	if err != nil {
		return nil, err
	}
	reached := func(lookup *MailAddressLookup) bool {
		return lookup.Known && lookup.Kind == protocol.MailAddressKind_MAIL_ADDRESS_ADMIN && lookup.MailboxRepoId == repoId
	}
	if replay.record != nil {
		if lookup := config.lookupOf(name, replay.record); reached(lookup) {
			return lookup, nil
		}
		removal := *action
		// a decision in hand is the creation's, whose action it names
		removal.Decision = nil
		if err := config.DeleteAddress(ctx, &MailDeleteAddressArgs{LocalPart: mailAdminLocalParts[0], Action: removal}); err != nil {
			return nil, err
		}
	}
	lookup, err := config.CreateAddress(ctx, &MailCreateAddressArgs{Kind: protocol.MailAddressKind_MAIL_ADDRESS_ADMIN, MailboxRepoId: repoId, Action: *action})
	if errors.Is(err, ErrMailConfigAddressTaken) {
		// another admin's device made it first: the same record, or one that is not this act's
		if replay, refreshErr := config.refresh(ctx, name); refreshErr == nil {
			lookup, err = config.lookupOf(name, replay.record), nil
		}
	}
	if err != nil {
		return nil, err
	}
	if !reached(lookup) {
		return nil, ErrMailConfigAddressTaken
	}
	return lookup, nil
}
