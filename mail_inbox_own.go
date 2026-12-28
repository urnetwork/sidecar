//go:build !sidecar_http && !ios_extension

// Burner's personal inbox preferences (AN-11, QD-1727). An owner-consented device reads its member's sealed
// s/inboxes file. A write checks the current address and this device's authority, then compares the path's version
// and reapplies only the requested fields if another device wrote first.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The device lacks owner consent or the mailbox right needed for the operation.
	ErrMailInboxPreferenceNotConsented = errors.New("mail inbox settings: this device is not authorized")
	// The preference file is invalid or past its format bounds.
	ErrMailInboxPreferenceInvalid = errors.New("mail inbox settings: invalid preference file")
)

// The member's preferences for one inbox, as Burner shows them. An empty name displays the address.
type MailInboxPreference struct {
	DisplayName  string `json:"display_name"`
	InAllInboxes bool   `json:"in_all_inboxes"`
	Notify       bool   `json:"notify"`
}

// A change to the preferences for one inbox. Omitted fields keep their values.
type MailInboxPreferenceUpdate struct {
	Address      string  `json:"address"`
	DisplayName  *string `json:"display_name,omitempty"`
	InAllInboxes *bool   `json:"in_all_inboxes,omitempty"`
	Notify       *bool   `json:"notify,omitempty"`
}

// The preferences explicitly stored in this member's mailbox, keyed by canonical address.
// Any address absent from the answer uses its address as its name and participates in All inboxes and notifications.
func (self *MailClient) InboxSettings(ctx context.Context) (map[string]*MailInboxPreference, error) {
	return self.readInboxSettings(ctx, false)
}

// Whether the member is told of any mail that comes to mailboxId, their own: not where the notifications of every address
// that leads there are off, as the newest settings say. A burner's names have no such switch, so one that takes mail
// counts, and so does a mailbox that no address leads to yet.
func (self *MailClient) notifies(ctx context.Context, mailboxId Id) (bool, error) {
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return false, err
	}
	burners, err := config.Burners()
	if err != nil {
		return false, err
	}
	for _, burner := range burners {
		if burner.MailboxRepoId == mailboxId && burner.State == protocol.MailBurnerState_MAIL_BURNER_LIVE {
			return true, nil
		}
	}
	addresses, err := config.Addresses()
	if err != nil {
		return false, err
	}
	settings, err := self.readInboxSettings(ctx, true)
	if err != nil {
		return false, err
	}
	muted := false
	for _, address := range addresses {
		if !address.Known || address.MailboxRepoId != mailboxId {
			continue
		}
		if preference := settings[address.Address]; preference == nil || preference.Notify {
			return true, nil
		}
		muted = true
	}
	return !muted, nil
}

// The member's preferences by address, an address without any left out. fresh asks the store, not what this device read last.
func (self *MailClient) readInboxSettings(ctx context.Context, fresh bool) (map[string]*MailInboxPreference, error) {
	mailbox, err := self.inboxPreferenceMailbox(AclEvsRead)
	if err != nil {
		return nil, err
	}
	preferences, _, err := readMailInboxPreferences(ctx, mailbox.store, self.inboxPreferenceFormat(), fresh)
	if err != nil {
		return nil, err
	}
	addressPreferences := make(map[string]*MailInboxPreference, len(preferences.Entries))
	for _, entry := range preferences.Entries {
		addressPreferences[entry.Address] = &MailInboxPreference{
			DisplayName: entry.DisplayName, InAllInboxes: !entry.ExcludeFromAll, Notify: !entry.MuteNotifications,
		}
	}
	return addressPreferences, nil
}

// Changes one current inbox of the member, including a group inbox the member can read. An unset field retains
// its newest value, including on a retry. Only the member's authorized, consented devices can make this change.
func (self *MailClient) SetInboxSettings(ctx context.Context, update *MailInboxPreferenceUpdate) error {
	if update == nil || update.Address == "" || update.DisplayName == nil && update.InAllInboxes == nil && update.Notify == nil {
		return fmt.Errorf("%w: provide an inbox and a setting to change", ErrMailClientInvalid)
	}
	format := self.inboxPreferenceFormat()
	if update.DisplayName != nil && !format.validDisplayName(*update.DisplayName) {
		return fmt.Errorf("%w: invalid inbox display name", ErrMailClientInvalid)
	}
	if err := self.awaitSeat(ctx, mailSeatMailbox); err != nil {
		return err
	}
	mailbox, err := self.inboxPreferenceMailbox(AclEvsWrite)
	if err != nil {
		return err
	}
	address, err := self.inboxPreferenceAddress(ctx, mailbox, update.Address)
	if err != nil {
		return err
	}
	return self.changeInboxPreferences(ctx, mailbox, format, func(preferences *protocol.MailInboxPreferences) bool {
		return applyMailInboxPreference(preferences, address, update)
	})
}

// Applies one partial change at the newest version of the member's preferences, again on another device's write. apply
// answers false where there is nothing to write.
func (self *MailClient) changeInboxPreferences(ctx context.Context, mailbox *mailInboxPreferenceMailbox, format MailInboxPreferenceFormatSettings, apply func(preferences *protocol.MailInboxPreferences) bool) error {
	for attempt := 0; ; attempt += 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		// An apparent no-op, capacity refusal or format error must be judged at the current head too.
		preferences, version, err := readMailInboxPreferences(ctx, mailbox.store, format, true)
		if err != nil {
			return err
		}
		if !apply(preferences) {
			return nil
		}
		if format.EntryMaxCount < len(preferences.Entries) || format.FileMaxByteCount < proto.Size(preferences) {
			return fmt.Errorf("%w: inbox settings are full", ErrMailClientInvalid)
		}
		content, err := proto.MarshalOptions{Deterministic: true}.Marshal(preferences)
		if err != nil {
			return ErrMailInboxPreferenceInvalid
		}
		testHookBarrier("mail.inbox_preferences.write.before", "")
		_, err = mailbox.store.Write(ctx, []*mailStoreWrite{{Path: MailInboxPreferencesPath, Content: content, IfVersion: version}})
		testHookBarrier("mail.inbox_preferences.write.after", "")
		if !mailStoreConflictOn(err, MailInboxPreferencesPath) || self.settings.Store.WriteRetryCount <= attempt {
			return err
		}
	}
}

// The store and authority that belong to the same member and bound mailbox.
type mailInboxPreferenceMailbox struct {
	store     mailStore
	state     *AclState
	memberId  Id
	mailboxId Id
}

// Resolves the owner's mailbox once and checks consent and the actual repo right before opening it.
func (self *MailClient) inboxPreferenceMailbox(right AclEvsRights) (*mailInboxPreferenceMailbox, error) {
	repos, _, err := self.mailRepos()
	if err != nil {
		return nil, err
	}
	state, err := repos.verifiedState()
	if err != nil {
		return nil, err
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok || !state.ConsentedFor(self.sidecarId, memberId) {
		return nil, ErrMailInboxPreferenceNotConsented
	}
	mailboxId, _, ok := repos.standing(state, protocol.RepoKind_REPO_KIND_MAILBOX, func(repo *protocol.AclRepo) bool {
		return mailRepoOwnedBy(repo, memberId)
	})
	if !ok {
		return nil, ErrMailNoMailbox
	}
	if !state.EvsAccess(AclSidecarSubject(self.sidecarId), mailboxId, AclTokenAudienceEvs, self.clock.Now()).Rights.Has(right) {
		return nil, ErrMailInboxPreferenceNotConsented
	}
	_, parts, err := self.bound()
	if err != nil {
		return nil, err
	}
	return &mailInboxPreferenceMailbox{store: parts.store(mailboxId), state: state, memberId: memberId, mailboxId: mailboxId}, nil
}

// Resolves the canonical address and verifies that it delivers to the member or to a group the member belongs to.
func (self *MailClient) inboxPreferenceAddress(ctx context.Context, mailbox *mailInboxPreferenceMailbox, address string) (string, error) {
	invalid := fmt.Errorf("%w: unknown inbox address", ErrMailClientInvalid)
	recipient, err := ParseMailRecipient(self.inboxRoot(), address)
	if err != nil || recipient.Kind != MailAddressKindName && recipient.Kind != MailAddressKindAdmin {
		return "", invalid
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return "", err
	}
	lookup, err := config.Resolve(ctx, recipient)
	if err != nil {
		return "", err
	}
	if !lookup.Known {
		return "", invalid
	}
	switch lookup.Kind {
	case protocol.MailAddressKind_MAIL_ADDRESS_ADMIN, protocol.MailAddressKind_MAIL_ADDRESS_ID,
		protocol.MailAddressKind_MAIL_ADDRESS_AGENT:
		if lookup.MailboxRepoId == mailbox.mailboxId {
			return lookup.Address, nil
		}
		// a Team's admin@ delivers to a repo of its own, an inbox of every Owner and Admin (mail_repos_admin.go)
		if lookup.Kind == protocol.MailAddressKind_MAIL_ADDRESS_ADMIN &&
			mailbox.state.Repo(lookup.MailboxRepoId).GetInbox() == protocol.RepoInbox_REPO_INBOX_ADMIN && mailbox.state.memberAdmin(mailbox.memberId) &&
			mailbox.state.EvsAccess(AclSidecarSubject(self.sidecarId), lookup.MailboxRepoId, AclTokenAudienceEvs, self.clock.Now()).Rights.Has(AclEvsRead) {
			return lookup.Address, nil
		}
	case protocol.MailAddressKind_MAIL_ADDRESS_GROUP:
		if slices.Contains(lookup.MemberIds, mailbox.memberId) &&
			mailbox.state.EvsAccess(AclSidecarSubject(self.sidecarId), lookup.MailboxRepoId, AclTokenAudienceEvs, self.clock.Now()).Rights.Has(AclEvsRead) {
			return lookup.Address, nil
		}
	}
	return "", invalid
}

// The format bounds, with the defaults for settings created before preferences were added.
func (self *MailClient) inboxPreferenceFormat() MailInboxPreferenceFormatSettings {
	format := self.inboxSettings().PreferenceFormat
	if format == (MailInboxPreferenceFormatSettings{}) {
		format = DefaultMailInboxSettings().PreferenceFormat
	}
	return format
}

// A display name is UTF-8 and fits its byte budget. Empty clears the display name.
func (self MailInboxPreferenceFormatSettings) validDisplayName(name string) bool {
	return len(name) <= self.DisplayNameMaxByteCount && utf8.ValidString(name)
}

// Reads the latest sealed file with its CAS version. A corrupt file is refused and stays untouched.
func readMailInboxPreferences(ctx context.Context, store mailStore, format MailInboxPreferenceFormatSettings, fresh bool) (*protocol.MailInboxPreferences, uint64, error) {
	read := store.Read
	if fresh {
		if reader, ok := store.(interface {
			readFresh(context.Context, string, int) ([]byte, uint64, error)
		}); ok {
			read = reader.readFresh
		}
	}
	preferences := &protocol.MailInboxPreferences{}
	content, version, err := read(ctx, MailInboxPreferencesPath, format.FileMaxByteCount)
	switch {
	case errors.Is(err, ErrEvsPathAbsent):
		return preferences, 0, nil
	case errors.Is(err, ErrMailStoreTooLarge):
		return nil, 0, ErrMailInboxPreferenceInvalid
	case err != nil:
		return nil, 0, err
	}
	if err := proto.Unmarshal(content, preferences); err != nil || format.EntryMaxCount < len(preferences.Entries) {
		return nil, 0, ErrMailInboxPreferenceInvalid
	}
	previous := ""
	for _, entry := range preferences.Entries {
		address := entry.GetAddress()
		localPart, domain, ok := strings.Cut(address, "@")
		if address <= previous || MailAddressMaxByteCount < len(address) || !ok ||
			!ValidMailLocalPart(localPart) || !isNetworkLabelRoot(domain) || !format.validDisplayName(entry.GetDisplayName()) {
			return nil, 0, ErrMailInboxPreferenceInvalid
		}
		previous = address
	}
	return preferences, version, nil
}

// Applies a partial change to the sorted table, preserving unknown fields and discarding a row reset to defaults.
// False means there is nothing to write.
func applyMailInboxPreference(preferences *protocol.MailInboxPreferences, address string, update *MailInboxPreferenceUpdate) bool {
	index, exists := slices.BinarySearchFunc(preferences.Entries, address, func(entry *protocol.MailInboxPreferenceEntry, address string) int {
		return strings.Compare(entry.Address, address)
	})
	entry := &protocol.MailInboxPreferenceEntry{Address: address}
	if exists {
		entry = preferences.Entries[index]
	}
	name, excluded, muted := entry.DisplayName, entry.ExcludeFromAll, entry.MuteNotifications
	if update.DisplayName != nil {
		name = *update.DisplayName
	}
	if update.InAllInboxes != nil {
		excluded = !*update.InAllInboxes
	}
	if update.Notify != nil {
		muted = !*update.Notify
	}
	if name == entry.DisplayName && excluded == entry.ExcludeFromAll && muted == entry.MuteNotifications {
		return false
	}
	if name == "" && !excluded && !muted && len(entry.ProtoReflect().GetUnknown()) == 0 {
		preferences.Entries = slices.Delete(preferences.Entries, index, index+1)
		return true
	}
	entry.DisplayName, entry.ExcludeFromAll, entry.MuteNotifications = name, excluded, muted
	if !exists {
		preferences.Entries = slices.Insert(preferences.Entries, index, entry)
	}
	return true
}

// Whether the landing address's preferences include it in All inboxes. Retiring network aliases and alternate
// admin addresses use the same preferences as their canonical inbox.
func mailInboxInAllInboxes(preferences map[string]*MailInboxPreference, address string, network NetworkLabelRow) bool {
	if len(preferences) == 0 {
		return true
	}
	if preference := preferences[dnsAsciiLower(address)]; preference != nil {
		return preference.InAllInboxes
	}
	recipient, err := ParseMailRecipient(network.Root, address)
	if err != nil || !recipient.Zone.OfNetwork(network) {
		return true
	}
	recipient.Zone.Net = network.Label
	if recipient.Kind == MailAddressKindAdmin {
		recipient.LocalPart = mailAdminLocalParts[0]
	}
	preference := preferences[recipient.Address()]
	return preference == nil || preference.InAllInboxes
}
