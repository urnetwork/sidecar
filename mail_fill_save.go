//go:build !ios_extension && !sidecar_http

// What Apple's AutoFill extension saved, written into the vault once the app runs (fill/saved.go has the format; §15.8,
// §18.15). A site knows its half already: a password that is lost here locks the person out. So nothing is ever refused
// for what the vault looks like now, only for a failed write, and then it is tried again.
//
//	once      an item makes one entry, at the item's own id, or at the id that the label's entry has. A second run finds its
//	          password or its passkey there and changes nothing
//	login     its entry where the item names one that stands, else the live login of the same site and username, else a
//	          new one. The vault's earlier password goes to the history, as with every Put
//	later     a login that changed after the item was saved keeps its password. The item's goes to the history
//	passkey   into the login that the item names, where that has none or the person said to replace it, else into a login
//	          of its own
//	deleted   an entry that was made by the item and deleted since stays deleted

package sidecar

import (
	"context"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/fill"
	"github.com/urnetwork/sidecar/protocol"
)

// Writes what the extension saved. ErrMailClientInvalid for what no vault holds, which another try doesn't change.
func (self *MailClient) SaveFilled(ctx context.Context, saved *fill.Saved) error {
	if saved.Check() != nil {
		return ErrMailClientInvalid
	}
	if remote, err := self.remoteFor(ctx); err != nil || remote != nil {
		if err != nil {
			return err
		}
		reply, err := remote.act(ctx, MailRemoteCallFillSave, saved)
		if err != nil {
			return err
		}
		return reply.Close()
	}
	vault, err := self.Vault()
	if err != nil {
		return err
	}
	if err := vault.consented(); err != nil {
		return err
	}
	entryId := Id(saved.Id)
	if saved.Spare != "" {
		switch err := self.takeSpareBurner(ctx, saved.Spare); {
		case err == nil:
			entryId = mailBurnerVaultEntryId(saved.Spare)
		case !mailBurnerSpareGone(err):
			return err
		}
	}
	return vault.saveFilled(ctx, saved, entryId)
}

// Writes a login that AutoFill saved into the vault, onto the entry it belongs to, trying again while another writer gets there
// first.
func (self *MailVault) saveFilled(ctx context.Context, saved *fill.Saved, entryId Id) error {
	for attempt := 0; ; attempt += 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		// judged again after each conflict: another device may have given the login a passkey
		targetId, err := self.filledTarget(ctx, saved, entryId)
		if err != nil {
			return err
		}
		current, version, err := self.openEntry(ctx, targetId)
		switch {
		case err == nil:
		case errors.Is(err, errMailVaultEntryTrashed), errors.Is(err, ErrMailVaultEntryDeleted):
			if targetId == entryId {
				return nil
			}
			// the login that it changes went away meanwhile: judged again
			if self.settings.WriteRetryCount <= attempt {
				return err
			}
			continue
		case errors.Is(err, ErrMailVaultEntryAbsent):
			if targetId != entryId {
				if self.settings.WriteRetryCount <= attempt {
					return err
				}
				continue
			}
			current, version = nil, 0
		default:
			return err
		}
		next := self.withFilled(current, saved, targetId)
		if current != nil && proto.Equal(current, next) {
			return nil
		}
		_, err = self.writeEntry(ctx, next, version)
		if err == nil {
			self.indexEntry(current, next)
			return nil
		}
		if !mailStoreConflictOn(err, MailVaultPath(targetId)) || self.settings.WriteRetryCount <= attempt {
			return err
		}
	}
}

// The entry that saved goes into: the one it names, or the live login of its site and username, or entryId.
func (self *MailVault) filledTarget(ctx context.Context, saved *fill.Saved, entryId Id) (Id, error) {
	if saved.LoginId != (fill.Id{}) {
		current, _, err := self.openEntry(ctx, Id(saved.LoginId))
		switch {
		case errors.Is(err, ErrMailVaultEntryAbsent), errors.Is(err, ErrMailVaultEntryDeleted):
			return entryId, nil
		case err != nil:
			return Id{}, err
		}
		held := current.GetPasskey()
		if saved.Passkey != nil && held != nil && !slices.Equal(held.GetCredentialId(), saved.Passkey.Id[:]) &&
			(!saved.Passkey.Replace || saved.Made < int64(held.GetCreated())) {
			return entryId, nil
		}
		return Id(saved.LoginId), nil
	}
	if saved.Password == "" || saved.Username == "" || saved.Origin == "" {
		return entryId, nil
	}
	entries, err := self.VaultEntries(ctx)
	if err != nil {
		return Id{}, err
	}
	for _, entry := range entries {
		id, err := IdFromBytes(entry.GetEntryId())
		if err == nil && entry.GetState() == protocol.VaultEntryState_VAULT_ENTRY_LIVE && entry.GetUsername() == saved.Username &&
			fill.Holds(entry.GetUrls(), saved.Origin) {
			return id, nil
		}
	}
	return entryId, nil
}

// current with saved in it, current itself where it holds saved already. nil makes a new entry at entryId.
func (self *MailVault) withFilled(current *protocol.VaultEntry, saved *fill.Saved, entryId Id) *protocol.VaultEntry {
	nowMillis := uint64(max(1, self.clock.Now().UnixMilli()))
	madeMillis := uint64(max(1, saved.Made))
	next := &protocol.VaultEntry{}
	if current != nil {
		next = proto.Clone(current).(*protocol.VaultEntry)
	} else {
		next.EntryId = entryId.Bytes()
		next.Address = dnsAsciiLower(saved.Address)
		next.Title = saved.Title
		next.Username = saved.Username
		next.State = protocol.VaultEntryState_VAULT_ENTRY_LIVE
		next.Created = nowMillis
		site := saved.Origin
		if site == "" && saved.Passkey != nil {
			site = "https://" + saved.Passkey.RpId
		}
		if site != "" {
			next.Urls = []string{site}
		}
		if next.Title == "" {
			next.Title = fill.Host(site)
		}
		if next.Title == "" {
			next.Title = next.Address
		}
	}
	if password := saved.Password; password != "" && password != next.GetPassword() && !slices.Contains(next.GetPasswordHistory(), password) {
		earlier := password
		if current == nil || current.GetUpdated() <= madeMillis {
			earlier, next.Password = next.GetPassword(), password
			if next.Username == "" {
				next.Username = saved.Username
			}
		}
		if earlier != "" {
			next.PasswordHistory = append(next.PasswordHistory, earlier)
		}
		if keep := max(0, self.settings.PasswordHistoryMaxCount); keep < len(next.PasswordHistory) {
			next.PasswordHistory = next.PasswordHistory[len(next.PasswordHistory)-keep:]
		}
	}
	if passkey := saved.Passkey; passkey != nil && !slices.Equal(next.GetPasskey().GetCredentialId(), passkey.Id[:]) {
		next.Passkey = &protocol.VaultPasskey{
			CredentialId: slices.Clone(passkey.Id[:]), RpId: passkey.RpId, UserHandle: slices.Clone(passkey.UserHandle),
			UserName: passkey.UserName, PrivateKey: slices.Clone(passkey.PrivateKey), Created: madeMillis,
		}
		if !mailPasskeySiteHolds(next, passkey.RpId) {
			next.Urls = append(next.Urls, "https://"+passkey.RpId)
		}
	}
	if current != nil && proto.Equal(current, next) {
		return current
	}
	next.Updated = max(nowMillis, current.GetUpdated())
	return next
}
