//go:build !ios_extension

// A login in Trash (UI-157's "Done with this login"; mail_login_end.go): its entry stays whole in the vault, with the time
// it went to Trash in VaultEntry.trashed, for the trash period, and then its keys are destroyed as a deletion destroys
// them.
//
//	passed over  VaultEntries, VaultEntry, a Put, an update, Used at, a sign-up form's choices, one-time codes and the
//	             passkey ceremonies all read as if no entry stood at its id, so nothing fills it, shows it or signs with it
//	trash        setTrashed alone writes the field, on the version read; the newest state, a burned one too, is kept
//	burn         a burn of the address, which another login may share, marks an entry here too (burnTrashed)
//	put back     the same entry stands again. An address that was burned stays burned: its label is never issued again
//	end          past the period the entry is in no list and can't be put back, and purgeTrashed deletes it

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What openEntry answers for an entry in Trash: no entry stands there, and none can be made at its id.
var errMailVaultEntryTrashed = errors.New("mail vault: the entry is in trash")

// One login in Trash, with no secret of it.
type MailTrashedLogin struct {
	EntryId Id `json:"entry_id"`
	// The person's title for it, else its site's host, else its user name.
	Name    string `json:"name"`
	Address string `json:"address"`
	// The address takes no mail any more, whether or not the login is put back.
	Burned bool `json:"burned"`
	// When it went to Trash and when it is deleted for good, in milliseconds since the epoch.
	TrashedMillis int64 `json:"trashed"`
	EndsMillis    int64 `json:"ends"`
}

// The entries in Trash that period hasn't ended, the last deleted first.
func (self *MailVault) trashedLogins(ctx context.Context, period time.Duration) ([]*MailTrashedLogin, error) {
	now := self.clock.Now().UnixMilli()
	logins := []*MailTrashedLogin{}
	err := self.eachTrashed(ctx, func(entryId Id, entry *protocol.VaultEntry) error {
		ends := int64(entry.GetTrashed()) + period.Milliseconds()
		if ends <= now {
			return nil
		}
		logins = append(logins, &MailTrashedLogin{
			EntryId: entryId, Name: mailVaultLoginName(entry), Address: entry.GetAddress(),
			Burned:        entry.GetState() == protocol.VaultEntryState_VAULT_ENTRY_BURNED,
			TrashedMillis: int64(entry.GetTrashed()), EndsMillis: ends,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(logins, func(a *MailTrashedLogin, b *MailTrashedLogin) int {
		return cmp.Or(cmp.Compare(b.TrashedMillis, a.TrashedMillis), a.EntryId.Cmp(b.EntryId))
	})
	return logins, nil
}

// Deletes each entry whose period in Trash ended. One that can't be deleted now holds up no other, and the next pass
// tries it again.
func (self *MailVault) purgeTrashed(ctx context.Context, period time.Duration) error {
	now := self.clock.Now().UnixMilli()
	ended := []Id{}
	err := self.eachTrashed(ctx, func(entryId Id, entry *protocol.VaultEntry) error {
		if int64(entry.GetTrashed())+period.Milliseconds() <= now {
			ended = append(ended, entryId)
		}
		return nil
	})
	if err != nil {
		return err
	}
	var first error
	for _, entryId := range ended {
		if err := self.DeleteVaultEntry(ctx, entryId); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Calls each for every entry in Trash, in the vault's order.
func (self *MailVault) eachTrashed(ctx context.Context, each func(entryId Id, entry *protocol.VaultEntry) error) error {
	if err := self.consented(); err != nil {
		return err
	}
	erased, err := self.refreshErasures(ctx)
	if err != nil {
		return err
	}
	entryIds, err := self.listEntryIds(ctx)
	if err != nil {
		return err
	}
	for _, entryId := range entryIds {
		if _, ok := erased[MailVaultPath(entryId)]; ok {
			continue
		}
		entry, _, err := self.readEntry(ctx, entryId)
		switch {
		case errors.Is(err, ErrEvsPathAbsent), errors.Is(err, ErrEvsErased), errors.Is(err, ErrMailVaultEntryInvalid):
			continue
		case err != nil:
			return err
		case entry.GetTrashed() == 0:
			continue
		}
		if err := each(entryId, entry); err != nil {
			return err
		}
	}
	return nil
}

// Puts the standing entry at entryId in Trash.
func (self *MailVault) trashEntry(ctx context.Context, entryId Id) error {
	return self.setTrashed(ctx, entryId, func(entry *protocol.VaultEntry) (uint64, error) {
		if entry.GetTrashed() != 0 {
			// there already: its time in Trash runs from the first time
			return entry.GetTrashed(), nil
		}
		return uint64(max(1, self.clock.Now().UnixMilli())), nil
	})
}

// Takes the entry at entryId out of Trash: ErrMailVaultEntryAbsent where it isn't there, or its period ended.
func (self *MailVault) untrashEntry(ctx context.Context, entryId Id, period time.Duration) error {
	return self.setTrashed(ctx, entryId, func(entry *protocol.VaultEntry) (uint64, error) {
		if entry.GetTrashed() == 0 || int64(entry.GetTrashed())+period.Milliseconds() <= self.clock.Now().UnixMilli() {
			return 0, ErrMailVaultEntryAbsent
		}
		return 0, nil
	})
}

// Marks burned each entry in Trash that burns names, so that one put back doesn't read as if its address took mail. Its
// time in Trash runs on.
func (self *MailVault) burnTrashed(ctx context.Context, burns func(entry *protocol.VaultEntry) bool) error {
	entryIds := []Id{}
	err := self.eachTrashed(ctx, func(entryId Id, entry *protocol.VaultEntry) error {
		if burns(entry) {
			entryIds = append(entryIds, entryId)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, entryId := range entryIds {
		err := self.changeEntry(ctx, entryId, func(next *protocol.VaultEntry) error {
			next.State = protocol.VaultEntryState_VAULT_ENTRY_BURNED
			return nil
		})
		// one deleted meanwhile has nothing to mark
		if err != nil && !errors.Is(err, ErrMailVaultEntryAbsent) && !errors.Is(err, ErrMailVaultEntryDeleted) {
			return err
		}
	}
	return nil
}

// Writes the time that trashed answers for the entry's newest version, and nothing else of it.
func (self *MailVault) setTrashed(ctx context.Context, entryId Id, trashed func(entry *protocol.VaultEntry) (uint64, error)) error {
	return self.changeEntry(ctx, entryId, func(next *protocol.VaultEntry) error {
		at, err := trashed(next)
		if err != nil {
			return err
		}
		next.Trashed = at
		return nil
	})
}

// Writes what change makes of the entry's newest version, in Trash or not, and nothing where it changes nothing. change
// may run again, on a newer version.
func (self *MailVault) changeEntry(ctx context.Context, entryId Id, change func(next *protocol.VaultEntry) error) error {
	if err := self.consented(); err != nil {
		return err
	}
	for attempt := 0; ; attempt += 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, version, err := self.openAnyEntry(ctx, entryId)
		if err != nil {
			return err
		}
		next := proto.Clone(current).(*protocol.VaultEntry)
		if err := change(next); err != nil {
			return err
		}
		if proto.Equal(next, current) {
			return nil
		}
		next.Updated = max(uint64(max(1, self.clock.Now().UnixMilli())), current.GetUpdated())
		if _, err = self.writeEntry(ctx, next, version); err == nil {
			if next.GetTrashed() == 0 {
				self.indexEntry(nil, next)
			} else {
				self.forgetEntry(MailVaultPath(entryId))
			}
			return nil
		}
		if !mailStoreConflictOn(err, MailVaultPath(entryId)) || self.settings.WriteRetryCount <= attempt {
			return err
		}
	}
}

// What a list calls an entry: the person's title for it, else its site's host, else its user name.
func mailVaultLoginName(entry *protocol.VaultEntry) string {
	if title := mailSecretLine(entry.GetTitle()); title != "" {
		return title
	}
	if sites := mailFillSites(entry, "", 1); len(sites) != 0 {
		return mailSecretLine(strings.TrimPrefix(sites[0], "https://"))
	}
	return mailSecretLine(entry.GetUsername())
}
