//go:build !ios_extension && !sidecar_http

// The keys of a source this device holds, for its migration clients (§11.13.1's copy and keys rows; D-EVS-77).
//
// A store's migration clients keep their own generations and pins (OpenStorageMigrationStore), which a store other
// devices share fills from its wraps. An island has often no other holder: its device made each generation itself and
// has them only in its own keychain, beside the keys of whatever store it uses now, where a moved repo's new group
// takes the old one's place as soon as the destination serves it. So the source's clients start from a copy:
//
//	what    each repo's generation pin, its generations as held and its adopted form, never the MLS epoch or leaf,
//	        which only the store in use advances
//	when    before the clients first need them, and again as the migration refreshes the source, while the device's
//	        own pin still names the group the copy names: a device whose source is still in use rotates there
//	never   over a generation the copy holds with its key, across a group's change, or for a repo this device has no
//	        key of, whose move waits as for any key it lacks
//
// A merge into a repo the destination has already (storage_migrate_merge.go) reads and writes that repo, so its
// clients take the same copy of that one repo, from what this device holds of it as a device of the store it uses. A
// destination that is the store it uses gives its clients the config repo's keys so too: a device that recovered by its
// words has them, and no other device may live to deliver them. Its other repos wait for that merge, since one still
// moving is held here under the source's group. Once moved, this device's own clients take the destination's group and
// often rotate it first, a generation they wrap to no one but the others, so a key delivery of the carry that waits
// takes the copy of that repo too (storage_migrate_gkm_carry.go).
//
// The copy stays in the network's sealed keychain, under the store's own migration namespace.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
)

// The source's own copy of what this device's keychain holds of its repos.
type storageMigrationSourceKeys struct {
	// the device's keychain under gkm's namespace, and the source's under its migration scope
	held   *keychainSecrets
	scoped *keychainSecrets
	// the scope's sealed files, a copy's staging place
	files SidecarStore
}

// The keys' copy into scope for a source this device holds; nil for any other store, whose keys arrive as wraps.
func (self *Sidecar) storageMigrationSourceKeys(ref StorageStoreRef, identity *SidecarIdentity, scoped SidecarSecrets) (*storageMigrationSourceKeys, error) {
	if ref.HolderId == nil || *ref.HolderId != identity.SidecarId {
		return nil, nil
	}
	return self.storageMigrationHeldKeys(identity, scoped)
}

// The keys' copy into scope for the store this device uses, whose config repo's keys its clients start from; nil for
// any other store.
func (self *Sidecar) storageMigrationConfigKeys(ref StorageStoreRef, identity *SidecarIdentity, scoped SidecarSecrets) (*storageMigrationSourceKeys, error) {
	if inUse, initialized := self.storageJoinInUse(); !initialized || !storageMoveSameRef(inUse, ref) {
		return nil, nil
	}
	return self.storageMigrationHeldKeys(identity, scoped)
}

// The copy into scope of what this device's keychain holds.
func (self *Sidecar) storageMigrationHeldKeys(identity *SidecarIdentity, scoped SidecarSecrets) (*storageMigrationSourceKeys, error) {
	held, heldNative := self.instance.secrets(identity.NetworkId, gkmUpkeepSecretsNamespace).(*keychainSecrets)
	to, toNative := scoped.(*keychainSecrets)
	if !heldNative || !toNative || held.prefix == to.prefix {
		return nil, fmt.Errorf("%w: the source's keys have no namespace of their own", ErrStorageMigrationIncomplete)
	}
	records, err := newGkmClientRecords(identity.NetworkId, self.instance.Store(&identity.NetworkId), scoped)
	if err != nil {
		return nil, err
	}
	return &storageMigrationSourceKeys{held: held, scoped: to, files: records.files}, nil
}

// Copies what this device holds of each repo and the copy lacks. See the file header.
func (self *storageMigrationSourceKeys) copyRepos(ctx context.Context, repoIds []Id) error {
	if self == nil {
		return nil
	}
	for _, repoId := range repoIds {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := self.copyRepo(ctx, repoId); err != nil {
			return fmt.Errorf("the source's keys of repo %s: %w", repoId, err)
		}
	}
	return nil
}

// secrets' generation pin of the repo, nil for none.
func storageMigrationHeldPins(secrets SidecarSecrets, repoId Id) (*gkmRepoPins, error) {
	encoded, err := secrets.Get(gkmRepoRecordName(repoId, "pins"))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeGkmRepoPins(encoded)
}

// secrets' generation of the repo, nil for none.
func storageMigrationHeldGeneration(secrets SidecarSecrets, repoId Id, generation uint64) (*gkmHeldGeneration, error) {
	encoded, err := secrets.Get(gkmGenerationRecordName(repoId, generation))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	return decodeGkmHeldGeneration(encoded)
}

// One repo's copy, its pin last, so a copy a crash cut is taken again.
func (self *storageMigrationSourceKeys) copyRepo(ctx context.Context, repoId Id) error {
	defer lockGkmRepoRecords(repoId)()
	pins, err := storageMigrationHeldPins(self.held, repoId)
	if err != nil || pins == nil || pins.groupId == (Id{}) || pins.generation == 0 {
		return err
	}
	if err := self.copyRewrap(repoId); err != nil {
		return err
	}
	copied, err := storageMigrationHeldPins(self.scoped, repoId)
	if err != nil {
		return err
	}
	if copied != nil {
		if copied.groupId != pins.groupId || pins.generation < copied.generation {
			return nil
		}
		if pins.generation == copied.generation {
			// the clients may have taken the newest generation from the store without its key
			newest, err := storageMigrationHeldGeneration(self.scoped, repoId, copied.generation)
			if err != nil {
				return err
			}
			if newest != nil && newest.key != nil {
				return nil
			}
		}
	}
	if err := self.copyGenerations(ctx, repoId, pins.generation); err != nil {
		return err
	}
	form, err := self.held.Get(gkmFormRecordName(repoId))
	switch {
	case err == nil:
		if err := self.scoped.Put(gkmFormRecordName(repoId), form); err != nil {
			return err
		}
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return err
	}
	moved := &gkmRepoPins{}
	if copied != nil {
		*moved = *copied
	}
	moved.groupId, moved.generation, moved.commitment = pins.groupId, pins.generation, bytes.Clone(pins.commitment)
	return self.scoped.Put(gkmRepoRecordName(repoId, "pins"), moved.encode())
}

// The wrap of the repo's key that the device's own client sent to its member's binding (gkmRewrapRecordName): it may stand where
// the migration's would go.
func (self *storageMigrationSourceKeys) copyRewrap(repoId Id) error {
	rewrap, err := self.held.Get(gkmRewrapRecordName(repoId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	return self.scoped.Put(gkmRewrapRecordName(repoId), rewrap)
}

// The generations up to top that this device holds and the copy does not, in one keychain write: each is a statement
// and a key, and a ladder may be long.
func (self *storageMigrationSourceKeys) copyGenerations(ctx context.Context, repoId Id, top uint64) error {
	writer := NewBlobWriter(self.files, NewBlobBudget(0))
	writer.SetLimit(keychainMaxByteCount)
	defer writer.Abort()
	edit := keychainEdit{staged: map[string]keychainRecordPosition{}}
	offset := int64(0)
	for generation := uint64(1); generation <= top; generation += 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		held, err := storageMigrationHeldGeneration(self.held, repoId, generation)
		if err != nil {
			return err
		}
		if held == nil {
			continue
		}
		existing, err := storageMigrationHeldGeneration(self.scoped, repoId, generation)
		if err != nil {
			return err
		}
		if existing != nil {
			if !bytes.Equal(existing.generation.Rotate.GetCommitment(), held.generation.Rotate.GetCommitment()) {
				return fmt.Errorf("%w: generation %d differs from the copy's", ErrGkmAuthOffChain, generation)
			}
			if existing.key != nil || held.key == nil {
				continue
			}
		}
		value, err := held.encode()
		if err != nil {
			return err
		}
		name, err := self.scoped.recordName(gkmGenerationRecordName(repoId, generation))
		if err != nil {
			clear(value)
			return err
		}
		edit.staged[name] = keychainRecordPosition{offset: offset, size: int64(len(value)), digest: sha256.Sum256(value)}
		offset += int64(len(value))
		_, err = writer.Write(value)
		clear(value)
		if err != nil {
			return err
		}
	}
	if len(edit.staged) == 0 {
		return nil
	}
	blob, err := writer.Blob()
	if err != nil {
		return err
	}
	defer blob.Close()
	reader := blob.Reader()
	defer reader.Close()
	edit.source = reader
	keychain, err := self.scoped.instance.keychainFor(self.scoped.networkId)
	if err != nil {
		return err
	}
	return keychain.updateRecords(edit)
}
