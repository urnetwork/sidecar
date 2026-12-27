//go:build !ios_extension && !sidecar_http

// QD-2064. Each archive is a separate owner-vault path. Ordinary EVS checkpoint writes charge storage.
// The independent holder key never leaves the sealed local journal. Kind 61 contains no archive data.
package sidecar

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// No implicit sponsor or team authority. The host resolves this place from the current verified state.
type threadArchivePlace struct {
	Member Id
	Holder Id
	Vault  Id
}

// The member storage operations needed for authenticated read-back and scoped cleanup.
type threadArchiveRepo interface {
	MemberHarnessConfigVault
	Erase(ctx context.Context, args *EvsEraseArgs) (*EvsEraseResult, error)
	ReadErasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error)
}

// Each use resolves authority again, including after waking or recovering a device.
type threadArchiveResolve func() (threadArchivePlace, threadArchiveRepo, error)

// Only the current ordinary approval-capable member device may act on this holder.
func (self *harnessSidecarThreads) archivePlace() (threadArchivePlace, threadArchiveRepo, error) {
	var place threadArchivePlace
	identity := self.sidecar.Identity()
	follower := self.sidecar.ConfigFollower()
	evs := self.sidecar.EvsClient()
	if identity == nil || follower == nil || follower.Client() == nil || evs == nil {
		return place, nil, ErrThreadVaultUnavailable
	}
	client := follower.Client()
	if client.Fork() != nil {
		return place, nil, ErrThreadVaultUnavailable
	}
	state := client.State()
	authority, err := NewMemberHarnessConfigAuthority(state)
	if err != nil {
		return place, nil, err
	}
	holder := identity.SidecarId
	member, ok := authority.Member(holder)
	if !ok || !authority.ConfigWriter(holder, member) || !authority.ApprovalCapable(holder) {
		return place, nil, ErrSidecarApprovalAuthority
	}
	vault, ok := authority.Vault(member)
	record := NewRecordAuthView(state)
	if !ok || !record.Reads(vault, holder) || !record.Writes(vault, holder) {
		return place, nil, ErrSidecarApprovalAuthority
	}
	return threadArchivePlace{Member: member, Holder: holder, Vault: vault}, evs.Repo(vault), nil
}

// Has this device erase in its person's vault, which the bundle's end asks of it (expire). Only the vault's creating
// device is its admin from the start: another files its own admin row as part of the Drop the person confirms, whose
// sheet says how long the bundle is kept, as RecordEraser.joinAdmins does. Nothing files one unasked at the deadline.
func (self *harnessSidecarThreads) joinArchiveAdmins(ctx context.Context) error {
	place, _, err := self.archivePlace()
	if err != nil {
		return err
	}
	client := self.sidecar.ConfigFollower().Client()
	if recordEraseAdmin(NewRecordAuthView(client.State()), place.Holder, place.Vault) == nil {
		return nil
	}
	admin := &protocol.RepoAdmin{RepoId: place.Vault.Bytes(), SidecarId: place.Holder.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD}
	if err := self.sidecar.ConfirmedStatements(nil)(ctx, bridge.SignedType_SIGNED_REPO_ADMIN, admin); err != nil {
		return fmt.Errorf("make this device an admin of the vault: %w", err)
	}
	return recordEraseAdmin(NewRecordAuthView(client.State()), place.Holder, place.Vault)
}

// Authenticated as associated data, binding the ciphertext to exactly this holder, work and approved inventory.
type threadArchiveLabel struct {
	Place     threadArchivePlace
	Archive   Id
	Thread    Id
	Revision  Id
	Inventory [sha256.Size]byte
}

// Persisted in a single authenticated holder-only journal. The key is destroyed at the deadline even offline.
type threadArchiveReceipt struct {
	Label        threadArchiveLabel
	Key          []byte
	Ciphertext   [sha256.Size]byte
	Version      uint64
	EntrySha256  []byte
	Slots        []Id
	ClosedMillis int64
	UntilMillis  int64
	Restored     bool
}

// One opaque path per Drop, including repeated drops of the same thread after Restore.
func (self *threadArchiveReceipt) path() string {
	return threadArchiveRoot + "/archive/" + threadReviewId(self.Label.Archive)
}

// Bind privileged path access to this one resolved repo and receipt.
func (self *threadArchiveReceipt) open(ctx context.Context, resolve threadArchiveResolve) (context.Context, threadArchiveRepo, error) {
	place, repo, err := resolve()
	if err != nil {
		return ctx, nil, err
	}
	if place != self.Label.Place || repo == nil || self.Label.Archive == (Id{}) {
		return ctx, nil, ErrSidecarApprovalAuthority
	}
	return context.WithValue(ctx, threadArchiveAccess{}, threadArchiveAccess{repo: place.Vault, path: self.path()}), repo, nil
}

// Use a fresh random nonce and authenticate the complete owner and revision label.
func (self *threadArchiveReceipt) cipher() (cipher.AEAD, []byte, error) {
	if len(self.Key) != 32 {
		return nil, nil, ErrThreadVaultUnavailable
	}
	block, err := aes.NewCipher(self.Key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, nil, err
	}
	label, err := json.Marshal(self.Label)
	return aead, label, err
}

// Create one immutable path, never a queued write, a delta against another archive or a reused tombstone.
func (self *threadArchiveReceipt) create(ctx context.Context, resolve threadArchiveResolve, plain []byte, save func() error) error {
	if self.Version != 0 || self.Label.Inventory != sha256.Sum256(plain) {
		return ErrThreadReviewChanged
	}
	ctx, repo, err := self.open(ctx, resolve)
	if err != nil {
		return err
	}
	self.Key = make([]byte, 32)
	if _, err := rand.Read(self.Key); err != nil {
		return err
	}
	aead, label, err := self.cipher()
	if err != nil {
		return err
	}
	body := aead.Seal(nil, nil, plain, label)
	self.Ciphertext = sha256.Sum256(body)
	if err := save(); err != nil {
		return err
	}
	var zero uint64
	write := &EvsPathWrite{Path: self.path(), IfBaseVersion: &zero, Content: bytes.NewReader(body), ForceCheckpoint: true, Options: &EvsWriteOptions{Versioning: EvsVersioningOn}}
	committed, err := repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}, insists: true})
	if err != nil {
		return err
	}
	if committed == nil || committed.Version == 0 || len(committed.PathVersions) != 1 || committed.PathVersions[0] == 0 {
		return ErrThreadVaultUnavailable
	}
	self.Version = committed.PathVersions[0]
	return nil
}

// Authenticate this holder's one creation, and answer what stands at the path now. Another device of the vault may write
// or remove there as often as it likes: its versions are passed over, so none holds up a restore or a removal.
func (self *threadArchiveReceipt) history(ctx context.Context, repo threadArchiveRepo) (newest *EvsHistoryVersion, err error) {
	one := func(args *EvsReadArgs) (*EvsHistoryVersion, error) {
		args.Path, args.Fresh, args.VersionCount = self.path(), true, 1
		history, err := repo.History(ctx, args)
		if err != nil {
			return nil, err
		}
		if history == nil || history.Path != self.path() || len(history.Versions) != 1 || history.Versions[0] == nil || history.Versions[0].Version == 0 {
			return nil, ErrThreadVaultUnavailable
		}
		return history.Versions[0], nil
	}
	if newest, err = one(&EvsReadArgs{}); err != nil {
		return nil, err
	}
	var original *EvsHistoryVersion
	switch self.Version {
	case 0:
		// the creation's answer was lost: it is the path's first version, under whatever was written since
		original, err = self.first(ctx, repo)
	case newest.Version:
		original = newest
	default:
		original, err = one(&EvsReadArgs{Version: self.Version})
	}
	if err != nil {
		return nil, err
	}
	if !original.Created || original.Removed || original.Ignored ||
		original.SignerSidecarId != self.Label.Place.Holder || len(original.SlotIds) == 0 || len(original.EntrySha256) != sha256.Size ||
		self.Version != 0 && self.Version != original.Version {
		return nil, ErrThreadReviewChanged
	}
	if len(self.Slots) != 0 && (!slices.Equal(self.Slots, original.SlotIds) || !bytes.Equal(self.EntrySha256, original.EntrySha256)) {
		return nil, ErrThreadReviewChanged
	}
	seen := map[Id]bool{}
	for _, slot := range original.SlotIds {
		if slot == (Id{}) || seen[slot] {
			return nil, ErrThreadVaultUnavailable
		}
		seen[slot] = true
	}
	self.Slots = slices.Clone(original.SlotIds)
	self.EntrySha256 = bytes.Clone(original.EntrySha256)
	self.Version = original.Version
	return newest, nil
}

// The path's first version, its history walked a page at a time and none of it kept.
func (self *threadArchiveReceipt) first(ctx context.Context, repo threadArchiveRepo) (*EvsHistoryVersion, error) {
	var first *EvsHistoryVersion
	for args := (&EvsReadArgs{Path: self.path(), Fresh: true}); ; {
		history, err := repo.History(ctx, args)
		if err != nil {
			return nil, err
		}
		if history == nil || history.Path != self.path() || history.BelowUnknown {
			return nil, ErrThreadVaultUnavailable
		}
		if count := len(history.Versions); 0 < count {
			first = history.Versions[count-1]
		}
		if !history.More() {
			if first == nil || !history.Whole {
				return nil, ErrThreadVaultUnavailable
			}
			return first, nil
		}
		args.After = history
	}
}

// Read the committed bytes at the very version shown, even in the creating process. No cache-only or
// incomplete history can release a removal. An older local backup has no right to extend the cutoff.
func (self *threadArchiveReceipt) read(ctx context.Context, resolve threadArchiveResolve, now time.Time, limit int64) ([]byte, error) {
	if self.Restored || self.UntilMillis != 0 && (now.UnixMilli() >= self.UntilMillis || now.UnixMilli() < self.ClosedMillis) {
		return nil, ErrThreadNotFound
	}
	ctx, repo, err := self.open(ctx, resolve)
	if err != nil {
		return nil, err
	}
	newest, err := self.history(ctx, repo)
	if err != nil {
		return nil, err
	}
	if newest.Removed && newest.SignerSidecarId == self.Label.Place.Holder {
		return nil, ErrThreadNotFound
	}
	aead, label, err := self.cipher()
	if err != nil {
		return nil, err
	}
	buf := &harnessConfigBuffer{maxByteCount: int(limit) + aead.Overhead()}
	info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: self.path(), Version: self.Version, Fresh: true}, buf)
	if err != nil {
		return nil, err
	}
	if info == nil || info.Offline != nil || info.Version != self.Version || info.Path != self.path() || info.SignerSidecarId != self.Label.Place.Holder ||
		info.Size != uint64(len(buf.data)) || self.Ciphertext != sha256.Sum256(buf.data) {
		return nil, ErrThreadVaultUnavailable
	}
	plain, err := aead.Open(nil, nil, buf.data, label)
	if err != nil || self.Label.Inventory != sha256.Sum256(plain) {
		return nil, ErrThreadVaultUnavailable
	}
	if _, _, err := self.open(ctx, resolve); err != nil {
		return nil, err
	}
	return plain, nil
}

// The keys of the one verified, fresh checkpoint: another device's version there keeps its own.
func (self *threadArchiveReceipt) keys() []*EvsErasedKey {
	keys := []*EvsErasedKey{}
	for _, slot := range self.Slots {
		keys = append(keys, &EvsErasedKey{SlotId: slot, KeyIndex: evsChainSlotKeyIndex})
	}
	return keys
}

// Whether a proof's keys are the checkpoint's. An extra or missing slot refuses.
func (self *threadArchiveReceipt) matchKeys(keys []*EvsErasedKey) bool {
	if len(keys) != len(self.Slots) || len(keys) == 0 {
		return false
	}
	expected := map[Id]bool{}
	for _, slot := range self.Slots {
		expected[slot] = true
	}
	for _, key := range keys {
		if key == nil || !expected[key.SlotId] || key.KeyIndex != evsChainSlotKeyIndex {
			return false
		}
		delete(expected, key.SlotId)
	}
	return len(expected) == 0
}

// The deadline discards the key first, whether the network is up or not. A retained cleanup receipt
// is deleted only after both the exact tombstone and this erasure's complete proof are visible.
func (self *threadArchiveReceipt) expire(ctx context.Context, resolve threadArchiveResolve, now time.Time) error {
	if len(self.Key) != 0 || self.UntilMillis == 0 || now.UnixMilli() < self.UntilMillis || len(self.Slots) == 0 {
		return ErrThreadReviewChanged
	}
	ctx, repo, err := self.open(ctx, resolve)
	if err != nil {
		return err
	}
	newest, err := self.history(ctx, repo)
	if err != nil {
		return err
	}
	removedVersion := newest.Version
	if !newest.Removed {
		write := &EvsPathWrite{Path: self.path(), IfBaseVersion: &newest.Version, Remove: true}
		committed, err := repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}})
		if err != nil {
			return err
		}
		if committed == nil || committed.Version == 0 || len(committed.PathVersions) != 1 || committed.PathVersions[0] <= newest.Version {
			return ErrThreadVaultUnavailable
		}
		removedVersion = committed.PathVersions[0]
	}
	ctx, repo, err = self.open(ctx, resolve)
	if err != nil {
		return err
	}
	newest, err = self.history(ctx, repo)
	if err != nil || newest.Version < removedVersion {
		return errors.Join(err, ErrThreadVaultUnavailable)
	}
	req := &EvsEraseArgs{ErasureId: self.Label.Archive, Keys: self.keys(), Complete: true, Note: []byte(self.path())}
	if _, err := repo.Erase(ctx, req); err != nil {
		return err
	}
	proofs, err := repo.ReadErasures(ctx, 0)
	if err != nil {
		return err
	}
	for _, proof := range proofs {
		if proof != nil && proof.Complete && !proof.Completion && proof.ErasureId == req.ErasureId &&
			proof.EraserSidecarId == self.Label.Place.Holder && bytes.Equal(proof.Note, req.Note) && self.matchKeys(proof.Keys) {
			return nil
		}
	}
	return ErrThreadVaultUnavailable
}
