//go:build !sidecar_http && !ios_extension

// The member's vault on an enrolled device (§11.12's owner-bound repos; RECORD.md 4.1). The record component runs it
// beside the push loop, on each client generation, for as long as the network's verified config stands:
//
//	no vault    where the log's end holds none (newestVault), the first of the member's consented, not read_only devices
//	            to stand makes it (RecordVault.Ensure), with no entry waiting: what a person saves first, a program, a
//	            thread or a setting, writes to the vault and never spools, and an agent's deposit waits for a vault that
//	            only a device of its owner's may make
//	admin       this device files RepoAdmin{add} for itself in the vault once it holds the key, as in a mailbox
//	            (MailRepos.EnsureRepoAdmin), so erasure and retention never wait on the device that made the vault:
//	            once in the vault's life (repo_admin_filed.go; Sidecar.fileVaultAdmin where it stopped before it kept
//	            that), so a device whose RepoAdmin was removed stays out until another adds it
//	unfinished  a vault whose maker was lost before it had a key is put away, and a new one made
//	            (record_vault_unfinished.go)
//	otherwise   nothing: a tagged, ephemeral, paired, read_only, suspended or parked sidecar files neither
//
// On a phone it waits while an autofill reads (Sidecar.awaitFiling).
//
// It looks again at each entry of the network's log. After a failure, and while the vault's key is not here yet, it
// also does so after RetryDelay, doubling to RetryDelayMax.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// The vault's key hasn't reached this device yet.
var errRecordVaultNoKey = errors.New("record vault: waiting for the vault's key")

// A member's own device under the newest verified state.
type recordVaultMember struct {
	sidecarId Id
	config    *ConfigClient
	evs       *EvsClient
	vault     *RecordVault
	admin     *repoAdminFiled
	settings  *RecordVaultSettings
	clock     Clock
	log       Logger
	wake      chan struct{}
	// Has the writer seal what waits in its spool.
	release func()
	// Waits until the network's follower stands on config, before which no statement is filed.
	standing func(ctx context.Context) error
	// Waits until this device may file statements of its own accord, before each look. nil waits for nothing.
	filing func(ctx context.Context) error
	// Files this device's own RepoAdmin of the vault, once (Sidecar.fileVaultAdmin).
	filesAdmin EvsFileStatementFunction

	// The vault whose admin this device was or is, zero for none, and whether the store was read for it. The one run
	// alone reads and sets them.
	adminVaultId Id
	adminRead    bool

	// The vault evs has as active, which the writer asks too: it seals nothing for one that may still be put away.
	finished *recordVaultFinished

	// What record_vault_unfinished.go knows, the one run's alone: the vault evs hasn't as active and since when this
	// device sees that, and the one this device put away, zero for none.
	unfinishedVaultId Id
	unfinishedAt      time.Time
	replacedVaultId   Id
	// The file that names the vault this device is putting away, until evs has said what it was, and whether a start asked.
	replacing      *repoAdminFiled
	replacingAsked bool
}

// The file of the record's store that names the vault.
const recordVaultAdminName = "vault-admin"

// The file of the record's store that names the vault this device is putting away.
const recordVaultReplacingName = "vault-replacing"

// The file of the record's store that names the vault evs took as active.
const recordVaultFinishedName = "vault-finished"

// The vault's keeper for record's own device, on the config and evs clients its streams are bound to, which files the
// device's own RepoAdmin by filesAdmin. From here on the record's writer seals nothing for a vault that isn't finished.
func newRecordVaultMember(record *SidecarRecord, config *ConfigClient, evs *EvsClient, filesAdmin EvsFileStatementFunction, standing func(ctx context.Context) error) (*recordVaultMember, error) {
	writer := record.writer
	self := &recordVaultMember{
		sidecarId:  writer.sidecarId,
		config:     config,
		evs:        evs,
		admin:      &repoAdminFiled{store: writer.store, name: recordVaultAdminName, sidecarId: writer.sidecarId},
		replacing:  &repoAdminFiled{store: writer.store, name: recordVaultReplacingName, sidecarId: writer.sidecarId},
		finished:   &recordVaultFinished{file: &repoAdminFiled{store: writer.store, name: recordVaultFinishedName, sidecarId: writer.sidecarId}},
		release:    writer.releaseSpool,
		settings:   DefaultRecordVaultSettings(),
		clock:      writer.clock,
		log:        writer.log,
		wake:       make(chan struct{}, 1),
		standing:   standing,
		filesAdmin: filesAdmin,
	}
	vault, err := NewRecordVault(&RecordVaultArgs{
		SidecarId: self.sidecarId,
		Client:    evs,
		Auth:      writer.auth,
		Newest:    self.newestVault,
		Authority: self,
		Store:     writer.store,
		Clock:     self.clock,
		Settings:  self.settings,
	})
	if err != nil {
		return nil, err
	}
	self.vault = vault
	writer.setVaultUnfinished(self.unfinished, self.finishing)
	return self, nil
}

// RecordVaultAuthority over the newest verified state.
func (self *recordVaultMember) VaultCreator(sidecarId Id, memberId Id) bool {
	acl := self.acl()
	return acl != nil && recordVaultCreator(acl, sidecarId, memberId)
}

// The newest verified access state, nil for none.
func (self *recordVaultMember) acl() *AclState {
	state := self.config.State()
	if state == nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return nil
	}
	return acl
}

// Reads the network's log to its end before a vault is begun. The state a start kept may lack the vault another of the
// member's devices made since, and also that one of them just put an unfinished one away, which is left to that device.
func (self *recordVaultMember) newestVault(ctx context.Context) error {
	state, err := self.config.newestState(ctx)
	if err != nil {
		return err
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	if memberId, ok := self.vault.auth().Member(self.sidecarId); ok && self.replacedElsewhere(acl, memberId) {
		return errRecordVaultUnfinished
	}
	return nil
}

// Looks at each entry of the network's log until ctx ends, and again after a failure.
func (self *recordVaultMember) run(ctx context.Context) {
	ctx = withStatementUpkeep(ctx)
	if err := self.standing(ctx); err != nil {
		return
	}
	remove := self.config.AddEntryCallback(func(*SidecarAuthorityEntry) {
		select {
		case self.wake <- struct{}{}:
		default:
		}
	})
	defer remove()
	var delay time.Duration
	for ctx.Err() == nil {
		if self.filing != nil {
			if err := self.filing(ctx); err != nil {
				return
			}
		}
		err := self.tend(ctx)
		if ctx.Err() != nil {
			return
		}
		var retry <-chan time.Time
		if err != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[record]the member's vault is not settled: %s", err)
			}
			delay = min(max(self.settings.RetryDelay, 2*delay), self.settings.RetryDelayMax)
			retry = self.clock.After(delay)
		} else {
			delay = 0
		}
		select {
		case <-ctx.Done():
		case <-self.wake:
		case <-retry:
		}
	}
}

// One look: the vault made where the member has none, then this device its admin.
func (self *recordVaultMember) tend(ctx context.Context) error {
	acl := self.acl()
	if acl == nil {
		return nil
	}
	memberId, ok := self.vault.auth().Member(self.sidecarId)
	if !ok || !self.VaultCreator(self.sidecarId, memberId) {
		return nil
	}
	if err := self.endReplacing(ctx); err != nil {
		return err
	}
	if self.replacedElsewhere(acl, memberId) {
		return errRecordVaultUnfinished
	}
	vaultId, err := self.vault.Ensure(ctx)
	if err != nil {
		return err
	}
	if !self.adminRead {
		adminVaultId, err := self.admin.read()
		if err != nil {
			return err
		}
		self.adminVaultId, self.adminRead = adminVaultId, true
	}
	if err := self.settleUnfinished(ctx, vaultId); err != nil {
		return err
	}
	if !self.finished.is(vaultId) {
		if err := self.finished.keep(vaultId); err != nil {
			return err
		}
		self.release()
	}
	return self.ensureAdmin(ctx, vaultId)
}

// Files RepoAdmin{add} for this device in its member's vault once it holds the key, where it never was the vault's admin.
func (self *recordVaultMember) ensureAdmin(ctx context.Context, vaultId Id) error {
	acl := self.acl()
	if acl == nil {
		return nil
	}
	if self.adminVaultId == vaultId {
		return nil
	}
	if repoAdminNamed(acl.Repo(vaultId), self.sidecarId) {
		return self.keepAdmin(vaultId)
	}
	key, err := self.evs.args.Gkm.CurrentRepoKey(ctx, vaultId)
	switch {
	case errors.Is(err, ErrGkmKeyMissing), errors.Is(err, ErrGkmUnavailable), errors.Is(err, ErrGkmAuthAhead), err == nil && key == nil:
		return errRecordVaultNoKey
	case err != nil:
		return err
	}
	if err := self.fileAdmin(ctx, vaultId); err != nil {
		return err
	}
	return self.keepAdmin(vaultId)
}

// Keeps vaultId as the vault this device is or was an admin of.
func (self *recordVaultMember) keepAdmin(vaultId Id) error {
	if err := self.admin.keep(vaultId); err != nil {
		return err
	}
	self.adminVaultId = vaultId
	return nil
}
