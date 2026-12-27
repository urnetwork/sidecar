//go:build !ios_extension

// A member replica's record reader shares its EVS client, receipt gate and fully published config on native and HTTP.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
)

// Binds the member's EVS client and published config to the record and installs its write-ahead read receipts.
// A joining client's unpublished replay cannot authorize a read.
func (self *SidecarRecord) BindMemberReplica(config *ConfigClient, evs *EvsClient) error {
	return self.bindMemberReplica(config, evs, func() bool { return true })
}

// The follower supplies its live standing check so a refused, closed or replaced follower stops authorizing immediately.
func (self *SidecarRecord) bindMemberReplica(config *ConfigClient, evs *EvsClient, active func() bool) error {
	return self.bindRecordStreams(config, evs, active, evs.SetRecordReceipts)
}

// Only the full replica owns the receipt installation. An unpublished
// reader keeps the EVS client's existing gate, including its closed default.
func (self *SidecarRecord) bindRecordStreams(config *ConfigClient, evs *EvsClient, active func() bool,
	installReceipts func(*RecordReceipts)) error {
	if config == nil || config.args == nil || evs == nil || evs.args == nil || evs.args.Identity == nil || config.NetworkId() != evs.NetworkId() {
		return fmt.Errorf("%w: record and replica need one network", ErrRecordDraftInvalid)
	}
	networkId := evs.NetworkId()
	sameIdentity := func() bool {
		identity := evs.args.Identity()
		return identity != nil && identity.NetworkId == networkId && identity.SidecarId == self.writer.sidecarId &&
			bytes.Equal(identity.IdentityPublicKey, self.writer.identityPublicKey)
	}
	if !sameIdentity() {
		return fmt.Errorf("%w: record and replica need one identity", ErrRecordDraftInvalid)
	}
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: evs, Store: self.writer.store})
	if err != nil {
		return err
	}
	auth := func() RecordAuthView {
		state := config.State()
		if !active() || (config.ctx != nil && config.ctx.Err() != nil) || state == nil || state.NetworkId() != networkId ||
			!sameIdentity() || !bytes.Equal(state.IdentityKey(self.writer.sidecarId), self.writer.identityPublicKey) {
			return RecordAuthUnavailable{}
		}
		return newConfigRecordAuth(state, self.writer.clock.Now())
	}
	open, err := NewRecordEvsEraseIndex(&RecordEvsEraseIndexArgs{Client: evs, Auth: auth})
	if err != nil {
		return err
	}
	self.SetEraseIndex(func(ctx context.Context, logId Id) (RecordEraseIndex, error) {
		if auth().Pin() == nil {
			return nil, ErrEvsNoConfig
		}
		return open(ctx, logId)
	})
	self.setEraseStatements(func() EvsFileStatementFunction { return evs.args.FileStatement })
	if installReceipts != nil {
		installReceipts(self.receipts)
		// what other vaults were merged into this member's stands on the word of a device that may go
		evs.movedAgain.bindRecords(&recordMergeVoucher{
			streams: func() RecordStreams { return streams }, auth: auth, reader: self.reader, sign: EvsMovedSign(evs.args.Sign),
		})
	}
	// the approval notices on the vault's main ref (record_approval_notice.go; CTXH-M11-07)
	self.ApprovalNotices().Bind(func(repoId Id) ApprovalNoticeVault { return NewApprovalNoticeEvsVault(evs.Repo(repoId)) })
	self.Bind(streams, auth)
	return nil
}

// Binds both read authorization and erasure before the anchored client is published. The native record component
// wakes on verified log changes and drains durable writer and erasure journals on each generation.
func (self *SidecarConfigFollower) bindRecord(config *ConfigClient) (func(), error) {
	evs, err := self.args.RecordEvs()
	if err != nil {
		return nil, err
	}
	record, err := self.sidecar.enrolledRecord(newResidentRecordReader)
	if err != nil {
		return nil, err
	}
	attach, err := self.attachRecord(record, config, evs)
	if err != nil {
		return nil, err
	}
	if err := record.bindMemberReplica(config, evs, self.recordClientActive(config)); err != nil {
		return nil, err
	}
	removeRecord, err := attach()
	if err != nil || removeRecord == nil {
		return nil, err
	}
	stopIndex, err := self.sidecar.bindRecordIndex(self.ctx, record, evs)
	if err != nil {
		removeRecord()
		return nil, err
	}
	stopRepoIndex, err := self.sidecar.bindRepoIndex(self.ctx, evs)
	if err != nil {
		stopIndex()
		removeRecord()
		return nil, err
	}
	removeEntries := config.AddEntryCallback(func(*SidecarAuthorityEntry) { record.writer.signal() })
	stopLostReads := self.bindLostReads(config, evs, record.writer.sidecarId)
	return func() {
		stopLostReads()
		removeEntries()
		stopRepoIndex()
		stopIndex()
		removeRecord()
	}, nil
}

// The same live standing check applies to an unpublished reader.
func (self *SidecarConfigFollower) recordClientActive(config *ConfigClient) func() bool {
	return func() bool {
		if self.ctx.Err() != nil || self.Client() != config {
			return false
		}
		state, _ := self.sidecar.instance.State()
		return state == SidecarInstanceOpen
	}
}
