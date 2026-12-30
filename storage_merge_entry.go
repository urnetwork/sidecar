//go:build !sidecar_http && !ios_extension

// The merge entry as its device files it (config_hosted_merge.go; decision 1347): the one act that gives this device's
// own store over to the hosted store.
//
//	before   the store is closed to writes and its log stopped at its tip, both by the change-over
//	sent     the mark says so on the disk before the entry is signed, so no cut leaves an entry on its way that this
//	         device doesn't know of
//	again    an entry that was refused, or whose answer was lost, is built anew at the log's tip under the same move's
//	         id, as often as needed, for as long as the designation it stands on does. Which one stands is read from the
//	         log alone, never from an answer
//	refused  what the entry itself could never pass is refused before "sent" is written, so home opens again

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The hosted store's log doesn't designate this device now, or another device's store comes first.
	ErrStorageMergeNotDesignated = errors.New("storage: it is not this device's turn to give its store over")
	// This device's person is no Owner by the hosted store's log, or did not agree to this device.
	ErrStorageMergeNotOwner = errors.New("storage: a store is given over by an Owner's own device")
	// Nothing this device knows says whose log the hosted store keeps. The person compares its number
	// (Sidecar.StorageMergeNumber).
	ErrStorageMergeNotTrusted = errors.New("storage: this device did not come to trust the hosted store's log")
	// The entry is not known to stand. Home takes no writes until the log says what became of it.
	ErrStorageMergeWaits = errors.New("storage: the hosted store's log does not say yet that this store was given over")
)

// Who posts a statement to a log.
type configDeltaPoster interface {
	PostConfigDelta(ctx context.Context, signed []byte) (*bridge.AuthPin, error)
}

// What the change-over's acts begin from: the held store's own log and mark, and the hosted store's log as it is now.
type storageMergeLook struct {
	ownId               Id
	ownKey              []byte
	sourceGenesisSha256 [sha256.Size]byte
	own                 *ConfigState
	mark                *storageMergeMark
	hosted              *ConfigState
	// this device or its person came to trust the hosted store's log
	trusted bool
}

// Reads both logs, and refuses a hosted log that this device did not come to trust.
func (self *storageComponent) lookAtMerge(ctx context.Context, service StorageHeld) (*storageMergeLook, error) {
	look, err := self.lookAtBothLogs(ctx, service)
	if err != nil {
		return nil, err
	}
	if !look.trusted {
		return nil, ErrStorageMergeNotTrusted
	}
	return look, nil
}

// Reads both logs, and whether the hosted one is trusted.
func (self *storageComponent) lookAtBothLogs(ctx context.Context, service StorageHeld) (*storageMergeLook, error) {
	genesisSha256, own, begun, err := storageOwnGenesis(ctx, service)
	if err != nil {
		return nil, err
	}
	if !begun {
		return nil, ErrStorageMigrationIncomplete
	}
	identity := self.sidecar.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	record, err := self.sidecar.storageStateRecord()
	if err != nil {
		return nil, err
	}
	mark := record.StoreMerge
	if !mark.of(genesisSha256) {
		mark = nil
	}
	hosted, err := self.readMergeLog(ctx, mark.seen())
	if err != nil {
		return nil, err
	}
	trusted := mark != nil && mark.Trusted && bytes.Equal(mark.HostedGenesisSha256, hosted.genesisChain[:]) ||
		self.merge.log.trusted(own, identity.SidecarId, self.sidecar.clock.Now()) || self.sidecar.followsHostedLog(hosted)
	return &storageMergeLook{
		ownId: identity.SidecarId, ownKey: identity.IdentityPublicKey, sourceGenesisSha256: genesisSha256, own: own, mark: mark,
		hosted: hosted, trusted: trusted,
	}, nil
}

// Stops the held store's log at its tip for the move migrationId. The mark names the move before that, so a cut in between
// lets the log go on at the store's next opening. The caller holds the judgement and has closed the store.
func (self *storageComponent) stopMergedLog(ctx context.Context, service StorageHeld, network bool, migrationId Id) error {
	if migrationId == (Id{}) {
		return ErrStorageMigrationIncomplete
	}
	look, err := self.lookAtMerge(ctx, service)
	if err != nil {
		return err
	}
	mark := look.mark
	if mark == nil || !mark.Trusted || mark.MigrationId != migrationId {
		if mark.home() != storageMergeHomeInUse {
			return ErrStorageMergeNotDesignated
		}
		mark = &storageMergeMark{
			SourceGenesisSha256: look.sourceGenesisSha256[:], HostedGenesisSha256: bytes.Clone(look.hosted.genesisChain[:]),
			Network: network, Trusted: true, MigrationId: migrationId,
		}
		mark.see(look.hosted)
		networkId := service.NetworkId()
		if err := self.sidecar.updateStorageStateRecordFor(&networkId, func(record *StorageStateRecord) { record.StoreMerge = mark }); err != nil {
			return err
		}
	}
	return service.StopLogForMerge(ctx, migrationId, look.own.Pin())
}

// Files the merge entry of the held store for the move migrationId and answers once the hosted store's log holds it. The
// caller holds the judgement, has closed the store and stopped its log. repos are the hidden copies as it filed them:
// nothing else opens under the entry. writers are the sidecars this device vouches for: one that the hosted store's log
// knows is left out here, since there that log's word counts. An error before "sent" leaves the mark as it was; after it
// ErrStorageMergeWaits stands until a later judgement.
func (self *storageComponent) giveStoreOver(ctx context.Context, service StorageHeld, poster configDeltaPoster, network bool, migrationId Id, writers []ConfigHostedMergeWriter, repos []ConfigHostedMergeRepo) error {
	if migrationId == (Id{}) || poster == nil {
		return ErrStorageMigrationIncomplete
	}
	if moveId, stopped, err := service.HostedLogMove(ctx); err != nil {
		return err
	} else if !stopped || moveId != migrationId {
		return ErrConfigHandoffNotStarted
	}
	look, err := self.lookAtMerge(ctx, service)
	if err != nil {
		return err
	}
	if home, _ := judgeStorageMergeHome(look.mark, look.ownId, look.ownKey, look.sourceGenesisSha256, look.hosted); home == storageMergeHomeGiven {
		return self.awaitGiven(ctx, service, network, nil)
	} else if home != storageMergeHomeInUse && home != storageMergeHomeWaits {
		return ErrStorageMergeNotDesignated
	}
	body, next, err := storageMergeEntry(look, migrationId, writers, repos, self.sidecar.statementNotAfterMs(),
		max(look.hosted.timeMs, self.sidecar.statementTime().UnixMilli()))
	if err != nil {
		return err
	}
	next.Network = network
	networkId := service.NetworkId()
	testHookBarrier("storage_merge.sent.before", migrationId.String())
	service.JudgeWrites(true, false)
	if err := self.sidecar.updateStorageStateRecordFor(&networkId, func(record *StorageStateRecord) { record.StoreMerge = next }); err != nil {
		return err
	}
	testHookBarrier("storage_merge.sent.after", migrationId.String())
	signed, err := self.signMergeEntry(body)
	if err != nil {
		return errors.Join(ErrStorageMergeWaits, err)
	}
	_, posted := poster.PostConfigDelta(ctx, signed)
	testHookBarrier("storage_merge.posted.after", migrationId.String())
	return self.awaitGiven(ctx, service, network, posted)
}

// The entry signed by this device's identity key.
func (self *storageComponent) signMergeEntry(body []byte) ([]byte, error) {
	if self.merge.sign != nil {
		return self.merge.sign(body)
	}
	signed, err := self.sidecar.Sign(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_INDEXER_SET, body, nil)
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

// The judgement after the entry was sent, whatever its answer said.
func (self *storageComponent) awaitGiven(ctx context.Context, service StorageHeld, network bool, posted error) error {
	home, err := self.judgeMergeWithLock(ctx, service, network)
	if err == nil && home == storageMergeHomeGiven {
		return nil
	}
	if err == nil && home == storageMergeHomeInUse {
		// its designation ended meanwhile, so the entry can't land any more
		return errors.Join(ErrStorageMergeNotDesignated, posted)
	}
	return errors.Join(ErrStorageMergeWaits, posted, err)
}

// The entry's body at the hosted store's tip and the mark that says it was sent. Everything the log's rules ask is asked here first
// (ConfigState.checkHostedMerge), so an entry that could never stand is never sent.
func storageMergeEntry(look *storageMergeLook, migrationId Id, writers []ConfigHostedMergeWriter, repos []ConfigHostedMergeRepo, notAfterMs int64, nowMs int64) ([]byte, *storageMergeMark, error) {
	state, ownId := look.hosted, look.ownId
	source, moving := state.HostedStorageSource()
	switch {
	case !moving || source.SidecarId != ownId:
		return nil, nil, ErrStorageMergeNotDesignated
	case !state.ownersOwnDevice(ownId, nowMs):
		return nil, nil, ErrStorageMergeNotOwner
	}
	merge := &protocol.HostedMerge{SourceGenesisSha256: look.sourceGenesisSha256[:], MigrationId: migrationId.Bytes()}
	vouched := slices.Clone(writers)
	slices.SortFunc(vouched, func(a ConfigHostedMergeWriter, b ConfigHostedMergeWriter) int { return a.SidecarId.Cmp(b.SidecarId) })
	for _, writer := range vouched {
		if state.sidecars[writer.SidecarId] == nil {
			merge.Writers = append(merge.Writers, &protocol.HostedMergeWriter{
				SidecarId: writer.SidecarId.Bytes(), IdentityKeySha256: writer.IdentityKeySha256[:],
			})
		}
	}
	for _, repo := range slices.SortedFunc(slices.Values(repos), func(a ConfigHostedMergeRepo, b ConfigHostedMergeRepo) int { return a.RepoId.Cmp(b.RepoId) }) {
		merge.Repos = append(merge.Repos, &protocol.HostedMergeRepo{
			RepoId: repo.RepoId.Bytes(), RefsSha256: repo.RefsSha256[:], GroupFormSha256: repo.GroupFormSha256[:],
		})
	}
	nonce := make([]byte, configNonceByteCount)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	pin := state.Pin()
	designation := &protocol.IndexerSet{
		Header:    &bridge.StatementHeader{NetworkId: state.NetworkId().Bytes(), At: pin, Nonce: nonce, NotAfterMs: notAfterMs},
		SidecarId: ownId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED, Merge: merge,
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(designation)
	if err != nil {
		return nil, nil, err
	}
	if err := state.checkHostedMerge(&configStatement{
		signedType: bridge.SignedType_SIGNED_INDEXER_SET, purpose: bridge.SignedPurposeAuthority, body: designation,
		header: designation.GetHeader(), signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: ownId}}, n: state.n + 1, timeMs: nowMs,
	}, ownId); err != nil {
		return nil, nil, err
	}
	next := &storageMergeMark{SourceGenesisSha256: bytes.Clone(look.sourceGenesisSha256[:])}
	if look.mark != nil {
		next = look.mark.clone()
	}
	next.HostedGenesisSha256 = bytes.Clone(state.genesisChain[:])
	next.Trusted, next.Sent, next.MigrationId, next.DesignatedAt = true, true, migrationId, source.At
	next.see(state)
	return body, next, nil
}
