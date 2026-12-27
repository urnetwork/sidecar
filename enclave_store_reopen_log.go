//go:build !ios_extension && !sidecar_http

// The disk's side of a reopening (enclave_store_reopen.go): the store's own log, read and gone on with while nothing
// serves the store yet. Opening the backend finishes what the last process left under way, as every start of a store
// does; no entry is written before the yes passed every check, and each goes in by the log's own rules.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var errEnclaveDiskEmpty = enclaveStoreRefused(EnclaveStoreRefusedOther, "the disk holds no store")

// A store's disk that nothing serves: its backend, whose lock it holds until close, and the log on it.
type enclaveStoreDisk struct {
	networkId Id
	clock     Clock
	backend   *StorageBackend
	cluster   BlobCluster
	sequencer *ConfigSequencer
}

// Opens the store in directory of storageFs, as lookAtEnclaveDisk does. A store whose log went to another holder, or is
// still arriving here, is refused.
func openEnclaveStoreDisk(ctx context.Context, storageFs StorageFs, directory string, networkId Id, clock Clock, signingKeys func(networkId Id) SigningKeyFetcher) (*enclaveStoreDisk, error) {
	disk, err := lookAtEnclaveDisk(storageFs, directory, networkId, clock, signingKeys)
	if err != nil {
		return nil, err
	}
	handoff, err := disk.sequencer.HandedOff(ctx, networkId)
	if err == nil && handoff != nil {
		err = enclaveStoreRefused(EnclaveStoreRefusedMoved, "the storage went to another holder")
	}
	if err == nil {
		err = disk.checkStanding(ctx)
	}
	if err != nil {
		return nil, errors.Join(err, disk.close())
	}
	return disk, nil
}

// Opens the store in directory of storageFs, wherever its log stands. A directory without a store's format file is refused
// before anything is written there: a disk that holds nothing is no disk of a network's storage, and none is begun on it.
func lookAtEnclaveDisk(storageFs StorageFs, directory string, networkId Id, clock Clock, signingKeys func(networkId Id) SigningKeyFetcher) (_ *enclaveStoreDisk, err error) {
	root, err := storageFs.OpenStorageRoot(directory)
	if err != nil {
		return nil, err
	}
	_, err = root.Lstat(storageFormatName)
	root.Close()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errEnclaveDiskEmpty
	}
	if err != nil {
		return nil, err
	}
	backend, err := OpenStorageBackend(storageFs, directory, clock, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, backend.Close())
		}
	}()
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		return nil, err
	}
	settings := DefaultConfigSequencerSettings()
	settings.Clock, settings.Control, settings.Verifier = clock, backend, ConfigLogSettingsWithSpendCheck(settings.Verifier)
	settings.SigningKeyFetcher, settings.ReadPageByteCount = signingKeys, enclaveStoreLookByteCount
	disk := &enclaveStoreDisk{networkId: networkId, clock: clock, backend: backend, cluster: cluster, sequencer: NewConfigSequencer(cluster, settings, nil)}
	return disk, nil
}

// Refuses a store that this enclave doesn't have: one still on its way here, and one on its way out.
func (self *enclaveStoreDisk) checkStanding(ctx context.Context) error {
	if enclaveStoreStandingOf == nil {
		arriving, err := self.sequencer.Arriving(ctx, self.networkId)
		if err == nil && arriving {
			err = enclaveStoreRefused(EnclaveStoreRefusedMoved, "the storage is still arriving here")
		}
		return err
	}
	standing, err := enclaveStoreStandingOf(ctx, self.sequencer, self.networkId)
	if err != nil {
		return err
	}
	if standing != enclaveStoreStandingHolds && standing != enclaveStoreStandingRestarts {
		return enclaveStoreRefused(EnclaveStoreRefusedMoved, "the storage is not this enclave's: %s", standing)
	}
	return nil
}

// Gives the store up, so the storage component can open it.
func (self *enclaveStoreDisk) close() error {
	return self.backend.Close()
}

// The log's state at its end.
func (self *enclaveStoreDisk) state(ctx context.Context) (*ConfigState, error) {
	state, err := self.sequencer.State(ctx, self.networkId)
	if err != nil {
		return nil, err
	}
	if state == nil || state.Pin() == nil {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the disk holds no log of this network")
	}
	return state, nil
}

// One answer to ENCLAVE_STORE_LOOK: a page of entries, or a piece of a base's rows.
func (self *enclaveStoreDisk) look(ctx context.Context, look *protocol.EnclaveStoreLook) (*protocol.EnclaveStoreLookResult, error) {
	if 0 < len(look.GetRowsSha256()) {
		return self.lookRows(ctx, look)
	}
	page, err := self.sequencer.ReadEntries(ctx, self.networkId, look.GetAfter())
	if err != nil {
		return nil, err
	}
	tip, err := self.sequencer.Tip(ctx, self.networkId)
	if err != nil {
		return nil, err
	}
	return &protocol.EnclaveStoreLookResult{SignedGenesis: page.SignedGenesis, Entries: page.Entries, Pin: tip, More: page.More}, nil
}

// The piece of the rows from RowsFrom on. The digest names them, and the device holds the whole to it.
func (self *enclaveStoreDisk) lookRows(ctx context.Context, look *protocol.EnclaveStoreLook) (*protocol.EnclaveStoreLookResult, error) {
	rows, byteCount, err := self.sequencer.OpenRows(ctx, self.networkId, look.GetRowsSha256())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	from := look.GetRowsFrom()
	if uint64(byteCount) < from {
		return nil, fmt.Errorf("rows of %d bytes asked from %d", byteCount, from)
	}
	if _, err := io.CopyN(io.Discard, rows, int64(from)); err != nil {
		return nil, err
	}
	piece, err := io.ReadAll(io.LimitReader(rows, enclaveStoreLookByteCount))
	if err != nil {
		return nil, err
	}
	return &protocol.EnclaveStoreLookResult{Rows: piece, More: from+uint64(len(piece)) < uint64(byteCount)}, nil
}

// Whether peerId, whose session proved publicKey, is an Owner's consented device in the disk's own log under that key:
// who may read this log and open this disk.
func (self *enclaveStoreDisk) admits(ctx context.Context, peerId Id, publicKey []byte) (*ConfigState, error) {
	state, err := self.state(ctx)
	if err != nil {
		return nil, err
	}
	if !state.OwnersConsentedDevice(peerId, self.now(state)) || !state.IdentityKeyMatches(peerId, publicKey) {
		return nil, enclaveStoreRefused(EnclaveStoreRefusedSigner, "the device is no Owner's in the disk's log")
	}
	return state, nil
}

// This computer's clock, never before the log's own time: what sets the clock here is the cloud's.
func (self *enclaveStoreDisk) now(state *ConfigState) time.Time {
	return time.UnixMilli(max(state.timeMs, self.clock.Now().UnixMilli()))
}

// Holds open, signed by signerId, to this incarnation and to the disk, and writes nothing.
func (self *enclaveStoreDisk) check(ctx context.Context, incarnation *enclaveStoreIncarnation, signerId Id, open *protocol.EnclaveStoreOpen) error {
	state, err := self.state(ctx)
	if err != nil {
		return err
	}
	if state.genesisChain != incarnation.genesisSha256 {
		return enclaveStoreRefused(EnclaveStoreRefusedOther, "the disk's log is another network's")
	}
	reopen, reopenSignerId, err := openEnclaveStoreReopen(open, state.IdentityKeyHash)
	if err != nil {
		return err
	}
	now := self.now(state)
	pin, tip := state.Pin(), reopen.GetTip()
	switch {
	case reopenSignerId != signerId || !state.OwnersConsentedDevice(signerId, now):
		return enclaveStoreRefused(EnclaveStoreRefusedSigner, "the signer is no Owner's consented device")
	case !incarnation.named(reopen):
		return enclaveStoreRefused(EnclaveStoreRefusedOther, "the yes is another computer's")
	case reopen.GetNotAfterMs() <= now.UnixMilli():
		return enclaveStoreRefused(EnclaveStoreRefusedLate, "the yes has ended")
	case !enclaveStoreReaches(state, reopen.GetRead()):
		return enclaveStoreRefused(EnclaveStoreRefusedOlder, "the log ends before what was read of it")
	case tip.GetVersion() < pin.GetVersion():
		return enclaveStoreRefused(EnclaveStoreRefusedDone, "the log went on")
	case tip.GetVersion() != pin.GetVersion() || !bytes.Equal(tip.GetChain(), pin.GetChain()):
		return enclaveStoreRefused(EnclaveStoreRefusedOlder, "the log ends elsewhere")
	}
	prior, holds := enclaveStorePrior(state, incarnation.enclaveId)
	if !holds {
		return enclaveStoreRefused(EnclaveStoreRefusedMoved, "the log names another holder")
	}
	if !bytes.Equal(reopen.GetHolderSidecarId(), prior.Bytes()) {
		return enclaveStoreRefused(EnclaveStoreRefusedOther, "the yes names another holder before")
	}
	if err := self.checkHeads(ctx, state, reopen.GetHeads()); err != nil {
		return err
	}
	return incarnation.checkStatements(state, open.GetStatements())
}

// Whether read lies on state's chain. One before all that the log still keeps can't be compared, and the log's end is
// past it: the device that read it went on from there entry by entry.
func enclaveStoreReaches(state *ConfigState, read *bridge.AuthPin) bool {
	if state.Pin().GetVersion() < read.GetVersion() {
		return false
	}
	if chain, kept := state.chainAt(read.GetVersion()); kept {
		return bytes.Equal(chain[:], read.GetChain())
	}
	return true
}

// Whether every repo that the log still counts goes at least as far on the disk as the person's devices have read it.
// A head never goes back or away while its repo stands, so one that ends before that is an older disk's.
func (self *enclaveStoreDisk) checkHeads(ctx context.Context, state *ConfigState, heads []*protocol.EnclaveStoreHead) error {
	for _, head := range heads {
		repoId, repoErr := IdFromBytes(head.GetRepoId())
		refId, refErr := IdFromBytes(head.GetRefId())
		if err := errors.Join(repoErr, refErr); err != nil || len(head.GetChain()) != sha256.Size {
			return enclaveStoreRefused(EnclaveStoreRefusedOther, "a head is not of its form")
		}
		if !storageCopyRepoStands(state, repoId) {
			continue
		}
		object, err := self.cluster.Get(ctx, storageExportHeadKeyPrefix+EvsKeyId(repoId)+"/"+EvsKeyId(refId))
		if errors.Is(err, ErrBlobNotFound) {
			return enclaveStoreRefused(EnclaveStoreRefusedOlder, "the disk lacks a ref")
		}
		if err != nil {
			return err
		}
		stored, err := readStorageCopyHead(object.Body)
		if err != nil {
			return err
		}
		if stored.GetVersion() < head.GetVersion() || stored.GetVersion() == head.GetVersion() && !bytes.Equal(stored.GetChain(), head.GetChain()) {
			return enclaveStoreRefused(EnclaveStoreRefusedOlder, "a ref ends before what was read of it")
		}
	}
	return nil
}

// Writes the checked statements into the log, one already in it answering where it is, and answers the log's state,
// which names this incarnation as the holder. A refusal of the log's own is final; any other error goes again.
func (self *enclaveStoreDisk) write(ctx context.Context, incarnation *enclaveStoreIncarnation, statements [][]byte) (*ConfigState, error) {
	if enclaveStoreFinishRestart != nil {
		if err := enclaveStoreFinishRestart(ctx, self.sequencer, self.networkId); err != nil {
			return nil, err
		}
	}
	for index, statement := range statements {
		testHookBarrier("enclave.store.reopen.statement", fmt.Sprintf("%s/%d", incarnation.sidecarId, index))
		if _, err := self.sequencer.AppendStatement(ctx, self.networkId, statement); err != nil {
			var refused *ConfigSequencerError
			if errors.As(err, &refused) && refused.Status < 500 {
				return nil, enclaveStoreRefused(EnclaveStoreRefusedOther, "the log took no statement %d: %w", index, err)
			}
			return nil, err
		}
	}
	testHookBarrier("enclave.store.reopen.written", incarnation.sidecarId.String())
	state, err := self.state(ctx)
	if err != nil {
		return nil, err
	}
	return state, incarnation.holds(state, self.now(state))
}

// An ENCLAVE_STORE_OPEN of its form and size.
func parseEnclaveStoreOpen(body []byte) (*protocol.EnclaveStoreOpen, bool) {
	open := &protocol.EnclaveStoreOpen{}
	return open, len(body) <= enclaveStoreOpenMaxByteCount && proto.Unmarshal(body, open) == nil && len(open.ProtoReflect().GetUnknown()) == 0
}
