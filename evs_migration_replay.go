//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/urnetwork/sidecar/protocol"
)

// A migration keeps a source mirror of its own, including the verified history and copy cursors. A retry opens
// the same sealed namespace. A different migration starts cold, even where its repo ID is already mirrored.
func newEvsMigrationMirror(client *EvsClient, repoId Id, migrationId Id, settings *EvsMirrorSettings) (*EvsMirror, error) {
	store, err := evsMigrationMirrorStore(client.args.Store, repoId, migrationId)
	if err != nil {
		return nil, err
	}
	return &EvsMirror{client: client, repoId: repoId, store: store, settings: settings}, nil
}

// The mirror's own files in store, the evs client's. One that Forget left a part of is taken away whole first.
func evsMigrationMirrorStore(store SidecarStore, repoId Id, migrationId Id) (*EvsMirrorStore, error) {
	directory, err := store.Directory("migration-replay/"+evsUrlId(migrationId)+"/"+evsUrlId(repoId), "")
	if err != nil {
		return nil, err
	}
	mirror := &EvsMirrorStore{repoId: repoId, store: directory, migrationReplay: true}
	var mark [1]byte
	isLeaving, err := evsMigrationReadRow(directory, evsMirrorLeavingName, mark[:])
	if err != nil {
		return nil, err
	}
	if isLeaving {
		if err := mirror.Forget(); err != nil {
			return nil, err
		}
	}
	return mirror, nil
}

// Authenticates the source to each listed head before making any of that ref's objects eligible
// for replay. The list orders the erasure ref first. A durable mirror ref advances only after its objects are held.
func (self *EvsMirror) syncMigration(ctx context.Context) (*EvsMirrorSyncResult, error) {
	return self.syncMigrationRound(ctx, false)
}

// syncMigration for a replay that comes while the source still takes pushes. Its list isn't of one moment then: a push
// can be missing whose ref was read before it, while what was pushed after it is there. So the heads are read once
// more before the list, and the replay goes no further than those: all that was pushed before them is in the list.
func (self *EvsMirror) syncOpenMigration(ctx context.Context) (*EvsMirrorSyncResult, error) {
	return self.syncMigrationRound(ctx, true)
}

// One round's sync, isOpen for a source that still takes pushes.
func (self *EvsMirror) syncMigrationRound(ctx context.Context, isOpen bool) (*EvsMirrorSyncResult, error) {
	self.runLock.Lock()
	defer self.runLock.Unlock()
	for staleCount := 0; ; staleCount++ {
		result, err := self.syncMigrationAttempt(ctx, isOpen)
		if !errors.Is(err, ErrEvsReadStale) || self.client.settings.ReadStaleRetryCount <= staleCount {
			return result, err
		}
	}
}

// Runs one pass over the listed heads and copies only their checked histories.
func (self *EvsMirror) syncMigrationAttempt(ctx context.Context, isOpen bool) (*EvsMirrorSyncResult, error) {
	if isOpen {
		if err := self.captureMigrationRefsAs(ctx, evsMigrationSettledRefs); err != nil {
			return nil, err
		}
	}
	if err := self.captureMigrationRefs(ctx); err != nil {
		return nil, err
	}
	result := &EvsMirrorSyncResult{}
	err := self.store.visitMigrationRefsErasureFirst(ctx, evsMigrationListedRefs, func(ref EvsMirrorRef) error {
		ask, err := self.client.pins.ask(self.repoId, ref.RefId)
		if err != nil {
			return err
		}
		log := &evsMigrationLog{store: self.store.store, repoId: self.repoId, refId: ref.RefId}
		if err := log.verify(ctx, self.client, ask, ref.Version, ref.Chain); err != nil {
			return err
		}
		return self.copyMigrationRef(ctx, log, ref, result)
	})
	if err != nil {
		return nil, err
	}
	return result, self.store.publishMigrationRefInventory()
}

// A per-ref sealed log, including C at every checked version for signed base links, pin checks, and restart.
// Entries past the checkpoint can be replaced after a failed attempt. No object copy reads them until the
// checkpoint names the fully authenticated head.
type evsMigrationLog struct {
	store  SidecarStore
	repoId Id
	refId  Id
}

// The sealed scratch name of one object in this ref's replay.
func (self *evsMigrationLog) name(suffix string) string {
	return "replay/" + evsUrlId(self.refId) + "/" + suffix
}

// The scratch name of a checked statement and its chain at one version.
func (self *evsMigrationLog) statementName(version uint64) string {
	return self.name("log/" + evsMirrorNumber(version))
}

// Returns the highest verified version and chain. An empty log starts at its genesis chain.
func (self *evsMigrationLog) checkpoint() (uint64, [sha256.Size]byte, error) {
	var row [8 + sha256.Size]byte
	found, err := evsMigrationReadRow(self.store, self.name("verified"), row[:])
	if !found || err != nil {
		return 0, EvsChainStart(self.repoId, self.refId), err
	}
	return binary.BigEndian.Uint64(row[:]), [sha256.Size]byte(row[8:]), nil
}

// Publishes the source log's verified version and chain after checking its listed head.
func (self *evsMigrationLog) saveCheckpoint(version uint64, chain [sha256.Size]byte) error {
	var row [8 + sha256.Size]byte
	binary.BigEndian.PutUint64(row[:], version)
	copy(row[8:], chain[:])
	return aclPrefixWriteStoreFile(self.store, self.name("verified"), row[:])
}

// Reads and parses a single checked statement and its saved chain.
func (self *evsMigrationLog) checked(version uint64) (*EvsVerifiedStatement, error) {
	reader, err := self.store.Open(self.statementName(version))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	var chain [sha256.Size]byte
	if _, err := io.ReadFull(reader, chain[:]); err != nil {
		return nil, err
	}
	limit := int64(DefaultEvsFormatSettings().StatementMaxByteCount)
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if limit < int64(len(data)) {
		return nil, ErrEvsMirrorRecordInvalid
	}
	statement, err := ParseEvsStatement(data)
	if errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(data)
	}
	if err != nil {
		return nil, err
	}
	return &EvsVerifiedStatement{Statement: statement, Version: version, Chain: chain}, nil
}

// Gets the saved chain at one version, including the empty ref's chain.
func (self *evsMigrationLog) chainAt(version uint64) ([sha256.Size]byte, error) {
	if version == 0 {
		return EvsChainStart(self.repoId, self.refId), nil
	}
	statement, err := self.checked(version)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return statement.Chain, nil
}

// Checks the local rollback pin against the replay's checked chain.
func (self *evsMigrationLog) checkPin(verifier *EvsVerifier, pin *EvsPin, version uint64) error {
	if pin == nil {
		return nil
	}
	if version < pin.Version {
		return ErrEvsReadStale
	}
	atPin, err := self.chainAt(pin.Version)
	if err != nil {
		return err
	}
	if atPin != pin.Chain {
		verifier.alarmFork(self.repoId, self.refId, pin, pin.Version, atPin)
		return ErrEvsHeadForked
	}
	return nil
}

// Verifies the ref through the exact listed head before making new objects eligible for replay.
func (self *evsMigrationLog) verify(ctx context.Context, client *EvsClient, ask *evsPinAsk, headVersion uint64, headChain [sha256.Size]byte) error {
	verifier := client.verifier
	if err := verifier.checkAsked(ctx, self.repoId, self.refId, ask, headVersion, headChain); err != nil {
		return err
	}
	version, chain, err := self.checkpoint()
	if err != nil {
		return err
	}
	if headVersion < version || (headVersion == version && headChain != chain) {
		verifier.alarmFork(self.repoId, self.refId, &EvsPin{RepoId: self.repoId, RefId: self.refId, Version: version, Chain: chain}, headVersion, headChain)
		return ErrEvsMirrorHeadLower
	}
	// A read above the head serves any previous witness without its ordinary statement window.
	reply, objects, err := client.postRead(ctx, self.repoId, &protocol.EvsReadRequest{
		RefId: self.refId.Bytes(), PinVersion: math.MaxUint64 - 1, Fresh: true,
	})
	if err != nil {
		return err
	}
	objects.close()
	if !bytes.Equal(reply.head.GetRefId(), self.refId.Bytes()) {
		return fmt.Errorf("%w: a head of another ref", ErrEvsReplyInvalid)
	}
	if reply.head.GetVersion() < headVersion {
		return ErrEvsReadStale
	}
	if reply.head.GetVersion() == headVersion && !bytes.Equal(reply.head.GetChain(), headChain[:]) {
		return fmt.Errorf("%w: the source changed the chain of its listed head", ErrEvsChainBroken)
	}
	boundary := client.MovedBoundary(self.repoId, self.refId)
	if boundary != nil && boundary.Version <= version {
		atBoundary, err := self.chainAt(boundary.Version)
		if err != nil {
			return err
		}
		if err := evsMovedChainCheck(boundary, boundary.Version, atBoundary); err != nil {
			return err
		}
	}
	if boundary != nil && headVersion < boundary.Version {
		return ErrEvsReadStale
	}
	var previous *protocol.EvsPush
	if version != 0 {
		checked, err := self.checked(version)
		if err != nil {
			return err
		}
		if checked.Chain != chain {
			return fmt.Errorf("%w: the checkpoint and its statement differ", ErrSidecarStoreFailed)
		}
		previous = checked.Statement.Push
	}
	pageCount, byteCount := verifier.movedFoldPageCount(), verifier.movedFoldReplyByteCount()
	for version < headVersion {
		through := version + min(headVersion-version, pageCount)
		page, err := client.readLogWithin(ctx, self.repoId, self.refId, version+1, through, byteCount)
		if err != nil {
			return err
		}
		for _, read := range page {
			next := version + 1
			if read.GetVersion() != next {
				return fmt.Errorf("%w: a statement at version %d where %d was due", ErrEvsChainBroken, read.GetVersion(), next)
			}
			statement, err := verifier.verifyWalked(ctx, read.GetStatement(), self.repoId, self.refId, next, boundary)
			if err != nil {
				if !errors.Is(err, ErrEvsFormatUnsupported) && !errors.Is(err, ErrEvsNoConfig) &&
					!errors.Is(err, ErrGkmAuthAhead) && !errors.Is(err, ErrGkmAuthNotRetained) {
					client.alarm(self.repoId, self.refId, SidecarEvsAlarmTamper, "", evsSignerOf(read.GetStatement()))
				}
				return err
			}
			var baseErr error
			baseOf := func(base uint64) ([sha256.Size]byte, bool) {
				if base == version {
					return chain, true
				}
				var baseChain [sha256.Size]byte
				baseChain, baseErr = self.chainAt(base)
				return baseChain, baseErr == nil
			}
			pushId, _ := IdFromBytes(statement.Push.GetPushId())
			candidate := EvsChainNext(chain, pushId, statement.Sha256)
			verified := &EvsVerifiedStatement{Statement: statement, Version: next, Chain: candidate}
			if err := evsCheckWalkStep(previous, verified, boundary != nil && version <= boundary.Version, baseOf); err != nil {
				client.alarm(self.repoId, self.refId, SidecarEvsAlarmVersionRule, "", nil)
				return err
			}
			if baseErr != nil {
				return baseErr
			}
			if err := evsMovedChainCheck(boundary, next, candidate); err != nil {
				client.alarm(self.repoId, self.refId, SidecarEvsAlarmTamper, "", nil)
				return err
			}
			if err := aclPrefixWriteStoreFile(self.store, self.statementName(next), append(candidate[:], statement.Bytes...)); err != nil {
				return err
			}
			previous, version, chain = statement.Push, next, candidate
		}
		if version != through {
			return fmt.Errorf("%w: the log stops at version %d, short of %d", ErrEvsChainBroken, version, through)
		}
	}
	if chain != headChain {
		return fmt.Errorf("%w: the log does not chain to the listed head", ErrEvsChainBroken)
	}
	if err := self.checkPin(verifier, ask.pin, version); err != nil {
		return err
	}
	current, err := client.pins.ask(self.repoId, self.refId)
	if err != nil {
		return err
	}
	if current.reseeds != ask.reseeds {
		return ErrEvsReadStale
	}
	if err := self.checkPin(verifier, current.pin, version); err != nil {
		return err
	}
	marker := reply.reseed
	if len(reply.moved) != 0 {
		marker = reply.moved
	}
	if err := aclPrefixWriteStoreFile(self.store, self.name("prior-witness"), marker); err != nil {
		return err
	}
	return self.saveCheckpoint(version, chain)
}

// Reads a fixed-size authenticated row. A short row, trailing bytes or a bad final tag is a failed store read.
func evsMigrationReadRow(store SidecarStore, name string, row []byte) (bool, error) {
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	if _, err := io.ReadFull(reader, row); err != nil {
		return false, fmt.Errorf("%w: reading %s: %w", ErrSidecarStoreFailed, name, err)
	}
	var tail [1]byte
	if n, err := io.ReadFull(reader, tail[:]); n != 0 || err != io.EOF {
		return false, fmt.Errorf("%w: invalid end of %s", ErrSidecarStoreFailed, name)
	}
	return true, nil
}
