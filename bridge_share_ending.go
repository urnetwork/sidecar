//go:build !ios_extension

// Ending a share while the device that holds this network's storage is offline (§8.11, §17.9; owner decision 1593). The
// network's log is on that device, and what lets the other network in is a grant in the log. The share is over for
// everybody all the same, at once:
//
//	at api      the share's row goes, and with it what both networks said of it. The contract gate admits no connection of
//	            a share that has no row, and each host drops one within a minute (bridge_share_watch.go)
//	in the log  the grant's GrantRevoke is signed now, while the person is there, and kept: it goes to the storage device by
//	            itself once that is back (identity_pending.go)
//	the rest    the share's file in the config, a taken share's addresses and this device's own records follow then, from
//	            share/ending/<share_id>, which this device alone keeps and which stands for the person's confirmation. Each
//	            of these steps takes something away, none gives anybody anything
//
// Making, taking, turning on and using a share are written into the log and wait for nobody: they are refused while that
// device is offline, with nothing done.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The device that holds this network's storage is offline, and the act is written there: nothing was done.
var ErrBridgeShareStorageAway = errors.New("the device that holds this network's storage is offline")

const (
	// ended here, and not written into the network's log yet
	bridgeFileShareEndingPrefix = "share/ending/"
	// how long an act waits for the storage's device before it is taken as offline
	bridgeShareStorageWait = 10 * time.Second
	// how often an end that waits for the storage's device is tried again
	bridgeShareEndingInterval = 5 * time.Minute
)

// share/ending/<share_id hex>.
type bridgeShareEndingRecord struct {
	Version int  `json:"version"`
	ShareId Id   `json:"share_id"`
	Given   bool `json:"given,omitempty"`
	Taken   bool `json:"taken,omitempty"`
	// The log asks the person's presence key again for what is left: their next End finishes it.
	NeedsPerson bool `json:"needs_person,omitempty"`
}

// The name of the record that says this network ended the share, kept until the network's log says it too.
func bridgeShareEndingRecordName(shareId Id) string {
	return bridgeFileShareEndingPrefix + hex.EncodeToString(shareId.Bytes())
}

// Whether err says that the storage's device was not there.
func bridgeShareStorageGone(err error) bool {
	return errors.Is(err, ErrStorageHolderOffline) || errors.Is(err, ErrEvsHolderOffline) || errors.Is(err, ErrBridgeShareStorageAway)
}

// nil where this network's log can be written now, else ErrBridgeShareStorageAway under ErrBridgeFileRefused. It asks the
// storage's device for the newest log, and nobody where our servers or this device hold it. Any other failure is the
// act's own to meet.
func (self *BridgeFiler) shareStorageThere(ctx context.Context) error {
	mode, holderId, _ := self.args.Sidecar.knownStorageModeAndHolder()
	identity := self.args.Sidecar.currentIdentity()
	if mode != StorageModeNetwork || holderId == nil || identity == nil || *holderId == identity.SidecarId {
		return nil
	}
	client, ok := self.args.Config.(interface {
		CatchUp(ctx context.Context) error
	})
	if !ok {
		return nil
	}
	askCtx, cancel := context.WithTimeout(ctx, bridgeShareStorageWait)
	defer cancel()
	err := client.CatchUp(askCtx)
	if err != nil && (bridgeShareStorageGone(err) || errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil) {
		return fmt.Errorf("%w: %w: %w", ErrBridgeFileRefused, ErrBridgeShareStorageAway, err)
	}
	return nil
}

// The storage's device as the list names it, "" where none is known.
func (self *BridgeFiler) shareStorageName() string {
	_, _, name := self.args.Sidecar.knownStorageModeAndHolder()
	return name
}

// The ends that wait, by share. Empty where this device's own store can't be read.
func (self *BridgeFiler) shareEndings() map[Id]*bridgeShareEndingRecord {
	endings := map[Id]*bridgeShareEndingRecord{}
	names, err := self.recordNames(bridgeFileShareEndingPrefix)
	if err != nil {
		return endings
	}
	for _, name := range names {
		if !strings.HasPrefix(name, bridgeFileShareEndingPrefix) {
			name = bridgeFileShareEndingPrefix + name
		}
		record := &bridgeShareEndingRecord{}
		if found, err := self.loadRecord(name, record); err == nil && found && record.ShareId != (Id{}) {
			endings[record.ShareId] = record
		}
	}
	return endings
}

// EndShare while the storage's device is offline (the file's comment). ErrBridgeFileRefused with nothing done where the
// server can't be asked either.
func (self *BridgeFiler) endShareAway(ctx context.Context, origin *BridgeFileOrigin, acts *bridgeShareActs, shareId Id, given bool, taken bool) (*BridgeShareEnded, error) {
	ended := &BridgeShareEnded{ShareId: shareId, Given: given}
	if err := ignoreShareGone(acts.api.DeleteBridgeShare(ctx, shareId)); err != nil {
		return ended, fmt.Errorf("%w: the share was not ended at the server: %w", ErrBridgeFileRefused, err)
	}
	left := self.shareLeft(acts, shareId, given, taken)
	if left.none() {
		self.dropShareRecords(ctx, acts, shareId)
		return ended, nil
	}
	record := &bridgeShareEndingRecord{Version: bridgeFileRecordVersion, ShareId: shareId, Given: given, Taken: taken}
	// before anything is signed: a kill after it leaves what is left to do
	if err := self.saveRecord(bridgeShareEndingRecordName(shareId), record); err != nil {
		return ended, fmt.Errorf("%w: the share is over at the server, and what is left was not kept: %w", ErrBridgeFileUncertain, err)
	}
	ended.Waiting = true
	for _, grantId := range left.grantIds {
		err := self.revokeShareGrant(withSidecarActWaits(ctx), origin, grantId)
		switch {
		case err == nil, errors.Is(err, ErrSidecarActPending):
			ended.GrantCount += 1
		case errors.Is(err, ErrSidecarActPresence):
			record.NeedsPerson = true
		default:
			self.log.Warningf("bridge share %s: its grant's revocation was not kept: %v", shareId, err)
		}
	}
	if record.NeedsPerson {
		if err := self.saveRecord(bridgeShareEndingRecordName(shareId), record); err != nil {
			self.log.Warningf("bridge share %s: what its end waits for was not kept: %v", shareId, err)
		}
	}
	return ended, nil
}

// Writes the ends that waited into the log, once its device is there. Answers whether any still waits.
func (self *BridgeFiler) finishShareEnds(ctx context.Context) (bool, error) {
	endings := self.shareEndings()
	if len(endings) == 0 {
		return false, nil
	}
	if self.shareStorageThere(ctx) != nil {
		return true, nil
	}
	// what each end signed goes first, and the log is read past it
	if err := self.args.Sidecar.PostPendingStatements(ctx); err != nil {
		return true, err
	}
	if self.shareStorageThere(ctx) != nil {
		return true, nil
	}
	// the person confirmed the end on this device, which the record says and no other device can
	origin := &BridgeFileOrigin{Act: SidecarActConfirmed}
	acts, err := self.shareActs(ctx, origin)
	if err != nil {
		return true, err
	}
	waiting := false
	var failed error
	for shareId, record := range endings {
		_, err := self.endShareSteps(ctx, origin, acts, shareId, record.Given, record.Taken)
		if err == nil {
			continue
		}
		waiting = true
		if errors.Is(err, ErrSidecarActPresence) {
			if !record.NeedsPerson {
				record.NeedsPerson = true
				failed = errors.Join(failed, self.saveRecord(bridgeShareEndingRecordName(shareId), record))
			}
			continue
		}
		failed = errors.Join(failed, fmt.Errorf("share %s: %w", shareId, err))
	}
	return waiting, failed
}
