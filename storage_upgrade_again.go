//go:build !sidecar_http && !ios_extension

// The way up of a storage that went home from the hosted store before (storage_upgrade_run.go's log stage). The hosted
// store still holds the log's start, stopped at the tip where it was released (storage_log_hosted_again.go), and takes
// what followed instead of a new arrival:
//
//	paid      it takes the log back only for a plan that keeps the storage there, so the log goes on here until the
//	          network pays, and the move waits for that. From then on it says that it waits for the log
//	          (QuotaStorageRuleReleased), and goes on calling the store the network's own until it has it
//	stopped   nothing is reserved. The log stops here at its own tip, under the move's id
//	sent      what followed the released tip, with the settings' pushes, or that tip alone where nothing followed. The
//	          same run goes again after any answer that was lost, and is the same bytes
//	taken     read there, never taken from the state alone: the hosted store's log has to hold this one's tip
//	refused   an answer that it takes no such run gives the log back only where nothing of it stands there, and the
//	          hosted store has no log of the network's or confirms that its own is still stopped. In every other case the
//	          log stays stopped, and never do two sequencers append to one log
//
// The repos come back into the places that they left there, by storage_upgrade_repo.go's whole arrival.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What this move asks of api about a log that comes back.
type storageLogReturn interface {
	ConfigLogAdopter
	storageLogReleaser
}

var _ storageLogReturn = (*SidecarApi)(nil)

// The move that the store's log stopped for on its way back, where the hosted store still waits for what follows its own
// copy: its yes was given, and the rest of it is left.
func (self *storageUpgradeSource) returning(ctx context.Context, hosted *ConfigLogMove) (Id, bool, error) {
	if hosted.State != ConfigLogMoveReleased || !bytes.Equal(hosted.GenesisSha256, self.ref.GenesisSha256) {
		return Id{}, false, nil
	}
	moved, err := self.service.sequencer.HandedOff(ctx, self.service.networkId)
	if err != nil || moved == nil || moved.HolderId != (Id{}) || moved.From == nil {
		return Id{}, false, err
	}
	return moved.MigrationId, true, nil
}

// See StorageTeamMover.
func (self *storageTeamMover) Cancel(ctx context.Context, migrationId Id) error {
	engine := self.sidecar.StorageMigrations()
	if engine == nil {
		return ErrStorageMoveAway
	}
	release, err := engine.claimRun(migrationId)
	if err != nil {
		return errors.Join(ErrStorageMoveAway, err)
	}
	defer release()
	migration, err := engine.Get(migrationId)
	if err != nil {
		return err
	}
	if migration.home() || !migration.Cancels() {
		return ErrStorageHomeCommitted
	}
	run, err := self.newRun(ctx, engine, migration)
	if err != nil {
		return storageUpgradeMissing(err)
	}
	if err := run.endBeforeStop(ctx, nil, true); err != nil {
		return storageUpgradeMissing(err)
	}
	engine.forget(migrationId)
	return nil
}

// Stops the store's log for its way back to the hosted store, whose copy of it ends at from. ErrStorageMoveUnpaid while
// the network's plan keeps the storage on its own devices.
func (self *storageUpgradeRun) stopLogAgain(ctx context.Context, from *bridge.AuthPin) error {
	if err := self.waitForPlan(ctx); err != nil {
		return err
	}
	service, moveId := self.held.service, self.migration.Upgrade.LogMoveId
	err := service.StopLogForHostedPast(ctx, self.held.identity.SidecarId, moveId, from)
	if errors.Is(err, ErrConfigAdoptDisagrees) {
		// a store from before the log went there: it learns that from api, and stops for good
		return errors.Join(ErrConfigHostedLog, service.AskHostedLog(ctx))
	}
	return err
}

// Nil once the network's plan keeps its storage with the hosted store, and else what the move waits for.
func (self *storageUpgradeRun) waitForPlan(ctx context.Context) error {
	device := self.mover.sidecar
	limits, _ := device.StorageLimits()
	leave, known := storageLimitsLeaveLog(limits)
	if !known || leave {
		// the person may have paid since the last answer
		if err := device.refreshStorageLimits(ctx, device.sidecarApi); err == nil {
			limits, _ = device.StorageLimits()
			leave, known = storageLimitsLeaveLog(limits)
		}
	}
	if !known {
		return fmt.Errorf("%w: where the plan keeps the storage is not known", ErrStorageMoveAway)
	}
	if upgrade := self.migration.Upgrade; upgrade.WaitsForPlan != leave {
		upgrade.WaitsForPlan = leave
		if err := self.save(); err != nil {
			return err
		}
	}
	if leave {
		return fmt.Errorf("%w: the plan keeps the storage on the network's own devices", ErrStorageMoveUnpaid)
	}
	return nil
}

// Hands the stopped log's continuation to the hosted store. Nil says that the next look finds what became of it.
func (self *storageUpgradeRun) handBack(ctx context.Context) error {
	service, api := self.held.service, self.held.api
	adoption, moved, err := self.readHandBack(ctx)
	if err != nil {
		return err
	}
	adopted, err := api.PostConfigAdopt(ctx, adoption)
	if err == nil && !equalConfigAdoptionPin(adopted, moved.Tip) {
		err = fmt.Errorf("%w: api answered another tip than the one handed over", ErrConfigAdoptDisagrees)
	}
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	refused, settleErr := settleConfigHandBack(ctx, api, self.migration.Source.GenesisSha256, moved, err)
	if settleErr != nil {
		return settleErr
	}
	if !refused {
		return nil
	}
	if backErr := service.ContinueLog(ctx); backErr != nil {
		return errors.Join(ErrStorageMoveAway, err, backErr)
	}
	self.migration.Upgrade.LogMoveId = NewId()
	return errors.Join(err, self.save())
}

// Whether the hosted store, which says that it has the log, has this store's tip in it: nil where it has, or where the
// log went there whole. ConfigHostedForkError where it went on without what this store wrote.
func (self *storageUpgradeRun) handedBack(ctx context.Context) error {
	service := self.held.service
	moved, err := service.sequencer.HandedOff(ctx, service.networkId)
	if err != nil {
		return err
	}
	if moved == nil || moved.From == nil {
		return nil
	}
	stands, end, err := configHandBackStands(ctx, self.held.api, self.migration.Source.GenesisSha256, moved)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStorageMoveAway, err)
	}
	if stands != configHandBackThere {
		return &ConfigHostedForkError{Own: moved.Tip, Hosted: end}
	}
	return nil
}

// The stopped log's continuation as the hosted store takes it, the same bytes at every read, and the stop it follows.
func (self *storageUpgradeRun) readHandBack(ctx context.Context) (*ConfigAdoption, *ConfigSequencerMoved, error) {
	service := self.held.service
	moved, err := service.sequencer.HandedOff(ctx, service.networkId)
	if err != nil {
		return nil, nil, err
	}
	if moved == nil || moved.HolderId != (Id{}) || moved.From == nil {
		// it stopped for no way back, or was from before the log went to the hosted store
		return nil, nil, ErrConfigHostedLog
	}
	adoption, err := readConfigHandoff(ctx, service.sequencer, service.networkId, moved)
	if err != nil || adoption.Pin != nil {
		return adoption, moved, err
	}
	// verifies the log to its tip as this device has it, with the settings' pushes that its bases name
	upload, run, err := self.mover.readLog(ctx, self.held)
	if err != nil {
		return nil, nil, err
	}
	if !equalConfigAdoptionPin(run.Tip(), moved.Tip) {
		return nil, nil, ErrConfigHostedLog
	}
	adoption.ConfigPushes = upload.ConfigPushes
	return adoption, moved, nil
}

// What a hand-back left at api that it did not answer with its tip: refused where api takes no such run, nothing of it
// stands there and api's own log is stopped or gone, so that this store's log may go on; not refused where the log is
// there. An error leaves the log stopped, and the same run goes again.
func settleConfigHandBack(ctx context.Context, api storageLogReturn, genesisSha256 []byte, moved *ConfigSequencerMoved, adoptErr error) (refused bool, err error) {
	away := func(errs ...error) error {
		return fmt.Errorf("%w: %w", ErrStorageMoveAway, errors.Join(append([]error{adoptErr}, errs...)...))
	}
	if !configAdoptRefused(adoptErr) {
		return false, away()
	}
	stands, end, err := configHandBackStands(ctx, api, genesisSha256, moved)
	alone := equalConfigAdoptionPin(moved.From, moved.Tip)
	switch {
	case err != nil:
		return false, away(err)
	case stands == configHandBackGone:
		return true, nil
	case stands == configHandBackThere && !(alone && equalConfigAdoptionPin(end, moved.Tip)):
		// all that followed is there, or api went on past a tip handed over alone
		return false, nil
	case !equalConfigAdoptionPin(end, moved.From):
		// some of it is there
		return false, away()
	}
	// api answers the stop at that tip while its log waits there or its plan leaves the storage to the network's own
	// devices, and refuses it while it sequences the log
	stopped, err := api.PostConfigRelease(ctx, moved.From)
	if err == nil && !equalConfigAdoptionPin(stopped, moved.From) {
		err = fmt.Errorf("%w: api stopped at another tip than the one it released", ErrConfigAdoptDisagrees)
	}
	if err != nil {
		return false, away(err)
	}
	return true, nil
}

// How api's log stands to a hand-back's run.
type configHandBackStand int

const (
	// It ends before the run's tip.
	configHandBackShort configHandBackStand = iota
	// It has the run's tip.
	configHandBackThere
	// It has something else where the run's tip belongs, or is another log.
	configHandBackOther
	// It has no log of the network's, or serves none.
	configHandBackGone
)

// Reads how api's log stands to what moved hands back, and where that log ends as far as it had to be read.
func configHandBackStands(ctx context.Context, api ConfigProjectionReader, genesisSha256 []byte, moved *ConfigSequencerMoved) (configHandBackStand, *bridge.AuthPin, error) {
	first, err := api.ReadConfigProjection(ctx, 0)
	refused := (*SidecarApiError)(nil)
	if errors.As(err, &refused) && refused.localStore() {
		return configHandBackGone, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	if len(first.SignedGenesis) == 0 {
		return configHandBackGone, nil, nil
	}
	if digest := sha256.Sum256(first.SignedGenesis); !bytes.Equal(digest[:], genesisSha256) {
		return configHandBackOther, nil, nil
	}
	// from the released tip's own entry on, so that a log that stands there names it
	end := &bridge.AuthPin{}
	for after := max(moved.From.GetVersion(), 1) - 1; ; after = end.GetVersion() {
		page, err := api.ReadConfigProjection(ctx, after)
		if err != nil {
			return 0, nil, err
		}
		for _, raw := range page.Entries {
			entry := &bridge.AuthEntry{}
			if err := proto.Unmarshal(raw, entry); err != nil {
				return 0, nil, err
			}
			chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
			if err != nil {
				return 0, nil, err
			}
			end = &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]}
			if entry.GetN() == moved.Tip.GetVersion() && !equalConfigAdoptionPin(end, moved.Tip) {
				return configHandBackOther, end, nil
			}
		}
		if moved.Tip.GetVersion() < end.GetVersion() || !page.More || len(page.Entries) == 0 {
			break
		}
	}
	if end.GetVersion() < moved.Tip.GetVersion() {
		return configHandBackShort, end, nil
	}
	// one that folded past the tip meanwhile is judged entry by entry when this store follows it
	return configHandBackThere, end, nil
}

// Whether err is api's answer that it takes no such adoption, rather than one it could not give.
func configAdoptRefused(err error) bool {
	var refused *SidecarApiError
	if !errors.As(err, &refused) {
		return errors.Is(err, ErrSidecarApiArgs)
	}
	switch refused.Status {
	case http.StatusUnauthorized, http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return 400 <= refused.Status && refused.Status < 500
}
