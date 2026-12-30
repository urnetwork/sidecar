//go:build !ios_extension && !sidecar_http

// The keeper on a member's device (§11.7 and §11.11). The broker view
// never carries a run name, taint or reason from the member's own record.
package sidecar

import (
	"bytes"
	"context"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The reason saved with one incarnation's stop in the member's record.
type EnclaveStopCause string

// Only a loss and a balance stop permit unattended restarts.
const (
	EnclaveStopPerson  EnclaveStopCause = "person"
	EnclaveStopRun     EnclaveStopCause = "run"
	EnclaveStopBalance EnclaveStopCause = "balance"
	EnclaveStopLoss    EnclaveStopCause = "loss"
	// The operator's hold, which only the broker says and no record entry holds.
	EnclaveStopHold EnclaveStopCause = "hold"
)

// A stop requested by a run stays attributable to that run even when
// its taint required a person's confirmation.
type EnclaveStopRecord struct {
	Cause   EnclaveStopCause
	RunId   Id
	RunName string
	Tainted bool
}

// A verified read for the exact incarnation. The account and placement
// facts are from the device's policy and provider, never a broker hint.
// LastSeen may be zero if the observer has no independent heartbeat.
type EnclaveKeeperObservation struct {
	View          *protocol.EnclaveView
	Stop          EnclaveStopRecord
	LastSeen      time.Time
	Expires       time.Time
	CatalogOut    bool
	BalanceReady  bool
	ProviderLost  bool
	Revoked       bool
	OwnAccount    bool
	PinnedHost    bool
	Administrator bool
}

// The card fields together with what the observing device may do. Silence
// changes the card only. Billing follows the verified running interval.
type EnclaveKeeperCard struct {
	Target EnclaveLifecycleTarget
	Stop   EnclaveStopRecord
	// Person-facing controls. Unattended restarts use the narrower rules below.
	Indexer     bool
	CanStop     bool
	CanStart    bool
	CanRemove   bool
	Running     bool
	Unreachable bool
	CatalogOut  bool
	Expiring    bool
	Expired     bool
	Expires     time.Time
	RevokeLost  bool
	Restart     bool
	Replace     bool
	// A lost enclave that nobody restarts, whose reserved month its sponsor gets back.
	ReleaseMonth bool
	AskPerson    bool
	// What a lost incarnation leaves waiting: the enclave's next one, for a person's device (K-45), and the open runs of
	// an agents' enclave, for that incarnation (K-47).
	Waits           []*HarnessWaitRecord
	MakeBeforeBreak bool
	replacement     EnclaveProfileReplacement
	// The number of the keeper's own newest start after Target, which failed. 0 for none.
	tried uint64
	// When the broker's view entered its state, 0 where it doesn't say.
	stateMs int64
	view    *protocol.EnclaveView
}

// A pass uses the verified store's authority and settings. A failed read
// defers every effect. Each callback must compare its target at commitment.
// StartNext takes the normal provisioning path and admits a new incarnation.
type EnclaveKeeper struct {
	Store   *EnclaveSettingsStore
	Clock   Clock
	Observe func(context.Context, EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error)
	// Revokes an incarnation whose machine is gone, lost or stopped (EnclaveKeeperCard.RevokeLost).
	RevokeLost func(context.Context, EnclaveLifecycleTarget) error
	// Only the installed provisioning host supplies the sponsor's recorder.
	recordLoss func(context.Context, EnclaveLifecycleTarget, EnclaveStopRecord) error
	// Writes the balance as the cause of the stop the view shows, once (EnclaveStopReader.recordBalance).
	recordBalance func(context.Context, EnclaveLifecycleTarget, *protocol.EnclaveView) error
	// Returns the reserved month of a lost enclave that no keeper restarts. The broker never learns who keeps an
	// enclave, so it holds the month for the next incarnation until the sponsor's device ends it (§48.13).
	releaseMonth func(context.Context, EnclaveLifecycleTarget) error
	StartNext    func(ctx context.Context, target EnclaveLifecycleTarget, makeBeforeBreak bool) error
	// A trusted replacement host must verify the fresh image and placement,
	// unchanged authority, rates and reserve, normal limits and notifications.
	// Reserve one independent effect for this profile. StartNext must compare
	// that reservation at dispatch and retain both charges until the verified
	// indexer handoff has actually drained and stopped the old incarnation.
	AuthorizeReplacement func(context.Context, EnclaveProfileReplacement) error
}

// The keeper acts only after the admitted incarnation reached step 9.
func enclaveKeeperTarget(file *EnclaveSettingsFile, settings *EnclaveSettings) (EnclaveLifecycleTarget, *protocol.EnclaveBootstrap, error) {
	target, bootstrap, err := enclaveAdmittedTarget(file, settings)
	if err != nil {
		return EnclaveLifecycleTarget{}, nil, err
	}
	if file.Incarnations[len(file.Incarnations)-1].Step != EnclaveStepRunning {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsUnavailable
	}
	return target, bootstrap, nil
}

// Reads the current card. A stale provider view is not a loss, and a
// provider leaving the catalog alone never changes a running incarnation.
// After a start that came to nothing it is the card of the incarnation before
// it, which the person starts again or removes (enclaveStandingTarget). While
// that start is under way there is none. Where the start was the keeper's own,
// what it was made for still stands, so the keeper makes it again (§11.10).
// The device that admitted an incarnation may stop before it saves that the
// room runs. A person can still stop and remove that room, which costs money
// all the same, and nothing starts it again by itself.
func (self *EnclaveKeeper) Card(ctx context.Context, enclaveId Id) (*EnclaveKeeperCard, error) {
	if self == nil || self.Store == nil || self.Clock == nil || self.Observe == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	settings := self.Store.settings
	place, err := self.Store.place()
	if err != nil {
		return nil, err
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, ErrEnclaveSettingsWriter
	}
	read, err := self.Store.readAt(ctx, place, enclaveId)
	if err != nil {
		return nil, err
	}
	file := read.File
	target, bootstrap, err := enclaveStandingTarget(file, settings)
	if err != nil {
		return nil, err
	}
	facts, err := self.Observe(ctx, target)
	if err != nil {
		return nil, err
	}
	if facts == nil || facts.View == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	view := facts.View
	current := file.Incarnation(target.Incarnation)
	hash := EnclaveBootstrapSha256(current.Bootstrap)
	if !bytes.Equal(view.EnclaveId, enclaveId.Bytes()) || view.Incarnation != target.Incarnation ||
		view.Role != bootstrap.Role || view.Provider != file.Provider || !bytes.Equal(view.BootstrapSha256, hash[:]) {
		return nil, ErrEnclaveSettingsConflict
	}
	card := &EnclaveKeeperCard{Target: target, Stop: facts.Stop, CatalogOut: facts.CatalogOut, Expires: facts.Expires, stateMs: view.StateMs, view: view}
	indexer := view.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	authority := place.authority.ApprovalCapable(place.sidecarId) && (!indexer || facts.Administrator)
	finished := current.Step == EnclaveStepRunning
	canStart := authority && finished && file.Keeper != nil && *file.Keeper == place.sidecarId
	placed := view.Shape == file.Shape && view.Label == file.Label &&
		((file.Provider == EnclaveProviderCathedral && file.Label == "" && facts.PinnedHost && bootstrap.GetCloud() == "") ||
			(EnclaveCloudKnown(file.Provider) && file.Label != "" && bootstrap.GetCloud() == file.Provider && facts.OwnAccount))
	switch view.State {
	case protocol.EnclaveState_ENCLAVE_STATE_RUNNING, protocol.EnclaveState_ENCLAVE_STATE_STOPPING,
		protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_FAILED,
		// a removal cut off while the seller deletes its room, or after, is asked for again
		protocol.EnclaveState_ENCLAVE_STATE_DELETING, protocol.EnclaveState_ENCLAVE_STATE_DELETED:
		card.CanRemove = authority
	}
	card.Indexer = indexer
	// while the network's compute is paused the broker refuses every start, a person's too
	card.CanStart = authority && finished && placed && !facts.CatalogOut && facts.Revoked && facts.Stop.Cause != EnclaveStopHold &&
		(view.State == protocol.EnclaveState_ENCLAVE_STATE_STOPPED ||
			(view.State == protocol.EnclaveState_ENCLAVE_STATE_FAILED && facts.ProviderLost))
	now := self.Clock.Now()
	lost, unsettled := facts.ProviderLost, false
	switch view.State {
	case protocol.EnclaveState_ENCLAVE_STATE_RUNNING:
		card.Running = true
		card.CanStop = authority
		card.Unreachable = view.Unreachable || (!facts.LastSeen.IsZero() && now.Sub(facts.LastSeen) >= settings.UnreachableAfter)
		if facts.Expires.IsZero() || now.Before(facts.Expires.Add(-settings.ProfileExpiryNotice)) {
			return card, nil
		}
		card.Expiring = true
		card.Expired = !now.Before(facts.Expires)
		card.Replace = canStart && placed && !card.Expired && !facts.CatalogOut && !facts.ProviderLost && !facts.Revoked &&
			self.AuthorizeReplacement != nil && self.StartNext != nil && read.Version != 0 && len(read.PassedOver) == 0 &&
			read.WriterSidecarId != (Id{}) && (EnclaveCloudKnown(file.Provider) || view.GetPricePerHour() > 0)
		card.MakeBeforeBreak = card.Replace && indexer
		if card.Replace {
			card.replacement = EnclaveProfileReplacement{Target: target, Keeper: place.sidecarId, Member: place.memberId,
				Writer: read.WriterSidecarId, Version: read.Version, Vault: place.vaultId, BootstrapSha256: hash,
				ExpiresMs: facts.Expires.UnixMilli(), Provider: file.Provider, Label: file.Label,
				Shape: file.Shape, Role: file.Role, Egress: file.Egress, HourNanoUsd: view.GetPricePerHour(), MakeBeforeBreak: indexer}
		}
		card.AskPerson = !card.Replace
		return card, nil
	case protocol.EnclaveState_ENCLAVE_STATE_FAILED:
		if !facts.ProviderLost || (card.Stop.Cause != "" && card.Stop.Cause != EnclaveStopLoss) {
			return card, nil
		}
		card.Stop = EnclaveStopRecord{Cause: EnclaveStopLoss}
		// a start that never ran is closed as one that came to nothing
		unsettled = enclaveUnsettled(file) && current.Step < EnclaveStepJoined
		card.RevokeLost = authority && !facts.Revoked && !unsettled
		card.ReleaseMonth = !indexer && file.Keeper == nil && !EnclaveCloudKnown(file.Provider)
	case protocol.EnclaveState_ENCLAVE_STATE_STOPPED:
		// the machine is gone, whoever stopped it, and seldom signed its own revocation first
		card.RevokeLost = authority && !facts.Revoked
		tried, own := enclaveKeeperTried(file, target.Incarnation)
		if !own {
			// a person has started it since
			return card, nil
		}
		card.tried = tried
		switch {
		case tried != 0 && (facts.Stop.Cause == "" || facts.Stop.Cause == EnclaveStopLoss):
			// a keeper starts nothing but after a loss or a balance's stop, whose cause the record holds
			card.Stop, lost = EnclaveStopRecord{Cause: EnclaveStopLoss}, true
		case facts.Stop.Cause != EnclaveStopBalance || !facts.BalanceReady:
			return card, nil
		}
	default:
		return card, nil
	}
	// the server counts them too, and has the last word
	spent := indexer && settings.KeeperNewMachineMaxPerWeek <= enclaveKeeperStarts(file, now.Add(-7*24*time.Hour))
	if last := file.Incarnations[len(file.Incarnations)-1]; !spent && card.tried != 0 {
		_, err := enclaveNextTry(last, last.Incarnation+1, settings)
		spent = err != nil
	}
	card.Restart = canStart && placed && !spent && !facts.CatalogOut && facts.Revoked
	card.AskPerson = (!canStart || !placed || spent || facts.CatalogOut) && !card.RevokeLost && !unsettled
	if !lost {
		return card, nil
	}
	return card, card.holdLost(facts)
}

// Fills Waits for a confirmed loss.
func (self *EnclaveKeeperCard) holdLost(facts *EnclaveKeeperObservation) error {
	waits := []*HarnessWait{}
	if self.AskPerson {
		waits = append(waits, &HarnessWait{Row: "K-45", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "a person's device to start the enclave again"})
	}
	if !self.Indexer {
		waits = append(waits, &HarnessWait{Row: "K-47", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsRun, On: "the enclave's next incarnation"})
	}
	for _, wait := range waits {
		held, err := HoldWait(wait, facts.LastSeen)
		if err != nil {
			return err
		}
		self.Waits = append(self.Waits, held)
	}
	return nil
}

// How many of the enclave's incarnations a keeper started by itself since then, by the key each start ran under.
func enclaveKeeperStarts(file *EnclaveSettingsFile, since time.Time) int {
	count := 0
	for _, state := range file.Incarnations {
		if enclaveKeeperStarted(state) && since.UnixMilli() < state.StepMs {
			count += 1
		}
	}
	return count
}

// Whether a keeper started state's incarnation by itself, by the key the start ran under.
func enclaveKeeperStarted(state *EnclaveProvisionState) bool {
	key, err := EnclaveStartEffectKey(EnclaveStartKeeper, state.Bootstrap)
	return err == nil && state.EffectKey == enclaveWireKey(key[:])
}

// Saves that an admitted incarnation runs, where the device that started it stopped after the broker's word and before
// its own: until then no list, session or keeper takes the room, though it runs and is charged. It starts nothing and
// writes no running entry in the record, since this device didn't see the room's answer itself: who opens a session
// there still checks the room's keys and its admission. The broker's view must be of this same incarnation and bootstrap
// (Card), and the starting device has had its time to save it. False where nothing was to do.
func (self *EnclaveKeeper) finishStart(ctx context.Context, enclaveId Id) (bool, error) {
	if self == nil || self.Store == nil || self.Clock == nil {
		return false, ErrEnclaveSettingsUnavailable
	}
	read, err := self.Store.Read(ctx, enclaveId)
	if err != nil {
		return false, err
	}
	if enclaveUnfinished(read.File) {
		// its newest start let nothing in, so no room of it runs
		return false, nil
	}
	target, _, err := enclaveAdmittedTarget(read.File, self.Store.settings)
	if err != nil {
		return false, err
	}
	current := read.File.Incarnation(target.Incarnation)
	// as with the other unattended acts, a newer version that doesn't count is left for the person to look at
	if current.Step == EnclaveStepRunning || len(read.PassedOver) != 0 {
		return false, nil
	}
	card, err := self.Card(ctx, enclaveId)
	if err != nil || !card.Running || !card.CanStop {
		return false, err
	}
	if target != card.Target {
		return false, ErrEnclaveSettingsConflict
	}
	now := self.Clock.Now()
	if now.Before(time.UnixMilli(max(current.StepMs, card.stateMs)).Add(self.Store.settings.UnreachableAfter)) {
		return false, nil
	}
	if !enclaveHousekeepCurrent(ctx) {
		return false, ErrSidecarGateDenied
	}
	current.Step, current.StepMs = EnclaveStepRunning, now.UnixMilli()
	if _, err := self.Store.Write(ctx, read, read.File); err != nil {
		return false, err
	}
	return true, nil
}

// A sponsor's next device handles a confirmed loss even if another device
// keeps the enclave. A later pass may take over once revocation is visible.
func (self *EnclaveKeeper) Housekeep(ctx context.Context, enclaveId Id) (*EnclaveKeeperCard, error) {
	if _, err := self.finishStart(ctx, enclaveId); err != nil {
		return nil, err
	}
	card, err := self.Card(ctx, enclaveId)
	if err != nil {
		return nil, err
	}
	if !enclaveHousekeepCurrent(ctx) {
		return card, ErrSidecarGateDenied
	}
	if card.Stop.Cause == EnclaveStopBalance && self.recordBalance != nil {
		// so the card says it after the suspension that shows it ends; a failed write holds back no restart
		_ = self.recordBalance(ctx, card.Target, card.view)
		if !enclaveHousekeepCurrent(ctx) || ctx.Err() != nil {
			return card, ErrSidecarGateDenied
		}
	}
	if card.RevokeLost {
		if self.RevokeLost == nil {
			return card, ErrEnclaveSettingsUnavailable
		}
		if !enclaveHousekeepClaim(ctx, card.Target, true) {
			return card, ErrEnclaveLaunchPending
		}
		// The provider loss was verified for this exact target by Card.
		// A failed record prevents continuation, never protective revocation.
		if !card.Indexer && self.recordLoss != nil && card.Stop.Cause == EnclaveStopLoss {
			_ = self.recordLoss(ctx, card.Target, card.Stop)
			if !enclaveHousekeepCurrent(ctx) || ctx.Err() != nil {
				return card, ErrSidecarGateDenied
			}
		}
		if err := self.RevokeLost(ctx, card.Target); err != nil {
			return card, err
		}
		original := card.Target
		card, err = self.Card(ctx, enclaveId)
		if err != nil {
			return nil, err
		}
		if card.Target != original || !enclaveHousekeepCurrent(ctx) {
			return nil, ErrEnclaveSettingsConflict
		}
	}
	if card.ReleaseMonth && self.releaseMonth != nil {
		return card, self.releaseMonth(ctx, card.Target)
	}
	if card.Replace {
		return card, self.replaceProfile(ctx, card.replacement)
	}
	if card.Restart {
		if self.StartNext == nil {
			return card, ErrEnclaveSettingsUnavailable
		}
		if err := ctx.Err(); err != nil {
			return card, err
		}
		claimed := card.Target
		// one claim for each start that failed: what ended Target is claimed once, and its next start by the failed one's
		// number
		claimed.Incarnation = max(claimed.Incarnation, card.tried)
		if !enclaveHousekeepClaim(ctx, claimed, false) {
			return card, ErrEnclaveLaunchPending
		}
		err := self.StartNext(ctx, card.Target, card.MakeBeforeBreak)
		if enclaveStartAskedNothing(err) || enclaveStartRefused(err) {
			// nothing started, so a later pass may ask for it
			enclaveHousekeepRelease(ctx, claimed)
		}
		return card, err
	}
	return card, nil
}
