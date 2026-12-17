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
	Indexer         bool
	CanStop         bool
	CanStart        bool
	CanRemove       bool
	Running         bool
	Unreachable     bool
	CatalogOut      bool
	Expiring        bool
	Expired         bool
	Expires         time.Time
	RevokeLost      bool
	Restart         bool
	Replace         bool
	AskPerson       bool
	MakeBeforeBreak bool
}

// A pass uses the verified store's authority and settings. A failed read
// defers every effect. Each callback must compare its target at commitment.
// StartNext takes the normal provisioning path and admits a new incarnation.
type EnclaveKeeper struct {
	Store      *EnclaveSettingsStore
	Clock      Clock
	Observe    func(context.Context, EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error)
	RevokeLost func(context.Context, EnclaveLifecycleTarget) error
	StartNext  func(ctx context.Context, target EnclaveLifecycleTarget, makeBeforeBreak bool) error
}

// The latest running-step entry and its bootstrap's admitted subject must
// match the observed row before any card or effect may refer to it.
func enclaveKeeperTarget(file *EnclaveSettingsFile, settings *EnclaveSettings) (EnclaveLifecycleTarget, *protocol.EnclaveBootstrap, error) {
	if file == nil || len(file.Incarnations) == 0 {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsUnavailable
	}
	current := file.Incarnations[len(file.Incarnations)-1]
	if current.Step != EnclaveStepRunning || current.SidecarId == nil {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsUnavailable
	}
	bootstrap, err := ParseEnclaveBootstrap(current.Bootstrap, settings.Formats)
	if err != nil || !bytes.Equal(bootstrap.GetSidecarId(), current.SidecarId.Bytes()) {
		return EnclaveLifecycleTarget{}, nil, ErrEnclaveSettingsConflict
	}
	return EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, Incarnation: current.Incarnation, SidecarId: *current.SidecarId}, bootstrap, nil
}

// Reads the current card. A stale provider view is not a loss, and a
// provider leaving the catalog alone never changes a running incarnation.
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
	target, bootstrap, err := enclaveKeeperTarget(file, settings)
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
	card := &EnclaveKeeperCard{Target: target, Stop: facts.Stop, CatalogOut: facts.CatalogOut, Expires: facts.Expires}
	indexer := view.Role == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	authority := place.authority.ApprovalCapable(place.sidecarId) && (!indexer || facts.Administrator)
	canStart := authority && file.Keeper != nil && *file.Keeper == place.sidecarId
	placed := view.Shape == file.Shape && view.Label == file.Label &&
		((file.Provider == EnclaveProviderCathedral && file.Label == "" && facts.PinnedHost && bootstrap.GetCloud() == "") ||
			(EnclaveCloudKnown(file.Provider) && file.Label != "" && bootstrap.GetCloud() == file.Provider && facts.OwnAccount))
	switch view.State {
	case protocol.EnclaveState_ENCLAVE_STATE_RUNNING, protocol.EnclaveState_ENCLAVE_STATE_STOPPING,
		protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_FAILED:
		card.CanRemove = authority
	}
	card.Indexer = indexer
	card.CanStart = authority && placed && !facts.CatalogOut && facts.Revoked &&
		(view.State == protocol.EnclaveState_ENCLAVE_STATE_STOPPED ||
			(view.State == protocol.EnclaveState_ENCLAVE_STATE_FAILED && facts.ProviderLost))
	now := self.Clock.Now()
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
		card.Replace = (canStart || (file.Keeper == nil && authority)) && placed && !facts.CatalogOut
		card.MakeBeforeBreak = card.Replace && indexer
		card.AskPerson = !card.Replace
		return card, nil
	case protocol.EnclaveState_ENCLAVE_STATE_FAILED:
		if !facts.ProviderLost || (card.Stop.Cause != "" && card.Stop.Cause != EnclaveStopLoss) {
			return card, nil
		}
		card.Stop = EnclaveStopRecord{Cause: EnclaveStopLoss}
		card.RevokeLost = authority && !facts.Revoked
	case protocol.EnclaveState_ENCLAVE_STATE_STOPPED:
		if facts.Stop.Cause != EnclaveStopBalance || !facts.BalanceReady {
			return card, nil
		}
	default:
		return card, nil
	}
	card.Restart = canStart && placed && !facts.CatalogOut && facts.Revoked
	card.AskPerson = (!canStart || !placed || facts.CatalogOut) && !card.RevokeLost
	return card, nil
}

// A sponsor's next device handles a confirmed loss even if another device
// keeps the enclave. A later pass may take over once revocation is visible.
func (self *EnclaveKeeper) Housekeep(ctx context.Context, enclaveId Id) (*EnclaveKeeperCard, error) {
	card, err := self.Card(ctx, enclaveId)
	if err != nil {
		return nil, err
	}
	if card.RevokeLost {
		if self.RevokeLost == nil {
			return card, ErrEnclaveSettingsUnavailable
		}
		if err := self.RevokeLost(ctx, card.Target); err != nil {
			return card, err
		}
		original := card.Target
		card, err = self.Card(ctx, enclaveId)
		if err != nil {
			return nil, err
		}
		if card.Target != original {
			return nil, ErrEnclaveSettingsConflict
		}
	}
	if card.Restart || card.Replace {
		if self.StartNext == nil {
			return card, ErrEnclaveSettingsUnavailable
		}
		if err := ctx.Err(); err != nil {
			return card, err
		}
		return card, self.StartNext(ctx, card.Target, card.MakeBeforeBreak)
	}
	return card, nil
}
