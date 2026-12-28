//go:build !ios_extension && !sidecar_http

// Why an enclave's incarnation stopped, as its sponsor's own devices know it (DESIGN-COMPUTE §9.9, §11.11): what its
// card says and what the keeper asks before it restarts one. The broker's view never says who stopped it (EnclaveView),
// so a device reads that where the design keeps it, in the member's record, and works out the stops no device of the
// member asks for:
//
//	a person, a run    written by the device that asks, before it asks the broker (EnclaveLifecycle.stopReviewed)
//	a loss             written by the keeper at a confirmed one (EnclaveKeeper.Housekeep)
//	the balance        a machine URnetwork bills for that the broker says the balance ended, or that entered stopping or
//	                   stopped within the newest suspension of the account this device read, with no other cause in a
//	                   record read whole. The keeper's pass writes it, so the card says so after the suspension ends, on
//	                   every device of the member
//	a hold             the broker's own word that an operator paused the network's compute, which stands before every
//	                   other cause while it lasts: nothing starts then, whoever stopped the machine
//
// A cause no one can show stays unsaid: a record or an account that does not read, or a machine that stopped while the
// account paid, gives none, and an enclave stopped for no known cause waits for the person as before.

package sidecar

import (
	"bytes"
	"context"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The newest suspension of the network's account that this device's reads saw (§9.9), in the broker's time, as the
// stops it is set against are.
type EnclaveAccountSuspension struct {
	// When the account was suspended; zero where the balance's answer names no time.
	Start time.Time
	// When the account entered the state the first read after it answered, or that read's own time where the answer
	// names none; zero while it lasts.
	Until time.Time
}

// Whether an incarnation that entered its state at entered stopped within it, give or take slack: the job that suspends
// an account follows the stop, and a read's own time differs from the broker's. A suspension whose start is not known
// holds nothing, since every stop the enclave ever had would fall within it, an administrator's or a lost region's too.
func (self *EnclaveAccountSuspension) holds(entered time.Time, slack time.Duration) bool {
	return !self.Start.IsZero() && !entered.Before(self.Start.Add(-slack)) &&
		(self.Until.IsZero() || !entered.After(self.Until.Add(slack)))
}

// The causes' reader over one member's record and account. Safe for concurrent use.
type EnclaveStopReader struct {
	// The member's enclave entries, whole and verified, and whether each one's writer is an ordinary device of theirs;
	// an error where the record does not read whole.
	Entries func(ctx context.Context) ([]*RecordReadEntry, func(writer Id) bool, error)
	// The newest suspension this device read, the account asked now; nil where it saw none.
	Suspension func(ctx context.Context) (*EnclaveAccountSuspension, error)
	// Writes one cause to the record (EnclaveRecorder.Stop).
	Write func(ctx context.Context, target EnclaveLifecycleTarget, reason EnclaveStopRecord) error
	// Whether the account can pay for a start now; nil never says so.
	Funded func(ctx context.Context) bool
	// See EnclaveSettings.BalanceStopSlack.
	Slack time.Duration

	stateLock sync.Mutex
	// The balance stops this device writes, true once written: a read of the record may not show its own spooled entry yet.
	written map[enclaveStopKey]bool
}

// One incarnation, as the stops are remembered.
type enclaveStopKey struct {
	enclaveId   Id
	incarnation uint64
}

// The cause of the stop view shows, empty where none is known. An incarnation that did not stop has none.
func (self *EnclaveStopReader) Stop(ctx context.Context, enclaveId Id, incarnation uint64, view *protocol.EnclaveView) EnclaveStopRecord {
	stop, _ := self.read(ctx, enclaveId, incarnation, view)
	return stop
}

// The cause, and whether the record holds it already.
func (self *EnclaveStopReader) read(ctx context.Context, enclaveId Id, incarnation uint64, view *protocol.EnclaveView) (EnclaveStopRecord, bool) {
	if self == nil || !bytes.Equal(view.GetEnclaveId(), enclaveId.Bytes()) || view.GetIncarnation() != incarnation {
		return EnclaveStopRecord{}, false
	}
	switch view.GetState() {
	case protocol.EnclaveState_ENCLAVE_STATE_STOPPING, protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_FAILED:
	default:
		return EnclaveStopRecord{}, false
	}
	if view.GetFailure() == EnclaveFailureHold {
		return EnclaveStopRecord{Cause: EnclaveStopHold}, false
	}
	entries, own, err := self.Entries(ctx)
	if err != nil {
		return EnclaveStopRecord{}, false
	}
	recorded := enclaveRecordedStopOf(entries, own, enclaveId, incarnation)
	if recorded.Stop.Cause != "" {
		return recorded.Stop, true
	}
	if view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_FAILED && view.GetFailure() == EnclaveFailureLost {
		return EnclaveStopRecord{Cause: EnclaveStopLoss}, false
	}
	// any other failure is the provider's to show, never the balance's, and the person's own cloud bills them itself
	if view.GetState() == protocol.EnclaveState_ENCLAVE_STATE_FAILED || EnclaveCloudKnown(view.GetProvider()) || view.GetStateMs() <= 0 {
		return EnclaveStopRecord{}, false
	}
	if self.wrote(enclaveStopKey{enclaveId: enclaveId, incarnation: incarnation}) {
		return EnclaveStopRecord{Cause: EnclaveStopBalance}, true
	}
	if view.GetFailure() == EnclaveFailureBalance {
		// an entry of this incarnation's time that doesn't read may be a person's or a run's stop of it
		if !recorded.Unread.IsZero() && !recorded.Unread.Before(time.UnixMilli(view.GetCreatedMs()).Add(-self.Slack)) {
			return EnclaveStopRecord{}, false
		}
		return EnclaveStopRecord{Cause: EnclaveStopBalance}, false
	}
	suspension, err := self.Suspension(ctx)
	if err != nil || suspension == nil || !suspension.holds(time.UnixMilli(view.GetStateMs()), self.Slack) {
		return EnclaveStopRecord{}, false
	}
	if !recorded.Unread.IsZero() && !recorded.Unread.Before(suspension.Start.Add(-self.Slack)) {
		// an entry written since the suspension began, which may be a person's or a run's stop
		return EnclaveStopRecord{}, false
	}
	return EnclaveStopRecord{Cause: EnclaveStopBalance}, false
}

// Whether this device wrote the balance as key's cause.
func (self *EnclaveStopReader) wrote(key enclaveStopKey) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.written[key]
}

// Writes the balance as target's cause, once, where that is what stopped it and the record does not say so yet.
func (self *EnclaveStopReader) recordBalance(ctx context.Context, target EnclaveLifecycleTarget, view *protocol.EnclaveView) error {
	stop, recorded := self.read(ctx, target.EnclaveId, target.Incarnation, view)
	if recorded || stop.Cause != EnclaveStopBalance {
		return nil
	}
	key := enclaveStopKey{enclaveId: target.EnclaveId, incarnation: target.Incarnation}
	claimed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, writing := self.written[key]; writing {
			return false
		}
		if self.written == nil {
			self.written = map[enclaveStopKey]bool{}
		}
		self.written[key] = false
		return true
	}()
	if !claimed {
		return nil
	}
	err := self.Write(ctx, target, stop)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		delete(self.written, key)
		return err
	}
	self.written[key] = true
	return nil
}

// What the member's record says of one incarnation's stop.
type enclaveRecordedStop struct {
	// Empty where no entry names one.
	Stop EnclaveStopRecord
	// The time of the newest enclave entry whose body does not read here, as one its writer still holds: it may name
	// this stop. Zero for none.
	Unread time.Time
}

// An enclave entry's body, nil where it does not read here.
func enclaveEntryBodyOf(entry *RecordReadEntry) *protocol.EnclaveEntryBody {
	body := &protocol.EnclaveEntryBody{}
	if entry.State != RecordEntryLive || entry.BodyInvalid || entry.BodyGeneric || len(entry.Body) == 0 ||
		proto.Unmarshal(entry.Body, body) != nil || RecordBodyValidate(RecordKindEnclave, body) != nil {
		return nil
	}
	return body
}

// The cause the entries hold for one incarnation. A person's or a run's stop outranks every other, since it keeps the
// enclave stopped (§11.11), a tainted run's among them, and a loss outranks the balance. The balance and a loss count
// only from an ordinary device of the member's: an enclave's agents write to the same vault, and never say either. They
// count only where that device's right was judged too, since both let the enclave start again, while a stop nobody could
// judge still stops it (record_unchecked.go).
func enclaveRecordedStopOf(entries []*RecordReadEntry, own func(writer Id) bool, enclaveId Id, incarnation uint64) enclaveRecordedStop {
	recorded := enclaveRecordedStop{}
	rank := 0
	for _, entry := range entries {
		if !entry.matchesKind([]RecordKind{RecordKindEnclave}) || entry.State.KeyGone() {
			continue
		}
		header := entry.Header.Header
		body := enclaveEntryBodyOf(entry)
		if body == nil {
			if at := time.UnixMilli(header.GetTimeMillis()); recorded.Unread.Before(at) {
				recorded.Unread = at
			}
			continue
		}
		if !bytes.Equal(body.GetEnclaveId(), enclaveId.Bytes()) || body.GetIncarnation() != incarnation {
			continue
		}
		writer, err := IdFromBytes(header.GetWriterSidecarId())
		device := err == nil && own(writer) && !entry.Flagged && entry.Right == RecordEntryRightJudged
		stop, order := EnclaveStopRecord{}, 0
		switch {
		case body.GetEvent() == enclaveRecordStop && body.GetCause() == enclaveRecordPerson:
			stop, order = EnclaveStopRecord{Cause: EnclaveStopPerson}, 3
		case body.GetEvent() == enclaveRecordStop && body.GetCause() == recordEnclaveCauseRun:
			runId, _ := IdFromBytes(body.GetCauseRunId())
			stop, order = EnclaveStopRecord{Cause: EnclaveStopRun, RunId: runId, Tainted: body.GetCauseRunTainted()}, 3
		case body.GetEvent() == enclaveRecordLost && device:
			stop, order = EnclaveStopRecord{Cause: EnclaveStopLoss}, 2
		case body.GetEvent() == enclaveRecordStop && body.GetCause() == enclaveRecordBalance && device:
			stop, order = EnclaveStopRecord{Cause: EnclaveStopBalance}, 1
		}
		if rank < order {
			recorded.Stop, rank = stop, order
		}
	}
	return recorded
}

// A host that knows why an enclave stopped, beside the view it shows of it.
type enclaveStopExplainer interface {
	explainStop(ctx context.Context, enclaveId Id, incarnation uint64, view *protocol.EnclaveView) EnclaveStopCause
}

var _ enclaveStopExplainer = (*EnclaveProvisioner)(nil)

// The cause of the stop view shows, as the stop reader finds it.
func (self *EnclaveProvisioner) explainStop(ctx context.Context, enclaveId Id, incarnation uint64, view *protocol.EnclaveView) EnclaveStopCause {
	return self.stops.Stop(ctx, enclaveId, incarnation, view).Cause
}

// What a card shows of one incarnation: inspector's answer, with the cause of a stop where the host knows one and the
// answer leaves it out.
func enclaveInspect(ctx context.Context, inspector EnclaveInspector, enclaveId Id, incarnation uint64) (*EnclaveInspection, error) {
	inspection, err := inspector.InspectEnclave(ctx, enclaveId, incarnation)
	explainer, ok := inspector.(enclaveStopExplainer)
	if err != nil || inspection == nil || inspection.StopCause != "" || !ok {
		return inspection, err
	}
	explained := *inspection
	explained.StopCause = string(explainer.explainStop(ctx, enclaveId, incarnation, inspection.View))
	return &explained, ctx.Err()
}

// Has keeper answer each stop's cause where its observation leaves it out, with whether the account that a balance's stop
// waits for pays again, and write the balance's to the record as it keeps house. The keeper must not be in use yet. An
// observed failure stays as it is but for a hold, under which nothing starts: its revocation and its restart follow the
// provider's proof alone (EnclaveKeeper.Card).
func (self *EnclaveStopReader) Explain(keeper *EnclaveKeeper) {
	keeper.recordBalance = self.recordBalance
	observe := keeper.Observe
	if observe == nil {
		return
	}
	keeper.Observe = func(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error) {
		facts, err := observe(ctx, target)
		if err != nil || facts == nil || facts.Stop != (EnclaveStopRecord{}) ||
			facts.View.GetState() == protocol.EnclaveState_ENCLAVE_STATE_FAILED && facts.View.GetFailure() != EnclaveFailureHold {
			return facts, err
		}
		explained := *facts
		explained.Stop = self.Stop(ctx, target.EnclaveId, target.Incarnation, facts.View)
		if explained.Stop.Cause == EnclaveStopBalance && !explained.BalanceReady && self.Funded != nil {
			explained.BalanceReady = self.Funded(ctx)
		}
		return &explained, ctx.Err()
	}
}

// The reader over this device's own record and account.
func (self *Sidecar) EnclaveStopReader(store *EnclaveSettingsStore) (*EnclaveStopReader, error) {
	recorder, err := self.EnclaveRecorder(store)
	if err != nil {
		return nil, err
	}
	if self.settings == nil || self.settings.Enclave == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	return &EnclaveStopReader{
		Entries: func(ctx context.Context) ([]*RecordReadEntry, func(writer Id) bool, error) {
			return self.enclaveEntries(ctx, store)
		},
		Suspension: self.enclaveAccountSuspension,
		Write:      recorder.Stop,
		Funded:     self.enclaveBalanceReady,
		Slack:      self.settings.Enclave.BalanceStopSlack,
	}, nil
}

// Whether the network has credit for a start now.
func (self *Sidecar) enclaveBalanceReady(ctx context.Context) bool {
	compute, err := self.ComputeClient()
	if err != nil {
		return false
	}
	balance, err := compute.Balance(ctx)
	return err == nil && balance.State.CanPay() && 0 < balance.BalanceNanoUsd
}

// Every enclave entry of the member's vault with its body, read to the vault's newest.
func (self *Sidecar) enclaveEntries(ctx context.Context, store *EnclaveSettingsStore) ([]*RecordReadEntry, func(writer Id) bool, error) {
	place, err := store.place()
	if err != nil {
		return nil, nil, err
	}
	record, err := self.Record()
	if err != nil {
		return nil, nil, err
	}
	if err := record.reader.Sync(ctx, place.vaultId); err != nil {
		return nil, nil, err
	}
	if _, err := record.reader.FetchBodies(ctx, place.vaultId, func(entry *RecordReadEntry) bool {
		return entry.Kind() == RecordKindEnclave
	}); err != nil {
		return nil, nil, err
	}
	entries, complete := record.reader.enclaveEntriesWhole(place.vaultId)
	if !complete {
		return nil, nil, ErrEnclaveSettingsUnavailable
	}
	state, err := self.verifiedConfigState()
	if err != nil || state == nil {
		return nil, nil, ErrEnclaveSettingsUnavailable
	}
	return entries, func(writer Id) bool {
		row := state.SidecarRow(writer)
		memberId, _ := configRowMember(row)
		return configRowMemberDevice(row) && memberId == place.memberId
	}, nil
}
