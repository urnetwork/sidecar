//go:build !ios_extension && !sidecar_http && !js

// Why an enclave stopped (§9.9, §11.11): the record's cause first, the balance's worked out only where nothing else can
// have stopped the machine, written once by the keeper, and shown on the card after the suspension ends.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One enclave's stop as a device sees it: the record's entries, the account's suspension and what is written.
type testEnclaveStops struct {
	t          *testing.T
	target     EnclaveLifecycleTarget
	device     Id
	guest      Id
	at         time.Time
	view       *protocol.EnclaveView
	entries    []*RecordReadEntry
	suspension *EnclaveAccountSuspension
	entriesErr error
	accountErr error
	writeErr   error
	writes     []EnclaveStopRecord
}

// An enclave stopped at a fixed time, with nothing recorded of it yet.
func newTestEnclaveStops(t *testing.T) *testEnclaveStops {
	at := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	self := &testEnclaveStops{
		t: t, device: testConfigId("sponsor's device"), guest: testConfigId("the enclave"), at: at,
		target:     EnclaveLifecycleTarget{EnclaveId: testConfigId("stopped enclave"), SidecarId: testConfigId("the enclave"), Incarnation: 3},
		suspension: &EnclaveAccountSuspension{Start: at.Add(-time.Minute)},
	}
	self.view = &protocol.EnclaveView{
		EnclaveId: self.target.EnclaveId.Bytes(), Incarnation: 3, State: protocol.EnclaveState_ENCLAVE_STATE_STOPPED,
		StateMs: at.UnixMilli(), Provider: EnclaveProviderCathedral, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
	}
	return self
}

// A reader of the stop over the test's entries and suspension.
func (self *testEnclaveStops) reader() *EnclaveStopReader {
	return &EnclaveStopReader{
		Entries: func(context.Context) ([]*RecordReadEntry, func(Id) bool, error) {
			return self.entries, func(writer Id) bool { return writer == self.device }, self.entriesErr
		},
		Suspension: func(context.Context) (*EnclaveAccountSuspension, error) { return self.suspension, self.accountErr },
		Write: func(ctx context.Context, target EnclaveLifecycleTarget, reason EnclaveStopRecord) error {
			if target != self.target {
				self.t.Errorf("a cause written for %+v", target)
			}
			self.writes = append(self.writes, reason)
			return self.writeErr
		},
		Slack: DefaultEnclaveSettings().BalanceStopSlack,
	}
}

// An entry by writer about the stop, event and cause as EnclaveEntryBody numbers them, runId for a run's.
func (self *testEnclaveStops) entry(writer Id, event uint32, cause uint32, runId *Id) *RecordReadEntry {
	self.t.Helper()
	body := &protocol.EnclaveEntryBody{
		EnclaveId: self.target.EnclaveId.Bytes(), Incarnation: self.target.Incarnation, SidecarId: self.target.SidecarId.Bytes(),
		Provider: EnclaveProviderCathedral, Role: uint32(protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS), Event: event, Cause: cause,
	}
	if runId != nil {
		body.CauseRunId, body.CauseRunTainted = runId.Bytes(), true
	}
	if err := RecordBodyValidate(RecordKindEnclave, body); err != nil {
		self.t.Fatal(err)
	}
	data, err := proto.Marshal(body)
	if err != nil {
		self.t.Fatal(err)
	}
	header := &protocol.RecordHeader{WriterSidecarId: writer.Bytes(), Kind: uint32(RecordKindEnclave), TimeMillis: self.at.UnixMilli(), Tainted: runId != nil}
	return &RecordReadEntry{EntryId: NewId(), Header: &StoredRecordHeader{Header: header}, Body: data, State: RecordEntryLive, Flagged: runId != nil}
}

// A stop is told by what the record says ended it. Only a stop that no record explains, within a suspension of the
// account, is the balance's.
func TestEnclaveStopCauseIsTheRecordsBeforeTheBalances(t *testing.T) {
	runId := testConfigId("a run")
	balance, none := EnclaveStopRecord{Cause: EnclaveStopBalance}, EnclaveStopRecord{}
	cases := []struct {
		name string
		edit func(stops *testEnclaveStops)
		want EnclaveStopRecord
		// the record holds it already
		recorded bool
	}{
		{name: "stopped while the account is suspended", want: balance},
		{name: "stopping", edit: func(stops *testEnclaveStops) { stops.view.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPING }, want: balance},
		{name: "stopped moments before the job suspended the account", edit: func(stops *testEnclaveStops) { stops.suspension.Start = stops.at.Add(time.Minute) }, want: balance},
		{name: "topped up since", edit: func(stops *testEnclaveStops) { stops.suspension.Until = stops.at.Add(time.Minute) }, want: balance},
		{name: "a person's stop", edit: func(stops *testEnclaveStops) {
			stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil))
		}, want: EnclaveStopRecord{Cause: EnclaveStopPerson}, recorded: true},
		{name: "a person's stop after a balance's", edit: func(stops *testEnclaveStops) {
			stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordStop, enclaveRecordBalance, nil),
				stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil))
		}, want: EnclaveStopRecord{Cause: EnclaveStopPerson}, recorded: true},
		{name: "a tainted run's stop", edit: func(stops *testEnclaveStops) {
			stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordStop, recordEnclaveCauseRun, &runId))
		}, want: EnclaveStopRecord{Cause: EnclaveStopRun, RunId: runId, Tainted: true}, recorded: true},
		{name: "a loss", edit: func(stops *testEnclaveStops) {
			stops.view.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
			stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordLost, enclaveRecordLoss, nil))
		}, want: EnclaveStopRecord{Cause: EnclaveStopLoss}, recorded: true},
		{name: "a balance stop recorded in a suspension long over", edit: func(stops *testEnclaveStops) {
			stops.suspension = nil
			stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordStop, enclaveRecordBalance, nil))
		}, want: balance, recorded: true},
		{name: "a balance stop the enclave itself wrote", edit: func(stops *testEnclaveStops) {
			stops.suspension = nil
			stops.entries = append(stops.entries, stops.entry(stops.guest, enclaveRecordStop, enclaveRecordBalance, nil))
		}, want: none},
		{name: "a balance stop a stranger wrote", edit: func(stops *testEnclaveStops) {
			stops.suspension = nil
			stops.entries = append(stops.entries, stops.entry(NewId(), enclaveRecordStop, enclaveRecordBalance, nil))
		}, want: none},
		{name: "a tainted loss", edit: func(stops *testEnclaveStops) {
			stops.view.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
			entry := stops.entry(stops.device, enclaveRecordLost, enclaveRecordLoss, nil)
			entry.Flagged = true
			stops.entries = append(stops.entries, entry)
		}, want: none},
		{name: "a balance stop whose writer's right was not judged", edit: func(stops *testEnclaveStops) {
			stops.suspension = nil
			entry := stops.entry(stops.device, enclaveRecordStop, enclaveRecordBalance, nil)
			entry.Right = RecordEntryRightUnchecked
			stops.entries = append(stops.entries, entry)
		}, want: none},
		{name: "a loss whose writer's right was not judged", edit: func(stops *testEnclaveStops) {
			stops.view.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
			entry := stops.entry(stops.device, enclaveRecordLost, enclaveRecordLoss, nil)
			entry.Right = RecordEntryRightUnchecked
			stops.entries = append(stops.entries, entry)
		}, want: none},
		{name: "a person's stop whose writer's right was not judged", edit: func(stops *testEnclaveStops) {
			entry := stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil)
			entry.Right = RecordEntryRightUnchecked
			stops.entries = append(stops.entries, entry)
		}, want: EnclaveStopRecord{Cause: EnclaveStopPerson}, recorded: true},
		{name: "a stop whose body is not valid", edit: func(stops *testEnclaveStops) {
			stops.suspension = nil
			entry := stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil)
			entry.BodyInvalid = true
			stops.entries = append(stops.entries, entry)
		}, want: none},
		{name: "a loss by the broker's word", edit: func(stops *testEnclaveStops) {
			stops.view.State, stops.view.Failure = protocol.EnclaveState_ENCLAVE_STATE_FAILED, EnclaveFailureLost
		}, want: EnclaveStopRecord{Cause: EnclaveStopLoss}},
		{name: "a balance stop by the broker's word", edit: func(stops *testEnclaveStops) {
			stops.suspension, stops.view.Failure = nil, EnclaveFailureBalance
		}, want: balance},
		{name: "a person's stop before the broker's word on the balance", edit: func(stops *testEnclaveStops) {
			stops.view.Failure = EnclaveFailureBalance
			stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil))
		}, want: EnclaveStopRecord{Cause: EnclaveStopPerson}, recorded: true},
		{name: "the broker's word on the balance beside a stop that is still withheld", edit: func(stops *testEnclaveStops) {
			stops.view.Failure = EnclaveFailureBalance
			entry := stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil)
			entry.State, entry.Body = RecordEntryWithheld, nil
			stops.entries = append(stops.entries, entry)
		}, want: none},
		{name: "the broker's word on the balance and a record that does not read", edit: func(stops *testEnclaveStops) {
			stops.view.Failure, stops.entriesErr = EnclaveFailureBalance, ErrEnclaveSettingsUnavailable
		}, want: none},
		{name: "an operator's hold after a person's stop", edit: func(stops *testEnclaveStops) {
			stops.view.Failure = EnclaveFailureHold
			stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil))
		}, want: EnclaveStopRecord{Cause: EnclaveStopHold}},
		{name: "an operator's hold after a balance's stop", edit: func(stops *testEnclaveStops) {
			stops.view.Failure = EnclaveFailureHold
			stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordStop, enclaveRecordBalance, nil))
		}, want: EnclaveStopRecord{Cause: EnclaveStopHold}},
		{name: "another incarnation's stop", edit: func(stops *testEnclaveStops) {
			stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil))
			stops.view.Incarnation, stops.target.Incarnation = 4, 4
		}, want: balance},
		{name: "running", edit: func(stops *testEnclaveStops) { stops.view.State = protocol.EnclaveState_ENCLAVE_STATE_RUNNING }, want: none},
		{name: "failed with no loss confirmed", edit: func(stops *testEnclaveStops) { stops.view.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED }, want: none},
		{name: "a machine the person's own cloud bills", edit: func(stops *testEnclaveStops) { stops.view.Provider = EnclaveProviderGcp }, want: none},
		{name: "an account never seen suspended", edit: func(stops *testEnclaveStops) { stops.suspension = nil }, want: none},
		{name: "stopped before the account was suspended", edit: func(stops *testEnclaveStops) { stops.suspension.Start = stops.at.Add(time.Hour) }, want: none},
		{name: "a suspension whose start is not known", edit: func(stops *testEnclaveStops) { stops.suspension.Start = time.Time{} }, want: none},
		{name: "stopped after the account was paid", edit: func(stops *testEnclaveStops) {
			stops.suspension = &EnclaveAccountSuspension{Start: stops.at.Add(-3 * time.Hour), Until: stops.at.Add(-2 * time.Hour)}
		}, want: none},
		{name: "a stop whose writer still holds its body", edit: func(stops *testEnclaveStops) {
			entry := stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil)
			entry.State, entry.Body = RecordEntryWithheld, nil
			stops.entries = append(stops.entries, entry)
		}, want: none},
		{name: "an unread entry from before the suspension", edit: func(stops *testEnclaveStops) {
			entry := stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil)
			entry.State, entry.Body, entry.Header.Header.TimeMillis = RecordEntryWithheld, nil, stops.at.Add(-time.Hour).UnixMilli()
			stops.entries = append(stops.entries, entry)
		}, want: balance},
		{name: "a record that does not read", edit: func(stops *testEnclaveStops) { stops.entriesErr = ErrEnclaveSettingsUnavailable }, want: none},
		{name: "an account that does not read", edit: func(stops *testEnclaveStops) { stops.accountErr = errors.New("no answer") }, want: none},
		{name: "another enclave's view", edit: func(stops *testEnclaveStops) { stops.view.EnclaveId = NewId().Bytes() }, want: none},
	}
	for _, c := range cases {
		stops := newTestEnclaveStops(t)
		if c.edit != nil {
			c.edit(stops)
		}
		reader := stops.reader()
		if got, recorded := reader.read(t.Context(), stops.target.EnclaveId, stops.target.Incarnation, stops.view); got != c.want || recorded != c.recorded {
			t.Errorf("%s: %+v recorded %t, want %+v %t", c.name, got, recorded, c.want, c.recorded)
		}
		// only a balance the record does not say yet is written, and once
		written := []EnclaveStopRecord(nil)
		if c.want == balance && !c.recorded {
			written = append(written, balance)
		}
		for range 2 {
			if err := reader.recordBalance(t.Context(), stops.target, stops.view); err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
		}
		if !slices.Equal(stops.writes, written) {
			t.Errorf("%s: wrote %+v, want %+v", c.name, stops.writes, written)
		}
	}
	// a write that failed is made again
	stops := newTestEnclaveStops(t)
	reader := stops.reader()
	stops.writeErr = errors.New("the writer is not ready")
	if err := reader.recordBalance(t.Context(), stops.target, stops.view); err == nil {
		t.Error("a failed write answered nothing")
	}
	stops.writeErr = nil
	if err := reader.recordBalance(t.Context(), stops.target, stops.view); err != nil || len(stops.writes) != 2 {
		t.Errorf("the write again: %v, %d writes", err, len(stops.writes))
	}
}

// While an operator holds the network's compute no keeper starts a room and no Start is offered, funded or not. When the
// hold ends the person may start it, and nothing does so by itself.
func TestEnclaveHoldStartsNothing(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
	world.facts.Revoked, world.facts.BalanceReady = true, true
	stops := newTestEnclaveStops(t)
	stops.view.Failure = EnclaveFailureHold
	for _, recorded := range [][]*RecordReadEntry{nil, {stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil)},
		{stops.entry(stops.device, enclaveRecordStop, enclaveRecordBalance, nil)}} {
		stops.entries = recorded
		world.facts.Stop = stops.reader().Stop(t.Context(), stops.target.EnclaveId, stops.target.Incarnation, stops.view)
		card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
		if err != nil || card.Stop.Cause != EnclaveStopHold || card.CanStart || card.Restart || len(world.effects) != 0 {
			t.Fatalf("held after %d recorded stops: %+v, %v, %v", len(recorded), card, world.effects, err)
		}
	}
	stops.view.Failure, stops.entries, stops.suspension = "", nil, nil
	world.facts.Stop = stops.reader().Stop(t.Context(), stops.target.EnclaveId, stops.target.Incarnation, stops.view)
	card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
	if err != nil || card.Stop.Cause != "" || !card.CanStart || card.Restart || len(world.effects) != 0 {
		t.Fatalf("after the hold: %+v, %v, %v", card, world.effects, err)
	}
}

// The newest suspension the balance's reads saw, in version order, by the times the broker answers and not the reads':
// a device that reads rarely still knows when it began and ended.
func TestComputeLowTrackerKeepsTheNewestSuspension(t *testing.T) {
	tracker := &computeLowTracker{}
	at := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	minute := func(minutes int) time.Time { return at.Add(time.Duration(minutes) * time.Minute) }
	read := func(state ComputeAccountState, version uint64, since time.Time, minutes int) {
		tracker.apply(&ComputeBalance{State: state, Version: version, stateTime: since}, minute(minutes))
	}
	want := func(label string, suspension *EnclaveAccountSuspension) {
		t.Helper()
		got := tracker.lastSuspension()
		if (got == nil) != (suspension == nil) || got != nil && (!got.Start.Equal(suspension.Start) || !got.Until.Equal(suspension.Until)) {
			t.Errorf("%s: %+v, want %+v", label, got, suspension)
		}
	}
	read(ComputeAccountStateGrace, 2, minute(0), 5)
	want("before any", nil)
	read(ComputeAccountStateSuspended, 4, minute(7), 60)
	read(ComputeAccountStateActive, 3, minute(6), 61)
	read(ComputeAccountStateSuspended, 5, minute(7), 65)
	want("while it lasts", &EnclaveAccountSuspension{Start: minute(7)})
	read(ComputeAccountStateActive, 6, minute(70), 600)
	read(ComputeAccountStateActive, 7, minute(70), 700)
	want("once paid", &EnclaveAccountSuspension{Start: minute(7), Until: minute(70)})
	read(ComputeAccountStateSuspended, 8, minute(710), 800)
	want("the next one", &EnclaveAccountSuspension{Start: minute(710)})
	read(ComputeAccountStateSuspended, 11, minute(900), 1000)
	want("one after a payment no read saw", &EnclaveAccountSuspension{Start: minute(900)})
	read(ComputeAccountStateLow, 12, time.Time{}, 1100)
	want("paid with no time answered", &EnclaveAccountSuspension{Start: minute(900), Until: minute(1100)})
}

// The keeper's pass writes the balance to the record while the account is suspended, shows it, and restarts only once
// the account pays; a failure keeps following the provider's proof, whatever the record says.
func TestEnclaveKeeperRecordsABalanceStop(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	stops := newTestEnclaveStops(t)
	view := world.facts.View
	view.State, view.StateMs = protocol.EnclaveState_ENCLAVE_STATE_STOPPED, stops.at.UnixMilli()
	world.facts.Revoked = true
	card, err := world.keeper.Card(t.Context(), world.enclaveId)
	if err != nil || card.Stop.Cause != "" {
		t.Fatalf("the source's own observation: %+v %v", card, err)
	}
	stops.target = card.Target
	controls := &EnclaveLifecycle{Store: world.keeper.Store, Keeper: world.keeper}
	(&EnclaveProvisioner{store: world.keeper.Store, lifecycle: controls, stops: stops.reader()}).bindLifecycle()
	keeper := controls.Keeper
	for range 2 {
		card, err = keeper.Housekeep(t.Context(), world.enclaveId)
		if err != nil || card.Stop != (EnclaveStopRecord{Cause: EnclaveStopBalance}) || card.Restart || len(world.effects) != 0 {
			t.Fatalf("while suspended: %+v %v, %v", card, err, world.effects)
		}
	}
	if !slices.Equal(stops.writes, []EnclaveStopRecord{{Cause: EnclaveStopBalance}}) {
		t.Fatalf("wrote %+v", stops.writes)
	}
	// the account pays again, by a clock days behind the broker's, and the record does not show the write yet
	stops.suspension.Until = stops.at.Add(-24 * time.Hour)
	world.facts.BalanceReady = true
	if card, err = keeper.Card(t.Context(), world.enclaveId); err != nil || !card.Restart || card.Stop.Cause != EnclaveStopBalance {
		t.Fatalf("once paid: %+v %v", card, err)
	}
	stops.entries = append(stops.entries, stops.entry(stops.device, enclaveRecordStop, enclaveRecordPerson, nil))
	if card, err = keeper.Card(t.Context(), world.enclaveId); err != nil || card.Restart || card.Stop.Cause != EnclaveStopPerson {
		t.Fatalf("a person's stop read later: %+v %v", card, err)
	}
	view.State, world.facts.ProviderLost, world.facts.Revoked = protocol.EnclaveState_ENCLAVE_STATE_FAILED, true, false
	if card, err = keeper.Card(t.Context(), world.enclaveId); err != nil || !card.RevokeLost || card.Stop.Cause != EnclaveStopLoss {
		t.Fatalf("a confirmed loss: %+v %v", card, err)
	}
}

// The card of a stopped enclave carries the cause beside the broker's view, which has none; reading it writes nothing.
func TestEnclaveCardShowsTheStopCause(t *testing.T) {
	stops := newTestEnclaveStops(t)
	body, err := proto.Marshal(stops.view)
	if err != nil {
		t.Fatal(err)
	}
	host := &EnclaveProvisioner{stops: stops.reader(), client: newTestEnclaveClient(t, testEnclaveClientBrokerUrl,
		&testComputeCredentials{tokens: []string{"synthetic-compute-token"}},
		func(*http.Request) (*http.Response, error) {
			return testEnclaveClientReply(http.StatusOK, "application/x-protobuf", body), nil
		})}
	inspection, err := enclaveInspect(t.Context(), host, stops.target.EnclaveId, stops.target.Incarnation)
	if err != nil || inspection.StopCause != string(EnclaveStopBalance) || !proto.Equal(inspection.View, stops.view) {
		t.Fatalf("the card reads %+v %v", inspection, err)
	}
	if len(stops.writes) != 0 {
		t.Fatalf("reading a card wrote %+v", stops.writes)
	}
	// a host that says a cause itself, and one that knows none, are shown as they answer
	for _, cause := range []string{string(EnclaveStopPerson), ""} {
		source := &testEnclaveInspection{observed: &EnclaveInspection{View: stops.view, StopCause: cause}}
		if inspection, err := enclaveInspect(t.Context(), source, stops.target.EnclaveId, stops.target.Incarnation); err != nil || inspection.StopCause != cause {
			t.Errorf("cause %q reads %+v %v", cause, inspection, err)
		}
	}
}
