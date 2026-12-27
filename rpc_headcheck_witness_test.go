// witnessed_at and the revoker on a fake clock: the 24 h alarm once per lapse and again after the next
// witness, a refresh only for the pin compared, and a revocation this device signed asked about each
// HeadCheckUnwitnessedInterval, alarmed at an hour, and cleared by a standing peer at or past it.

package sidecar

import (
	"bytes"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Reconciles message from peerId and ends the exchange, answering its witness.
func (self *testHeadStop) exchange(peerId Id, message headCheckMessage) *headCheckWitness {
	self.t.Helper()
	step, err := self.stop.reconcile(peerId, message)
	if err != nil {
		self.t.Fatal(err)
	}
	return self.stop.witness(peerId, message, step.forked)
}

func TestHeadStopAlarmsUnwitnessedAt24Hours(t *testing.T) {
	fixture := newTestHeadStop(t)
	fixture.advance(24*time.Hour-time.Minute, false)
	fixture.noAlarm()
	fixture.advance(time.Minute, true)
	alarm := fixture.alarm()
	if alarm.HeadAlarm != SidecarHeadAlarmUnwitnessed || alarm.SidecarId != nil ||
		!bytes.Equal(alarm.Evidence[0], headCheckEvidence(testMainChain.pin(10))) || len(alarm.Evidence[1]) != 0 {
		t.Fatalf("alarm %+v", alarm)
	}
	// once per lapse
	fixture.advance(48*time.Hour, false)
	fixture.noAlarm()
	// a witness re-arms it, 24 h from then, with the pin it witnessed as evidence
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	fixture.advance(24*time.Hour-time.Minute, false)
	fixture.noAlarm()
	fixture.advance(time.Minute, true)
	alarm = fixture.alarm()
	if alarm.HeadAlarm != SidecarHeadAlarmUnwitnessed || !bytes.Equal(alarm.Evidence[1], headCheckEvidence(testMainChain.pin(10))) {
		t.Fatalf("alarm %+v", alarm)
	}
}

// A sleeping phone is worth waking from 12 h without a witness, half of the alarm's time, and a witness ends it.
func TestHeadStopWakesAPhoneFromHalfOfTheAlarmsTime(t *testing.T) {
	fixture := newTestHeadStop(t)
	due := func(want bool) {
		t.Helper()
		if (fixture.stop.takeSummons(NewId(), fixture.clock.Now()) == headStopSummonsDue) != want {
			t.Fatalf("a wake due %v", !want)
		}
	}
	fixture.advance(12*time.Hour-time.Minute, false)
	due(false)
	fixture.advance(time.Minute, false)
	due(true)
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	due(false)
	fixture.advance(12*time.Hour, false)
	due(true)
	fixture.noAlarm()
}

// A device that was off or asleep as its alarm came due compares first: the alarm waits one HeadCheckInterval, a witness
// in it raises none, and one that finds no witness alarms as it ends.
func TestHeadStopComparesBeforeItAlarmsAfterAnAbsence(t *testing.T) {
	interval := DefaultSidecarProtocolSettings().HeadCheckInterval
	fixture := newTestHeadStop(t)
	fixture.advance(30*24*time.Hour, true)
	fixture.noAlarm()
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	fixture.advance(interval, false)
	fixture.noAlarm()

	fixture.advance(30*24*time.Hour, true)
	fixture.noAlarm()
	fixture.advance(interval-time.Minute, false)
	fixture.noAlarm()
	fixture.advance(time.Minute, true)
	if alarm := fixture.alarm(); alarm.HeadAlarm != SidecarHeadAlarmUnwitnessed {
		t.Fatalf("alarm %+v", alarm)
	}
}

// A device that is never open for a whole HeadCheckInterval, as a phone's app, still alarms: a lapse has one wait, which
// a restart and a sleep neither begin again nor lengthen, and a clock that went back leaves it one interval long.
func TestHeadStopAlarmsOnADeviceOpenOnlyBriefly(t *testing.T) {
	interval := DefaultSidecarProtocolSettings().HeadCheckInterval
	fixture := newTestHeadStop(t)
	restart := func(after time.Duration) {
		t.Helper()
		fixture.stop.Close()
		fixture.clock.Advance(after)
		fixture.open()
	}
	restart(30 * time.Hour)
	fixture.noAlarm()
	restart(interval / 2)
	fixture.noAlarm()
	restart(24 * time.Hour)
	if alarm := fixture.alarm(); alarm.HeadAlarm != SidecarHeadAlarmUnwitnessed {
		t.Fatalf("alarm %+v", alarm)
	}
	restart(24 * time.Hour)
	fixture.noAlarm()

	// a witness ends the lapse, and the next has a wait of its own, over which the device sleeps
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	fixture.advance(30*time.Hour, true)
	fixture.noAlarm()
	fixture.advance(24*time.Hour, true)
	if alarm := fixture.alarm(); alarm.HeadAlarm != SidecarHeadAlarmUnwitnessed {
		t.Fatalf("alarm %+v", alarm)
	}

	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	fixture.advance(1000*time.Hour, true)
	fixture.noAlarm()
	restart(-100 * time.Hour)
	fixture.noAlarm()
	fixture.advance(interval, true)
	if alarm := fixture.alarm(); alarm.HeadAlarm != SidecarHeadAlarmUnwitnessed {
		t.Fatalf("alarm %+v", alarm)
	}
}

func TestHeadStopWitnessRefreshesOnlyWhatItCompared(t *testing.T) {
	fixture := newTestHeadStop(t)
	// a peer behind refreshes nothing
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(8))) != nil || !fixture.stop.WitnessedAt().IsZero() {
		t.Fatal("a peer behind witnessed")
	}
	// a suspended peer at this device's pin refreshes nothing either
	fixture.device.peers[testHeadPeerB] = HeadCheckPeer{Admitted: true, Suspended: true}
	if fixture.exchange(testHeadPeerB, fixture.device.message(testMainChain.pin(10))) != nil || !fixture.stop.WitnessedAt().IsZero() {
		t.Fatal("a suspended peer witnessed")
	}
	fixture.advance(time.Hour, false)
	witness := fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10)))
	if witness == nil || !headCheckPinEqual(witness.pin, testMainChain.pin(10)) {
		t.Fatalf("witness %+v", witness)
	}
	if want := testHeadStart.Add(time.Hour); !fixture.stop.WitnessedAt().Equal(want) {
		t.Fatalf("witnessed_at %v, want %v", fixture.stop.WitnessedAt(), want)
	}
}

// An exchange is a sign of its peer whatever it compared (§11.13's status row): a peer behind is seen, one this device
// had no exchange with is not.
func TestHeadStopKnowsWhenAPeerWasLastSeen(t *testing.T) {
	fixture := newTestHeadStop(t)
	if at, seen := fixture.stop.PeerSeenAt(testHeadPeer); seen {
		t.Fatalf("a peer seen at %v before any exchange", at)
	}
	fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(8)))
	fixture.advance(time.Hour, false)
	fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(8)))
	if at, seen := fixture.stop.PeerSeenAt(testHeadPeer); !seen || !at.Equal(testHeadStart.Add(time.Hour)) || !fixture.stop.WitnessedAt().IsZero() {
		t.Fatalf("the peer was seen %t at %v", seen, at)
	}
	if _, seen := fixture.stop.PeerSeenAt(testHeadPeerB); seen {
		t.Fatal("a peer with no exchange was seen")
	}
}

func TestHeadStopRevokerRetriesAlarmsAndClears(t *testing.T) {
	fixture := newTestHeadStop(t)
	fixture.device.follow(testMainChain, 1, 15)
	fixture.stop.TrackRevocation(12)
	// asked for at once, then each HeadCheckUnwitnessedInterval
	<-fixture.rounds
	if positions := fixture.stop.UnwitnessedRevocations(); len(positions) != 1 || positions[0] != 12 {
		t.Fatalf("positions %v", positions)
	}
	for range 5 {
		fixture.advance(10*time.Minute, true)
		<-fixture.rounds
		fixture.noAlarm()
	}
	// an hour unwitnessed alarms, with the revocation's position and this device's pin
	fixture.advance(10*time.Minute, true)
	<-fixture.rounds
	alarm := fixture.alarm()
	if alarm.HeadAlarm != SidecarHeadAlarmUnwitnessed ||
		!bytes.Equal(alarm.Evidence[0], headCheckEvidence(&bridge.AuthPin{Version: 12})) || !bytes.Equal(alarm.Evidence[1], headCheckEvidence(testMainChain.pin(15))) {
		t.Fatalf("alarm %+v", alarm)
	}
	// a peer short of it, and a revoked one past it, hold nothing that clears it
	fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(11)))
	fixture.device.peers[testHeadPeerC] = HeadCheckPeer{Admitted: true, Revoked: true}
	fixture.stop.witness(testHeadPeerC, fixture.device.message(testMainChain.pin(15)), false)
	if len(fixture.stop.UnwitnessedRevocations()) != 1 {
		t.Fatal("cleared by a peer that does not hold it")
	}
	// a standing peer at or past it clears it, and the rounds stop
	fixture.exchange(testHeadPeerB, fixture.device.message(testMainChain.pin(13)))
	if positions := fixture.stop.UnwitnessedRevocations(); len(positions) != 0 {
		t.Fatalf("positions %v", positions)
	}
	fixture.advance(10*time.Minute, false)
	select {
	case <-fixture.rounds:
		t.Fatal("a round asked for after the revocation was witnessed")
	default:
	}
}

func TestHeadStopTracksARevocationOnce(t *testing.T) {
	fixture := newTestHeadStop(t)
	fixture.stop.TrackRevocation(12)
	fixture.stop.TrackRevocation(12)
	<-fixture.rounds
	select {
	case <-fixture.rounds:
		t.Fatal("asked twice")
	default:
	}
	if positions := fixture.stop.UnwitnessedRevocations(); len(positions) != 1 {
		t.Fatalf("positions %v", positions)
	}
}

// The bound counts the time a device slept: a laptop open for an hour in three days stops sealing in shared groups at
// the bound, as one that never slept does, and a witness ends the stop.
func TestHeadStopBoundCountsTheTimeADeviceSlept(t *testing.T) {
	fixture := newTestHeadStop(t)
	set := func(now time.Time) {
		fixture.quiesce()
		fixture.clock.stateLock.Lock()
		defer fixture.clock.stateLock.Unlock()
		fixture.clock.now = now
	}
	// from here on the clock reads as a process's does, with its own clock's reading beside the wall's
	witnessed := time.Now()
	set(witnessed)
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	set(testClockSlept(t, witnessed, time.Hour, WitnessBoundDefaultHours*time.Hour-2*time.Hour))
	if cause := fixture.cause(testHeadSharedGroup); cause != "" {
		t.Fatalf("stopped for %s an hour before the bound", cause)
	}
	set(testClockSlept(t, witnessed, time.Hour, WitnessBoundDefaultHours*time.Hour-time.Hour))
	if cause := fixture.cause(testHeadSharedGroup); cause != HeadStopUnwitnessed {
		t.Fatalf("cause %q at the bound, with most of it slept", cause)
	}
	if cause := fixture.cause(testHeadOwnGroup); cause != "" {
		t.Fatalf("an own group stopped for %s", cause)
	}
	// the wall clock set back while the process runs takes nothing off what it has counted
	set(testClockSlept(t, witnessed, WitnessBoundDefaultHours*time.Hour, -48*time.Hour))
	if cause := fixture.cause(testHeadSharedGroup); cause != HeadStopUnwitnessed {
		t.Fatalf("cause %q at the bound, the wall clock set back since", cause)
	}
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	if cause := fixture.cause(testHeadSharedGroup); cause != "" {
		t.Fatalf("stopped for %s after a witness", cause)
	}
}

// A witness stamped by a clock a year ahead, set right since, holds neither the stop nor an alarm back for that year:
// each counts from when the state first ran on the right clock, and a restart begins none of them again.
func TestHeadStopCountsFromNowOnceTheClockIsSetBack(t *testing.T) {
	ahead := 365 * 24 * time.Hour
	fixture := newTestHeadStop(t)
	restart := func(after time.Duration) {
		t.Helper()
		fixture.stop.Close()
		fixture.clock.Advance(after)
		fixture.open()
	}
	restart(ahead)
	fixture.noAlarm()
	if fixture.exchange(testHeadPeer, fixture.device.message(testMainChain.pin(10))) == nil {
		t.Fatal("no witness")
	}
	fixture.stop.TrackRevocation(12)
	<-fixture.rounds

	restart(-ahead)
	fixture.noAlarm()
	if cause := fixture.cause(testHeadSharedGroup); cause != "" {
		t.Fatalf("stopped for %s as the clock was set back", cause)
	}
	if at := fixture.stop.WitnessedAt(); fixture.clock.Now().Before(at) {
		t.Fatalf("witnessed at %v, a time to come", at)
	}
	// the revocation this device signed alarms at its hour
	restart(time.Hour)
	if alarm := fixture.alarm(); alarm.HeadAlarm != SidecarHeadAlarmUnwitnessed ||
		!bytes.Equal(alarm.Evidence[0], headCheckEvidence(&bridge.AuthPin{Version: 12})) {
		t.Fatalf("alarm %+v", alarm)
	}
	// the witness's alarm at 24 h, and the stop at the bound, both counted across the restart before
	restart(23 * time.Hour)
	if alarm := fixture.alarm(); alarm.HeadAlarm != SidecarHeadAlarmUnwitnessed || !bytes.Equal(alarm.Evidence[1], headCheckEvidence(testMainChain.pin(10))) {
		t.Fatalf("alarm %+v", alarm)
	}
	restart((WitnessBoundDefaultHours-24)*time.Hour - time.Minute)
	if cause := fixture.cause(testHeadSharedGroup); cause != "" {
		t.Fatalf("stopped for %s before the bound", cause)
	}
	restart(time.Minute)
	if cause := fixture.cause(testHeadSharedGroup); cause != HeadStopUnwitnessed {
		t.Fatalf("cause %q at the bound", cause)
	}
}

// The same on a device never witnessed, whose clock went back while its state ran: SealAllowed alone finds it, and the
// bound runs from then.
func TestHeadStopNeverWitnessedCountsFromNowOnceTheClockIsSetBack(t *testing.T) {
	ahead := 365 * 24 * time.Hour
	fixture := newTestHeadStop(t)
	fixture.stop.Close()
	fixture.store = newTestHeadStopStore()
	fixture.clock.Advance(ahead)
	fixture.open()
	fixture.advance(-ahead, false)
	if cause := fixture.cause(testHeadSharedGroup); cause != "" {
		t.Fatalf("stopped for %s as the clock was set back", cause)
	}
	fixture.quiesce()
	fixture.advance(WitnessBoundDefaultHours*time.Hour-time.Minute, true)
	if cause := fixture.cause(testHeadSharedGroup); cause != "" {
		t.Fatalf("stopped for %s before the bound", cause)
	}
	fixture.advance(time.Minute, false)
	if cause := fixture.cause(testHeadSharedGroup); cause != HeadStopUnwitnessed {
		t.Fatalf("cause %q at the bound", cause)
	}
}
