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
