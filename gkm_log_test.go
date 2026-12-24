//go:build !sidecar_http && !ios_extension

// A repo's key records and the log they are of (gkm_log.go), as a join leaves them: the device follows another store's
// log and keeps its keychain.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Moves the world to another log of versionCount positions, which retains those from retainedFrom on, and starts every
// client again there with the keychain it had.
func (self *gkmFlowWorld) followOtherLog(versionCount int, retainedFrom uint64) *sidecartest.FakeGkmAuthView {
	self.t.Helper()
	self.log = sidecartest.NewFakeGkmAuthLogOf("another gkm auth log genesis")
	var view *sidecartest.FakeGkmAuthView
	for range versionCount {
		view = self.state()
	}
	self.log.Retain(retainedFrom)
	for _, flow := range self.flows {
		flow.restart()
	}
	return view
}

// A device hands a repo's key on, rotates past it and writes under it only at a state of the log its records are of,
// however much of its own past that log still retains; it reads by the keys it kept at any.
func TestRepoKeysLeaveOnlyInTheirOwnLog(t *testing.T) {
	for _, c := range []struct {
		name string
		// the log the clients follow then: another one, or the same further on
		other bool
		// its length and the oldest position it retains; the newest generation's pin is position 3
		versionCount int
		retainedFrom uint64
		// whether a flow at the records' own log ran before, which names it
		named bool
		// whether the device knows the log it enrolled in
		enrolled bool
		delivers bool
	}{
		{name: "another log that retains the pin's position", other: true, versionCount: 6, retainedFrom: 1},
		{name: "another log past the pin's position, the records' named", other: true, versionCount: 6, retainedFrom: 5, named: true},
		{name: "another log past the pin's position, the enrolment's known", other: true, versionCount: 6, retainedFrom: 5, enrolled: true},
		{name: "another log before the pin's position, the records' named", other: true, versionCount: 2, retainedFrom: 1, named: true},
		{name: "another log before the pin's position", other: true, versionCount: 2, retainedFrom: 1},
		{name: "its own log", versionCount: 6, retainedFrom: 1, delivers: true},
		{name: "its own log past the pin's position", versionCount: 6, retainedFrom: 5, delivers: true},
		{name: "its own log past the pin's position, named", versionCount: 6, retainedFrom: 5, named: true, enrolled: true, delivers: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
			world.holdAll()
			a := world.flows[world.a]
			own := world.log.GenesisSha256()
			world.stateFor()
			world.stateFor()
			if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
				t.Fatal(err)
			}
			commitments := [][]byte{}
			for generation := uint64(1); generation <= 2; generation += 1 {
				key, err := a.client.RepoKey(world.ctx, world.repoId, generation)
				if err != nil {
					t.Fatal(err)
				}
				commitments = append(commitments, key.Commitment())
			}
			if pin := world.storedGeneration(world.log.Tip(), 2).Rotate.GetAuth(); pin.GetVersion() != 3 {
				t.Fatalf("the newest generation's pin is position %d", pin.GetVersion())
			}
			if c.enrolled {
				a.enrolledLog = own
			}
			// the rotation named the log; records kept before any flow did so have no name
			if !c.named {
				if err := a.secrets.Delete(hex.EncodeToString(world.repoId.Bytes()) + "/log"); err != nil {
					t.Fatal(err)
				}
			}
			if log, err := a.client.TestRecordsLog(world.repoId); err != nil || (log != nil) != c.named {
				t.Fatalf("the log of the records before: %x %v", log, err)
			}

			agent := world.admit("agent", sidecar.NewId())
			world.grant(false, agent)
			world.flow(agent)
			var view *sidecartest.FakeGkmAuthView
			if c.other {
				view = world.followOtherLog(c.versionCount, c.retainedFrom)
			} else {
				for world.log.Tip().Pin().GetVersion() < uint64(c.versionCount) {
					view = world.stateFor()
				}
				world.log.Retain(c.retainedFrom)
				a.restart()
			}

			err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(agent))
			if err != nil && (c.delivers || !errors.Is(err, sidecar.ErrGkmAuthAhead)) {
				t.Errorf("the late delivery: %v", err)
			}
			if deliveries := world.deliveriesTo(view, 2, agent); (len(deliveries) == 1) != c.delivers || 1 < len(deliveries) {
				t.Errorf("%d late deliveries", len(deliveries))
			}
			if c.delivers {
				if log, err := a.client.TestRecordsLog(world.repoId); err != nil || !bytes.Equal(log, own) {
					t.Errorf("the log of the records: %x %v", log, err)
				}
				return
			}

			refused := func(err error) bool {
				return errors.Is(err, sidecar.ErrGkmAuthOffChain) || !c.named && errors.Is(err, sidecar.ErrGkmAuthAhead)
			}
			if _, err := a.client.RotateRepo(world.ctx, world.repoId); !refused(err) {
				t.Errorf("a rotation: %v", err)
			}
			if _, err := a.client.EnsureWritable(world.ctx, world.repoId); !refused(err) {
				t.Errorf("a write: %v", err)
			}
			if count := len(world.store.groupGenerations[world.groupId]); count != 2 {
				t.Errorf("gkm holds %d generations", count)
			}
			for index, commitment := range commitments {
				key, err := a.client.RepoKey(world.ctx, world.repoId, uint64(index+1))
				if err != nil || !bytes.Equal(key.Commitment(), commitment) {
					t.Errorf("a read under generation %d: %v", index+1, err)
				}
			}
		})
	}
}

// A statement joins the record of a generation only where it is that generation's: one that names the same C_g at
// another log's pin or in another group takes neither the record's place nor its key.
func TestAGenerationsKeyStaysWithItsStatement(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	a := world.flows[world.a]
	other := sidecartest.NewFakeGkmAuthLogOf("another gkm auth log genesis").Append(&sidecartest.FakeGkmAuthFixture{Rows: &bridge.ProjectionRows{}})
	rotate := proto.Clone(world.gen1.rotate).(*protocol.GenRotate)
	rotate.Auth = other.Pin()
	copied := world.signGeneration(world.first, world.b, world.gen1.key, rotate)
	if !bytes.Equal(copied.rotate.GetCommitment(), world.gen1.key.Commitment()) {
		t.Fatal("the copied statement needs the same commitment")
	}
	for _, key := range []*sidecar.EvsRepoKey{nil, world.gen1.key} {
		if err := a.client.TestHoldGeneration(world.repoId, world.groupId, copied.generation, key); !errors.Is(err, sidecar.ErrGkmAuthOffChain) {
			t.Errorf("a copied statement: %v", err)
		}
	}
	if len(a.alarms) != 2 || a.alarms[0].Reason != sidecar.GkmRefusalFork {
		t.Errorf("the alarms for the copied statements: %+v", a.alarms)
	}
	// the record stands as it was, and the generation's own statement still joins it
	if err := a.client.TestHoldGeneration(world.repoId, world.groupId, world.gen1.generation, nil); err != nil {
		t.Errorf("the generation's own statement: %v", err)
	}
	key, poisoned, found, err := a.client.TestHeldGeneration(world.repoId, 1)
	if err != nil || !found || poisoned || key == nil || !bytes.Equal(key.Commitment(), world.gen1.key.Commitment()) {
		t.Errorf("the generation after them: %v %t %t %v", key, poisoned, found, err)
	}
}

// A form that carries a ladder takes this device's records along only where it names the log they are of; from then on
// they are of the log the form is in.
func TestACarriedFormTakesTheRecordsOfTheLogItNames(t *testing.T) {
	source := sha256.Sum256([]byte("first writer's source Genesis"))
	third := sha256.Sum256([]byte("a third log's Genesis"))
	for _, c := range []struct {
		name  string
		log   []byte
		takes bool
	}{
		{name: "the records' own log", log: source[:], takes: true},
		{name: "another log", log: third[:]},
		{name: "records with no log named", takes: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
			driver, writer := world.flows[world.a], world.flows[world.b]
			writer.mls = nil
			writer.restart()
			carried, _ := stageMovedGkmGroup(t, world, world.stateFor(), driver, false, writer)
			form := &protocol.GroupForm{}
			if err := proto.Unmarshal(world.store.repoForms[world.repoId][0].GetBody(), form); err != nil {
				t.Fatal(err)
			}
			previousGroupId := sidecar.Id(form.GetPreviousGroupId())
			if err := writer.client.TestHoldGeneration(world.repoId, previousGroupId, carried.generation, carried.key); err != nil {
				t.Fatal(err)
			}
			if c.log != nil {
				if err := writer.client.TestNameRecordsLog(world.repoId, c.log); err != nil {
					t.Fatal(err)
				}
			}

			adopted, err := writer.client.AdoptReform(world.ctx, world.repoId)
			if adopted != c.takes || !c.takes && !errors.Is(err, sidecar.ErrGkmAuthOffChain) || c.takes && err != nil {
				t.Fatalf("adopted %t: %v", adopted, err)
			}
			groupId, _, _, err := writer.client.TestPins(world.repoId)
			if err != nil || (groupId == world.groupId) != c.takes || (groupId == previousGroupId) == c.takes {
				t.Errorf("the pinned group after the form: %v", err)
			}
			wantLog := c.log
			if c.takes {
				wantLog = world.log.GenesisSha256()
			}
			if log, err := writer.client.TestRecordsLog(world.repoId); err != nil || !bytes.Equal(log, wantLog) {
				t.Errorf("the log of the records after the form: %x %v", log, err)
			}
			key, err := writer.client.EnsureWritable(world.ctx, world.repoId)
			if c.takes != (err == nil && key != nil && key.Generation() == 2) {
				t.Errorf("a write after the form: %v %v", key, err)
			}
		})
	}
}
