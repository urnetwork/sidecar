//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// An own-cloud agents' enclave in its member's record (DESIGN-COMPUTE §11.6, §11.12): each incarnation that runs, with
// its attestation, and the person's stops. Every id, key and name is made up.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The member's record as the world's wizard writes it, in memory.
func (self *testCloudEnclaveDaemonWorld) enclaveRecord(t *testing.T) *CloudEnclaveRecord {
	t.Helper()
	return &CloudEnclaveRecord{
		Recorder: &EnclaveRecorder{Store: self.files, Append: func(draft *RecordDraft) ([]*RecordEntryRef, error) {
			body, err := proto.Marshal(draft.Body)
			if err != nil {
				return nil, err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.appendErr != nil {
				return nil, self.appendErr
			}
			header := &protocol.RecordHeader{
				WriterSidecarId: self.admit.sidecar.currentIdentity().SidecarId.Bytes(), Kind: uint32(draft.Kind), TimeMillis: self.clock.Now().UnixMilli(),
			}
			self.entries = append(self.entries, &RecordReadEntry{EntryId: NewId(), Header: &StoredRecordHeader{Header: header}, Body: body, State: RecordEntryLive})
			return nil, nil
		}},
		Entries: func(ctx context.Context) ([]*RecordReadEntry, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return append([]*RecordReadEntry{}, self.entries...), nil
		},
	}
}

// Every append from here on answers err.
func (self *testCloudEnclaveDaemonWorld) failAppends(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.appendErr = err
}

// What the member's record says, by event and incarnation, oldest first.
func (self *testCloudEnclaveDaemonWorld) recorded(t *testing.T) []*protocol.EnclaveEntryBody {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bodies := []*protocol.EnclaveEntryBody{}
	for _, entry := range self.entries {
		body := enclaveEntryBodyOf(entry)
		if body == nil {
			t.Fatal("an enclave entry that does not read")
		}
		bodies = append(bodies, body)
	}
	return bodies
}

// The enclave the person made in their own cloud is in their record as a broker's is: that it runs, with the attestation
// their device verified and the cloud it runs in; that they stopped it, once however often they ask; its next
// incarnation; and that they removed it. A stop's entry that cannot be made does not keep the VM running.
func TestCloudEnclaveIsInItsMembersRecord(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	recorded := world.recorded(t)
	if len(recorded) != 1 {
		t.Fatalf("the record holds %v, want that the enclave runs", recorded)
	}
	read, err := world.files.Read(t.Context(), *first.EnclaveId)
	if err != nil || read.File == nil {
		t.Fatalf("the member's file: %+v, %v", read, err)
	}
	runs := recorded[0]
	if runs.GetEvent() != enclaveRecordRunning || Id(runs.GetEnclaveId()) != *first.EnclaveId || runs.GetIncarnation() != 1 ||
		Id(runs.GetSidecarId()) != *first.SidecarId || runs.GetProvider() != CloudGcp ||
		runs.GetAttestation().GetLabel() == "" || runs.GetAttestation().GetLabel() != read.File.Label {
		t.Fatalf("the running entry: %v", runs)
	}

	posted := len(world.posted(t))
	wizard := world.currentWizard()
	world.adapter.stateLock.Lock()
	world.adapter.failOnce["stop"] = cloudRefusal(CloudCodeRefused, "a synthetic refusal of the stop")
	world.adapter.stateLock.Unlock()
	if err := wizard.Stop(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeRefused {
		t.Fatalf("the stop the cloud refused: %v", err)
	}
	if err := wizard.Stop(t.Context(), first.StackId); err != nil {
		t.Fatal(err)
	}
	recorded = world.recorded(t)
	if len(recorded) != 2 || recorded[1].GetEvent() != enclaveRecordStop || recorded[1].GetCause() != enclaveRecordPerson || recorded[1].GetIncarnation() != 1 {
		t.Fatalf("after the person's stop the record holds %v", recorded)
	}
	world.logRevocation(t, posted, *first.SidecarId)

	world.enrollNext(t, "second")
	if err := wizard.start(t.Context(), first.StackId, nil); err != nil {
		t.Fatal(err)
	}
	second := world.admitted(t, first.StackId)
	recorded = world.recorded(t)
	if len(recorded) != 3 || recorded[2].GetEvent() != enclaveRecordRunning || recorded[2].GetIncarnation() != 2 ||
		Id(recorded[2].GetSidecarId()) != *second.SidecarId {
		t.Fatalf("after its next start the record holds %v", recorded)
	}

	posted = len(world.posted(t))
	world.failAppends(errors.New("the synthetic append failed"))
	if err := wizard.Stop(t.Context(), first.StackId); err != nil {
		t.Fatalf("a stop whose entry could not be made: %v", err)
	}
	if state, _ := world.adapter.vmState(second.Resources); state != "stopped" || len(world.recorded(t)) != 3 {
		t.Fatalf("the VM is %q after a stop whose entry could not be made", state)
	}
	world.logRevocation(t, posted, *second.SidecarId)

	world.failAppends(nil)
	if err := world.currentWizard().Delete(t.Context(), first.StackId, false); err != nil {
		t.Fatal(err)
	}
	recorded = world.recorded(t)
	if len(recorded) != 4 || recorded[3].GetEvent() != enclaveRecordRemove || recorded[3].GetCause() != enclaveRecordPerson ||
		recorded[3].GetIncarnation() != 2 || Id(recorded[3].GetSidecarId()) != *second.SidecarId {
		t.Fatalf("after its removal the record holds %v", recorded)
	}
}

// A create whose append failed, or whose device ended, after its enclave was marked running makes the entry when it is
// gone on with, by the same wizard or by another process's, and one that stands is not made again.
func TestCloudEnclaveRunningEntryAnAppendLostIsMadeOnce(t *testing.T) {
	lost := errors.New("the synthetic append failed")
	for _, restarts := range []bool{false, true} {
		world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
		created, err := world.currentWizard().Create(t.Context(), &testCloudEnclaveCreateParams(CloudKindAgentsEnclave).CloudCreateParams)
		if err != nil || created.Pending != "admission" {
			t.Fatalf("the create: %+v, %v", created, err)
		}
		posts := world.posted(t)
		world.logAdmission(t, posts[len(posts)-1])
		world.failAppends(lost)
		again := func() (*CloudCreateResult, error) {
			return world.currentWizard().Create(t.Context(), &CloudCreateParams{StackId: &created.Record.StackId})
		}
		if result, err := again(); !errors.Is(err, lost) {
			t.Fatalf("restarts %t: the create whose append fails: %+v, %v", restarts, result, err)
		}
		read, err := world.files.Read(t.Context(), *created.Record.EnclaveId)
		if err != nil || read.File == nil || read.File.Incarnations[0].Step != EnclaveStepRunning || len(world.recorded(t)) != 0 {
			t.Fatalf("restarts %t: the member's file after it: %+v, %v", restarts, read, err)
		}
		world.failAppends(nil)
		if restarts {
			world.rebuild(t)
		}
		for range 2 {
			if result, err := again(); err != nil || result.Record.Step != CloudStepDesignate {
				t.Fatalf("restarts %t: the create gone on with: %+v, %v", restarts, result, err)
			}
		}
		if recorded := world.recorded(t); len(recorded) != 1 || recorded[0].GetEvent() != enclaveRecordRunning {
			t.Fatalf("restarts %t: the record holds %v", restarts, recorded)
		}
		// an entry another process of this device made is found, not made again
		world.rebuild(t)
		record, err := world.stacks.Read(t.Context(), created.Record.StackId)
		if err != nil {
			t.Fatal(err)
		}
		if err := (&cloudCreateRun{wizard: world.currentWizard()}).enclaveRunning(t.Context(), record.Record); err != nil || len(world.recorded(t)) != 1 {
			t.Fatalf("restarts %t: %d entries once one stands, %v", restarts, len(world.recorded(t)), err)
		}
	}
}
