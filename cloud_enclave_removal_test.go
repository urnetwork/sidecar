//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The person's Delete of an own-cloud agents' enclave whose first guest the network has not admitted yet (DESIGN-COMPUTE
// §11.11, §11.12). Every id, key and name is made up.

package sidecar

import (
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where self_admit is off, a second person's cosign may admit the first guest of an enclave that its person has deleted
// meanwhile. Its settings were never written and its stack's record is gone, so the removal's entry alone names it, and
// the pass of the person's daemon revokes the guest by that entry.
func TestCloudEnclaveAdmittedAfterItsDeleteIsRevoked(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	wizard := world.currentWizard()
	created, err := wizard.Create(t.Context(), &testCloudEnclaveCreateParams(CloudKindAgentsEnclave).CloudCreateParams)
	if err != nil || created.Pending != "admission" {
		t.Fatalf("the create: %+v, %v", created, err)
	}
	record, posts := created.Record, world.posted(t)
	if err := wizard.Delete(t.Context(), record.StackId, false); err != nil {
		t.Fatalf("a delete while the admission waits: %v", err)
	}
	recorded := world.recorded(t)
	if len(recorded) != 1 || recorded[0].GetEvent() != enclaveRecordRemove || recorded[0].GetCause() != enclaveRecordPerson ||
		Id(recorded[0].GetEnclaveId()) != *record.EnclaveId || Id(recorded[0].GetSidecarId()) != *record.SidecarId ||
		recorded[0].GetIncarnation() != 1 || recorded[0].GetProvider() != CloudGcp ||
		recorded[0].GetRole() != uint32(protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS) {
		t.Fatalf("after the delete the record holds %v", recorded)
	}

	world.logAdmission(t, posts[len(posts)-1])
	device, revoked := world.admit.sidecar, []Id{}
	func() {
		// the fixture's device enrolled in a network of its own, and the pass goes by the log of the device's network
		device.stateLock.Lock()
		defer device.stateLock.Unlock()
		device.identity.NetworkId = world.admit.net.networkId
	}()
	provisioner := &EnclaveProvisioner{
		device: device, store: world.files,
		stops: &EnclaveStopReader{Entries: func(ctx context.Context) ([]*RecordReadEntry, func(writer Id) bool, error) {
			entries, err := world.enclaveRecord(t).Entries(ctx)
			return entries, func(writer Id) bool { return writer == device.currentIdentity().SidecarId }, err
		}},
		revoke: func(ctx context.Context, target EnclaveLifecycleTarget, key []byte) error {
			if target.EnclaveId != *record.EnclaveId {
				t.Errorf("revoked %+v", target)
			}
			revoked = append(revoked, target.SidecarId)
			world.admit.net.mustPost(world.admit.device, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				world.admit.net.revocation(testConfigDevice{sidecarId: target.SidecarId}, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			return nil
		},
	}
	if standing, err := provisioner.standing(*record.EnclaveId); err != nil || !slices.Equal(standing, []Id{*record.SidecarId}) {
		t.Fatalf("after the late cosign %v stands, %v", standing, err)
	}
	for range 2 {
		if err := provisioner.revokeRemoved(t.Context(), nil); err != nil || !slices.Equal(revoked, []Id{*record.SidecarId}) {
			t.Fatalf("the daemon's pass revoked %v, %v", revoked, err)
		}
	}
}

// A delete that failed after it had recorded the enclave's removal is run again, by the same wizard or a restarted
// daemon's, and the member's record keeps the one entry. An entry that an agent in an enclave wrote is none of the
// person's.
func TestCloudEnclaveRemovalIsRecordedOnce(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	created, err := world.currentWizard().Create(t.Context(), &testCloudEnclaveCreateParams(CloudKindAgentsEnclave).CloudCreateParams)
	if err != nil || created.Pending != "admission" {
		t.Fatalf("the create: %+v, %v", created, err)
	}
	remove := func(when string, want int) {
		t.Helper()
		if err := world.currentWizard().removeEnclaveSettings(t.Context(), created.Record); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if recorded := world.recorded(t); len(recorded) != want || recorded[want-1].GetEvent() != enclaveRecordRemove {
			t.Fatalf("%s the record holds %v, want %d entries", when, recorded, want)
		}
	}
	remove("at the first delete", 1)
	world.stateLock.Lock()
	world.entries[0].Header.Header.WriterSidecarId = testConfigId("an agent in an enclave").Bytes()
	world.stateLock.Unlock()
	remove("beside an agent's entry", 2)
	remove("at the delete run again", 2)
	world.rebuild(t)
	remove("after the daemon started again", 2)
}
