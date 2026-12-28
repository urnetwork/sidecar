//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The network's own log, not a stand-in: the delete of a cloud's indexer enclave ends its designation once its device is
// revoked, whatever became of the machine, and then another enclave can be named.
func TestCloudEndIndexerFreesTheNetwork(t *testing.T) {
	test := newTestIndexerEnd(t)
	device := test.host.device
	enclaveId, nextId := testConfigId("the cloud's mail enclave"), testConfigId("the next mail enclave")
	first := test.letIn("the cloud's mail incarnation", enclaveId)
	test.mustPost(test.owner, bridge.SignedType_SIGNED_INDEXER_SET, test.designation(enclaveId, true))
	test.read()
	record := &CloudStackRecord{StackId: testConfigId("the cloud's stack"), Cloud: CloudAws, Kind: CloudKindIndexerEnclave, EnclaveId: &enclaveId}

	if err := device.cloudEndIndexer(t.Context(), record); CloudErrorCode(err) != CloudCodeRevokeFirst || len(test.take(0)) != 0 {
		t.Fatalf("an enclave that is still let in: %v", err)
	}
	target := EnclaveLifecycleTarget{EnclaveId: enclaveId, SidecarId: first.sidecarId, Incarnation: 1}
	if err := device.revokeEnclave(t.Context(), target, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED); err != nil {
		t.Fatal(err)
	}
	test.take(1)
	if err := device.cloudEndIndexer(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	if types := test.take(1); !slices.Equal(types, []bridge.SignedType{bridge.SignedType_SIGNED_INDEXER_SET}) {
		t.Fatalf("the end signed %v", types)
	}
	// run again, it signs nothing
	if err := device.cloudEndIndexer(t.Context(), record); err != nil || len(test.take(0)) != 0 {
		t.Fatalf("a second end: %v", err)
	}
	test.letIn("the next mail incarnation", nextId)
	test.mustPost(test.owner, bridge.SignedType_SIGNED_INDEXER_SET, test.designation(nextId, true))
	test.everyReaderAgrees()
}
