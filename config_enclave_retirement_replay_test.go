package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A signed retirement survives a fold and cold restore even while its former
// incarnation remains admitted. A historical view may still show the designation.
func TestIndexerRetirementSurvivesRowsOnlyRestore(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("retired indexer enclave")
	incarnation := net.incarnation("retired indexer incarnation")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.indexerEnclaveAdmission(incarnation, enclaveId))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header:         net.header(),
		EnclaveId:      enclaveId.Bytes(),
		Scope:          protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		SealedServices: []byte("synthetic indexer services"),
	})
	designatedPin := net.log.Pin()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header:    net.header(),
		EnclaveId: enclaveId.Bytes(),
		Scope:     protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		Retire:    true,
	})
	retirementN := net.n
	if verdict := net.fold(net.owner, retirementN, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatalf("fold retirement: %v", verdict.Refusal)
	}

	started := net.apiAtTip()
	historical, err := started.StateAt(designatedPin)
	if err != nil {
		t.Fatalf("read designation at its historical pin: %v", err)
	}
	indexer, ok := historical.EnclaveIndexer(historical.TimeMs(), 24*time.Hour, nil)
	if !ok || indexer.EnclaveId != enclaveId || !indexer.HasRunning || indexer.Running != incarnation.sidecarId || !indexer.Receiving {
		t.Fatalf("historical designation: %+v, present %t", indexer, ok)
	}

	restored, err := RestoreConfigLogRowsOnly(testConfigLogSettings(), started.Retained(), net.rowsOnlySource(), started.Pin())
	if err != nil {
		t.Fatalf("restore retired indexer projection: %v", err)
	}
	for _, reader := range []struct {
		name string
		log  *ConfigLog
	}{
		{name: "signed replay", log: started},
		{name: "cold restore", log: restored},
	} {
		state := reader.log.State()
		if state.n != net.n || state.Base().GetFoldedThrough() != retirementN {
			t.Fatalf("%s did not reach the fold of retirement at %d", reader.name, retirementN)
		}
		if _, standing := state.standingSidecar(incarnation.sidecarId, state.TimeMs()); !standing {
			t.Fatalf("%s lost the old incarnation instead of retiring its designation", reader.name)
		}
		if indexer, ok := state.EnclaveIndexer(state.TimeMs(), 24*time.Hour, nil); ok {
			t.Errorf("%s resurrected the retired designation: %+v", reader.name, indexer)
		}
	}
}
