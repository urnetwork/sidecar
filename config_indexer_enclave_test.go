//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// An enclave named as the holder of the network's storage, and named no more (config_indexer_enclave.go): only as the
// storage is moved, with an Owner's own device at the other end. Synthetic values only.
package sidecar

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Admits an enclave with a disk of its own to net, and answers its start.
func admitTestStoreEnclave(net *testEnclaveNet, label string) testConfigDevice {
	net.t.Helper()
	start := net.incarnation(label + "'s start")
	admit := net.indexerEnclaveAdmission(start, testConfigId(label))
	admit.Capabilities = configCapabilityPersistentDisk
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	return start
}

func requireTestStoreDesignation(t *testing.T, net *testConfigNet, name string, subject testConfigDevice, moves bool, want string) {
	t.Helper()
	subjectId, err := CheckStoreDesignation(net.log.State(), net.owner.sidecarId, &IndexerDesignation{
		SidecarId: subject.sidecarId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Store: true, home: moves,
	}, net.timeMs)
	switch {
	case want == "" && (err != nil || subjectId != subject.sidecarId):
		t.Errorf("%s: %v, %v", name, subjectId, err)
	case want != "" && (err == nil || err.Error() != indexerStoreRefused(want).Error()):
		t.Errorf("%s: %v", name, err)
	}
}

func TestAnEnclaveTakesTheStorageAndGivesItUpInAMoveAlone(t *testing.T) {
	net := newTestEnclaveNet(t)
	holder, server := net.device("the holder", net.ownerMemberId), net.device("the member's holder", net.member)
	net.admitDevice(net.owner, holder, 0)
	net.admitDevice(net.sponsorDevice, server, 0)
	paired := net.admitPaired("a paired daemon")
	first, second := admitTestStoreEnclave(net, "an enclave"), admitTestStoreEnclave(net, "another enclave")
	require := func(name string, subject testConfigDevice, moves bool, want string) {
		t.Helper()
		requireTestStoreDesignation(t, net.testConfigNet, name, subject, moves, want)
	}

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	require("into an enclave by its name alone", first, false, indexerStoreRefusedEnclaveMove)
	require("into an enclave in a move", first, true, "")

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(first))
	retire := net.storeIndexerSet(holder)
	retire.Store, retire.Retire = false, true
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, retire)
	if indexer, named := net.log.State().StoreIndexer(); !named || indexer.SidecarId != first.sidecarId {
		t.Fatalf("the enclave was not named: %+v", indexer)
	}
	require("the enclave once more", first, false, "")
	require("from one enclave into another", second, true, indexerStoreRefusedEnclaves)
	require("out of an enclave by the name alone", holder, false, indexerStoreRefusedEnclaveMove)
	require("out of an enclave in a move", holder, true, "")
	require("out of an enclave to a member's device", server, true, indexerStoreRefusedMover)
	require("out of an enclave to a paired device", paired, true, indexerStoreRefusedMove)
}

// The push is the holder's own act, so a holder that couldn't make it names no enclave either.
func TestAnEnclaveTakesTheStorageFromAnOwnersOwnDeviceAlone(t *testing.T) {
	net := newTestEnclaveNet(t)
	paired := net.admitPaired("a paired daemon")
	enclave := admitTestStoreEnclave(net, "an enclave")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(paired))
	requireTestStoreDesignation(t, net.testConfigNet, "from a paired device", enclave, true, indexerStoreRefusedMover)
}

// A Team's folders are brought by each person's own device, which reaches no enclave. One that has the storage as the
// network becomes a Team stays its holder, and gives it up as before.
func TestATeamsStorageGoesIntoNoEnclave(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclave := admitTestStoreEnclave(net, "an enclave")
	requireTestStoreDesignation(t, net.testConfigNet, "a first holder", enclave, true, "")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: testConfigId("the directory").Bytes(), Kind: protocol.RepoKind_REPO_KIND_DIRECTORY,
	})
	if !net.log.State().teamNetwork() {
		t.Fatal("the network is no Team")
	}
	requireTestStoreDesignation(t, net.testConfigNet, "a Team's first holder", enclave, true, indexerStoreRefusedTeamEnclave)

	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(enclave))
	requireTestStoreDesignation(t, net.testConfigNet, "the Team's enclave once more", enclave, false, "")
	requireTestStoreDesignation(t, net.testConfigNet, "out of the Team's enclave", net.owner, true, "")
}

// A device signs both names of a move into an enclave: the enclave's, and as the move is taken back the holder's again.
func TestADeviceSignsAnEnclavesNameAndTakesItBack(t *testing.T) {
	var enclave testConfigDevice
	log := newStoreDesignationLogTestAfter(t, func(net *testConfigNet) {
		enclave = admitTestStoreEnclave(newTestEnclaveNetOn(t, net), "an enclave")
	})
	name := func(subject testConfigDevice, moves bool) error {
		log.follow()
		return log.sidecar.designateStoreHolder(t.Context(), &IndexerDesignation{SidecarId: subject.sidecarId, home: moves}, nil)
	}
	land := func(from int) {
		t.Helper()
		posts := len(log.deltaApi.postsSoFar())
		if posts <= from {
			t.Fatal("nothing was signed")
		}
		for index := from; index < posts; index++ {
			log.land(t, index)
		}
	}
	require := func(want testConfigDevice) {
		t.Helper()
		if indexer, named := log.net.log.State().StoreIndexer(); !named || indexer.SidecarId != want.sidecarId {
			t.Fatalf("the log names %+v, not %v", indexer, want.sidecarId)
		}
	}
	if err := name(enclave, false); !storageRefusalIs(err, indexerStoreRefusedEnclaveMove) || len(log.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("an enclave was named without a move: %v", err)
	}
	moves := enclaveStoreMoves
	enclaveStoreMoves = func() bool { return false }
	err := name(enclave, true)
	enclaveStoreMoves = moves
	if !storageRefusalIs(err, indexerStoreRefusedEnclaveMove) || len(log.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("a build that can't bring the storage there named an enclave: %v", err)
	}
	if err := name(enclave, true); err != nil && !errors.Is(err, ErrSidecarActPending) {
		t.Fatal(err)
	}
	land(0)
	require(enclave)

	signed := len(log.deltaApi.postsSoFar())
	if err := name(log.holder, false); !storageRefusalIs(err, indexerStoreRefusedEnclaveMove) || len(log.deltaApi.postsSoFar()) != signed {
		t.Fatalf("the enclave gave the storage up without a move: %v", err)
	}
	if err := name(log.holder, true); err != nil && !errors.Is(err, ErrSidecarActPending) {
		t.Fatal(err)
	}
	land(signed)
	require(log.holder)
}
