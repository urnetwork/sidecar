//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

package sidecar

// What a naming of the network's store does with the store designations of devices that cannot serve (config_indexer.go's
// indexerStoreEnds and DesignateIndexerSidecar; owner decision 816): a suspended one keeps the store from no other, a
// paired one ends with no service, and one suspended beside the holder counts as standing. Synthetic values only.

import (
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device's designation for the store and mail, its services sealed under key.
func (self *storeDesignationLogTest) designate(t *testing.T, device testConfigDevice, key *EvsRepoKey) {
	t.Helper()
	set := self.net.sealedIndexerSet(device, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, key, protocol.IndexerService_INDEXER_SERVICE_MAIL)
	set.Store = true
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, set)
}

// Suspends device, and answers what ends the suspension.
func (self *storeDesignationLogTest) suspend(device testConfigDevice, label string) func() {
	suspendId := aclTestSuspendId(label)
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: self.net.header(), Subject: device.sidecarId.Bytes(), SuspendId: suspendId,
	})
	return func() {
		self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_UNSUSPEND, &bridge.Unsuspend{
			Header: self.net.header(), Subject: device.sidecarId.Bytes(), SuspendId: suspendId,
		})
	}
}

// A person whose store's device is lost suspends it and names another, on a device that was admitted since the holder's
// services were sealed and cannot open them. The holder runs none while suspended, so its designation ends whole. One that
// serves runs them, so the naming is refused: its end would drop services that nobody was told of.
func TestStoreMovesOffASuspendedDeviceWhoseServicesDoNotOpen(t *testing.T) {
	for _, suspended := range []bool{false, true} {
		log := newStoreDesignationLogTest(t)
		log.designate(t, log.holder, testConfigSealKey(2))
		unsuspend := func() {}
		if suspended {
			unsuspend = log.suspend(log.holder, "the lost holder")
		}
		log.follow()
		// as every program that can name another device, it brings the files over
		networkId := log.sidecar.currentIdentity().NetworkId
		log.sidecar.instance, _ = newIdentityTestSecrets(t, networkId)
		log.sidecar.networkId = &networkId
		installTestStorageMerge(t, log.sidecar)
		err := log.sidecar.DesignateStoreHolder(t.Context(), &log.next.sidecarId, nil, SidecarActConfirmed, nil)
		if !suspended {
			if !storageRefusalIs(err, indexerStoreRefusedServices) || len(log.deltaApi.postsSoFar()) != 0 {
				t.Errorf("a holder that serves: %v after %d posts", err, len(log.deltaApi.postsSoFar()))
			}
			continue
		}
		if err != nil {
			t.Errorf("a suspended holder: %v", err)
			continue
		}
		for index := range log.deltaApi.postsSoFar() {
			if set, holds := log.land(t, index); holds != log.next.sidecarId {
				t.Errorf("after %+v the store is %s's", set, holds)
			}
		}
		unsuspend()
		if indexer, _ := log.net.log.State().StoreIndexer(); indexer.SidecarId != log.next.sidecarId {
			t.Errorf("once the suspension ended the store is %s's", indexer.SidecarId)
		}
	}
}

// The log takes a paired device's designation for the store alone, with services or without, and none of it that keeps
// only services: such an end is refused there, and the designation would stand and hold the store once those before it
// end.
func TestStoreNamingEndsAPairedDevicesDesignationWhole(t *testing.T) {
	var paired testConfigDevice
	log := newStoreDesignationLogTestAfter(t, func(net *testConfigNet) { paired = net.admitPaired("paired daemon") })
	log.designate(t, paired, testConfigSealKey(1))
	log.follow()
	if err := log.sidecar.DesignateStoreHolder(t.Context(), &log.next.sidecarId, nil, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	posts, holds := log.deltaApi.postsSoFar(), Id{}
	for index := range posts {
		// fails the test for a statement the log refuses
		_, holds = log.land(t, index)
	}
	if others := log.net.log.State().otherStoreDesignations(log.next.sidecarId); len(posts) != 3 || holds != log.next.sidecarId || len(others) != 0 {
		t.Errorf("after %d posts the store is %s's, and %d other store designations stand", len(posts), holds, len(others))
	}
}

// The holder's designation for its services is refused beside a store designation whose device is suspended too: signed
// again it would be the newer of the two, and the store the other's once the suspension ends.
func TestStoreHoldersServicesWaitForASuspendedDevicesEnd(t *testing.T) {
	log := newStoreDesignationLogTest(t)
	log.net.mustPost(log.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.net.storeIndexerSet(log.next))
	log.suspend(log.next, "the other store device")
	log.follow()
	err := log.sidecar.DesignateIndexerSidecar(t.Context(), &IndexerDesignation{
		SidecarId: log.holder.sidecarId, Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK,
		Services: []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_MAIL},
	}, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrIndexerStoreRefused) || !strings.HasSuffix(err.Error(), indexerStoreRefusedSeveral) || len(log.deltaApi.postsSoFar()) != 0 {
		t.Errorf("beside a suspended device's store designation: %v after %d posts", err, len(log.deltaApi.postsSoFar()))
	}
}
