//go:build !sidecar_http && !sidecar_page && !ios_extension

// The store a Community device holds, as its own clients reach it (STORAGE-814 T13; D-CORE-21; §11.13.1's access row):
// the device's storage service in process, through StorageService.Transport with an InProcess peer, at
// StorageServiceUrl. The peer names this device's network, client and sidecar; no Hello binds it and no identity key
// is sent, which the service and the log routes take as the holder's own sidecar (storage_peer.go). No token is minted
// or sent: each endpoint is PeerAuthenticated, and the service strips Authorization anyway. Current and InUse are
// sidecar_store_handle.go's.
package sidecar

// Gives the store handle this leg's island: the device's own storage service in process.
func init() {
	storageIslandStoreHandle = storageOwnStoreHandle
}

// The handle to the store this device's own service holds, unreachable where no service is open or it serves another
// network.
func storageOwnStoreHandle(sidecar *Sidecar, ref StorageStoreRef) *StorageStoreHandle {
	component := sidecar.storageComponent()
	if component == nil {
		return unreachableStoreHandle(ref, nil)
	}
	component.stateLock.Lock()
	service, openFor := component.service, component.networkId
	component.stateLock.Unlock()
	networkId := sidecar.enrolledNetworkId()
	identity := sidecar.currentIdentity()
	if service == nil || networkId == nil || identity == nil || openFor == nil || *openFor != *networkId {
		return unreachableStoreHandle(ref, nil)
	}
	return NewStorageInProcessStoreHandle(ref, service, &StoragePeer{
		NetworkId: *networkId, ClientId: identity.ClientId, SidecarId: identity.SidecarId, InProcess: true,
	})
}

// A handle whose every endpoint is service's, in process as peer: no token, peer-authenticated. The island's own
// Sidecar's handle, and a test's.
func NewStorageInProcessStoreHandle(ref StorageStoreRef, service *StorageService, peer *StoragePeer) *StorageStoreHandle {
	transport := service.Transport(peer)
	endpoint := StorageEndpoint{Url: StorageServiceUrl, Transport: transport, PeerAuthenticated: true}
	return &StorageStoreHandle{
		ref:       ref.clone(),
		evs:       endpoint,
		gkm:       endpoint,
		log:       endpoint,
		logClient: NewStorageLogClient(StorageServiceUrl, transport, nil),
	}
}
