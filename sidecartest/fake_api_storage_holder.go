// POST /sidecar/storage-holder on the fake api (owner decision 1661): which device has a network's own storage, as its devices
// sign it, and the signed removal of a lost one that names who goes on (fake_api_core.go), by server's rule
// (its network_client_remove_signed_storage.go). Who may say so by a person's role is server's: this api holds no member rows.
// It takes the word whether SetLocalStore named the network or not, since a schedule without a removal needs no such rule.

package sidecartest

import (
	"net/http"
	"slices"

	"github.com/urnetwork/sidecar"
)

// The route, as RouteCount names it.
const FakeApiStorageHolderRoute = "POST /sidecar/storage-holder"

type fakeApiStorageHolderArgs struct {
	Signed []byte       `json:"signed"`
	From   []sidecar.Id `json:"from"`
}

// A refusal in a 200, with the device that has the storage.
type fakeApiStorageHolderError struct {
	Message     string      `json:"message"`
	Code        string      `json:"code,omitempty"`
	SuccessorId *sidecar.Id `json:"successor_id,omitempty"`
}

// The device that has the network's own storage, as far as anybody told the api.
func (self *FakeApi) StorageHolder(networkId sidecar.Id) (holderId sidecar.Id, told bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if holder := self.core.storageHolders[networkId]; holder != nil {
		return holder.HolderId, true
	}
	return sidecar.Id{}, false
}

func (self *FakeApi) handleStorageHolder(writer http.ResponseWriter, request *http.Request) {
	client, _ := self.requireClient(writer, request)
	if client == nil {
		return
	}
	args := &fakeApiStorageHolderArgs{}
	if !self.readJson(writer, request, args) {
		return
	}
	code, otherId := func() (string, *sidecar.Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.storageStandsLocked(client.networkId, client.sidecarId) {
			return "caller_refused", nil
		}
		named, err := sidecar.VerifyStorageHolder(args.Signed, client.networkId, client.sidecarId, self.core.identities[client.sidecarId].identityPublicKey)
		if err != nil {
			return "signed_invalid", nil
		}
		return self.moveStorageHolderLocked(client.networkId, args.From, named)
	}()
	if code != "" {
		fakeApiWriteJson(writer, http.StatusOK, map[string]any{"error": &fakeApiStorageHolderError{Message: "Not taken.", Code: code, SuccessorId: otherId}})
		return
	}
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{})
}

// Has successorId go on in lostId's place.
func (self *FakeApi) takeStorageHolder(networkId sidecar.Id, lostId sidecar.Id, successorId sidecar.Id) (code string, otherId *sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if lostId == successorId {
		return "storage_to", nil
	}
	return self.moveStorageHolderLocked(networkId, []sidecar.Id{lostId}, &sidecar.StorageHolderNamed{HolderId: successorId})
}

func (self *FakeApi) moveStorageHolderLocked(networkId sidecar.Id, from []sidecar.Id, named *sidecar.StorageHolderNamed) (code string, otherId *sidecar.Id) {
	if !self.storageStandsLocked(networkId, named.HolderId) {
		return "storage_to", nil
	}
	if holder := self.core.storageHolders[networkId]; holder != nil {
		if holder.HolderId == named.HolderId {
			return "", nil
		}
		if self.storageStandsLocked(networkId, holder.HolderId) && !slices.Contains(from, holder.HolderId) &&
			(holder.EnclaveId == nil || !slices.Contains(from, *holder.EnclaveId)) {
			return "storage_taken", &holder.HolderId
		}
	}
	self.core.storageHolders[networkId] = named
	return "", nil
}

func (self *FakeApi) storageStandsLocked(networkId sidecar.Id, sidecarId sidecar.Id) bool {
	identity := self.core.identities[sidecarId]
	return identity != nil && identity.networkId == networkId && identity.status == fakeApiIdentityActive
}
