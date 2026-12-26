package sidecartest

import (
	"net/http"

	"github.com/urnetwork/sidecar"
)

const FakeApiWaitingRefuseRoute = "POST /sidecar/waiting-refuse"

// POST /sidecar/waiting-refuse as server's controller answers it: the device's client ends, its join goes, and its
// identity stays. Whom a member may refuse and what the log names are server's to tell; RefuseWaitingWith has a test
// say it.
func (self *FakeApi) handleWaitingRefuse(writer http.ResponseWriter, request *http.Request) {
	client, _ := self.requireClient(writer, request)
	if client == nil {
		return
	}
	args := &struct {
		SidecarId sidecar.Id `json:"sidecar_id"`
	}{}
	if !self.readJson(writer, request, args) {
		return
	}
	clientIds, code := func() ([]sidecar.Id, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.core.waitingRefuseCode != "" {
			return nil, self.core.waitingRefuseCode
		}
		clientIds := []sidecar.Id{}
		for _, other := range self.bearerClients {
			if other.networkId == client.networkId && other.sidecarId == args.SidecarId && !self.removedClientIds[other.clientId] {
				clientIds = append(clientIds, other.clientId)
			}
		}
		if len(clientIds) == 0 {
			return nil, sidecar.SidecarRefuseGone
		}
		delete(self.core.inviteJoins, args.SidecarId)
		return clientIds, ""
	}()
	if code != "" {
		fakeApiWriteJson(writer, http.StatusOK, map[string]any{"error": map[string]string{"message": "Not refused.", "code": code}})
		return
	}
	for _, clientId := range clientIds {
		self.RemoveClient(clientId)
	}
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{})
}

// Has every refusal of a waiting device answered with code, "" for none.
func (self *FakeApi) RefuseWaitingWith(code string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.core.waitingRefuseCode = code
}
