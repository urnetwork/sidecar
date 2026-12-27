package sidecartest

import (
	"net/http"

	"github.com/urnetwork/sidecar"
)

const FakeApiRemovalPreviewRoute = "POST /sidecar/removal-preview"

// POST /sidecar/removal-preview for a network whose every device lives on a sign-in of its own, as this fake has no
// sign-ins: a removal signs out a device whose client stands, unless it is the caller's own. Which other device keeps a
// sign-in is server's to tell.
func (self *FakeApi) handleRemovalPreview(writer http.ResponseWriter, request *http.Request) {
	client, _ := self.requireClient(writer, request)
	if client == nil {
		return
	}
	args := &struct {
		SidecarId sidecar.Id   `json:"sidecar_id"`
		Admitted  []sidecar.Id `json:"admitted"`
	}{}
	if !self.readJson(writer, request, args) {
		return
	}
	signsOut := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, other := range self.bearerClients {
			if other.networkId == client.networkId && other.sidecarId == args.SidecarId && other.sidecarId != client.sidecarId && !self.removedClientIds[other.clientId] {
				return true
			}
		}
		return false
	}()
	fakeApiWriteJson(writer, http.StatusOK, map[string]bool{"signs_out": signsOut, "signs_out_compromise": signsOut})
}
