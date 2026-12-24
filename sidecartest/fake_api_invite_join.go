package sidecartest

import (
	"bytes"
	"crypto/sha256"
	"net/http"

	"github.com/urnetwork/sidecar"
)

const fakeApiInviteJoinRoute = "POST /network/member-invite-join"

// What a device posted to POST /network/member-invite-join (§7.5), as server's model keeps it, less the member, which
// server reads from the caller's credential and this api's clients do not carry.
type FakeApiInviteJoin struct {
	InviteId  sidecar.Id `json:"invite_id"`
	SidecarId sidecar.Id `json:"sidecar_id"`
	Mac       []byte     `json:"mac"`
}

// Takes the join of the caller's own bound sidecar, one a device.
func (self *FakeApi) handleInviteJoin(writer http.ResponseWriter, request *http.Request) {
	client, _ := self.requireClient(writer, request)
	if client == nil {
		return
	}
	join := &FakeApiInviteJoin{}
	if !self.readJson(writer, request, join) {
		return
	}
	if join.InviteId == (sidecar.Id{}) || len(join.Mac) != sha256.Size {
		fakeApiRefuse(writer, http.StatusBadRequest, "bad_request", "Invalid join.", nil)
		return
	}
	bound := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		binding := self.core.clientBindings[client.clientId]
		if binding == nil || binding.sidecarId != join.SidecarId {
			return false
		}
		if self.core.inviteJoins == nil {
			self.core.inviteJoins = map[sidecar.Id]*FakeApiInviteJoin{}
		}
		self.core.inviteJoins[join.SidecarId] = join
		return true
	}()
	if !bound {
		fakeApiRefuse(writer, http.StatusForbidden, "forbidden", "Not this device's sidecar.", nil)
		return
	}
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{"expire_time": self.clock.Now()})
}

// The device's newest join, nil for none.
func (self *FakeApi) InviteJoin(sidecarId sidecar.Id) *FakeApiInviteJoin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	join := self.core.inviteJoins[sidecarId]
	if join == nil {
		return nil
	}
	return &FakeApiInviteJoin{InviteId: join.InviteId, SidecarId: join.SidecarId, Mac: bytes.Clone(join.Mac)}
}
