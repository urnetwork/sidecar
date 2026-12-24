package sidecartest

import (
	"bytes"
	"crypto/sha256"
	"maps"
	"net/http"
	"slices"

	"github.com/urnetwork/sidecar"
)

const (
	fakeApiInviteJoinRoute  = "POST /network/member-invite-join"
	FakeApiInviteJoinsRoute = "GET /network/member-invite-joins"
	// The joins of one page, fewer than server's, so a test of two devices reads two pages.
	fakeApiInviteJoinsPageCount = 1
)

// What a device posted to POST /network/member-invite-join (§7.5), as server's model keeps it, less the member, which
// server reads from the caller's credential and this api's clients do not carry.
type FakeApiInviteJoin struct {
	InviteId  sidecar.Id `json:"invite_id"`
	SidecarId sidecar.Id `json:"sidecar_id"`
	Mac       []byte     `json:"mac"`
	// The member SetInviteJoinMember gave the device; a join without one is not listed.
	MemberId sidecar.Id `json:"-"`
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
		if earlier := self.core.inviteJoins[join.SidecarId]; earlier != nil {
			join.MemberId = earlier.MemberId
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
	return &FakeApiInviteJoin{InviteId: join.InviteId, SidecarId: join.SidecarId, Mac: bytes.Clone(join.Mac), MemberId: join.MemberId}
}

// The member server knows from the credential of a device that asked, which GET /network/member-invite-joins lists it by.
func (self *FakeApi) SetInviteJoinMember(sidecarId sidecar.Id, memberId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if join := self.core.inviteJoins[sidecarId]; join != nil {
		join.MemberId = memberId
	}
}

// GET /network/member-invite-joins?after=<sidecar_id> with a device's credential: the joins a test gave a member, in
// sidecar_id order. Whose invites they are is server's to tell, and is not kept here.
func (self *FakeApi) handleInviteJoins(writer http.ResponseWriter, request *http.Request) {
	if client, _ := self.requireClient(writer, request); client == nil {
		return
	}
	after := sidecar.Id{}
	if value := request.URL.Query().Get("after"); value != "" {
		parsed, err := sidecar.ParseId(value)
		if err != nil {
			fakeApiRefuse(writer, http.StatusBadRequest, "bad_request", "Invalid sidecar id.", nil)
			return
		}
		after = parsed
	}
	joins := func() []map[string]any {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		sidecarIds := slices.SortedFunc(maps.Keys(self.core.inviteJoins), func(a sidecar.Id, b sidecar.Id) int {
			return bytes.Compare(a.Bytes(), b.Bytes())
		})
		joins := []map[string]any{}
		for _, sidecarId := range sidecarIds {
			join := self.core.inviteJoins[sidecarId]
			if join.MemberId != (sidecar.Id{}) && 0 < bytes.Compare(sidecarId.Bytes(), after.Bytes()) {
				joins = append(joins, map[string]any{"sidecar_id": sidecarId, "member_id": join.MemberId, "invite_id": join.InviteId, "mac": bytes.Clone(join.Mac),
					"create_time": self.clock.Now()})
			}
		}
		return joins
	}()
	count := min(len(joins), fakeApiInviteJoinsPageCount)
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{"unverified_joins": joins[:count], "more": count < len(joins)})
}
