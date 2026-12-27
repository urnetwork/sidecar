// POST /sidecar/let-in on the fake api (§7.10): which devices of a network whose log is in a local store that log let in,
// as those devices tell api, by the core's own checks (sidecar.LetInDevice), which server's rows are judged by too. The
// device that began the network says so before any other. Server's rules of who else may and when, by a person's role and by how long they
// had no other device, are server's (its sidecar_let_in_model.go): this api holds no member rows, and answers another
// that no device let in with wait until LetWaitedIn.

package sidecartest

import (
	"bytes"
	"errors"
	"maps"
	"net/http"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The route, as RouteCount names it.
const FakeApiLetInRoute = "POST /sidecar/let-in"

type fakeApiLetInArgs struct {
	Signed   []byte `json:"signed"`
	Proposal []byte `json:"proposal"`
	Stands   bool   `json:"stands"`
	Began    bool   `json:"began"`
	Browser  bool   `json:"browser"`
}

// What api holds of a device that its network let in, nil for one that isn't.
func (self *FakeApi) LetIn(sidecarId sidecar.Id) *sidecar.LetInDevice {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	device := self.core.letIn[sidecarId]
	if device == nil {
		return nil
	}
	copied := *device
	copied.Keys = slices.Clone(device.Keys)
	return &copied
}

// Takes the device by itself, as server does once its person has had no other for some days.
func (self *FakeApi) LetWaitedIn(networkId sidecar.Id, sidecarId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.putLetInLocked(networkId, sidecarId, false)
}

func (self *FakeApi) putLetInLocked(networkId sidecar.Id, sidecarId sidecar.Id, browser bool) {
	identity := self.core.identities[sidecarId]
	if identity == nil || self.core.letIn[sidecarId] != nil {
		return
	}
	self.core.letIn[sidecarId] = &sidecar.LetInDevice{
		NetworkId: networkId, SidecarId: sidecarId, IdentityPublicKey: slices.Clone(identity.identityPublicKey), Browser: browser,
	}
}

func (self *FakeApi) handleLetIn(writer http.ResponseWriter, request *http.Request) {
	client, _ := self.requireClient(writer, request)
	if client == nil {
		return
	}
	args := &fakeApiLetInArgs{}
	if !self.readJson(writer, request, args) {
		return
	}
	status, code := self.letIn(client, args)
	if code != "" {
		fakeApiRefuse(writer, status, code, "Not taken.", nil)
		return
	}
	fakeApiWriteJson(writer, http.StatusOK, map[string]any{})
}

func (self *FakeApi) letIn(client *fakeApiClient, args *fakeApiLetInArgs) (status int, code string) {
	if !self.LocalStore(client.networkId) {
		return http.StatusConflict, "not_local"
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	identity := self.core.identities[client.sidecarId]
	if identity == nil || identity.networkId != client.networkId || identity.status != fakeApiIdentityActive {
		return http.StatusForbidden, "caller_refused"
	}
	device := self.core.letIn[client.sidecarId]
	if args.Stands {
		if device == nil && (!args.Began || slices.ContainsFunc(slices.Collect(maps.Values(self.core.letIn)), func(other *sidecar.LetInDevice) bool {
			return other.NetworkId == client.networkId
		})) {
			return http.StatusConflict, sidecar.SidecarLetInCodeWait
		}
		self.putLetInLocked(client.networkId, client.sidecarId, args.Browser)
		return http.StatusOK, ""
	}
	if device == nil {
		return http.StatusForbidden, sidecar.SidecarLetInCodeNotLetIn
	}
	refused := func(err error) (int, string) {
		if errors.Is(err, sidecar.ErrLetInPresence) {
			return http.StatusForbidden, "presence"
		}
		return http.StatusBadRequest, "let_in_invalid"
	}
	now := self.clock.Now()
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(args.Signed, signed); err != nil {
		return refused(err)
	}
	switch bridge.SignedType(signed.GetType()) {
	case bridge.SignedType_SIGNED_KEY_REGISTER, bridge.SignedType_SIGNED_KEY_REVOKE:
		registered, revokedKeyId, err := device.VerifyKey(args.Signed, now)
		if err != nil {
			return refused(err)
		}
		for _, other := range self.core.letIn {
			other.Keys = slices.DeleteFunc(other.Keys, func(key *bridge.KeyRow) bool { return bytes.Equal(key.GetKeyId(), revokedKeyId) })
		}
		if registered != nil {
			device.Keys = append(device.Keys, registered)
		}
	default:
		admission, err := device.VerifyAdmission(args.Signed, args.Proposal, now)
		if err != nil {
			return refused(err)
		}
		subject := self.core.identities[admission.SidecarId]
		if subject == nil || subject.networkId != client.networkId || subject.status != fakeApiIdentityActive ||
			!bytes.Equal(subject.identityPublicKey, admission.IdentityPublicKey) {
			return http.StatusNotFound, "no_subject"
		}
		self.putLetInLocked(client.networkId, admission.SidecarId, admission.Browser)
	}
	return http.StatusOK, ""
}
