//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// A new device's admission by a person who compared its number (identity_approve_device.go).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Api's two identity lookups for one device, over the delta route the admission is posted to.
type testDeviceLookup struct {
	delta    *testDeltaApi
	target   Id
	clientId Id
	record   *sidecarIdentityReply
	// what the lookup by client says of the tag, nil for an api that leaves it out
	tagged *bool
	// whether the list of what waits for the caller's own person leaves the device out, as one of another person's, or the
	// status that refuses the list
	notOwn       bool
	waitingError int
}

// Answers the two lookups from the device's record, and the rest as the delta route does.
func (self *testDeviceLookup) RoundTrip(request *http.Request) (*http.Response, error) {
	switch {
	case request.Method == http.MethodGet && request.URL.Path == "/sidecar/identity/"+self.target.String():
		return testApiAnswer(http.StatusOK, self.record)
	case request.Method == http.MethodGet && request.URL.Path == "/sidecar/identity" && request.URL.Query().Get("client_id") == self.clientId.String():
		return testApiAnswer(http.StatusOK, &islandPairingIdentityReply{SidecarId: self.record.SidecarId, Tagged: self.tagged,
			IdentityPublicKey: self.record.IdentityPublicKey, IdentityAlg: self.record.IdentityAlg, Status: self.record.Status})
	}
	if request.Method == http.MethodGet && request.URL.Path == "/sidecar/waiting" {
		devices := []*SidecarWaitingDevice{{SidecarId: NewId()}}
		if !self.notOwn {
			devices = append(devices, &SidecarWaitingDevice{SidecarId: self.target})
		}
		return testApiAnswer(max(self.waitingError, http.StatusOK), &sidecarWaitingReply{Devices: devices})
	}
	return self.delta.RoundTrip(request)
}

// A consented device of a hosted network and a second device api names for it.
type testDeviceAdmission struct {
	*alarmTestWorld
	api    *testDeviceLookup
	key    []byte
	number string
}

// A device waiting for admission, its own statement signed, beside an enrolled one that trusts the log.
func newTestDeviceAdmission(t *testing.T) *testDeviceAdmission {
	t.Helper()
	world := newAlarmTestWorld(t)
	running := world.sidecar
	anchor := sha256.Sum256([]byte("genesis"))
	if err := running.TrustFirstUse(anchor[:]); err != nil {
		t.Fatal(err)
	}
	target, clientId := NewId(), NewId()
	signed, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{NetworkId: running.currentIdentity().NetworkId, SidecarId: target,
		ClientId: clientId, Generation: 1, IssuedAt: world.clock.Now()}, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	binding, err := VerifySidecarIdentityBinding(signed)
	if err != nil {
		t.Fatal(err)
	}
	number, err := SafetyNumber(anchor[:], binding.IdentityKeySha256())
	if err != nil {
		t.Fatal(err)
	}
	untagged := false
	admission := &testDeviceAdmission{alarmTestWorld: world, key: binding.IdentityPublicKey, number: number, api: &testDeviceLookup{
		delta: &testDeltaApi{}, target: target, clientId: clientId, tagged: &untagged,
		record: &sidecarIdentityReply{SidecarId: &target, Status: "active", IdentityAlg: configIdentityAlgDouble,
			IdentityPublicKey: binding.IdentityPublicKey, Binding: signed},
	}}
	running.sidecarApi.setTransport(admission.api)
	return admission
}

// The target's row in the verified state.
func (self *testDeviceAdmission) stand(edit func(row *bridge.SidecarRow)) {
	row := &bridge.SidecarRow{SidecarId: self.api.target.Bytes(), MemberId: self.memberId.Bytes(), AdmittedAt: 3, LiveSince: 3,
		IdentityAlg: configIdentityAlgDouble, IdentityKeySha256: testSigningKeyHash(self.key)}
	edit(row)
	self.authority.stateLock.Lock()
	defer self.authority.stateLock.Unlock()
	self.authority.sidecars[self.api.target] = &AclSidecar{MemberId: self.memberId, IdentityKey: bytes.Clone(self.key), Row: row}
}

// The number shown is the target's under this network's Genesis, and only the confirmation of that number signs: one
// SidecarAdmit of that id and key, under this device's member, with no capability.
func TestDeviceAdmissionSignsTheComparedDevice(t *testing.T) {
	world := newTestDeviceAdmission(t)
	running, target := world.sidecar, world.api.target
	if _, err := running.PreviewDeviceAdmission(t.Context(), target); !errors.Is(err, ErrSidecarApprovalAuthority) {
		t.Fatalf("an unconsented device's preview: %v", err)
	}
	world.consentSelf()
	preview, err := running.PreviewDeviceAdmission(t.Context(), target)
	if err != nil || preview.SafetyNumber != world.number || preview.MemberId != world.memberId || preview.NetworkId != running.currentIdentity().NetworkId {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	changed := *preview
	changed.SafetyNumber = "another number"
	if err := running.ConfirmDeviceAdmission(t.Context(), target, changed, nil); !errors.Is(err, ErrDeviceAdmissionConfirmation) {
		t.Fatalf("another number: %v", err)
	}
	if posts := world.api.delta.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements were signed before the comparison", len(posts))
	}
	if err := running.ConfirmDeviceAdmission(t.Context(), target, *preview, nil); err != nil {
		t.Fatal(err)
	}
	posts := world.api.delta.postsSoFar()
	var signed bridge.Signed
	var admit protocol.SidecarAdmit
	if len(posts) != 1 || proto.Unmarshal(posts[0], &signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT ||
		proto.Unmarshal(signed.GetBody(), &admit) != nil {
		t.Fatalf("%d statements, the first of type %v", len(posts), signed.GetType())
	}
	if !bytes.Equal(admit.GetSidecarId(), target.Bytes()) || !bytes.Equal(admit.GetIdentityPublicKey(), world.key) ||
		!bytes.Equal(admit.GetMemberId(), world.memberId.Bytes()) || admit.GetCapabilities() != 0 || admit.GetEphemeral() || admit.GetNotAfter() != 0 || len(admit.GetTagIds()) != 0 {
		t.Fatalf("admission: %+v", &admit)
	}
}

// An authority whose log has entries this device has not read: a catch-up reads them.
type testUnreadAuthority struct {
	*testActAuthority
	unread func()
	err    error
}

// Reads the entries the device had not read.
func (self *testUnreadAuthority) CatchUp(ctx context.Context) error {
	self.unread()
	return self.err
}

// A device that comes back admits by the log as it stands now: one removed while it was away signs nothing, and one whose
// log does not answer goes by what it holds.
func TestDeviceAdmissionReadsTheLogFirst(t *testing.T) {
	for _, removed := range []bool{true, false} {
		world := newTestDeviceAdmission(t)
		world.consentSelf()
		running, target := world.sidecar, world.api.target
		authority := &testUnreadAuthority{testActAuthority: world.authority, unread: func() {}, err: errors.New("no log answers")}
		if removed {
			authority.unread, authority.err = func() {
				world.authority.stateLock.Lock()
				defer world.authority.stateLock.Unlock()
				delete(world.authority.sidecars, running.currentIdentity().SidecarId)
			}, nil
		}
		t.Cleanup(running.InstallAuthority(authority))
		_, err := running.PreviewDeviceAdmission(t.Context(), target)
		if removed && !errors.Is(err, ErrSidecarApprovalAuthority) || !removed && err != nil {
			t.Errorf("removed while away %t: %v", removed, err)
		}
	}
}

// Nothing is signed for a device api marks tagged, leaves unmarked or no longer lists as active, for one whose key
// changed after the comparison, for one admitted fully or revoked, or from an island. A paired device's reach-only row
// is what a full admission replaces, so it alone is no refusal.
func TestDeviceAdmissionRefusals(t *testing.T) {
	refuse := func(name string, want error, edit func(world *testDeviceAdmission)) {
		t.Helper()
		world := newTestDeviceAdmission(t)
		world.consentSelf()
		preview, err := world.sidecar.PreviewDeviceAdmission(t.Context(), world.api.target)
		if err != nil {
			t.Fatalf("%s: before the change: %v", name, err)
		}
		edit(world)
		err = world.sidecar.ConfirmDeviceAdmission(context.WithoutCancel(t.Context()), world.api.target, *preview, nil)
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, not %v", name, err, want)
		}
		if want != nil && len(world.api.delta.postsSoFar()) != 0 {
			t.Errorf("%s: a statement was signed", name)
		}
	}
	refuse("tagged", ErrDeviceAdmissionTarget, func(world *testDeviceAdmission) { *world.api.tagged = true })
	refuse("no tagged mark", ErrSidecarApiReply, func(world *testDeviceAdmission) { world.api.tagged = nil })
	refuse("revoked at api", ErrDeviceAdmissionTarget, func(world *testDeviceAdmission) { world.api.record.Status = "revoked" })
	refuse("another key", ErrSidecarApiReply, func(world *testDeviceAdmission) {
		world.api.record.IdentityPublicKey = append(bytes.Clone(world.key[:len(world.key)-1]), world.key[len(world.key)-1]^1)
	})
	refuse("admitted", ErrDeviceAdmissionStands, func(world *testDeviceAdmission) { world.stand(func(row *bridge.SidecarRow) {}) })
	refuse("revoked", ErrDeviceAdmissionTarget, func(world *testDeviceAdmission) {
		world.stand(func(row *bridge.SidecarRow) { row.RevokedAt = 7 })
	})
	refuse("an island", ErrDeviceAdmissionIsland, func(world *testDeviceAdmission) {
		world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	})
	refuse("paired", nil, func(world *testDeviceAdmission) {
		world.stand(func(row *bridge.SidecarRow) { row.Capabilities = configCapabilityPaired })
	})
}
