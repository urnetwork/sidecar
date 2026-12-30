//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The ordinary identity route over a scripted in-memory transport. The first binding vector and
// genesis bytes 01..20 give a fixed safety number independent of the wizard's calculation.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	cloudTestTarget = "2122232425262728292a2b2c2d2e2f30"
	cloudTestDigits = "560252819099077262058815357579924174621401629850066336137133"
	cloudTestLine   = "ur-cloud-v1 boot sidecar_id=" + cloudTestTarget + " safety=" + cloudTestDigits + "\n"
)

// A member device with its own local anchor. The untrusted reply is independent of the console.
type cloudIdentityFixture struct {
	device    *Sidecar
	reply     sidecarIdentityReply
	transport *scriptedApiTransport
	duringGet func()
}

// Serve the current binding and a separate copy in its history. A broken current binding must
// never be rescued by falling back to that copy.
func newCloudIdentityFixture(t *testing.T) *cloudIdentityFixture {
	t.Helper()
	vector := readBindingVectors(t)[0]
	key, err := hex.DecodeString(vector.IdentityPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := hex.DecodeString(vector.SignedBinding)
	if err != nil {
		t.Fatal(err)
	}
	target := testBindingFields()
	secrets := newGkmTestSecrets()
	anchor := &SidecarAnchor{GenesisSha256: countingBytes(1, sha256.Size), Source: SidecarAnchorFirstUse}
	if err := persistSidecarAnchor(secrets, anchor); err != nil {
		t.Fatal(err)
	}
	f := &cloudIdentityFixture{
		device: &Sidecar{
			networkId:   &target.NetworkId,
			coreSecrets: secrets,
			identity: &SidecarIdentity{
				NetworkId: target.NetworkId, SidecarId: Id{8}, ClientId: Id{9}, Generation: 2,
			},
		},
		reply: sidecarIdentityReply{
			SidecarId: &target.SidecarId, IdentityAlg: configIdentityAlgDouble, Status: "active",
			IdentityPublicKey: key, Binding: signed, Bindings: [][]byte{bytes.Clone(signed)},
		},
	}
	f.transport = &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
		if f.duringGet != nil {
			f.duringGet()
		}
		body, err := json.Marshal(f.reply)
		if err != nil {
			return nil, err
		}
		return syntheticResponse(request, http.StatusOK, string(body), nil), nil
	}}
	f.device.sidecarApi = newTestSidecarApi(t, f.transport)
	return f
}

// Observe the error and the absence of any binding for a mismatched or incomplete response.
func (self *cloudIdentityFixture) refuse(t *testing.T, line string, want error) {
	t.Helper()
	got, err := self.device.cloudBootIdentity(t.Context(), []byte(line), int64(len(line)))
	if got != nil || !errors.Is(err, want) {
		t.Fatalf("binding returned %t, error %v, want %v", got != nil, err, want)
	}
}

// The wizard reads exactly one current identity, by sidecar id, without filing an admission.
func TestCloudConsoleMatchVerifiesIdentity(t *testing.T) {
	f := newCloudIdentityFixture(t)
	got, err := f.device.cloudBootIdentity(t.Context(), []byte(cloudTestLine), int64(len(cloudTestLine)))
	if err != nil || got == nil {
		t.Fatalf("missing verified identity, error %v", err)
	}
	want := testBindingFields()
	if got.SidecarId != want.SidecarId || got.NetworkId != want.NetworkId || got.ClientId != want.ClientId ||
		got.Generation != 1 || !bytes.Equal(got.IdentityPublicKey, f.reply.IdentityPublicKey) {
		t.Fatal("wrong signed identity")
	}
	request, body := f.transport.onlyRequest(t)
	if request.Method != http.MethodGet || request.URL.String() != "https://api.example/sidecar/identity/"+want.SidecarId.String() ||
		len(body) != 0 || request.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Fatal("expected the current identity route")
	}
	names, err := f.device.coreSecrets.List("")
	if err != nil || len(names) != 1 || names[0] != sidecarAnchorRecordName {
		t.Fatal("observation changed the reader's store")
	}
}

// Even when the server echoes the changed id, the signed id must match the line.
func TestCloudConsoleMatchRefusesOtherSidecar(t *testing.T) {
	f := newCloudIdentityFixture(t)
	other := strings.Replace(cloudTestLine, cloudTestTarget, testCloudBootConsoleId, 1)
	f.refuse(t, other, ErrSidecarApiReply)
	otherId, err := ParseId(testCloudBootConsoleId)
	if err != nil {
		t.Fatal(err)
	}
	f.reply.SidecarId = &otherId
	f.refuse(t, other, errCloudBootIdentity)
	f = newCloudIdentityFixture(t)
	f.refuse(t, strings.Replace(cloudTestLine, cloudTestDigits, "9"+cloudTestDigits[1:], 1), errCloudBootIdentity)
}

// Both signatures, the record's public key, the algorithm and the active status matter.
func TestCloudConsoleMatchRefusesBadBindings(t *testing.T) {
	for _, client := range []bool{false, true} {
		f := newCloudIdentityFixture(t)
		signed, _ := splitTestBinding(t, f.reply.Binding)
		if client {
			signed.ClientSignature[0] ^= 1
		} else {
			signed.IdentitySignature[0] ^= 1
		}
		f.reply.Binding = marshalCanonical(t, signed)
		f.refuse(t, cloudTestLine, ErrSidecarBindingInvalid)
	}
	f := newCloudIdentityFixture(t)
	f.reply.Binding = nil
	f.refuse(t, cloudTestLine, ErrSidecarBindingInvalid)
	f = newCloudIdentityFixture(t)
	f.reply.IdentityPublicKey[0] ^= 1
	f.refuse(t, cloudTestLine, errCloudBootIdentity)
	f = newCloudIdentityFixture(t)
	f.reply.IdentityAlg = "unknown"
	f.refuse(t, cloudTestLine, errCloudBootIdentity)
	f = newCloudIdentityFixture(t)
	f.reply.Status = "revoked"
	f.refuse(t, cloudTestLine, errCloudBootIdentity)
}

// A genuinely signed binding can be for a shared network or the wrong client generation.
func TestCloudConsoleMatchRequiresCurrentNetwork(t *testing.T) {
	identitySeed, clientSeed := testBindingSeeds()
	for _, change := range []func(*SidecarIdentityBinding){
		func(b *SidecarIdentityBinding) { b.NetworkId = Id{7} },
		func(b *SidecarIdentityBinding) { b.Generation++ },
		func(b *SidecarIdentityBinding) { b.ClientId = Id{9} },
	} {
		f := newCloudIdentityFixture(t)
		fields := testBindingFields()
		change(fields)
		signed, err := NewSidecarIdentityBinding(fields, identitySeed, clientSeed)
		if err != nil {
			t.Fatal(err)
		}
		f.reply.Binding = signed
		f.refuse(t, cloudTestLine, errCloudBootIdentity)
	}
	f := newCloudIdentityFixture(t)
	if err := f.device.coreSecrets.Delete(sidecarAnchorRecordName); err != nil {
		t.Fatal(err)
	}
	if err := f.device.TrustFirstUse(countingBytes(2, sha256.Size)); err != nil {
		t.Fatal(err)
	}
	f.refuse(t, cloudTestLine, errCloudBootIdentity)
}

// A change of reader while api answers invalidates the observation.
func TestCloudConsoleMatchRechecksReader(t *testing.T) {
	f := newCloudIdentityFixture(t)
	f.duringGet = func() {
		f.device.stateLock.Lock()
		defer f.device.stateLock.Unlock()
		f.device.identity.Generation++
	}
	f.refuse(t, cloudTestLine, errCloudBootIdentity)
	f = newCloudIdentityFixture(t)
	f.duringGet = func() {
		f.device.stateLock.Lock()
		defer f.device.stateLock.Unlock()
		f.device.networkId = nil
	}
	f.refuse(t, cloudTestLine, ErrSidecarNoIdentity)
	f = newCloudIdentityFixture(t)
	f.duringGet = func() {
		f.device.sidecarApi.SetByJwt("")
		f.device.sidecarApi.SetByJwt(testByJwt)
	}
	f.refuse(t, cloudTestLine, errCloudBootIdentity)
}

// Missing or conflicting lines and absent local trust cannot trigger a lookup.
func TestCloudConsoleMatchChecksBeforeLookup(t *testing.T) {
	f := newCloudIdentityFixture(t)
	fragment := []byte(strings.TrimSuffix(cloudTestLine, "\n"))
	got, err := f.device.cloudBootIdentity(t.Context(), fragment, int64(len(fragment)))
	if got != nil || err != nil {
		t.Fatal("expected a pending console read")
	}
	f.refuse(t, cloudTestLine+testCloudBootConsoleRecord+"\n", ErrCloudBootConsoleConflict)
	f.device.sidecarApi.SetByJwt("")
	f.refuse(t, cloudTestLine, ErrSidecarApiNoToken)
	f.device.sidecarApi.SetByJwt(testByJwt)
	networkId := f.device.networkId
	f.device.networkId = &Id{7}
	f.refuse(t, cloudTestLine, ErrSidecarNoIdentity)
	f.device.networkId = networkId
	if err := f.device.coreSecrets.Delete(sidecarAnchorRecordName); err != nil {
		t.Fatal(err)
	}
	f.refuse(t, cloudTestLine, ErrSidecarStoreAbsent)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err = f.device.cloudBootIdentity(ctx, []byte(cloudTestLine), int64(len(cloudTestLine)))
	if got != nil || !errors.Is(err, context.Canceled) || f.transport.requestCount() != 0 {
		t.Fatal("unexpected lookup or identity on cancellation")
	}
}

// What the network's state says may change while api answers for the VM's identity. The approval that lands meanwhile
// ends the step; a VM revoked by then, and a device whose own say ended, stay refused.
func TestCloudAdmitReadsTheStateAgainAfterTheLookup(t *testing.T) {
	target, memberId := testBindingFields(), Id{10}
	admission := func(sidecarId Id, revokedAt uint64) *AclSidecar {
		row := &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: 41, RevokedAt: revokedAt}
		return &AclSidecar{Row: row, MemberId: memberId}
	}
	for _, c := range []struct {
		name      string
		meanwhile func(authority *testActAuthority, selfId Id)
		want      error
	}{
		{name: "the approval lands", meanwhile: func(authority *testActAuthority, selfId Id) {
			authority.sidecars[target.SidecarId] = admission(target.SidecarId, 0)
		}},
		{name: "the VM is revoked", want: ErrSidecarApprovalAuthority, meanwhile: func(authority *testActAuthority, selfId Id) {
			authority.sidecars[target.SidecarId] = admission(target.SidecarId, 42)
		}},
		{name: "this device's say ends", want: ErrSidecarApprovalAuthority, meanwhile: func(authority *testActAuthority, selfId Id) {
			delete(authority.consents, [2]Id{selfId, memberId})
		}},
	} {
		f := newCloudIdentityFixture(t)
		selfId, authority := f.device.identity.SidecarId, newTestActAuthority()
		authority.sidecars[selfId] = admission(selfId, 0)
		authority.consents[[2]Id{selfId, memberId}] = true
		f.device.setAuthority(authority)
		f.duringGet = func() {
			authority.stateLock.Lock()
			defer authority.stateLock.Unlock()
			c.meanwhile(authority, selfId)
		}
		run := &cloudCreateRun{wizard: &CloudWizard{network: f.device}}
		record := &CloudStackRecord{SidecarId: &target.SidecarId, SafetyNumber: cloudTestDigits}
		pending, err := run.admit(t.Context(), record)
		if pending != "" || !errors.Is(err, c.want) || record.ApprovalId != nil || f.transport.requestCount() != 1 {
			t.Errorf("%s: pending %q, %v after %d lookups", c.name, pending, err, f.transport.requestCount())
		}
	}
}

// A create that waits for its approval waits on where one look at api goes unanswered, as when a phone changes networks.
// Before the approval is open, on api's own refusal and once the person gave the create up, the step fails as before.
func TestCloudAdmitWaitsOnWhereApiGivesNoAnswer(t *testing.T) {
	target, memberId, approvalId := testBindingFields(), Id{10}, Id{11}
	for _, c := range []struct {
		name    string
		opened  bool
		status  int
		givesUp bool
		pending string
	}{
		{name: "no reply", opened: true, pending: "admission"},
		{name: "a server that fails", opened: true, status: http.StatusServiceUnavailable, pending: "admission"},
		{name: "no reply before the approval is open"},
		{name: "a refusal", opened: true, status: http.StatusForbidden},
		{name: "the person gives it up", opened: true, givesUp: true},
	} {
		f := newCloudIdentityFixture(t)
		selfId, authority := f.device.identity.SidecarId, newTestActAuthority()
		row := &bridge.SidecarRow{SidecarId: selfId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: 41}
		authority.sidecars[selfId] = &AclSidecar{Row: row, MemberId: memberId}
		authority.consents[[2]Id{selfId, memberId}] = true
		f.device.setAuthority(authority)
		ctx, cancel := context.WithCancel(t.Context())
		f.transport.answer = func(request *http.Request, _ []byte) (*http.Response, error) {
			if c.givesUp {
				cancel()
			}
			if c.status == 0 {
				return nil, errors.New("the network is unreachable")
			}
			return syntheticResponse(request, c.status, `{"code":"synthetic","error":"synthetic"}`, nil), nil
		}
		record := &CloudStackRecord{SidecarId: &target.SidecarId, SafetyNumber: cloudTestDigits}
		if c.opened {
			record.ApprovalId = &approvalId
		}
		pending, err := (&cloudCreateRun{wizard: &CloudWizard{network: f.device}}).admit(ctx, record)
		cancel()
		if pending != c.pending || (err == nil) != (c.pending != "") {
			t.Errorf("%s: pending %q, %v", c.name, pending, err)
		}
		if c.opened != (record.ApprovalId != nil) || c.opened && *record.ApprovalId != approvalId {
			t.Errorf("%s: the approval is %v", c.name, record.ApprovalId)
		}
	}
}
