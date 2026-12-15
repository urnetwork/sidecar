//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestCodeRecoveryAdmissionUsesTheJoiningLog(t *testing.T) {
	net := newTestConfigNet(t)
	memberId, device := net.consentedMember("joining recovery device")
	state := configCopyState(net.log.State())
	api := newTestSigningKeyApi(device.publicKey())
	state.signingKeys = newTestSigningKeyStore(t, &SigningKeyStoreArgs{Api: api})
	net.log.state.Store(state)
	client := &ConfigClient{}
	client.unconfirmed.Store(net.log)
	published := client.Authority()
	authority := &codeRecoveryAuthority{ConfigAuthority: published}
	running := &Sidecar{identity: &SidecarIdentity{SidecarId: device.sidecarId}}

	if running.admittedBy(published) {
		t.Fatal("the published log already holds the joining admission")
	}
	if !running.admittedBy(authority) {
		t.Fatal("recovery missed the admission in its joining log")
	}
	admission := admissionForKeyHash(authority, device.sidecarId)
	if hash, ok := admissionIdentityKeySha256(admission); !ok || admission.MemberId != memberId || hash != bridge.SigningKeyHash(device.publicKey()) {
		t.Fatal("the joining log did not supply the admitted member and identity key hash")
	}
	if calls := api.askedCount(); calls != 0 {
		t.Fatalf("checking the joining admission made %d signing-key lookups", calls)
	}
}
