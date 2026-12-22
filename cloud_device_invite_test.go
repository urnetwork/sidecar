//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The wizard's invite on the caller's device, against the synthetic API only (QD-1539 and QD-2030).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// An unverified client token with the local device ids for the outbound check. The server verifies its own tokens.
func testCloudDeviceToken(identity *SidecarIdentity) string {
	return testPairClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"device_id":%q,"strict_exp":true,"admin_refused":true}`,
		identity.NetworkId, identity.ClientId, NewId()))
}

// Constructing the hosted wizard takes no action. A mint needs both the bearer and the current ClientKey.
func TestCloudInviteDefaultWizardUsesDevice(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	key, err := (&testCloudMinter{}).MintCloudInvite(t.Context(), 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Erase()
	transport := answerWith(http.StatusOK, `{"auth_key":"`+key.Bearer()+`"}`)
	api := newTestSidecarApi(t, transport)
	token := testCloudDeviceToken(world.sidecar.currentIdentity())
	api.SetByJwt(token)
	world.sidecar.sidecarApi = api
	wizard, err := world.sidecar.NewCloudWizardOn(nil)
	if err != nil {
		t.Fatal(err)
	}
	minter := wizard.args.Minter
	if minter == nil {
		t.Fatal("a hosted wizard has no device invite minter")
	}
	if got, err := minter.MintCloudInvite(t.Context(), 15*time.Minute); got != nil || err == nil {
		t.Fatal("a device without a signer minted an invite")
	}
	publicKey := installTestDpopSigner(t, api)
	api.SetByJwt("")
	if got, err := minter.MintCloudInvite(t.Context(), 15*time.Minute); got != nil || err == nil {
		t.Fatal("a device without a bearer minted an invite")
	}
	other := world.sidecar.currentIdentity()
	other.NetworkId = NewId()
	api.SetByJwt(testCloudDeviceToken(other))
	if got, err := minter.MintCloudInvite(t.Context(), 15*time.Minute); got != nil || err == nil {
		t.Fatal("a device minted in another network")
	}
	other = world.sidecar.currentIdentity()
	other.ClientId = NewId()
	api.SetByJwt(testCloudDeviceToken(other))
	if got, err := minter.MintCloudInvite(t.Context(), 15*time.Minute); got != nil || err == nil {
		t.Fatal("a device minted on another client")
	}
	api.SetByJwt(token)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := minter.MintCloudInvite(cancelled, 15*time.Minute); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled mint must stop")
	}
	if transport.requestCount() != 0 {
		t.Fatal("contacted the API before the device was ready")
	}
	got, err := minter.MintCloudInvite(t.Context(), 15*time.Minute)
	if err != nil || got == nil || got.Bearer() != key.Bearer() || got.Bundle() != nil {
		t.Fatal("the signed invite did not return its one bearer")
	}
	defer got.Erase()
	request, body := transport.onlyRequest(t)
	if request.Method != "POST" || request.URL.String() != "https://api.example/sidecar/cloud-invite" ||
		request.Header.Get("Authorization") != "Bearer "+token {
		t.Fatal("the mint used the wrong credential or route")
	}
	checkTestDpopHeader(t, request, publicKey, "POST", request.URL.String(), token)
	fields := map[string]int64{}
	if json.Unmarshal(body, &fields) != nil || len(fields) != 1 || fields["duration_seconds"] != 900 {
		t.Fatal("only the lifetime belongs on the wire")
	}
}

// Wizard refusals must never echo the API reply. A bundle would grant more than enrollment.
func TestCloudInviteDefaultWizardRejectsSecrets(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	key, err := (&testCloudMinter{}).MintCloudInvite(t.Context(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Erase()
	for _, answer := range []string{
		`{"auth_key":"` + key.Bearer() + `#AA"}`,
		`{"error":{"message":"` + key.Bearer() + `"}}`,
		`{"auth_key":"` + key.Bearer() + `","error":{"message":"refused"}}`,
		`{"auth_key":"` + key.Bearer(),
	} {
		transport := answerWith(http.StatusOK, answer)
		api := newTestSidecarApi(t, transport)
		api.SetByJwt(testCloudDeviceToken(world.sidecar.currentIdentity()))
		installTestDpopSigner(t, api)
		world.sidecar.sidecarApi = api
		wizard, err := world.sidecar.NewCloudWizardOn(nil)
		if err != nil {
			t.Fatal(err)
		}
		if wizard.args.Minter == nil {
			t.Fatal("no minter for the device")
		}
		got, err := wizard.args.Minter.MintCloudInvite(t.Context(), 5*time.Minute)
		if got != nil || err == nil || strings.Contains(err.Error(), key.Bearer()) || transport.requestCount() != 1 {
			t.Fatal("accepted or exposed a malformed answer")
		}
	}
}

// A network indexer enclave needs two tags. An ordinary member invite cannot stand in for that authority.
func TestCloudInviteIndexerNeedsItsTaggedAuthority(t *testing.T) {
	world := newTestCloudWizardWorld(t)
	run := &cloudCreateRun{wizard: world.wizard}
	enclaveId := NewEnclaveId()
	record := &CloudStackRecord{Kind: CloudKindIndexerEnclave, EnclaveId: &enclaveId}
	if err := run.mintInvite(t.Context(), record); err == nil || run.invite != nil || world.minter.count() != 0 {
		t.Fatal("a network indexer enclave took an untagged member key")
	}
}
