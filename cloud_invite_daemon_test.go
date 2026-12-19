//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A daemon uses its enrolled device's own invitation authority only on the confirmed path.

package sidecar

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The enrolled API and the VM's identity lookup share a transport in the control fixture.
type testCloudInviteTransport struct {
	device http.RoundTripper
	invite http.RoundTripper
}

// Dispatch the complete request including its body.
func (self *testCloudInviteTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path == "/sidecar/cloud-invite" {
		return self.invite.RoundTrip(request)
	}
	return self.device.RoundTrip(request)
}

// The API double answers only this VM's mint. Its binding, safety number and admission card use the ordinary
// control fixture. Every wizard response and the persisted stack record must remain free of the VM's key.
func TestCloudInviteDaemonOnlyMintsConfirmed(t *testing.T) {
	world := newTestCloudDaemonWorld(t)
	key, err := (&testCloudMinter{}).MintCloudInvite(t.Context(), 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Erase()
	transport := answerWith(http.StatusOK, `{"auth_key":"`+key.Bearer()+`"}`)
	api := newTestSidecarApi(t, &testCloudInviteTransport{device: world.transport, invite: transport})
	identity := world.sidecar.currentIdentity()
	token := testCloudDeviceToken(identity)
	api.SetByJwt(token)
	signer := installTestDpopSigner(t, api)
	world.sidecar.sidecarApi = api
	hosted, err := world.sidecar.NewCloudWizardOn(nil)
	if err != nil {
		t.Fatal(err)
	}
	world.wizard.args.Minter = hosted.args.Minter
	params := &DaemonCloudCreateParams{CloudCreateParams: *testCloudCreateParams()}
	for _, mode := range []string{DaemonModeMcp, DaemonModeHook, DaemonModeControl} {
		if denial := world.call(t, mode, DaemonMethodCloudCreate, params, mode != DaemonModeControl, nil); denial == nil {
			t.Fatal("a create without a confirmed control call was accepted")
		}
	}
	if transport.requestCount() != 0 {
		t.Fatal("an unconfirmed request minted the invite")
	}
	var reply json.RawMessage
	if refusal := world.call(t, DaemonModeControl, DaemonMethodCloudCreate, params, true, &reply); refusal != nil {
		t.Fatal("the confirmed member did not reach admission")
	}
	if bytes.Contains(reply, []byte(key.Bearer())) {
		t.Fatal("the daemon exposed the VM's key")
	}
	created := &CloudCreateResult{}
	if json.Unmarshal(reply, created) != nil || created.Record == nil || created.Pending != "admission" ||
		created.Record.InviteCount != 1 || world.adapter.count("create") != 1 || len(world.posted(t)) != 0 {
		t.Fatal("the device did not stop at the person's admission")
	}
	request, _ := transport.onlyRequest(t)
	checkTestDpopHeader(t, request, signer, http.MethodPost, request.URL.String(), token)
	stack := world.adapter.stacks[created.Record.StackId]
	if stack == nil || !strings.HasPrefix(stack.invite, key.Bearer()+"#") {
		t.Fatal("the VM never received its anchored key")
	}
	read, err := world.wizard.args.Stacks.Read(t.Context(), created.Record.StackId)
	if err != nil || read.Record == nil {
		t.Fatal("the admission step was not persisted")
	}
	saved, err := json.Marshal(read.Record)
	if err != nil || bytes.Contains(saved, []byte(key.Bearer())) {
		t.Fatal("the persisted stack kept the VM's key")
	}
}
