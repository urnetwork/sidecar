//go:build !ios_extension && !sidecar_http

// Browser custody uses the ordinary ReaderKey and secret repository tests'
// real seals. No company network or browser storage participates.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// A fixture for the HTTP issuer's Grok code. No live host is registered.
func PlanPageForTest(ctx context.Context, begin func(context.Context) (*PlanSigninDeviceCode, error)) *PlanPageHost {
	ctx, cancel := context.WithCancel(ctx)
	return &PlanPageHost{ctx: ctx, cancel: cancel, begin: begin}
}

// A plan uses auto on the page even when device is its saved default.
func TestPlanPageLegNoDeviceExit(t *testing.T) {
	key := &HarnessModelsKey{}
	if key.modelEgressOnLeg(PlanIdChatGpt, true, true) != ModelEgressAuto {
		t.Fatal("a browser selected the local provider route")
	}
	choices := modelEgressChoices(AclComputeModelEgressAny, 0, true)
	if len(choices) == 0 || choices[0].Egress != ModelEgressDevice || choices[0].RefusedBy != ModelEgressRefusedPage || choices[0].Refusal == "" {
		t.Fatal("the page offered its own network")
	}
}

// The Worker asks with its own key. The other device checks the signature
// and writes both access and refresh seals before going away.
func testPlanPageCopy(t *testing.T) (*testPlanDevice, *testPlanDevice, Id) {
	t.Helper()
	world, member, definitions, desktop := newTestPlanWorld(t)
	entry, err := desktop.plans.Save(t.Context(), testPlanChatGptSave("example-refresh", "example-access", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	page := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage}, definitions, nil, false)
	if DeviceSealPlatformOfGoos("js") != "" || DeviceSealPlatformAny.Serves(DeviceSealPlatformPage) {
		t.Fatal("generic JavaScript was granted access")
	}
	if _, _, err := page.sealer.member(entry.RepoId); !errors.Is(err, ErrDeviceSealRefused) {
		t.Fatal("an unscoped sealer could ask")
	}
	page.sealer.pagePurpose = planPagePurpose
	if !page.syncConnection(t, entry.RepoId).Asked {
		t.Fatal("missing Worker request")
	}
	desktop.syncConnection(t, entry.RepoId)
	return desktop, page, entry.RepoId
}

// After the copy, neither a token lookup nor another seal is needed from
// the other device. Removing its keys cannot affect the Worker's own key.
func TestPlanPageWorksWithOtherDevicesOff(t *testing.T) {
	desktop, page, _ := testPlanPageCopy(t)
	for _, key := range desktop.keys {
		desktop.erase(key)
	}
	opened, err := page.plans.Open(t.Context(), PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Clear()
	if string(opened.AccessToken()) != "example-access" || string(opened.RefreshToken()) != "example-refresh" {
		t.Fatal("the Worker's copy could not renew independently")
	}
	if page.sealer.serves(&DeviceSealedSecret{Purpose: "connection/client_secret/client", Platform: DeviceSealPlatformAny}, DeviceSealPlatformPage) {
		t.Fatal("the plan sealer accepted a client secret")
	}
}

// Forget removes the local key even while the record still exists. The
// next holder also drops the removed device's entries without another ask.
func TestPlanPageForgetRemovesCopy(t *testing.T) {
	desktop, page, repo := testPlanPageCopy(t)
	for _, key := range page.keys {
		page.erase(key)
	}
	if opened, err := page.plans.Open(t.Context(), PlanIdChatGpt); opened != nil || err == nil {
		t.Fatal("an erased Worker opened a local copy")
	}
	page.world.withdraw(*page.member, page.id)
	desktop.syncConnection(t, repo)
	entry, err := desktop.plans.Get(t.Context(), PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range entry.Connection.SealedSecrets() {
		if secret != nil && secret.Entry(page.id) != nil {
			t.Fatal("a revoked Worker kept a seal")
		}
	}
}

// Never project accounts, gateway reports, credentials or raw errors.
func TestPlanPageNoScriptReadsAToken(t *testing.T) {
	const canary = "synthetic-provider-secret"
	host := PlanPageForTest(t.Context(), func(context.Context) (*PlanSigninDeviceCode, error) {
		return nil, errors.New(canary)
	})
	defer host.Close()
	host.list = func(context.Context) ([]*PlanView, error) {
		return []*PlanView{{Id: PlanIdChatGpt, Account: canary, Waiting: canary, Exit: ModelEgressDevice, Harnesses: []string{canary}}}, nil
	}
	requests := []planPageRequest{
		{Id: "one", Op: "plan_list"},
		{Id: "two", Op: "plan_device_code", Plan: PlanIdGrok, Confirmed: true, Notice: PlanGrokNotice},
		{Id: "three", Op: "plan_close", Handle: canary},
	}
	for index, request := range requests {
		data, _ := json.Marshal(request)
		response := host.HandleJson(t.Context(), data)
		var reply planPageReply
		if bytes.Contains(response, []byte(canary)) || json.Unmarshal(response, &reply) != nil || reply.Ok != (index == 0) || reply.Id != request.Id {
			t.Fatal("a page reply disclosed a value or allowed a failed request")
		}
		if index == 0 && (len(reply.Plans) != 1 || reply.Plans[0].Exit != ModelEgressAuto || reply.DeviceRefusal == "") {
			t.Fatal("the browser's projection did not explain the route")
		}
	}
	for _, extra := range []string{`{"id":"a","op":"plan_list","token":"x"}`, `{"id":"b","op":"plan_list"}{}`} {
		if !bytes.Contains(host.HandleJson(t.Context(), []byte(extra)), []byte(`"ok":false`)) {
			t.Fatal("an unchecked request reached the host")
		}
	}
}

// A redirect, an unconfirmed code and a confirmed ChatGPT request all fail
// before consulting a provider. Already sealed ChatGPT logins still work.
func TestPlanPageChatgptSigninRefused(t *testing.T) {
	host := PlanPageForTest(t.Context(), func(context.Context) (*PlanSigninDeviceCode, error) {
		t.Fatal("unexpected sign-in")
		return nil, nil
	})
	defer host.Close()
	for _, request := range []planPageRequest{
		{Op: "plan_device_code", Plan: PlanIdChatGpt, Confirmed: true, Notice: PlanGrokNotice},
		{Op: "plan_device_code", Plan: PlanIdGrok, Confirmed: true},
		{Op: "plan_device_code", Plan: PlanIdGrok, Notice: PlanGrokNotice},
		{Op: "plan_redirect", Plan: PlanIdChatGpt},
	} {
		request.Id = "attempt"
		data, _ := json.Marshal(request)
		if !bytes.Contains(host.HandleJson(t.Context(), data), []byte(`"ok":false`)) {
			t.Fatal("sign-in was allowed")
		}
	}
}
