//go:build !ios_extension && !sidecar_http

// The enrolled page as a device that signs in for itself, with the real seals of the plan tests. No company
// network or browser storage participates.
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

// The person's enrolled page signs in for itself and keeps its login where the page keeps its own state: no other device
// of theirs gets it, and none has to be on.
func TestPlanPageKeepsItsOwnLogin(t *testing.T) {
	world, member, definitions, desktop := newTestPlanWorld(t)
	if _, err := desktop.plans.Save(t.Context(), testPlanGrokSave("desktop-renewal", "desktop-access", testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	page := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, platform: DeviceSealPlatformPage}, definitions, nil, false)
	if DeviceSealPlatformOfGoos("js") != "" || DeviceSealPlatformAny.Serves(DeviceSealPlatformPage) {
		t.Fatal("generic JavaScript was granted access")
	}
	if _, err := page.plans.Open(t.Context(), PlanIdGrok); !errors.Is(err, ErrPlanNotConnected) {
		t.Fatalf("the page before its own sign-in: %v", err)
	}
	if _, err := page.plans.Save(t.Context(), testPlanGrokSave("page-renewal", "page-access", testPlanHostIdLaptop)); err != nil {
		t.Fatal(err)
	}
	opened, err := page.plans.Open(t.Context(), PlanIdGrok)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Clear()
	if string(opened.AccessToken()) != "page-access" || string(opened.RefreshToken()) != "page-renewal" {
		t.Fatal("the page did not open its own login")
	}
	sealer := page.plans.connections.sealer
	if sealer.serves(&DeviceSealedSecret{Purpose: "connection/client_secret/client", Platform: DeviceSealPlatformAny}, DeviceSealPlatformPage) {
		t.Fatal("the page's plan seal took a client secret")
	}
	page.requireSealed(t, "page-renewal", "page-access", "desktop-renewal", "desktop-access")

	// signing out of the page forgets its key, and with it the login
	if err := page.state.secrets.Delete(planDeviceSealKeyName); err != nil {
		t.Fatal(err)
	}
	if opened, err := page.plans.Open(t.Context(), PlanIdGrok); opened != nil || err == nil {
		t.Fatal("a page that forgot its key opened its login")
	}
	if opened, err := desktop.plans.Open(t.Context(), PlanIdGrok); err != nil {
		t.Fatalf("the desktop's own login: %v", err)
	} else {
		opened.Clear()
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
		return []*PlanView{{Id: PlanIdChatGpt, Account: canary, KnownAccount: canary, Exit: ModelEgressDevice, Harnesses: []string{canary}}}, nil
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
// before consulting a provider.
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
