//go:build !ios_extension && !sidecar_http && !js

// The browser company's fake issuer and real post-save catalog refresh.
package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A browser sign-in can fetch a list only after the encrypted store holds
// the login. The next list reuses it, as does the first Responses call.
func TestPlanBrowserModelsAtSignIn(t *testing.T) {
	world := newTestSigninWorld(t)
	api, err := computetest.NewFakePlanApi(&computetest.FakePlanApiArgs{Issuer: world.browser, Models: testPlanCatalog()})
	if err != nil {
		t.Fatal(err)
	}
	router := world.deviceA.RouterForTest(t, testPlanPolicyVersion, world.signin)
	world.connect()
	if len(api.Requests()) != 1 || api.Requests()[0].Path != "/v1/models" {
		t.Fatal("no models at sign-in")
	}
	catalog, err := router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	selection, err := catalog.Resolve("chatgpt-plain-off", "")
	if err != nil || selection.Entry.PlanName != "your ChatGPT plan" || len(api.Requests()) != 1 {
		t.Fatalf("browser catalog: %v", err)
	}
	if err := api.Script(computetest.FakePlanTurn{Model: "plain", TextDeltas: []string{"ok"}}); err != nil {
		t.Fatal(err)
	}
	stream, err := router.Infer(t.Context(), sidecar.PlanOwnWorkForTest(&sidecar.InferRequest{Model: selection.Name, Messages: []*sidecar.InferMessage{{Role: sidecar.InferRoleUser, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: "hello"}}}}}))
	if err != nil {
		t.Fatal(err)
	}
	var answer string
	for event := range stream {
		if event.Error != nil {
			t.Fatal(event.Error)
		}
		answer += event.Text
	}
	if answer != "ok" || len(api.Requests()) != 2 {
		t.Fatal("no browser plan response")
	}
}
