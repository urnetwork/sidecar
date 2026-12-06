//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The native web_fetch support-log boundary, including the URL canary corpus and repeat reads.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"testing"
)

// Includes the fetch input boundary in the shared canary pass.
func init() {
	registerSupportLogCanaryDriver("fetch", testFetchSupportLogCanary)
}

// Connects the production fetch adapter to a private ring and the fixture's native fetch client.
func newTestFetchSupportLogAdapter(log *SupportLog, client *FetchClient, enclave *fetchEnclaveComponent) *webFetchSidecarFetcher {
	core := testComputeSidecar()
	core.settings.SupportLog = log
	registrations := []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchClientComponentName, func(*Sidecar) (*fetchClientComponent, error) {
			return &fetchClientComponent{client: client}, nil
		}, nil),
	}
	if enclave != nil {
		registrations = append(registrations, newSidecarComputeRegistration(fetchEnclaveComponentName, func(*Sidecar) (*fetchEnclaveComponent, error) {
			return enclave, nil
		}, nil))
	}
	core.compute.Store(newSidecarComputeComponents(core, registrations))
	return &webFetchSidecarFetcher{sidecar: core}
}

// Passes each canary to the production URL refusal without opening an egress session.
func testFetchSupportLogCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	client, err := NewFetchClient(&FetchClientArgs{Settings: DefaultFetchSettings()})
	if err != nil {
		t.Fatal(err)
	}
	fetcher := newTestFetchSupportLogAdapter(log, client, nil)
	for _, canary := range testSupportLogCanaryStrings {
		rawUrl := "ftp://fetch-canary.example/?probe=" + url.QueryEscape(canary)
		if _, err := fetcher.Fetch(t.Context(), rawUrl, testFetchEnclavePolicyRoute()); FetchCodeOf(err) != FetchCodeUrlRefused {
			t.Fatalf("a refused canary URL produced %v", err)
		}
	}
}

func TestWebFetchSupportLogTracksUnavailableClient(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	core := testComputeSidecar()
	core.settings.SupportLog = log
	core.compute.Store(newSidecarComputeComponents(core, nil))
	fetcher := &webFetchSidecarFetcher{sidecar: core}
	page, err := fetcher.Fetch(t.Context(), "https://fetch-canary.example/missing", testFetchEnclavePolicyRoute())
	if page != nil || FetchCodeOf(err) != FetchCodeUnreachable || !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("the missing client returned page %v, error %v", page, err)
	}
	document := testSupportLogBundle(t, log, nil).Document
	opened := testSupportLogEvents(document, "support_log.opened")
	if len(document.Events) != 2 || len(opened) != 1 {
		t.Fatalf("the ring holds %d events and %d openings, want one opening and one fetch outcome", len(document.Events), len(opened))
	}
	outcomes := testSupportLogEvents(document, "fetch.unavailable")
	if len(outcomes) != 1 || len(outcomes[0].Fields) != 0 {
		t.Fatal("the ring must hold one field-free fetch.unavailable outcome")
	}
}

// Native fetch outcomes reach the ring once. Rereading the run cache and replaying an approved effect add nothing.
func TestWebFetchSupportLogTracksActualOutcomes(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	egress := newTestFetchEnclaveWorld(t)
	egress.component.install(&testFetchEnclaveEgress{route: &WebFetchEnclaveRoute{Mode: WebFetchEnclaveModeAuto}})
	fetcher := newTestFetchSupportLogAdapter(log, egress.client, egress.component)
	baseUrl := "http://" + testFetchEnclaveSiteAddr.String() + "/"
	world := newTestWebFetchWorld(t, nil)
	world.tool.fetcher = fetcher
	args := fmt.Sprintf(`{"url":%q}`, baseUrl+"?view=first")
	if _, err := world.call(args); err != nil {
		t.Fatal(err)
	}
	firstDials := egress.dialed()
	if len(firstDials) == 0 {
		t.Fatal("the original fetch never used the native egress")
	}
	if _, err := world.call(args); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(egress.dialed(), firstDials) {
		t.Fatal("a cached read opened egress")
	}
	route := testFetchEnclavePolicyRoute()
	if _, err := fetcher.Fetch(t.Context(), "ftp://refused-fetch.example/", route); FetchCodeOf(err) != FetchCodeUrlRefused {
		t.Fatalf("the refused fetch returned %v", err)
	}
	effect := &fetchUnlistedUrlEffect{
		fetch: func(ctx context.Context) (*FetchedPage, error) {
			return fetcher.Fetch(ctx, baseUrl+"?view=approved", route)
		},
		entries: newFetchMemoryEffectEntries(DefaultFetchSettings().EffectEntryMaxCount),
	}
	effectKey := [32]byte{1}
	firstEffect, err := effect.Run(t.Context(), effectKey[:])
	if err != nil || len(firstEffect) == 0 {
		t.Fatalf("the approved effect returned no receipt: %v", err)
	}
	effectDials := egress.dialed()
	if len(effectDials) <= len(firstDials) {
		t.Fatal("the first approved effect never used the native egress")
	}
	replayed, err := effect.Run(t.Context(), effectKey[:])
	if err != nil || !bytes.Equal(replayed, firstEffect) || !slices.Equal(egress.dialed(), effectDials) {
		t.Fatalf("the approved effect's replay did not reuse its receipt: %v", err)
	}
	var outcomes []string
	for _, event := range testSupportLogBundle(t, log, nil).Document.Events {
		if event.Component == "fetch" {
			if len(event.Fields) != 0 {
				t.Fatalf("the outcome %s carries fields", event.Code)
			}
			outcomes = append(outcomes, event.Code)
		}
	}
	if !slices.Equal(outcomes, []string{"completed", "refused", "completed"}) {
		t.Fatalf("the ring holds %v", outcomes)
	}
}
