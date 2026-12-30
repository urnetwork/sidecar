package computeservice

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// No provider is called directly in any env as shipped, so nothing settles direct calls; the env that enables engy or
// SayGM does, and Chutes, whose calls the broker carries, never does.
func TestDirectSettlementOpensWithItsProvider(t *testing.T) {
	for _, env := range []string{"", "local", "canary", "main"} {
		settings := DefaultComputeProviderSettings()
		settings.Environment = env
		if ComputeDirectProviderOpen(settings) {
			t.Errorf("%q settles direct calls as shipped", env)
		}
	}
	for id, open := range map[ComputeProviderId]bool{
		ComputeProviderIdEngy: true, ComputeProviderIdSaygm: true, ComputeProviderIdChutes: false, ComputeProviderIdCathedral: false,
	} {
		if ComputeDirectProviderOpen(testComputeProviderSettings("main", ComputeDeploymentProduction, id)) != open {
			t.Errorf("with %s enabled direct settlement is open: %t", id, !open)
		}
	}
}

// The process's run finds a provider's open calls under the hotkey compute_gamma.yml lists for it, asks the provider
// about each past its window and keeps the hold of one still in progress. It asks nothing of a provider whose row was
// never gated, and says that the call there is due, and does not build without the file.
func TestTheDirectSettleRunReachesTheListedHotkeysCalls(t *testing.T) {
	world := newTestSettleWorld(t, nil)
	request, authorized := world.admit(testComputeId("request-1"), `{"n":1}`, 1)
	world.adapter.answer(request.GetNonce(), &ComputeUsage{State: ComputeUsageInProgress, ModelId: testDirectModel})
	world.fixture.clock.Advance(world.settings.Broker.DirectProviderWindow)

	hotkey, err := world.signer.Hotkey(testDirectProvider)
	if err != nil {
		t.Fatal(err)
	}
	var mint, service, apiKey GammaAccountId
	mint[0], service[0] = 1, 2
	copy(apiKey[:], hotkey.PublicKey)
	config, err := ParseGammaTreasuryConfig([]byte(fmt.Sprintf(`mint_coldkey: %s
providers:
  %s:
    method: gamma
    netuid: 53
    service_hotkey: %s
    api_key_hotkey: %s
    floor_usd: 200
`, mint.Ss58(), testDirectProvider, service.Ss58(), apiKey.Ss58())), nil)
	if err != nil {
		t.Fatal(err)
	}
	statuses := &fakeComputeProviderStatuses{}
	args := &ComputeDirectSettleRunArgs{
		Env: &testSettleEnv{world: world}, Policy: world.currentPolicy,
		Providers: testComputeProviderSettings("main", ComputeDeploymentProduction, testDirectProvider),
		Clock:     sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), Log: sidecar.NewNoopLogger(),
		testRegistrations: []*computeProviderRegistration{{id: testDirectProvider, construct: func(*ComputeProviderArgs) (ComputeProvider, error) {
			return world.adapter, nil
		}}},
		testStatuses: statuses,
	}
	if _, err := NewComputeDirectSettleRun(args); err == nil {
		t.Fatal("a run was built with no file that names the hotkeys")
	}
	args.Config = config
	for _, c := range []struct {
		status ComputeProviderStatus
		asked  int
		// what the run answers, nil where it could ask
		unread error
	}{
		{status: ComputeProviderStatusListed, asked: 0, unread: ErrComputeProviderDisabled},
		{status: ComputeProviderStatusSuspended, asked: 1},
	} {
		statuses.set(map[ComputeProviderId]ComputeProviderStatus{testDirectProvider: c.status}, nil)
		// each builds its own registry, so it reads the status now
		run, err := NewComputeDirectSettleRun(args)
		if err != nil {
			t.Fatal(err)
		}
		err = run(t.Context())
		if c.asked == 0 {
			if !errors.Is(err, ErrComputeProviderDisabled) || !strings.Contains(err.Error(), fmt.Sprintf("%s: 1 direct calls are due", testDirectProvider)) {
				t.Fatalf("with its row %s the run says %v of the call it could not ask about", c.status, err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if asked := len(world.adapter.asked()); asked != c.asked {
			t.Fatalf("with its row %s the provider was asked %d times, want %d", c.status, asked, c.asked)
		}
	}
	if !world.open(authorized.GetOpKey()) {
		t.Fatal("a call in progress lost its hold")
	}
}
