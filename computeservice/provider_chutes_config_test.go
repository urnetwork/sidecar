// Chutes as compute_gamma.yml opens it (CO-97, owner decision 1196): its account, the way it tells what a call used and
// the header with a call's id come from the file, so a deployment needs no release for them. A file without them, or
// with a wrong one, leaves Chutes closed and says so in the log, and closes nothing else.
package computeservice

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// compute_gamma.yml with Chutes in gamma on subnet netuid and members, lines of its own, in its entry.
func testChutesGammaConfigText(netuid string, members ...string) string {
	text := `mint_coldkey: ` + GammaAccountId{8}.Ss58() + `
providers:
  cathedral:
    method: manual
    floor_usd: 50
  chutes:
    method: gamma
    netuid: ` + netuid + `
    service_hotkey: ` + GammaAccountId{9}.Ss58() + `
    api_key_hotkey: ` + GammaAccountId{7}.Ss58() + `
    floor_usd: 200
`
	for _, member := range members {
		text += "    " + member + "\n"
	}
	return text
}

// The limits and Chutes' members read as written, 0 and empty where the file has none. The file is refused for a limit
// without the other, a day's limit under a call's, one past the bound, and for Chutes' members or a signer's limits
// where they mean nothing. A header that is none is kept: only Chutes' adapter judges it.
func TestGammaConfigReadsChutesMembers(t *testing.T) {
	plain, err := ParseGammaTreasuryConfig([]byte(testChutesGammaConfigText("64")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if chutes := plain.Provider(ComputeProviderIdChutes); chutes.CallMaxNanoUsd != 0 || chutes.DayMaxNanoUsd != 0 || chutes.NetworkOpenMaxNanoUsd != 0 || chutes.Usage != "" || chutes.InvocationIdHeader != "" {
		t.Fatalf("a file without them reads %+v", chutes)
	}
	whole, err := ParseGammaTreasuryConfig([]byte(testChutesGammaConfigText("64", "call_max_usd: 5", "day_max_usd: 500", "usage: stream", "invocation_id_header: Not a header")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if chutes := whole.Provider(ComputeProviderIdChutes); chutes.CallMaxNanoUsd != 5_000_000_000 || chutes.DayMaxNanoUsd != 500_000_000_000 ||
		chutes.NetworkOpenMaxNanoUsd != 25_000_000_000 ||
		chutes.Usage != ComputeChutesUsageStream || chutes.InvocationIdHeader != "Not a header" {
		t.Fatalf("a whole file reads %+v", chutes)
	}
	wider, err := ParseGammaTreasuryConfig([]byte(testChutesGammaConfigText("64", "call_max_usd: 5", "day_max_usd: 500", "network_open_percent: 20")), nil)
	if err != nil || wider.Provider(ComputeProviderIdChutes).NetworkOpenMaxNanoUsd != 100_000_000_000 {
		t.Fatalf("a share of 20 percent reads %+v, %v", wider, err)
	}
	for label, members := range map[string][]string{
		"a share with no limits":   {"network_open_percent: 5"},
		"a share of nothing":       {"call_max_usd: 1", "day_max_usd: 5", "network_open_percent: 0"},
		"a share past the day":     {"call_max_usd: 1", "day_max_usd: 5", "network_open_percent: 101"},
		"a call's limit alone":     {"call_max_usd: 5"},
		"a day's limit alone":      {"day_max_usd: 5"},
		"a day's under a call's":   {"call_max_usd: 6", "day_max_usd: 5"},
		"a limit below nothing":    {"call_max_usd: -1", "day_max_usd: 5"},
		"a day's past the bound":   {"call_max_usd: 1", "day_max_usd: 1000001"},
		"a member it doesn't know": {"usage_lookup: stream"},
	} {
		if _, err := ParseGammaTreasuryConfig([]byte(testChutesGammaConfigText("64", members...)), nil); !errors.Is(err, ErrGammaTreasuryConfig) {
			t.Errorf("%s: %v", label, err)
		}
	}
	for _, member := range []string{"usage: stream", "invocation_id_header: X-Test-Invocation", "call_max_usd: 1\n    day_max_usd: 1"} {
		text := strings.Replace(testChutesGammaConfigText("64"), "floor_usd: 50\n", "floor_usd: 50\n    "+member+"\n", 1)
		if _, err := ParseGammaTreasuryConfig([]byte(text), nil); !errors.Is(err, ErrGammaTreasuryConfig) {
			t.Errorf("cathedral, paid by hand, takes %q: %v", member, err)
		}
	}
}

// In main Chutes' adapter builds where the file lists its account and confirms how it tells a call's usage, with or
// without a header, or the header alone. Without the file, without both, with a word or a header it can't use, or with
// another subnet, the registry is built, Cathedral beside it serves, Chutes answers disabled, and the log says why.
func TestChutesOpensByItsConfigAlone(t *testing.T) {
	ctx := context.Background()
	stream, header := "usage: stream", "invocation_id_header: X-Test-Invocation"
	for label, c := range map[string]struct {
		file  string
		says  string
		opens bool
	}{
		"no file":              {says: "invocation id"},
		"neither":              {file: testChutesGammaConfigText("64"), says: "invocation id"},
		"a word it can't use":  {file: testChutesGammaConfigText("64", "usage: guess", header), says: "does not know"},
		"a header that's none": {file: testChutesGammaConfigText("64", stream, "invocation_id_header: 'Bad Header'"), says: "no header's name"},
		"another subnet":       {file: testChutesGammaConfigText("63", stream), says: "SN64"},
		"the stream":           {file: testChutesGammaConfigText("64", stream), opens: true},
		"the header":           {file: testChutesGammaConfigText("64", header), opens: true},
		"both":                 {file: testChutesGammaConfigText("64", stream, header), opens: true},
	} {
		settings := DefaultComputeProviderSettings()
		settings.Environment = "main"
		var config *GammaTreasuryConfig
		if c.file != "" {
			parsed, err := ParseGammaTreasuryConfig([]byte(c.file), nil)
			if err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			config = parsed
		}
		filled := settings.WithTreasury(config)
		if settings.Chutes != nil || len(settings.Payments) != 0 {
			t.Fatalf("%s: filling a copy changed the settings", label)
		}
		statuses := &fakeComputeProviderStatuses{}
		statuses.set(map[ComputeProviderId]ComputeProviderStatus{
			ComputeProviderIdCathedral: ComputeProviderStatusGated, ComputeProviderIdChutes: ComputeProviderStatusGated,
		}, nil)
		log := &testComputeLog{}
		registry, err := NewComputeProviderRegistry(&ComputeProviderRegistryArgs{
			Settings: filled, Log: log, testStatuses: statuses,
			Policy:     func() *sidecar.ComputePolicy { return nil },
			SecretFile: func(string) ([]byte, error) { return nil, errors.New("no file") },
			testRegistrations: []*computeProviderRegistration{
				testComputeProviderRegistration(ComputeProviderIdCathedral),
				{id: ComputeProviderIdChutes, construct: ComputeProviderConstructorForTest(ComputeProviderIdChutes)},
			},
		})
		if err != nil {
			t.Fatalf("%s: the registry was refused: %v", label, err)
		}
		if _, err := registry.Enabled(ctx, ComputeProviderIdCathedral); err != nil {
			t.Errorf("%s: Cathedral closed too: %v", label, err)
		}
		provider, err := registry.Enabled(ctx, ComputeProviderIdChutes)
		if (err == nil) != c.opens {
			t.Errorf("%s: Chutes opens %t: %v", label, err == nil, err)
			continue
		}
		if c.opens {
			payment := provider.Payment()
			if payment.Method != ComputeProviderPaymentGamma || payment.Netuid != computeChutesNetuid || payment.ApiKeyHotkey != (GammaAccountId{7}).Ss58() {
				t.Errorf("%s: its payment %+v", label, payment)
			}
			continue
		}
		if !errors.Is(err, ErrComputeProviderDisabled) || !strings.Contains(log.text(), "the chutes adapter did not build") || !strings.Contains(log.text(), c.says) {
			t.Errorf("%s: closed with %v, the log says %q", label, err, log.text())
		}
	}
}

// By default Chutes is enabled in main alone, and what the file says changes no other deployment.
func TestChutesIsEnabledInMainAlone(t *testing.T) {
	for env, enabled := range map[string]bool{"main": true, "canary": false, "local": false, "": false} {
		settings := DefaultComputeProviderSettings()
		settings.Environment = env
		if settings.Enabled(ComputeProviderIdChutes) != enabled {
			t.Errorf("%q enables Chutes: %t", env, !enabled)
		}
	}
	// a deployment's own bounds stay where the file gives Chutes' facts
	settings := DefaultComputeProviderSettings()
	settings.Chutes = DefaultComputeChutesProviderSettings()
	settings.Chutes.CatalogMaxByteCount = 4096
	settings.Chutes.Tee.NonceLifetime /= 2
	config, err := ParseGammaTreasuryConfig([]byte(testChutesGammaConfigText("64", "usage: stream")), nil)
	if err != nil {
		t.Fatal(err)
	}
	filled := settings.WithTreasury(config).Chutes
	if filled.CatalogMaxByteCount != 4096 || filled.Tee.NonceLifetime != settings.Chutes.Tee.NonceLifetime || filled.Tee.Usage != ComputeChutesUsageStream ||
		filled.Gamma != config || settings.Chutes.Tee.Usage != "" || settings.Chutes.Gamma != nil {
		t.Errorf("the file's facts over a deployment's settings: %+v, %+v", filled, settings.Chutes)
	}
}
