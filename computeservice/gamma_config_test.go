package computeservice_test

// compute_gamma.yml and the chain's accounts (GAMMA-M12-01, PROV-M12-05): a triple the file does not list is never
// minted to or spent from (§10.5), the file refuses what no treasury runs on, its payments fill the providers' settings,
// an SS58 address reads back as the account it names and nothing else, and the treasury's settings default to the
// design's numbers, each method naming its own page and target (QD-1776).

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A synthetic account: 32 bytes of b.
func testGammaAccount(b byte) computeservice.GammaAccountId {
	var accountId computeservice.GammaAccountId
	for i := range accountId {
		accountId[i] = b
	}
	return accountId
}

// A file paying engy in gamma and Chutes by hand.
func testGammaConfigText() string {
	return `mint_coldkey: ` + testGammaAccount(1).Ss58() + `
providers:
  engy:
    method: gamma
    netuid: 53
    service_hotkey: ` + testGammaAccount(2).Ss58() + `
    api_key_hotkey: ` + testGammaAccount(3).Ss58() + `
    floor_usd: 200
  chutes:
    method: manual
    netuid: 64
    floor_usd: 500
`
}

func testGammaConfig(t *testing.T) *computeservice.GammaTreasuryConfig {
	t.Helper()
	config, err := computeservice.ParseGammaTreasuryConfig([]byte(testGammaConfigText()), nil)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// The triple the file lists passes; another subnet, another K_P, another S_P, a provider paid by hand and a provider the
// file does not list are each refused, so nothing is minted to their deposits.
func TestGammaConfigRefusesAnUnlistedTriple(t *testing.T) {
	config := testGammaConfig(t)
	listed := &computeservice.GammaProviderTriple{
		Provider:      computeservice.ComputeProviderIdEngy,
		Netuid:        53,
		ServiceHotkey: testGammaAccount(2),
		ApiKeyHotkey:  testGammaAccount(3),
	}
	if err := config.CheckTriple(listed); err != nil {
		t.Fatalf("the listed triple: %v", err)
	}
	triple, err := config.Triple(computeservice.ComputeProviderIdEngy)
	if err != nil || *triple != *listed {
		t.Fatalf("engy's triple reads %+v, %v", triple, err)
	}
	for label, change := range map[string]func(triple *computeservice.GammaProviderTriple){
		"another subnet": func(triple *computeservice.GammaProviderTriple) { triple.Netuid = 64 },
		"another K_P":    func(triple *computeservice.GammaProviderTriple) { triple.ApiKeyHotkey = testGammaAccount(9) },
		"another S_P":    func(triple *computeservice.GammaProviderTriple) { triple.ServiceHotkey = testGammaAccount(9) },
		"K_P and S_P swapped": func(triple *computeservice.GammaProviderTriple) {
			triple.ServiceHotkey, triple.ApiKeyHotkey = triple.ApiKeyHotkey, triple.ServiceHotkey
		},
		"a provider paid by hand": func(triple *computeservice.GammaProviderTriple) {
			triple.Provider = computeservice.ComputeProviderIdChutes
			triple.Netuid = 64
		},
		"an unlisted provider": func(triple *computeservice.GammaProviderTriple) {
			triple.Provider = computeservice.ComputeProviderIdSaygm
		},
	} {
		triple := *listed
		change(&triple)
		if err := config.CheckTriple(&triple); !errors.Is(err, computeservice.ErrGammaTreasuryConfig) {
			t.Errorf("%s: %v", label, err)
		}
	}
	if err := config.CheckTriple(nil); err == nil {
		t.Error("no triple passed")
	}
	if _, err := config.Triple(computeservice.ComputeProviderIdChutes); err == nil {
		t.Error("Chutes, paid by hand, has a triple")
	}
	if _, err := config.Triple(computeservice.ComputeProviderIdLium); err == nil {
		t.Error("Lium, unlisted, has a triple")
	}
}

// The file reads back as written: the mint coldkey, each provider in code order with its method, subnet and floor in
// nano-USD, an unlisted provider with no floor, and a provider's copy its reader's own.
func TestGammaConfigReadsAsWritten(t *testing.T) {
	config := testGammaConfig(t)
	if mintColdkey, ok := config.MintColdkey(); !ok || mintColdkey != testGammaAccount(1) {
		t.Fatalf("the mint coldkey reads %v, %v", mintColdkey, ok)
	}
	if providers := config.Providers(); len(providers) != 2 || providers[0] != computeservice.ComputeProviderIdChutes ||
		providers[1] != computeservice.ComputeProviderIdEngy {
		t.Fatalf("providers %v", providers)
	}
	chutes := config.Provider(computeservice.ComputeProviderIdChutes)
	if chutes == nil || chutes.Method != computeservice.ComputeProviderPaymentApiKey || chutes.Triple != nil || chutes.Netuid != 64 ||
		chutes.FloorNanoUsd != 500_000_000_000 {
		t.Fatalf("chutes reads %+v", chutes)
	}
	engy := config.Provider(computeservice.ComputeProviderIdEngy)
	engy.Triple.Netuid = 1
	if config.Provider(computeservice.ComputeProviderIdEngy).Triple.Netuid != 53 || config.Floor(computeservice.ComputeProviderIdEngy) != 200_000_000_000 {
		t.Fatal("a reader's copy changed the config")
	}
	if config.Provider(computeservice.ComputeProviderIdLium) != nil || config.Floor(computeservice.ComputeProviderIdLium) != 0 {
		t.Fatal("an unlisted provider reads as listed")
	}
}

// Each refusal of the file: a size past the settings', a field it does not know, a second document, an unknown or
// unpaid provider (web search, the reference provider, the person's own cloud), an unknown method, a gamma provider
// with no subnet, a malformed or shared hotkey, a manual provider naming one, a floor out of bounds, a subnet past the
// chain's, no mint coldkey for gamma, and too many providers.
func TestGammaConfigRefusesWhatNoTreasuryRuns(t *testing.T) {
	base := testGammaConfigText()
	for label, text := range map[string]string{
		"an unknown field":        base + "spare: 1\n",
		"a second document":       base + "---\nproviders: {}\n",
		"an unknown provider":     base + "  targon:\n    method: manual\n    floor_usd: 1\n",
		"web search's gateway":    base + "  parallel:\n    method: manual\n    floor_usd: 1\n",
		"the reference provider":  base + "  reference:\n    method: manual\n    floor_usd: 1\n",
		"the person's own cloud":  base + "  gcp:\n    method: manual\n    floor_usd: 1\n",
		"an unknown method":       strings.Replace(base, "method: manual", "method: alpha", 1),
		"gamma on no subnet":      strings.Replace(base, "netuid: 53", "netuid: 0", 1),
		"a subnet past the chain": strings.Replace(base, "netuid: 64", "netuid: 70000", 1),
		"a malformed hotkey":      strings.Replace(base, testGammaAccount(3).Ss58(), testGammaAccount(3).Ss58()[:40], 1),
		"a bad checksum":          strings.Replace(base, testGammaAccount(3).Ss58(), testGammaChecksumBroken(testGammaAccount(3).Ss58()), 1),
		"S_P and K_P one account": strings.Replace(base, testGammaAccount(2).Ss58(), testGammaAccount(3).Ss58(), 1),
		"K_P the mint coldkey":    strings.Replace(base, "api_key_hotkey: "+testGammaAccount(3).Ss58(), "api_key_hotkey: "+testGammaAccount(1).Ss58(), 1),
		"a shared K_P": base + "  saygm:\n    method: gamma\n    netuid: 28\n    service_hotkey: " + testGammaAccount(4).Ss58() +
			"\n    api_key_hotkey: " + testGammaAccount(3).Ss58() + "\n    floor_usd: 100\n",
		"a manual provider's hotkey": strings.Replace(base, "netuid: 64", "netuid: 64\n    api_key_hotkey: "+testGammaAccount(5).Ss58(), 1),
		"no floor":                   strings.Replace(base, "floor_usd: 500", "floor_usd: 0", 1),
		"a floor past the bound":     strings.Replace(base, "floor_usd: 500", "floor_usd: 1000001", 1),
		"no mint coldkey":            strings.Replace(base, "mint_coldkey: "+testGammaAccount(1).Ss58(), "", 1),
		"no payment":                 base + "  lium:\n",
		"an empty file":              "",
	} {
		if _, err := computeservice.ParseGammaTreasuryConfig([]byte(text), nil); err == nil {
			t.Errorf("%s parsed", label)
		} else {
			t.Logf("%s: %v", label, err)
		}
	}
	small := computeservice.DefaultGammaTreasurySettings()
	small.ConfigMaxByteCount = len(base) - 1
	if _, err := computeservice.ParseGammaTreasuryConfig([]byte(base), small); err == nil {
		t.Error("a file past the size parsed")
	}
	few := computeservice.DefaultGammaTreasurySettings()
	few.ConfigProviderMaxCount = 1
	if _, err := computeservice.ParseGammaTreasuryConfig([]byte(base), few); err == nil {
		t.Error("more providers than the bound parsed")
	}
	// manual providers alone need no coldkey
	if _, err := computeservice.ParseGammaTreasuryConfig([]byte("providers:\n  chutes:\n    method: manual\n    floor_usd: 5\n"), nil); err != nil {
		t.Errorf("a file paying by hand alone: %v", err)
	}
}

// The file's payments fill the providers' settings, which then validate: engy's triple in SS58, Chutes' prepaid account
// with its subnet alone, read by its adapter's Payment as a manual payment.
func TestGammaConfigPaymentsFillTheProviderSettings(t *testing.T) {
	settings := computeservice.DefaultComputeProviderSettings()
	settings.Payments = testGammaConfig(t).Payments()
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	engy := settings.Payment(computeservice.ComputeProviderIdEngy)
	if engy.Method != computeservice.ComputeProviderPaymentGamma || engy.Netuid != 53 || engy.ServiceHotkey != testGammaAccount(2).Ss58() ||
		engy.ApiKeyHotkey != testGammaAccount(3).Ss58() || engy.ManualPaid() {
		t.Fatalf("engy's payment %+v", engy)
	}
	chutes := settings.Payment(computeservice.ComputeProviderIdChutes)
	if chutes.Method != computeservice.ComputeProviderPaymentApiKey || chutes.Netuid != 64 || chutes.ServiceHotkey != "" ||
		chutes.ApiKeyHotkey != "" || !chutes.ManualPaid() {
		t.Fatalf("chutes' payment %+v", chutes)
	}
}

// An address reads back as the account it names: the well-known development accounts //Alice and //Bob as every
// Substrate tool writes them, the build's own encoding, and the fake providers' hotkeys; and every other form refuses:
// another prefix, a bad checksum, a short or long payload, a digit base58 lacks, spaces.
func TestGammaAccountIdReadsOnlyItsSs58(t *testing.T) {
	for address, publicKey := range map[string]string{
		"5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY": "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d",
		"5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty": "8eaf04151687736326c9fea17e25fc5287613693c912909cb226aa4794f26a48",
	} {
		accountId, err := computeservice.ParseGammaAccountId(address)
		if err != nil || hex.EncodeToString(accountId[:]) != publicKey || accountId.Ss58() != address || accountId.String() != address {
			t.Errorf("%s reads %x, %v", address, accountId, err)
		}
	}
	for b := 0; b < 256; b += 17 {
		accountId := testGammaAccount(byte(b))
		if parsed, err := computeservice.ParseGammaAccountId(accountId.Ss58()); err != nil || parsed != accountId {
			t.Errorf("account %d round trips as %x, %v", b, parsed, err)
		}
	}
	signer := computetest.NewFakeBtauthSigner("gamma-m12-01", "k_p")
	if _, err := computeservice.ParseGammaAccountId(signer.Hotkey()); err != nil {
		t.Errorf("the fake signer's hotkey: %v", err)
	}
	alice := "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
	for label, address := range map[string]string{
		"empty":                "",
		"a bad checksum":       alice[:len(alice)-1] + "Z",
		"short":                alice[:len(alice)-2],
		"long":                 alice + "1",
		"a digit base58 lacks": "0" + alice[1:],
		"a leading space":      " " + alice,
		"a trailing space":     alice + " ",
		// Polkadot's prefix 0 for //Alice
		"another prefix": "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5",
	} {
		if _, err := computeservice.ParseGammaAccountId(address); !errors.Is(err, computeservice.ErrGammaAccountInvalid) {
			t.Errorf("%s: %v", label, err)
		}
	}
	if hash := (computeservice.GammaHash{0xab}); !strings.HasPrefix(hash.Hex(), "0xab00") || len(hash.Hex()) != 66 {
		t.Errorf("a hash's hex %s", hash.Hex())
	}
	price := &computeservice.GammaTaoUsdPrice{FedAtBlock: 1000}
	if price.AgeBlocks(1300) != 300 || price.AgeBlocks(999) != 0 {
		t.Error("the feed's age")
	}
}

// The treasury's settings default to the design's numbers as the owner's simplification and QD-1776 left them: a 7-day
// trailing window; a gamma provider's page under 3 days and its top-up to 7, a manual provider's page under 5 days and
// its top-up to 14; the mint's 1% impact, the feed's 300 blocks and the mint's 0.1 gamma. Each bound is refused where
// it is not positive, and each target at or under its own page.
func TestGammaTreasurySettingsDefaults(t *testing.T) {
	settings := computeservice.DefaultGammaTreasurySettings()
	if settings.ForecastTrailingDayCount != 7 || settings.GammaPageUnder != 3*24*time.Hour || settings.GammaTopUpTo != 7*24*time.Hour ||
		settings.ManualPageUnder != 5*24*time.Hour || settings.ManualTopUpTo != 14*24*time.Hour ||
		settings.MintImpactMaxBasisPoints != 100 || settings.PriceFeedMaxAgeBlocks != 300 ||
		settings.MintMinUnits != computeservice.GammaUnitsPerGamma/10 || settings.FloorMaxUsd != 1_000_000 ||
		settings.ConfigMaxByteCount != 64*1024 || settings.ConfigProviderMaxCount != 64 || settings.RecordTextMaxByteCount != 1024 ||
		settings.UncreditedMax != 48*time.Hour {
		t.Fatalf("defaults %+v", settings)
	}
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if computeservice.DefaultGammaTreasurySettings() == settings {
		t.Fatal("the defaults are shared")
	}
	for label, change := range map[string]func(settings *computeservice.GammaTreasurySettings){
		"no window":        func(settings *computeservice.GammaTreasurySettings) { settings.ForecastTrailingDayCount = 0 },
		"no gamma page":    func(settings *computeservice.GammaTreasurySettings) { settings.GammaPageUnder = 0 },
		"no gamma target":  func(settings *computeservice.GammaTreasurySettings) { settings.GammaTopUpTo = 0 },
		"no manual page":   func(settings *computeservice.GammaTreasurySettings) { settings.ManualPageUnder = 0 },
		"no manual target": func(settings *computeservice.GammaTreasurySettings) { settings.ManualTopUpTo = -time.Hour },
		"a gamma target at the gamma page": func(settings *computeservice.GammaTreasurySettings) {
			settings.GammaTopUpTo = settings.GammaPageUnder
		},
		"a gamma target under the gamma page": func(settings *computeservice.GammaTreasurySettings) {
			settings.GammaTopUpTo = settings.GammaPageUnder - time.Nanosecond
		},
		"a manual target at the manual page": func(settings *computeservice.GammaTreasurySettings) {
			settings.ManualTopUpTo = settings.ManualPageUnder
		},
		"a manual target under the manual page": func(settings *computeservice.GammaTreasurySettings) {
			settings.ManualTopUpTo = settings.ManualPageUnder - time.Nanosecond
		},
		// the manual target passes the gamma page, which is not its own
		"a manual target under the manual page, past gamma's": func(settings *computeservice.GammaTreasurySettings) {
			settings.ManualTopUpTo = 4 * 24 * time.Hour
		},
		"no impact":       func(settings *computeservice.GammaTreasurySettings) { settings.MintImpactMaxBasisPoints = 0 },
		"no feed age":     func(settings *computeservice.GammaTreasurySettings) { settings.PriceFeedMaxAgeBlocks = 0 },
		"no least mint":   func(settings *computeservice.GammaTreasurySettings) { settings.MintMinUnits = 0 },
		"no file bound":   func(settings *computeservice.GammaTreasurySettings) { settings.ConfigMaxByteCount = 0 },
		"no credit bound": func(settings *computeservice.GammaTreasurySettings) { settings.UncreditedMax = 0 },
		"no text bound":   func(settings *computeservice.GammaTreasurySettings) { settings.RecordTextMaxByteCount = -1 },
		"a floor bound past nano-USD": func(settings *computeservice.GammaTreasurySettings) {
			settings.FloorMaxUsd = 10_000_000_000
		},
	} {
		settings := computeservice.DefaultGammaTreasurySettings()
		change(settings)
		if err := settings.Validate(); err == nil {
			t.Errorf("%s validated", label)
		}
		if _, err := computeservice.ParseGammaTreasuryConfig([]byte(testGammaConfigText()), settings); err == nil {
			t.Errorf("a file parsed under settings with %s", label)
		}
	}
}

// Each method names its own pair (QD-1776): gamma's 3 and 7 days, a prepaid account's 5 and 14. No method, and a method
// this build does not know, are refused as the parser refuses them, never given either pair. A parsed file's providers
// read the pair of the method it gives each, and each pair is checked against its own page alone.
func TestGammaTreasurySettingsBoundsByMethod(t *testing.T) {
	settings := computeservice.DefaultGammaTreasurySettings()
	if pageUnder, topUpTo, err := settings.Bounds(computeservice.ComputeProviderPaymentGamma); err != nil ||
		pageUnder != 3*24*time.Hour || topUpTo != 7*24*time.Hour {
		t.Errorf("gamma's pair: %s, %s, %v", pageUnder, topUpTo, err)
	}
	if pageUnder, topUpTo, err := settings.Bounds(computeservice.ComputeProviderPaymentApiKey); err != nil ||
		pageUnder != 5*24*time.Hour || topUpTo != 14*24*time.Hour {
		t.Errorf("the manual pair: %s, %s, %v", pageUnder, topUpTo, err)
	}
	for _, method := range []computeservice.ComputeProviderPaymentMethod{computeservice.ComputeProviderPaymentNone, 9} {
		pageUnder, topUpTo, err := settings.Bounds(method)
		if !errors.Is(err, computeservice.ErrGammaTreasuryConfig) || pageUnder != 0 || topUpTo != 0 {
			t.Errorf("%s: %s, %s, %v", method, pageUnder, topUpTo, err)
		}
	}

	config := testGammaConfig(t)
	for id, want := range map[computeservice.ComputeProviderId][2]time.Duration{
		computeservice.ComputeProviderIdEngy:   {3 * 24 * time.Hour, 7 * 24 * time.Hour},
		computeservice.ComputeProviderIdChutes: {5 * 24 * time.Hour, 14 * 24 * time.Hour},
	} {
		provider := config.Provider(id)
		if provider == nil {
			t.Fatalf("%s is not listed", id)
		}
		if pageUnder, topUpTo, err := settings.Bounds(provider.Method); err != nil || pageUnder != want[0] || topUpTo != want[1] {
			t.Errorf("%s paid by %s: %s, %s, %v", id, provider.Method, pageUnder, topUpTo, err)
		}
	}

	// each target passes its own page and need not pass the other pair's
	settings.GammaPageUnder, settings.GammaTopUpTo = 24*time.Hour, 2*24*time.Hour
	settings.ManualPageUnder, settings.ManualTopUpTo = time.Hour, 2*time.Hour
	if err := settings.Validate(); err != nil {
		t.Fatal(err)
	}
	if pageUnder, topUpTo, err := settings.Bounds(computeservice.ComputeProviderPaymentGamma); err != nil ||
		pageUnder != 24*time.Hour || topUpTo != 2*24*time.Hour {
		t.Errorf("gamma's pair from the settings: %s, %s, %v", pageUnder, topUpTo, err)
	}
	if pageUnder, topUpTo, err := settings.Bounds(computeservice.ComputeProviderPaymentApiKey); err != nil ||
		pageUnder != time.Hour || topUpTo != 2*time.Hour {
		t.Errorf("the manual pair from the settings: %s, %s, %v", pageUnder, topUpTo, err)
	}
}

// address with its last base58 digit changed, which changes only its checksum's bytes.
func testGammaChecksumBroken(address string) string {
	last := "A"
	if strings.HasSuffix(address, last) {
		last = "B"
	}
	return address[:len(address)-1] + last
}
