//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TIER-1 through TIER-4, TIER-13. The action is a refused hold, never
// local inference, onboarding, a budget refusal or a hold still in flight.
func TestComputeUpsellFromOneTable(t *testing.T) {
	for _, test := range []struct {
		action ComputeAction
		tier   string
		member bool
		cap    int64
		sheet  string
		plan   string
	}{
		{action: ComputeAction{Action: "model", Reason: "balance"}, sheet: "tiers", plan: "pro"},
		{action: ComputeAction{Action: "search", Reason: "balance"}, sheet: "tiers", plan: "mini"},
		{action: ComputeAction{Action: "enclave", Reason: "balance"}, sheet: "tiers", plan: "mini"},
		{action: ComputeAction{Action: "model", Reason: "balance"}, tier: "mini", sheet: "upgrade", plan: "pro"},
		{action: ComputeAction{Action: "storage", Reason: "balance"}, tier: "pro", sheet: "upgrade", plan: "ultra"},
		{action: ComputeAction{Action: "search", Reason: "balance", CanBuyCredits: true}, tier: "ultra", sheet: "credits", plan: "credits"},
		{action: ComputeAction{Action: "model", Reason: "balance"}, tier: "ultra", sheet: "renewal", plan: "ultra"},
		{action: ComputeAction{Action: "model", Reason: "balance"}, member: true, sheet: "request", plan: "pro"},
		{action: ComputeAction{Action: "model", Reason: "balance"}, cap: 10},
		{action: ComputeAction{Action: "model", Reason: "balance", CanLink: true}, tier: "mini", cap: 5, sheet: "upgrade", plan: "pro"},
		{action: ComputeAction{Action: "local", Reason: "balance"}},
		{action: ComputeAction{Action: "model", Reason: "budget"}},
		{action: ComputeAction{Action: "model", Reason: "held"}},
		{action: ComputeAction{Action: "model", Reason: "balance", Onboarding: true}},
	} {
		facts := &ComputeTiers{MayBuy: !test.member, Plans: []*ComputePlan{
			{Name: "URnetwork Pro"}, {Tier: "mini", Name: "Compute Mini", ComputeCredits: 5},
			{Tier: "pro", Name: "Compute Pro", ComputeCredits: 15}, {Tier: "ultra", Name: "Compute Ultra", ComputeCredits: 70},
		}}
		if test.tier != "" {
			facts.Period = &ComputePeriod{Tier: test.tier, EndMs: 1797600000000}
		}
		if test.cap != 0 {
			facts.Paygo = &ComputePaygo{State: "on", CapNanoUsd: test.cap, PeriodBlocksNanoUsd: 5, BlockNanoUsd: 5}
		}
		got := facts.Upsell(test.action)
		if got.Sheet != test.sheet || got.Plan != test.plan || got.RaiseCap != test.action.CanLink {
			t.Errorf("%+v chose %+v", test, got)
		}
		// the refusal's own line names what the plan offered adds, and is empty for every other sheet and for none
		line := map[string]string{
			"mini":  "Compute Mini adds 5 compute credits each month",
			"pro":   "Compute Pro adds 15 compute credits each month",
			"ultra": "Compute Ultra adds 70 compute credits each month",
		}[test.plan]
		if test.sheet != "tiers" && test.sheet != "upgrade" {
			line = ""
		}
		if text := facts.PlanLine(test.action); text != line {
			t.Errorf("%+v says %q, want %q", test, text, line)
		}
		if got.Sheet == "renewal" && (got.ComputeCredits != 70 || got.RenewMs != facts.Period.EndMs) {
			t.Error("the renewal lost its date or amount")
		}
	}
}

// §48.7's list, whole: the build and its storefront decide what a device may buy at the top plan, over anything the
// app says of itself (TIER-3).
func TestComputeBuildDecidesCredits(t *testing.T) {
	facts := &ComputeTiers{
		MayBuy: true, SalesOpen: true, Period: &ComputePeriod{Tier: "ultra", EndMs: 1797600000000}, Plans: []*ComputePlan{{Tier: "ultra", ComputeCredits: 70}},
		Paygo: &ComputePaygo{State: "on", CapNanoUsd: 5, PeriodBlocksNanoUsd: 5, BlockNanoUsd: 5},
	}
	for _, test := range []struct {
		distribution string
		storefront   string
		sells        bool
	}{
		{distribution: "web", sells: true},
		{distribution: "mac_direct", sells: true},
		{distribution: "windows", sells: true},
		{distribution: "linux", sells: true},
		{distribution: "linux_appimage", sells: true},
		{distribution: "linux_flatpak", sells: true},
		{distribution: "android_direct", sells: true},
		{distribution: "solana_dapp", sells: true},
		{distribution: "ethos_dapp", sells: true},
		{distribution: "app_store", storefront: "USA", sells: true},
		{distribution: "app_store", storefront: "US", sells: true},
		{distribution: "app_store", storefront: "DEU"},
		{distribution: "app_store"},
		{distribution: "play", storefront: "US"},
		{distribution: "play"},
		{distribution: "extension_chrome"},
		{distribution: "extension_firefox"},
		{distribution: "a later build's", storefront: "USA"},
	} {
		// what the app says of itself is the opposite each time, and changes nothing
		got := facts.Upsell(ComputeAction{
			Action: ComputeActionModel, Reason: "balance", CanBuyCredits: !test.sells, CanLink: !test.sells,
			Distribution: test.distribution, Storefront: test.storefront,
		})
		sheet := "renewal"
		if test.sells {
			sheet = "credits"
		}
		if got.Sheet != sheet || got.RaiseCap != test.sells {
			t.Errorf("%s in %q opened %+v, want %s", test.distribution, test.storefront, got, sheet)
		}
	}
	// while sales are closed no build is offered credits to buy
	facts.SalesOpen = false
	if got := facts.Upsell(ComputeAction{Action: ComputeActionModel, Reason: "balance", Distribution: "web"}); got.Sheet != "renewal" {
		t.Errorf("with sales closed the web build opened %+v", got)
	}
}

// Not now suppresses only the same action for exactly a day.
func TestComputeNeededDismissalPerAction(t *testing.T) {
	host := newTestComputeHost(t, testComputeApi(nil))
	clock := newTestComputeClock()
	client, err := NewComputeClient(&ComputeClientArgs{Host: host, Clock: clock, manual: true})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.NotNow("model")
	client.Needed("model")
	client.Needed("search")
	clock.advance(24*time.Hour - time.Second)
	client.Needed("model")
	clock.advance(time.Second)
	client.Needed("model")
	for _, action := range []string{"search", "model"} {
		event := host.nextEvent(t)
		if event.Kind != SidecarEventComputeNeeded || event.Outcome != action {
			t.Fatalf("wrong prompt %+v", event)
		}
	}
	select {
	case <-host.events:
		t.Fatal("another prompt")
	default:
	}
}

// A host whose member named some of the network's enclaves.
type testComputeMonthHost struct {
	*testComputeHost
	names map[Id]string
	err   error
	store SidecarStore
}

// The device's store, which its next client opens too.
func (self *testComputeMonthHost) LocalStore() SidecarStore {
	return self.store
}

// The member's own name, or the vault's error.
func (self *testComputeMonthHost) computeEnclaveName(ctx context.Context, enclaveId Id) (string, error) {
	return self.names[enclaveId], self.err
}

// The store of a device that has yet to be unlocked.
type testComputeLockedStore struct {
	SidecarStore
}

func (self *testComputeLockedStore) Directory(name string, class string) (SidecarStore, error) {
	return nil, ErrSidecarStoreLocked
}

// A month the balance can't renew asks for compute once, on a device of the enclave's sponsor alone, through that
// device's restarts too, and again only for the enclave's next month (TIER-10). A device that cannot open its store yet
// does not know what it raised, so it raises nothing until it can.
func TestComputeMonthDueRaisedOnceToItsSponsor(t *testing.T) {
	own, others := NewId(), NewId()
	month := func(enclaveId Id, periodEndMs int64) string {
		return fmt.Sprintf(`{"enclave_id":%q,"need_nano_usd":4320000000,"period_end_ms":%d}`, enclaveId, periodEndMs)
	}
	const firstEndMs, secondEndMs = 1795786200000, 1798378200000
	first := `,"months_due":[` + month(others, firstEndMs) + `,` + month(own, firstEndMs) + `]`
	second := `,"months_due":[` + month(own, secondEndMs) + `]`
	extra := ""
	scripted := newTestComputeHost(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/balance": func(request *http.Request, body []byte) (int, string) {
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateActive, 1, extra)
		},
	}))
	store := newTestMemoryStore()
	host := &testComputeMonthHost{testComputeHost: scripted, names: map[Id]string{own: "mail-indexer"}, err: ErrEnclaveSettingsUnavailable, store: store}
	client := newTestComputeClient(t, host, nil)
	for _, step := range []struct {
		extra   string
		err     error
		raised  int
		restart bool
		locked  bool
	}{
		{},
		// the vault does not read yet, so the read after it raises the prompt
		{extra: first, err: ErrEnclaveSettingsUnavailable},
		{extra: first, raised: 1},
		{extra: first},
		{},
		{extra: first},
		{extra: first, restart: true},
		{extra: first, restart: true, locked: true},
		{extra: first},
		{extra: second, restart: true, locked: true},
		{extra: second, raised: 1},
		{extra: second, restart: true},
	} {
		host.store = store
		if step.locked {
			host.store = &testComputeLockedStore{SidecarStore: store}
		}
		if step.restart {
			client.Close()
			client = newTestComputeClient(t, host, nil)
		}
		extra, host.err = step.extra, step.err
		if err := client.readBalance(t.Context()); err != nil {
			t.Fatal(err)
		}
		for range step.raised {
			if event := host.nextEvent(t); event.Kind != SidecarEventComputeNeeded || event.Outcome != ComputeActionEnclave {
				t.Fatalf("a month due raised %+v", event)
			}
		}
		select {
		case event := <-host.events:
			t.Fatalf("%q raised %+v too", step.extra, event)
		default:
		}
	}
}

// What an enclave has set aside is its one open month's rest: nothing without one, and an answer that isn't a list of
// months, or a refusal, is never read as nothing.
func TestComputeEnclaveMonthLeft(t *testing.T) {
	enclave := NewId()
	open := func(id Id, left int64) string {
		return fmt.Sprintf(`{"enclave_id":%q,"open":true,"left_nano_usd":%d}`, id, left)
	}
	for _, step := range []struct {
		status int
		body   string
		left   int64
		known  bool
	}{
		{status: 200, body: `{"reserves":[` + open(NewId(), 7) + `,` + open(enclave, 9) + `]}`, left: 9, known: true},
		{status: 200, body: fmt.Sprintf(`{"reserves":[{"enclave_id":%q,"open":false,"left_nano_usd":9}]}`, enclave), known: true},
		{status: 200, body: `{"reserves":[]}`, known: true},
		{status: 200, body: `{"reserves":[` + open(enclave, -9) + `]}`},
		{status: 200, body: `{}`},
		{status: 403, body: `{"error":{"code":"role_required"}}`},
	} {
		transport := testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
			"GET /compute/reserve": func(request *http.Request, body []byte) (int, string) {
				if got := request.URL.Query().Get("enclave_id"); got != enclave.String() {
					t.Errorf("asked for the month of %q", got)
				}
				return step.status, step.body
			},
		})
		client, _, _ := newTestRecentComputeClient(t, transport)
		if left, err := client.EnclaveMonthLeft(t.Context(), enclave); left != step.left || (err == nil) != step.known {
			t.Errorf("%d %s: %d, %v", step.status, step.body, left, err)
		}
	}
	client, _, _ := newTestRecentComputeClient(t, testComputeApi(nil))
	if _, err := client.EnclaveMonthLeft(t.Context(), Id{}); err == nil {
		t.Error("asked for no enclave's month")
	}
}

// The client's actual wire paths, including a new catalog field kept for
// the CLI and SDK, the storage reserve, expiry and the crypto amount.
func TestComputePlanClientWire(t *testing.T) {
	enclave := NewId()
	transport := testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/tiers": func(request *http.Request, body []byte) (int, string) {
			if request.Header.Get("Authorization") == "" {
				t.Error("anonymous device read")
			}
			return 200, `{"plans":[{"plan":"community"},{"plan":"network_pro"},{"plan":"mini"},{"plan":"pro"},{"plan":"ultra"},{"plan":"team"}],"network_plan":"team","paygo":{"state":"off"},"price_list":{"new":1}}`
		},
		"GET /compute/balance": func(request *http.Request, body []byte) (int, string) {
			return 200, testComputeBalanceBody(ComputeAccountStateActive, 1, `,"storage_reserve":{"amount_nano_usd":7,"held_bytes":17,"target_nano_usd":7,"funded":true},"credit_expire_time_ms":1797600000000`)
		},
		"GET /compute/reserve": func(request *http.Request, body []byte) (int, string) {
			return 200, fmt.Sprintf(`{"reserves":[{"enclave_id":%q,"open":true,"left_nano_usd":9},{"open":false}]}`, enclave)
		},
		"POST /compute/credits/crypto": func(request *http.Request, body []byte) (int, string) {
			if string(body) != `{"asset":"btc","quantity":20}` {
				t.Errorf("unknown purchase %s", body)
			}
			return 200, `{"asset":"btc","quantity":20,"intent_id":"fake","network":"Bitcoin","network_warning":"Bitcoin only","amount":"0.01","address":"example","expires_at":"2027-01-15T00:00:00Z"}`
		},
		"POST /compute/request": func(request *http.Request, body []byte) (int, string) {
			if string(body) != `{"action":"search"}` {
				t.Error("unexpected request body")
			}
			return 200, `{}`
		},
	})
	client, _, _ := newTestRecentComputeClient(t, transport)
	tiers, err := client.Tiers(t.Context())
	if err != nil || string(tiers.PriceList) != `{"new":1}` {
		t.Fatalf("tiers %v %v", tiers, err)
	}
	balance, err := client.BalanceView(t.Context())
	if err != nil || balance.StorageReserve.HeldBytes != 17 || len(balance.Reserves) != 1 || balance.Reserves[0].EnclaveId != enclave || balance.CreditExpireTime.UnixMilli() != 1797600000000 {
		t.Fatalf("balance %v %v", balance, err)
	}
	if err := client.Request(t.Context(), "search"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Invoice(t.Context(), 100, "btc"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Invoice(t.Context(), 105, "btc"); err == nil {
		t.Fatal("past the crypto bound")
	}
}

// The store's device is named from this network's own config (§48.6), never by the server, and the line is one a person
// reads whether or not the name is known.
func TestComputeStorePlanNamesItsDevice(t *testing.T) {
	phoneId := NewId()
	body := func(device string) string {
		return `{"plans":[{"plan":"community"},{"plan":"network_pro"},{"plan":"mini"},{"plan":"pro"},{"plan":"ultra"},{"plan":"team"}],` +
			`"network_plan":"network_pro","paygo":{"state":"off"},"price_list":{},"may_buy":true,` +
			`"period":{"tier":"pro","state":"active","market":"app_store","start_ms":1,"end_ms":2,"store_device":"a name from the server"` + device + `}}`
	}
	answer := ""
	transport := testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/tiers": func(request *http.Request, body []byte) (int, string) { return 200, answer },
	})
	client, _, _ := newTestRecentComputeClient(t, transport)
	client.host = &testComputeStoreHost{computeClientHost: client.host, names: map[Id]string{phoneId: "Dana's iPhone"}}
	for _, c := range []struct {
		device string
		line   string
	}{
		{device: fmt.Sprintf(`,"store_sidecar_id":%q`, phoneId), line: "Change Compute Pro in the App Store on Dana's iPhone"},
		{device: fmt.Sprintf(`,"store_sidecar_id":%q`, NewId()), line: "Change Compute Pro in the App Store"},
		{line: "Change Compute Pro in the App Store"},
	} {
		answer = body(c.device)
		tiers, err := client.Tiers(t.Context())
		if err != nil || tiers.Period.StoreChangeLine() != c.line {
			t.Fatalf("%q reads %+v, %v, want %q", c.device, tiers, err, c.line)
		}
	}
	for _, period := range []*ComputePeriod{nil, {Tier: "pro", Market: "stripe"}} {
		if line := period.StoreChangeLine(); line != "" {
			t.Errorf("%+v is changed in a store: %q", period, line)
		}
	}
	if line := (&ComputePeriod{Tier: "mini", Market: "google_play", StoreDevice: "Sam's phone"}).StoreChangeLine(); line != "Change Compute Mini in Google Play on Sam's phone" {
		t.Errorf("Google Play's line %q", line)
	}
}

// A client's host that holds the network's config names.
type testComputeStoreHost struct {
	computeClientHost
	names map[Id]string
}

// See computeStoreDeviceNamer.
func (self *testComputeStoreHost) computeStoreDeviceName(sidecarId Id) string {
	return self.names[sidecarId]
}

// Cache writes are already part of all input. The count of longer writes
// is a subset of writes. Lifetime totals can approach int64's limit.
func TestComputePlanSpendCountsWritesOnce(t *testing.T) {
	units := ComputeUnits{InputTokens: 100, CachedTokens: 79, CacheWriteTokens: 20, CacheWriteLongTokens: 10}
	share := units.CacheUseBasisPoints()
	if share == nil || *share != 7900 {
		t.Fatal("incorrect share")
	}
	large := ComputeUnits{InputTokens: math.MaxInt64, CachedTokens: math.MaxInt64}
	if *large.CacheUseBasisPoints() != 10000 {
		t.Fatal("overflow")
	}
	data, err := json.Marshal(units)
	if err != nil {
		t.Fatal(err)
	}
	var read ComputeUnits
	if err := json.Unmarshal(data, &read); err != nil || read != units {
		t.Fatal("lost cache writes")
	}
}

// A storage hour's charge names the bytes it was charged for, and no other kind names any.
func TestComputeChargeKeepsItsStoredBytes(t *testing.T) {
	page := &ComputeCharges{}
	if err := json.Unmarshal([]byte(`{"charges":[{"kind":7,"units":{"stored_bytes":120000000000},"amount_nano_usd":8219178},{"kind":1,"units":{"input_tokens":4}}]}`), page); err != nil {
		t.Fatal(err)
	}
	if stored := page.Charges[0].Units.StoredBytes; stored != 120_000_000_000 {
		t.Fatalf("the storage hour names %d stored bytes", stored)
	}
	for index, named := range []bool{true, false} {
		data, err := json.Marshal(page.Charges[index])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "stored_bytes") != named {
			t.Fatalf("the charge a screen reads is %s", data)
		}
	}
}

// Keep the device response distinct from general crypto status. A stale
// market, duplicate amount or extra authority must not reach the payer.
func TestComputeInvoiceRejectsUnreviewedFields(t *testing.T) {
	const invoice = `{"intent_id":"synthetic","asset":"btc","quantity":2,"network":"Bitcoin","network_warning":"Bitcoin only","amount":"0.01","address":"example","expires_at":"2027-01-15T00:00:00Z"}`
	for _, extra := range []string{`"status_token":"private"`, `"status":{"refund_code":"private"}`, `"refund_code":"private"`, `"quantity":2`, `"Asset":"btc"`, `"refusal":{"code":"rate_limited"}`} {
		if result, err := ReadComputeInvoice([]byte(invoice[:len(invoice)-1]+","+extra+"}"), "btc", 2); result != nil || err == nil {
			t.Fatal("accepted extra invoice data")
		}
	}
	for _, bad := range []string{`{"refusal":{"code":"spaced text"}}`, `{"refusal":{"code":"limit","refund_code":"private"}}`, `{"refusal":{"code":"limit","code":"other"}}`, `{"refusal":{"code":"limit","retry_after_ms":-1}}`, invoice + invoice} {
		if result, err := ReadComputeInvoice([]byte(bad), "btc", 2); result != nil || err == nil {
			t.Fatal("accepted a malformed reply")
		}
	}
}
