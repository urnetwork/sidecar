package computetest

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

// Pro by the month and the year and two tiers above it, one of the tiers not sold in Brazil.
func testFakeStoreProducts() []*FakeStoreProduct {
	product := func(productId string, level int, months int, usd int64, eur int64) *FakeStoreProduct {
		return &FakeStoreProduct{
			ProductId: productId, SubscriptionGroupId: "urnetwork_pro", GroupLevel: level, PeriodMonths: months,
			Prices: map[string]int64{"USA": usd, "DEU": eur},
		}
	}
	return []*FakeStoreProduct{
		product("pro.monthly", 0, 1, 5_000, 5_990),
		product("pro.yearly", 0, 12, 40_000, 47_990),
		product("tier.low.monthly", 1, 1, 15_000, 17_990),
		product("tier.high.monthly", 2, 1, 30_000, 34_990),
	}
}

// A store that lists its products sells those alone, each at its storefront's price for its own period; a sheet is
// given what is sold in its storefront of the ids it asks for, and its answers are copies.
func TestFakeStoresSellTheirListings(t *testing.T) {
	settings := DefaultFakeStoresSettings()
	settings.AppStore.Products = testFakeStoreProducts()
	settings.Play.Products = testFakeStoreProducts()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	stores, err := NewFakeStores(&FakeStoresArgs{Seed: "listings", Clock: clock, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	defer stores.Close()
	apple, play := stores.AppStore, stores.Play
	apple.Products()[0].Prices["USA"] = 1
	for name, offersOf := range map[string]func(string, ...string) ([]*FakeStoreOffer, error){"app store": apple.Offers, "play": play.Offers} {
		offers, err := offersOf("DEU", "tier.high.monthly", "pro.yearly", "unlisted")
		if err != nil || len(offers) != 2 || offers[0].ProductId != "pro.yearly" || offers[0].Price != 47_990 || offers[0].PeriodMonths != 12 ||
			offers[1].ProductId != "tier.high.monthly" || offers[1].Currency != "EUR" {
			t.Fatalf("%s in Germany: %+v, %v", name, offers, err)
		}
		if offers, err := offersOf("BRA", "pro.monthly"); err != nil || len(offers) != 0 {
			t.Fatalf("%s offered what it does not sell in Brazil: %+v, %v", name, offers, err)
		}
		if _, err := offersOf("ZZZ", "pro.monthly"); !errors.Is(err, ErrFakeStoreUnknown) {
			t.Fatalf("%s in no storefront: %v", name, err)
		}
	}

	purchase := &FakeApplePurchase{ProductId: "tier.low.monthly", SubscriptionGroupId: "urnetwork_pro", AppAccountToken: "net", Payer: "sam", Price: 1, Storefront: "DEU"}
	low, err := apple.Subscribe(purchase)
	if err != nil || low.Price != 17_990 || low.Storefront != "DEU" || !low.ExpiresDate.Equal(clock.Now().AddDate(0, 1, 0)) {
		t.Fatalf("the listed purchase: %+v, %v", low, err)
	}
	for _, refused := range []*FakeApplePurchase{
		{ProductId: "tier.low.yearly", SubscriptionGroupId: "urnetwork_pro", AppAccountToken: "net", Payer: "sam"},
		{ProductId: "tier.low.monthly", SubscriptionGroupId: "another_group", AppAccountToken: "net", Payer: "sam"},
		{ProductId: "tier.low.monthly", SubscriptionGroupId: "urnetwork_pro", AppAccountToken: "net", Payer: "sam", Storefront: "BRA"},
	} {
		if _, err := apple.Subscribe(refused); !errors.Is(err, ErrFakeStoreUnknown) {
			t.Fatalf("the App Store sold %+v: %v", refused, err)
		}
	}
	// up the group at once, down it from the renewal
	if err := apple.Downgrade(low.OriginalTransactionId, "tier.high.monthly"); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a downgrade to a higher level: %v", err)
	}
	high, err := apple.Upgrade(low.OriginalTransactionId, "tier.high.monthly", 0)
	if err != nil || high.Price != 34_990 || high.Storefront != "DEU" {
		t.Fatalf("the upgrade: %+v, %v", high, err)
	}
	if _, err := apple.Upgrade(low.OriginalTransactionId, "tier.low.monthly", 0); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("an upgrade to a lower level: %v", err)
	}
	if err := apple.Downgrade(low.OriginalTransactionId, "pro.yearly"); err != nil {
		t.Fatal(err)
	}
	clock.Advance(high.ExpiresDate.Sub(clock.Now()))
	yearly, err := apple.Renew(low.OriginalTransactionId)
	if err != nil || yearly.ProductId != "pro.yearly" || yearly.Price != 47_990 || !yearly.ExpiresDate.Equal(high.ExpiresDate.AddDate(0, 12, 0)) {
		t.Fatalf("the renewal after the downgrade: %+v, %v", yearly, err)
	}

	token, err := play.Subscribe(&FakePlayPurchase{ProductId: "pro.yearly", BasePlanId: "yearly", ObfuscatedAccountId: "net", Storefront: "DEU"})
	if err != nil {
		t.Fatal(err)
	}
	if _, sub := testPlayCall(t, play, "GET", "purchases/subscriptionsv2/tokens/"+token); sub["regionCode"] != "DE" {
		t.Fatalf("the Play purchase's country: %v", sub["regionCode"])
	}
	if _, err := play.Replace(token, &FakePlayPurchase{ProductId: "tier.low.yearly", BasePlanId: "yearly"}); !errors.Is(err, ErrFakeStoreUnknown) {
		t.Fatalf("Play replaced a plan with one it does not list: %v", err)
	}
	if _, err := play.Replace(token, &FakePlayPurchase{ProductId: "tier.low.monthly", BasePlanId: "monthly"}); err != nil {
		t.Fatal(err)
	}
}

// Renewal turned off keeps the period paid for: it ends at its expiry and not before, once.
func TestFakeAppStoreRenewalTurnedOffExpires(t *testing.T) {
	stores, clock := newTestStores(t, "apple expiry")
	apple := stores.AppStore
	bought, err := apple.Subscribe(&FakeApplePurchase{ProductId: "tier", SubscriptionGroupId: "urnetwork_pro", AppAccountToken: "net", Payer: "sam", Price: 15_000})
	if err != nil {
		t.Fatal(err)
	}
	original := bought.OriginalTransactionId
	if err := apple.Expire(original); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a renewing subscription expired: %v", err)
	}
	if err := apple.TurnOffRenewal(original); err != nil {
		t.Fatal(err)
	}
	if err := apple.TurnOffRenewal(original); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("renewal turned off twice: %v", err)
	}
	if _, err := apple.Renew(original); err == nil {
		t.Fatal("a subscription renewed with renewal off")
	}
	clock.Advance(bought.ExpiresDate.Sub(clock.Now()) - time.Second)
	if err := apple.Expire(original); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a period ended early: %v", err)
	}
	clock.Advance(time.Second)
	if err := apple.Expire(original); err != nil {
		t.Fatal(err)
	}
	if err := apple.Expire(original); !errors.Is(err, ErrFakeStoreState) {
		t.Fatalf("a period ended twice: %v", err)
	}
	types := []string{}
	for _, notification := range apple.Notifications().All() {
		types = append(types, notification.Type)
	}
	if want := []string{"SUBSCRIBED/INITIAL_BUY", "DID_CHANGE_RENEWAL_STATUS/AUTO_RENEW_DISABLED", "EXPIRED/VOLUNTARY"}; !slices.Equal(types, want) {
		t.Fatalf("notifications %v, want %v", types, want)
	}
}
