package computetest

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

// A store told to name why a subscription ended says so once it has, 1 for the person's own cancellation and 2 for a
// charge that failed past its billing grace, and says nothing while the period or the grace still runs. Its Server API
// takes a bearer dated by the clock given for bearers, however far the store's own has run on.
func TestFakeAppStoreNamesWhyASubscriptionEnded(t *testing.T) {
	settings := DefaultFakeStoresSettings()
	settings.AppStore.NamesExpirationIntent = true
	clock, serverClock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	stores, err := NewFakeStores(&FakeStoresArgs{Settings: settings, Seed: "apple end", Clock: clock, BearerClock: serverClock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stores.Close)
	apple := stores.AppStore
	subscribe := func(payer string) *FakeAppleTransaction {
		t.Helper()
		bought, err := apple.Subscribe(&FakeApplePurchase{ProductId: "pro", SubscriptionGroupId: "urnetwork_pro", AppAccountToken: payer, Payer: payer, Price: 4_990})
		if err != nil {
			t.Fatal(err)
		}
		return bought
	}
	// the status the store answers, and the reason in its renewal info, 0 for none
	ended := func(bought *FakeAppleTransaction) (int, int) {
		t.Helper()
		request, err := http.NewRequest(http.MethodGet, apple.Url()+"/inApps/v1/subscriptions/"+bought.OriginalTransactionId, nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+testAppleBearer(t, apple, settings.AppStore.BundleId, serverClock.Now()))
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		answer := struct {
			Data []struct {
				LastTransactions []struct {
					Status            int    `json:"status"`
					SignedRenewalInfo string `json:"signedRenewalInfo"`
				} `json:"lastTransactions"`
			} `json:"data"`
		}{}
		if err := json.NewDecoder(response.Body).Decode(&answer); err != nil || response.StatusCode != http.StatusOK || len(answer.Data) != 1 {
			t.Fatalf("the subscription's status: HTTP %d, %v", response.StatusCode, err)
		}
		last := answer.Data[0].LastTransactions[0]
		payload, err := base64.RawURLEncoding.DecodeString(strings.Split(last.SignedRenewalInfo, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		claims := struct {
			ExpirationIntent int `json:"expirationIntent"`
		}{}
		if err := json.Unmarshal(payload, &claims); err != nil {
			t.Fatal(err)
		}
		return last.Status, claims.ExpirationIntent
	}
	want := func(what string, bought *FakeAppleTransaction, wantStatus int, wantIntent int) {
		t.Helper()
		if status, intent := ended(bought); status != wantStatus || intent != wantIntent {
			t.Fatalf("%s reads status %d and reason %d, not %d and %d", what, status, intent, wantStatus, wantIntent)
		}
	}

	cancelled, failed := subscribe("sam"), subscribe("dana")
	if err := apple.TurnOffRenewal(cancelled.OriginalTransactionId); err != nil {
		t.Fatal(err)
	}
	want("a cancelled period that still runs", cancelled, 1, 0)
	clock.Advance(cancelled.ExpiresDate.Sub(clock.Now()))
	if err := apple.FailRenewal(failed.OriginalTransactionId); err != nil {
		t.Fatal(err)
	}
	want("a cancelled period that ended", cancelled, 2, 1)
	want("a failed charge in its grace", failed, 4, 0)
	clock.Advance(settings.AppStore.BillingGrace)
	want("a failed charge past its grace", failed, 3, 2)
	serverClock.Advance(time.Minute)
	want("a failed charge a minute on", failed, 3, 2)

	settings.AppStore.NamesExpirationIntent = false
	want("a store that names no reason", cancelled, 2, 0)
}
