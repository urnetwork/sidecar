//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

// A person's own read asks for the period under way and gets it; the device's own read asks for the balance alone.
func TestComputeBalancePeriodIsAskedForByAPersonAlone(t *testing.T) {
	queries, reserves := []string{}, 0
	client, _, _ := newTestRecentComputeClient(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/balance": func(request *http.Request, body []byte) (int, string) {
			queries = append(queries, request.URL.RawQuery)
			if request.URL.RawQuery == "" {
				return http.StatusOK, testComputeBalanceBody(ComputeAccountStateActive, 1, "")
			}
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateActive, 1,
				`,"period":{"start_time_ms":1797206400000,"plan":true,"used_nano_usd":3100000000,"set_aside_nano_usd":4320000000}`)
		},
		"GET /compute/reserve": func(request *http.Request, body []byte) (int, string) {
			reserves += 1
			return http.StatusOK, `{"reserves":[]}`
		},
	}))
	balance, err := client.Balance(context.Background())
	if err != nil || balance.Period != nil {
		t.Fatalf("a device's read: %+v %v", balance, err)
	}
	balance, err = client.BalanceView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := ComputeSpendPeriod{StartTime: time.UnixMilli(1797206400000).UTC(), Plan: true, UsedNanoUsd: 3_100_000_000, SetAsideNanoUsd: 4_320_000_000}
	if balance.Period == nil || !balance.Period.StartTime.Equal(want.StartTime) || balance.Period.Plan != want.Plan ||
		balance.Period.UsedNanoUsd != want.UsedNanoUsd || balance.Period.SetAsideNanoUsd != want.SetAsideNanoUsd {
		t.Errorf("the period %+v, want %+v", balance.Period, want)
	}
	if len(queries) != 2 || queries[0] != "" || queries[1] != "with=period" {
		t.Errorf("asked %q", queries)
	}
	// the bar's read is that one request alone
	bar, err := client.BalanceOfPeriod(context.Background())
	if err != nil || bar.Period == nil || bar.Reserves != nil || len(queries) != 3 || reserves != 1 {
		t.Errorf("the bar's read: %+v %v, %d balances and %d reserves asked for", bar, err, len(queries), reserves)
	}
}

// A server from before the period refuses the question as a bad request, and the balance is read without it. No other
// refusal is asked again.
func TestComputeBalancePeriodOfAnOlderServer(t *testing.T) {
	queries := []string{}
	status, refused := http.StatusBadRequest, `{"code":"bad_request","retry_after_ms":0}`
	api := newTestSidecarApi(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/balance": func(request *http.Request, body []byte) (int, string) {
			queries = append(queries, request.URL.RawQuery)
			if request.URL.RawQuery != "" {
				return status, refused
			}
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateActive, 1, "")
		},
	}))
	balance, err := api.ComputeBalanceWithPeriod(context.Background())
	if err != nil || balance.Period != nil || balance.AvailableNanoUsd != 7_500_000_000 || len(queries) != 2 {
		t.Errorf("an older server: %+v %v, asked %q", balance, err, queries)
	}
	queries, status, refused = nil, http.StatusForbidden, `{"code":"credential_refused","retry_after_ms":0}`
	var refusal *SidecarApiError
	if _, err := api.ComputeBalanceWithPeriod(context.Background()); !errors.As(err, &refusal) || refusal.Status != http.StatusForbidden || len(queries) != 1 {
		t.Errorf("a refusal: %v, asked %q", err, queries)
	}
}

// A period held to its shape.
func TestComputeBalancePeriodShape(t *testing.T) {
	for _, period := range []string{
		`{}`, `{"start_time_ms":1797206400000,"used_nano_usd":1}`, `{"start_time_ms":0,"used_nano_usd":1,"set_aside_nano_usd":0}`,
		`{"start_time_ms":1797206400000,"used_nano_usd":-1,"set_aside_nano_usd":0}`, `{"start_time_ms":1797206400000,"used_nano_usd":1,"set_aside_nano_usd":-1}`,
	} {
		api := newTestSidecarApi(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
			"GET /compute/balance": func(request *http.Request, body []byte) (int, string) {
				return http.StatusOK, testComputeBalanceBody(ComputeAccountStateActive, 1, `,"period":`+period)
			},
		}))
		if _, err := api.ComputeBalanceWithPeriod(context.Background()); !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("%s: %v", period, err)
		}
	}
}

// The storage a plan includes comes with a person's read, at nothing used as well, and a network without it has none.
func TestComputeBalanceIncludedStorage(t *testing.T) {
	storage := ""
	api := newTestSidecarApi(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"GET /compute/balance": func(request *http.Request, body []byte) (int, string) {
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateActive, 1, storage)
		},
	}))
	for _, test := range []struct {
		storage string
		want    *ComputeIncludedStorage
	}{
		{storage: ``},
		{storage: `,"storage":null`},
		{storage: `,"storage":{"included_byte_count":10000000000,"held_byte_count":0,"month_nano_usd":500000000}`,
			want: &ComputeIncludedStorage{IncludedByteCount: 10_000_000_000, MonthNanoUsd: 500_000_000}},
		{storage: `,"storage":{"included_byte_count":30000000000,"held_byte_count":31000000001,"month_nano_usd":1500000000}`,
			want: &ComputeIncludedStorage{IncludedByteCount: 30_000_000_000, HeldByteCount: 31_000_000_001, MonthNanoUsd: 1_500_000_000}},
	} {
		storage = test.storage
		balance, err := api.ComputeBalanceWithPeriod(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", test.storage, err)
		}
		if (balance.Storage == nil) != (test.want == nil) || test.want != nil && *balance.Storage != *test.want {
			t.Errorf("%s: %+v, want %+v", test.storage, balance.Storage, test.want)
		}
	}
	for _, broken := range []string{
		`{}`, `{"included_byte_count":0,"held_byte_count":0,"month_nano_usd":0}`, `{"included_byte_count":1,"held_byte_count":1}`,
		`{"included_byte_count":1,"held_byte_count":-1,"month_nano_usd":1}`, `{"included_byte_count":1,"held_byte_count":1,"month_nano_usd":-1}`,
	} {
		storage = `,"storage":` + broken
		if _, err := api.ComputeBalanceWithPeriod(context.Background()); !errors.Is(err, ErrSidecarApiReply) {
			t.Errorf("%s: %v", broken, err)
		}
	}
}
