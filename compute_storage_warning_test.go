//go:build !ios_extension && !sidecar_http && !js

// Exercise billing-contact permissions and publication order through the
// actual device balance client, without initiating a purchase.

package sidecar

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A manual client reads the fixture clock, with no polling goroutine.
func newTestStorageWarningClient(t *testing.T, host *testComputeHost, clock Clock) *ComputeClient {
	t.Helper()
	client, err := NewComputeClient(&ComputeClientArgs{Host: host, Clock: clock, manual: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// The notice that a suspended, nonempty hosted store's billing contact receives.
func testStorageWarningWire(deadline time.Time) string {
	return fmt.Sprintf(`,"storage_delete_time_ms":%d,"storage_delete_notice":true,"storage_reserve":{"held_bytes":37}`, deadline.UnixMilli())
}

// Only a fresh, expressly authorized, suspended account with a future
// deadline can carry a prompt to the daemon or the in-process app.
func TestComputeStorageWarningBalance(t *testing.T) {
	clock := newTestComputeClock()
	day := clock.Now().Add(24 * time.Hour)
	raw := fmt.Sprintf(`,"storage_delete_time_ms":%d`, day.UnixMilli())
	notice := raw + `,"storage_delete_notice":true`
	eligible := notice + `,"storage_reserve":{"held_bytes":37}`
	var reply string
	host := newTestComputeHost(t, testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		computeBalanceRoute: func(*http.Request, []byte) (int, string) {
			return http.StatusOK, reply
		},
	}))
	client := newTestStorageWarningClient(t, host, clock)
	for _, test := range []struct {
		state   ComputeAccountState
		version uint64
		extra   string
		want    bool
	}{
		{state: ComputeAccountStateSuspended, version: 1, extra: raw + `,"storage_reserve":{"held_bytes":37}`},
		{state: ComputeAccountStateSuspended, version: 1, extra: notice},
		{state: ComputeAccountStateSuspended, version: 1, extra: notice + `,"storage_reserve":{"held_bytes":0}`},
		{state: ComputeAccountStateSuspended, version: 1, extra: eligible, want: true},
		{state: ComputeAccountStateActive, version: 2, extra: eligible},
		{state: ComputeAccountStateSuspended, version: 1, extra: eligible},
	} {
		reply = testComputeBalanceBody(test.state, test.version, test.extra)
		balance, err := client.Balance(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := balance.StorageDeleteTime; (got != nil) != test.want || got != nil && !got.Equal(day) {
			t.Fatalf("case %+v returned deadline %v", test, got)
		}
	}
	reply = strings.Replace(testComputeBalanceBody(ComputeAccountStateSuspended, 3, eligible), `"may_buy":true`, `"may_buy":false`, 1)
	if got, err := client.Balance(t.Context()); err != nil || got.StorageDeleteTime != nil {
		t.Fatalf("revoked role returned %+v, %v", got, err)
	}
	clock.advance(24 * time.Hour)
	reply = testComputeBalanceBody(ComputeAccountStateSuspended, 3, eligible)
	if got, err := client.Balance(t.Context()); err != nil || got.StorageDeleteTime != nil {
		t.Fatalf("past deadline returned %+v, %v", got, err)
	}
	reply = testComputeBalanceBody(ComputeAccountStateSuspended, 3, `,"storage_delete_time_ms":-1`)
	if _, err := client.Balance(t.Context()); !errors.Is(err, ErrSidecarApiReply) {
		t.Errorf("invalid deletion date returned %v", err)
	}
}

// Token replacement invalidates a warning read on the previous credential.
func TestComputeStorageWarningBearerReplaced(t *testing.T) {
	clock := newTestComputeClock()
	var host *testComputeHost
	replaced := false
	host = newTestComputeHost(t, testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		computeBalanceRoute: func(*http.Request, []byte) (int, string) {
			if !replaced {
				replaced = true
				host.api.SetByJwt("synthetic-replacement")
			}
			extra := testStorageWarningWire(clock.Now().Add(time.Hour))
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateSuspended, 7, extra)
		},
	}))
	client := newTestStorageWarningClient(t, host, clock)
	balance, err := client.Balance(t.Context())
	if err != nil || !replaced || balance.StorageDeleteTime != nil {
		t.Fatalf("a response for the previous bearer returned %+v, %v", balance, err)
	}
	balance, err = client.Balance(t.Context())
	if err != nil || balance.StorageDeleteTime == nil {
		t.Fatalf("fresh read returned %+v, %v", balance, err)
	}
}

// The role can move independently of the ledger. A delayed response to
// the earlier read cannot restore the warning at the same account version.
func TestComputeStorageWarningRoleReadOvertaken(t *testing.T) {
	clock := newTestComputeClock()
	var client *ComputeClient
	replies := 0
	transport := testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		computeBalanceRoute: func(*http.Request, []byte) (int, string) {
			replies++
			if replies != 1 {
				return http.StatusOK, testComputeBalanceBody(ComputeAccountStateSuspended, 7, "")
			}
			fresh, err := client.Balance(t.Context())
			if err != nil || fresh.StorageDeleteTime != nil {
				t.Fatalf("the updated role returned %+v, %v", fresh, err)
			}
			extra := testStorageWarningWire(clock.Now().Add(time.Hour))
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateSuspended, 7, extra)
		},
	})
	client = newTestStorageWarningClient(t, newTestComputeHost(t, transport), clock)
	old, err := client.Balance(t.Context())
	if err != nil || replies != 2 || old.StorageDeleteTime != nil {
		t.Fatalf("after %d reads got stale answer %+v, %v", replies, old, err)
	}
}

// A replacement of the paired sidecar is independent of the bearer and
// must clear the previous account's warning on the in-process path.
func TestComputeStorageWarningIdentityReplaced(t *testing.T) {
	clock := newTestComputeClock()
	var host *testComputeHost
	transport := testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		computeBalanceRoute: func(*http.Request, []byte) (int, string) {
			func() {
				host.stateLock.Lock()
				defer host.stateLock.Unlock()
				host.identity = &SidecarIdentity{NetworkId: NewId(), SidecarId: NewId(), ClientId: NewId(), Generation: 2}
			}()
			extra := testStorageWarningWire(clock.Now().Add(time.Hour))
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateSuspended, 9, extra)
		},
	})
	host = newTestComputeHost(t, transport)
	client := newTestStorageWarningClient(t, host, clock)
	balance, err := client.Balance(t.Context())
	if err != nil || balance.StorageDeleteTime != nil || transport.requestCount() != 1 {
		t.Fatalf("a replaced identity returned %+v, %v", balance, err)
	}
}

// The personal view finishes by reading the open reserves. A credential
// replaced during that second read invalidates the earlier alert.
func TestComputeStorageWarningBalanceViewReplaced(t *testing.T) {
	clock := newTestComputeClock()
	var host *testComputeHost
	transport := testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		computeBalanceRoute: func(*http.Request, []byte) (int, string) {
			wire := testStorageWarningWire(clock.Now().Add(time.Hour))
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateSuspended, 7, wire)
		},
		"GET /compute/reserve": func(*http.Request, []byte) (int, string) {
			host.api.SetByJwt("synthetic-new-credential")
			return http.StatusOK, `{"reserves":[]}`
		},
	})
	host = newTestComputeHost(t, transport)
	client := newTestStorageWarningClient(t, host, clock)
	balance, err := client.BalanceView(t.Context())
	if err != nil || balance.StorageDeleteTime != nil || transport.requestCount() != 2 {
		t.Fatalf("a warning crossed the reserve read after replacement: %+v, %v", balance, err)
	}
}
