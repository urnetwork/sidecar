//go:build !ios_extension && !sidecar_http && !js

// Exercise billing-contact permissions and publication order through the
// actual device balance client, without initiating a purchase.

package sidecar

import (
	"context"
	"encoding/json"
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

// A balance's read keeps when the broker suspended the account, which an enclave's stop is set against
// (DESIGN-COMPUTE §11.11), however late this device first reads it, and answers it to no surface.
func TestComputeBalanceKeepsTheSuspensionsTimes(t *testing.T) {
	clock := newTestComputeClock()
	var reply string
	host := newTestComputeHost(t, testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		computeBalanceRoute: func(*http.Request, []byte) (int, string) { return http.StatusOK, reply },
	}))
	client := newTestStorageWarningClient(t, host, clock)
	start, paid := clock.Now().Add(-72*time.Hour), clock.Now().Add(-24*time.Hour)
	reply = testComputeBalanceBody(ComputeAccountStateSuspended, 4, fmt.Sprintf(`,"state_time_ms":%d`, start.UnixMilli()))
	balance, err := client.Balance(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got := client.low.lastSuspension(); got == nil || got.Start.UnixMilli() != start.UnixMilli() || !got.Until.IsZero() {
		t.Fatalf("suspended: %+v", got)
	}
	if printed, err := json.Marshal(balance); err != nil || strings.Contains(string(printed), "state_time") {
		t.Errorf("a surface answers %s %v", printed, err)
	}
	reply = testComputeBalanceBody(ComputeAccountStateActive, 5, fmt.Sprintf(`,"state_time_ms":%d`, paid.UnixMilli()))
	if _, err := client.Balance(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := client.low.lastSuspension(); got == nil || got.Start.UnixMilli() != start.UnixMilli() || got.Until.UnixMilli() != paid.UnixMilli() {
		t.Fatalf("paid: %+v", got)
	}
	reply = testComputeBalanceBody(ComputeAccountStateActive, 6, `,"state_time_ms":-1`)
	if _, err := client.Balance(t.Context()); !errors.Is(err, ErrSidecarApiReply) {
		t.Errorf("a time that is no time: %v", err)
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

// A person's `ur compute status` overlaps the daemon's own read, which a suspension's hint wakes (TIER-25). The read
// sent later takes the deletion day back by what it answers, never because it was sent: the command showed the
// suspended state and left the day out.
func TestComputeStorageWarningBesideTheDaemonsRead(t *testing.T) {
	clock := newTestComputeClock()
	day := clock.Now().Add(24 * time.Hour)
	due := testStorageWarningWire(day)
	for _, test := range []struct {
		name string
		// The later read's answer; no status leaves it waiting until the person has theirs.
		status int
		body   string
		want   bool
	}{
		{name: "still waiting", want: true},
		{name: "no answer", status: http.StatusBadGateway, body: `{}`, want: true},
		{name: "an hour charged since", status: http.StatusOK, body: testComputeBalanceBody(ComputeAccountStateSuspended, 8, due), want: true},
		{name: "paid since", status: http.StatusOK, body: testComputeBalanceBody(ComputeAccountStateActive, 8, "")},
		{name: "role taken since", status: http.StatusOK, body: testComputeBalanceBody(ComputeAccountStateSuspended, 7, "")},
	} {
		var client *ComputeClient
		reads := make(chan struct{}, 2)
		waiting, release, ended := make(chan struct{}), make(chan struct{}), make(chan struct{})
		transport := testComputeApi(map[string]func(*http.Request, []byte) (int, string){
			computeBalanceRoute: func(*http.Request, []byte) (int, string) {
				reads <- struct{}{}
				if len(reads) == 1 {
					return http.StatusOK, testComputeBalanceBody(ComputeAccountStateSuspended, 7, due)
				}
				if test.status == 0 {
					close(waiting)
					<-release
					return http.StatusOK, testComputeBalanceBody(ComputeAccountStateActive, 8, "")
				}
				return test.status, test.body
			},
			"GET /compute/reserve": func(*http.Request, []byte) (int, string) {
				go func() {
					defer close(ended)
					client.Balance(t.Context())
				}()
				if test.status == 0 {
					<-waiting
				} else {
					<-ended
				}
				return http.StatusOK, `{"reserves":[]}`
			},
		})
		host := newTestComputeHost(t, transport)
		host.api.SetByJwt(testRecentComputeToken(host.currentIdentity()))
		client = newTestStorageWarningClient(t, host, clock)
		balance, err := client.BalanceView(t.Context())
		close(release)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		<-ended
		if len(reads) != 2 || balance.State != ComputeAccountStateSuspended {
			t.Fatalf("%s: %d reads, state %s", test.name, len(reads), balance.State)
		}
		if got := balance.StorageDeleteTime; (got != nil) != test.want || got != nil && !got.Equal(day) {
			t.Errorf("%s: the deletion day is %v, want it shown %t", test.name, got, test.want)
		}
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
	host.api.SetByJwt(testRecentComputeToken(host.currentIdentity()))
	client := newTestStorageWarningClient(t, host, clock)
	balance, err := client.BalanceView(t.Context())
	if err == nil || balance != nil || transport.requestCount() != 2 {
		t.Fatal("a replaced account must lose the entire personal view, including its warning")
	}
}

// The account has no deletion deadline. Only an unchanged enrollment may
// combine a storage balance and a personal enclave reserve.
func TestComputeBalanceViewRequiresOneEnrollment(t *testing.T) {
	testComputeBalanceEnrollment(t, "none", 2)
}

// Require a current device identity before requesting the balance.
func TestComputeBalanceViewRequiresOneEnrollmentMissingIdentity(t *testing.T) {
	testComputeBalanceEnrollment(t, "missing identity", 0)
}

// Reject a token issued to another client.
func TestComputeBalanceViewRequiresOneEnrollmentOtherClient(t *testing.T) {
	testComputeBalanceEnrollment(t, "other client", 0)
}

// Reject a token issued on another network.
func TestComputeBalanceViewRequiresOneEnrollmentOtherNetwork(t *testing.T) {
	testComputeBalanceEnrollment(t, "other network", 0)
}

// Recheck the token after the first send guard runs.
func TestComputeBalanceViewRequiresOneEnrollmentBeforeBalance(t *testing.T) {
	testComputeBalanceEnrollment(t, "before balance", 0)
}

// Discard the balance if the token changes during the request.
func TestComputeBalanceViewRequiresOneEnrollmentDuringBalance(t *testing.T) {
	testComputeBalanceEnrollment(t, "during balance", 1)
}

// Recheck the token when the reserve request reaches its guard.
func TestComputeBalanceViewRequiresOneEnrollmentBeforeReserve(t *testing.T) {
	testComputeBalanceEnrollment(t, "before reserve", 1)
}

// Preserve the earlier guard's refusal of the reserve request.
func TestComputeBalanceViewRequiresOneEnrollmentPriorRefusal(t *testing.T) {
	testComputeBalanceEnrollment(t, "prior refusal", 1)
}

// Discard both replies if the reserve request outlives its token.
func TestComputeBalanceViewRequiresOneEnrollmentDuringReserve(t *testing.T) {
	testComputeBalanceEnrollment(t, "during reserve", 2)
}

// Reinstalling identical token bytes still invalidates the in-flight read.
func TestComputeBalanceViewRequiresOneEnrollmentReinstalled(t *testing.T) {
	testComputeBalanceEnrollment(t, "reinstalled", 2)
}

// A replacement generation cannot inherit an earlier balance reply.
func TestComputeBalanceViewRequiresOneEnrollmentNewGeneration(t *testing.T) {
	testComputeBalanceEnrollment(t, "new generation", 2)
}

// Retain the verified balance when an older server lacks the reserve route.
func TestComputeBalanceViewRequiresOneEnrollmentOlderServer(t *testing.T) {
	testComputeBalanceEnrollment(t, "older server", 2)
}

// Change one enrollment witness at the selected point in a two-request read.
func testComputeBalanceEnrollment(t *testing.T, change string, calls int) {
	t.Helper()
	clock := newTestComputeClock()
	var host *testComputeHost
	enclave := NewId()
	transport := testComputeApi(map[string]func(*http.Request, []byte) (int, string){
		computeBalanceRoute: func(*http.Request, []byte) (int, string) {
			if change == "during balance" {
				host.api.SetByJwt("synthetic-replacement")
			}
			return http.StatusOK, testComputeBalanceBody(ComputeAccountStateActive, 7, `,"storage_reserve":{"held_bytes":19}`)
		},
		"GET /compute/reserve": func(*http.Request, []byte) (int, string) {
			switch change {
			case "during reserve":
				host.api.SetByJwt("synthetic-replacement")
			case "reinstalled":
				token := host.api.currentByJwt()
				host.api.SetByJwt("synthetic-replacement")
				host.api.SetByJwt(token)
			case "new generation":
				current := host.currentIdentity().clone()
				current.Generation++
				host.stateLock.Lock()
				host.identity = current
				host.stateLock.Unlock()
			case "older server":
				return http.StatusNotFound, `{"code":"not_built"}`
			}
			return http.StatusOK, fmt.Sprintf(`{"reserves":[{"enclave_id":%q,"open":true,"left_nano_usd":9}]}`, enclave)
		},
	})
	host = newTestComputeHost(t, transport)
	issuer := host.currentIdentity().clone()
	switch change {
	case "missing identity":
		host.identity = nil
	case "other client":
		issuer.ClientId = NewId()
	case "other network":
		issuer.NetworkId = NewId()
	}
	host.api.SetByJwt(testRecentComputeToken(issuer))
	client := newTestStorageWarningClient(t, host, clock)
	sends := 0
	refused := errors.New("earlier guard refused")
	guard := func(string) error {
		sends++
		if sends == 1 && change == "before balance" || sends == 2 && change == "before reserve" {
			host.api.SetByJwt("synthetic-replacement")
		}
		if sends == 2 && change == "prior refusal" {
			return refused
		}
		return nil
	}
	ctx := context.WithValue(t.Context(), sidecarApiBeforeSendKey{}, guard)
	balance, err := client.BalanceView(ctx)
	if got := transport.requestCount(); got != calls {
		t.Errorf("made %d requests, want %d", got, calls)
	}
	switch change {
	case "none", "older server":
		if err != nil || balance == nil || balance.StorageReserve == nil || balance.StorageReserve.HeldBytes != 19 || balance.StorageDeleteTime != nil || sends != 2 {
			t.Fatal("lost an authorized balance")
		}
		if change == "none" {
			if len(balance.Reserves) != 1 || balance.Reserves[0].EnclaveId != enclave {
				t.Fatal("lost the current account's reserve")
			}
		} else if len(balance.Reserves) != 0 {
			t.Fatal("invented a reserve")
		}
	default:
		if err == nil || balance != nil {
			t.Error("returned an unverified balance or reserve")
		}
		if change == "prior refusal" && !errors.Is(err, refused) {
			t.Error("the earlier admission check was bypassed")
		}
	}
}
