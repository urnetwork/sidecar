//go:build sidecar_testhooks && !sidecar_http && !ios_extension

package sidecar

// A sign-in at the edge while another visitor's reads the issuer's keys.

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

// A visitor whose sign-in ends while the issuer's key set is being read for another's waits for that read and signs in,
// and where that read fails reads the set itself. Its code is spent by then, so a refusal would send it through the
// whole sign-in again.
func TestTlsEdgeLoginWaitsForTheKeySetAnotherVisitorReads(t *testing.T) {
	for _, firstAnswers := range []bool{true, false} {
		waiting := make(chan struct{}, 4)
		SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
			if name == "tls.edge_login_jwks_wait" {
				waiting <- struct{}{}
			}
		}})
		t.Cleanup(func() { SetTestHooks(nil) })
		reading := make(chan struct{}, 1)
		release := make(chan struct{})
		memberId := NewId()
		fixture, issuer := newTlsEdgeLoginFixture(t, memberId, nil)
		issuer.onJwks = func(call int) bool {
			if call != 1 {
				return true
			}
			reading <- struct{}{}
			select {
			case <-release:
			case <-time.After(tlsFrontTestGuard):
				t.Error("the key set's read was held and never released")
			}
			return firstAnswers
		}
		client := fixture.httpClient(tlsAlpnHttp11)
		signIn := func() chan int {
			query, preCookie := tlsEdgeTestStart(t, client, "/")
			code := issuer.grant(query, memberId, fixture.networkId)
			request := tlsFrontTestNavigation(t, http.MethodGet, tlsEdgeLoginCallbackPath+"?"+url.Values{"code": {code}, "state": {query.Get("state")}}.Encode())
			request.Header.Set(tlsHttpHeaderFetchSite, "cross-site")
			request.AddCookie(&http.Cookie{Name: preCookie.Name, Value: preCookie.Value})
			status := make(chan int, 1)
			go func() {
				response, err := client.Do(request)
				if err != nil {
					t.Error(err)
					status <- 0
					return
				}
				response.Body.Close()
				status <- response.StatusCode
			}()
			return status
		}
		guard := time.After(tlsFrontTestGuard)
		first := signIn()
		select {
		case <-reading:
		case <-guard:
			t.Fatal("the first visitor's sign-in never read the key set")
		}
		second := signIn()
		select {
		case <-waiting:
		case status := <-second:
			t.Fatalf("the second visitor was answered %d while the key set was being read", status)
		case <-guard:
			t.Fatal("the second visitor neither waited nor was answered")
		}
		close(release)
		wantFirst := http.StatusFound
		if !firstAnswers {
			wantFirst = http.StatusForbidden
		}
		if status := <-first; status != wantFirst {
			t.Errorf("read answered %t: the first visitor %d, want %d", firstAnswers, status, wantFirst)
		}
		if status := <-second; status != http.StatusFound {
			t.Errorf("read answered %t: the second visitor %d, want %d", firstAnswers, status, http.StatusFound)
		}
	}
}
