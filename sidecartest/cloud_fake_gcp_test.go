//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// FakeGcp's own behavior: a call outside a token's grant is refused, an unknown token is unauthenticated, the serial
// port keeps its latest bytes, the project policy's etag is checked, the STS takes no exchange without a client
// certificate, and an authorization code is redeemed once, with its verifier.

package sidecartest

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A fake project on a fresh clock.
func newTestFakeGcp(t *testing.T) *FakeGcp {
	t.Helper()
	return NewFakeGcp(&FakeGcpArgs{
		Project: "ur-test-project", ProjectNumber: "123456789012", OauthClientId: "test-client.apps.gcp.example",
		Clock: NewFakeClock(time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)), SerialPageByteCount: 16, SerialKeepByteCount: 32,
	})
}

// One request to the fake with token as its bearer ("" for none) and body as JSON, or a form for url.Values: its
// status and decoded answer.
func fakeGcpTestDo(t *testing.T, transport http.RoundTripper, method string, rawUrl string, token string, body any) (int, map[string]any) {
	t.Helper()
	var content io.Reader
	contentType := "application/json"
	switch value := body.(type) {
	case nil:
	case url.Values:
		content = strings.NewReader(value.Encode())
		contentType = "application/x-www-form-urlencoded"
	default:
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		content = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(t.Context(), method, rawUrl, content)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", contentType)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	answer := map[string]any{}
	json.NewDecoder(response.Body).Decode(&answer)
	return response.StatusCode, answer
}

func TestFakeCloudGcpRefusesOutsideGrant(t *testing.T) {
	fake := newTestFakeGcp(t)
	transport := fake.Transport()
	owner := fake.OwnerToken()
	compute := "https://compute.gcp.example/compute/v1/projects/ur-test-project"
	iam := "https://iam.gcp.example/v1/projects/ur-test-project"
	status, _ := fakeGcpTestDo(t, transport, http.MethodPost, iam+"/serviceAccounts", owner,
		map[string]any{"accountId": "ur-test-account"})
	if status != http.StatusOK {
		t.Fatalf("create account %d", status)
	}
	// the owner may impersonate the account, which holds no binding yet
	status, answer := fakeGcpTestDo(t, transport, http.MethodPost,
		"https://iamcredentials.gcp.example/v1/projects/-/serviceAccounts/ur-test-account@ur-test-project.iam.gserviceaccount.com:generateAccessToken",
		owner, map[string]any{"scope": []string{fakeGcpCloudPlatformScope}, "lifetime": "900s"})
	account, _ := answer["accessToken"].(string)
	if status != http.StatusOK || account == "" {
		t.Fatalf("impersonate %d %v", status, answer)
	}
	if status, _ := fakeGcpTestDo(t, transport, http.MethodGet, compute+"/aggregated/instances", account, nil); status != http.StatusForbidden {
		t.Errorf("an account with no grant listed: %d", status)
	}
	if status, _ := fakeGcpTestDo(t, transport, http.MethodGet, compute+"/aggregated/instances", owner, nil); status != http.StatusOK {
		t.Errorf("the owner listed: %d", status)
	}
	if status, _ := fakeGcpTestDo(t, transport, http.MethodGet, compute+"/aggregated/instances", "ya29.unknown", nil); status != http.StatusUnauthorized {
		t.Errorf("an unknown token: %d", status)
	}
	// a token past its end is unauthenticated
	fake.args.Clock.(*FakeClock).Advance(15 * time.Minute)
	if status, _ := fakeGcpTestDo(t, transport, http.MethodPost, iam+"/serviceAccounts", account,
		map[string]any{"accountId": "ur-test-other"}); status != http.StatusUnauthorized {
		t.Errorf("a lapsed token: %d", status)
	}
	for _, call := range fake.Calls() {
		if strings.Contains(call.Principal, "ya29") {
			t.Errorf("a token in a call record: %+v", call)
		}
	}
}

func TestFakeCloudGcpSerialKeepsLatest(t *testing.T) {
	fake := newTestFakeGcp(t)
	fake.instances["ur-vm"] = &fakeGcpInstance{zone: "zone-a", status: "RUNNING", labels: map[string]string{}}
	if err := fake.WriteSerial("ur-vm", strings.Repeat("a", 20)+strings.Repeat("b", 20)); err != nil {
		t.Fatal(err)
	}
	status, answer := fakeGcpTestDo(t, fake.Transport(), http.MethodGet,
		"https://compute.gcp.example/compute/v1/projects/ur-test-project/zones/zone-a/instances/ur-vm/serialPort?port=1&start=0",
		fake.OwnerToken(), nil)
	// 40 written, the latest 32 kept: a read from 0 starts at 8, one page of 16
	if status != http.StatusOK || answer["start"] != "8" || answer["next"] != "24" ||
		answer["contents"] != strings.Repeat("a", 12)+strings.Repeat("b", 4) {
		t.Fatalf("serial %d %v", status, answer)
	}
}

func TestFakeCloudGcpProjectPolicyEtag(t *testing.T) {
	fake := newTestFakeGcp(t)
	owner := fake.OwnerToken()
	project := "https://cloudresourcemanager.gcp.example/v3/projects/ur-test-project"
	_, policy := fakeGcpTestDo(t, fake.Transport(), http.MethodPost, project+":getIamPolicy", owner, map[string]any{})
	write := map[string]any{"policy": map[string]any{"version": 3, "etag": policy["etag"], "bindings": []any{}}}
	if status, _ := fakeGcpTestDo(t, fake.Transport(), http.MethodPost, project+":setIamPolicy", owner, write); status != http.StatusOK {
		t.Fatalf("first write %d", status)
	}
	// the same etag again is stale
	if status, _ := fakeGcpTestDo(t, fake.Transport(), http.MethodPost, project+":setIamPolicy", owner, write); status != http.StatusConflict {
		t.Fatalf("stale write %d", status)
	}
}

func TestFakeCloudGcpStsNeedsClientCertificate(t *testing.T) {
	fake := newTestFakeGcp(t)
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
	status, answer := fakeGcpTestDo(t, fake.Transport(), http.MethodPost, "https://sts.mtls.gcp.example/v1/token", "", form)
	if status != http.StatusBadRequest || answer["error"] != "invalid_request" {
		t.Fatalf("no certificate %d %v", status, answer)
	}
}

func TestFakeCloudGcpCodeRedeemedOnce(t *testing.T) {
	fake := newTestFakeGcp(t)
	verifier := "test-verifier-of-enough-length-for-pkce-0123456789"
	digest := sha256.Sum256([]byte(verifier))
	query := url.Values{}
	query.Set("client_id", "test-client.apps.gcp.example")
	query.Set("redirect_uri", "ur-test://cloud/gcp")
	query.Set("response_type", "code")
	query.Set("scope", fakeGcpCloudPlatformScope)
	query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(digest[:]))
	query.Set("code_challenge_method", "S256")
	query.Set("state", "test-state")
	redirect, err := fake.Approve("https://accounts.gcp.example/o/oauth2/v2/auth?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(verifier string) (int, map[string]any) {
		form := url.Values{}
		form.Set("grant_type", "authorization_code")
		form.Set("code", parsed.Query().Get("code"))
		form.Set("code_verifier", verifier)
		form.Set("redirect_uri", "ur-test://cloud/gcp")
		form.Set("client_id", "test-client.apps.gcp.example")
		return fakeGcpTestDo(t, fake.Transport(), http.MethodPost, "https://oauth2.gcp.example/token", "", form)
	}
	if status, answer := exchange("another-verifier"); status != http.StatusBadRequest || answer["error"] != "invalid_grant" {
		t.Fatalf("a wrong verifier %d %v", status, answer)
	}
	// the code was spent by the refused try, as Google spends it
	if status, _ := exchange(verifier); status != http.StatusBadRequest {
		t.Fatalf("a spent code %d", status)
	}
}
