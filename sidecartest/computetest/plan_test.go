package computetest

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	fakePlanTestPerson   = "fixture-person"
	fakePlanTestModel    = "fixture-visible"
	fakePlanTestRedirect = "http://127.0.0.1:43137/fixture-callback"
	fakePlanTestVerifier = "fixture-verifier-01234567890123456789012345678901"
	fakePlanTestApp      = "Fixture App"
	fakePlanTestHostA    = "urn:uuid:00112233-4455-4677-8899-aabbccddeeff"
	fakePlanTestHostB    = "urn:uuid:ffeeddcc-bbaa-4988-b766-554433221100"
)

type testFakePlanTokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Id      string `json:"id_token"`
	Expiry  int64  `json:"expires_in"`
	Error   string `json:"error"`
}

type testFakePlanDevice struct {
	DeviceCode string `json:"device_code"`
	UserCode   string `json:"user_code"`
	Verify     string `json:"verification_uri"`
	Expiry     int64  `json:"expires_in"`
	Interval   int64  `json:"interval"`
}

func newTestFakePlanIssuer(t *testing.T, kind FakePlanKind, settings *FakePlanIssuerSettings, beside *FakePlanIssuer) (*FakePlanIssuer, *sidecartest.FakeClock, *http.Client) {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	issuer, err := NewFakePlanIssuer(&FakePlanIssuerArgs{
		Kind: kind, Settings: settings, Clock: clock, Beside: beside, Seed: "plan-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Close)
	if err := issuer.AddPerson(fakePlanTestPerson); err != nil {
		t.Fatal(err)
	}
	client := issuer.HttpClient()
	t.Cleanup(client.CloseIdleConnections)
	return issuer, clock, client
}

func testFakePlanRequest(t *testing.T, client *http.Client, method string, address string, body string, contentType string, bearer string) *http.Response {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, address, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	// The actual socket peer must win over a value supplied in the request.
	request.Header.Set("X-Forwarded-For", "203.0.113.250")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

func testFakePlanRead(t *testing.T, response *http.Response, status int) []byte {
	t.Helper()
	defer response.Body.Close()
	payload, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != status {
		t.Fatalf("HTTP %d, want %d: %s", response.StatusCode, status, payload)
	}
	return payload
}

func testFakePlanPost(t *testing.T, client *http.Client, address string, form url.Values, status int, result any) {
	t.Helper()
	response := testFakePlanRequest(t, client, http.MethodPost, address, form.Encode(), "application/x-www-form-urlencoded", "")
	payload := testFakePlanRead(t, response, status)
	if result != nil {
		if err := json.Unmarshal(payload, result); err != nil {
			t.Fatalf("invalid plan response %s: %v", payload, err)
		}
	}
}

// A browser sign-in's request under clientId, which change may spoil, answered by person.
func testFakePlanAuthorize(t *testing.T, issuer *FakePlanIssuer, clientId string, person string, hostId string, change func(query url.Values)) *FakeOauthRedirect {
	t.Helper()
	challenge := sha256.Sum256([]byte(fakePlanTestVerifier))
	query := url.Values{
		"response_type": {"code"}, "client_id": {clientId}, "redirect_uri": {fakePlanTestRedirect},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
		"scope": {"openid profile offline_access fixture_plan"}, "nonce": {"fixture-nonce"}, "state": {"fixture-state"},
		"ext_agent_host_id": {hostId}, "resource": {issuer.Resource()},
	}
	if clientId == FakePlanDynamicClient {
		query.Set("agent_name_hint", fakePlanTestApp)
	}
	if change != nil {
		change(query)
	}
	redirect, err := issuer.SignIn(t.Context(), issuer.AuthorizationEndpoint()+"?"+query.Encode(), &FakeOauthConsent{User: person})
	if err != nil {
		t.Fatal(err)
	}
	return redirect
}

// The client issued for person at a first sign-in from hostId.
func testFakePlanRegister(t *testing.T, issuer *FakePlanIssuer, person string, hostId string) string {
	t.Helper()
	redirect := testFakePlanAuthorize(t, issuer, FakePlanDynamicClient, person, hostId, nil)
	received, err := url.Parse(redirect.Url)
	if err != nil || received.Query().Get("client_id") == "" {
		t.Fatalf("a first sign-in's redirect names no client: %+v", redirect)
	}
	return received.Query().Get("client_id")
}

func testFakePlanBrowserCode(t *testing.T, issuer *FakePlanIssuer, clientId string) string {
	t.Helper()
	redirect := testFakePlanAuthorize(t, issuer, clientId, fakePlanTestPerson, fakePlanTestHostA, nil)
	if redirect.Code == "" || redirect.State != "fixture-state" || !strings.HasPrefix(redirect.Url, fakePlanTestRedirect+"?") {
		t.Fatalf("unexpected authorization redirect: %+v", redirect)
	}
	return redirect.Code
}

func testFakePlanExchange(t *testing.T, issuer *FakePlanIssuer, client *http.Client, clientId string, code string, verifier string, status int) testFakePlanTokens {
	t.Helper()
	result := testFakePlanTokens{}
	testFakePlanPost(t, client, issuer.TokenEndpoint(), url.Values{
		"grant_type": {FakeOauthGrantAuthorizationCode}, "client_id": {clientId}, "code": {code},
		"redirect_uri": {fakePlanTestRedirect}, "code_verifier": {verifier}, "resource": {issuer.Resource()},
	}, status, &result)
	return result
}

func testFakePlanBrowserTokens(t *testing.T, issuer *FakePlanIssuer, client *http.Client, clientId string) testFakePlanTokens {
	t.Helper()
	code := testFakePlanBrowserCode(t, issuer, clientId)
	if registration, ok := issuer.Registration(fakePlanTestPerson); ok && clientId == FakePlanDynamicClient {
		clientId = registration.ClientId
	}
	result := testFakePlanExchange(t, issuer, client, clientId, code, fakePlanTestVerifier, http.StatusOK)
	if result.Access == "" || result.Refresh == "" || result.Id == "" || result.Error != "" {
		t.Fatal("browser exchange did not return the expected tokens")
	}
	return result
}

func testFakePlanRefresh(t *testing.T, issuer *FakePlanIssuer, client *http.Client, clientId string, token string, status int) testFakePlanTokens {
	t.Helper()
	return testFakePlanRefreshScope(t, issuer, client, clientId, token, "", status)
}

func testFakePlanRefreshScope(t *testing.T, issuer *FakePlanIssuer, client *http.Client, clientId string, token string, scope string, status int) testFakePlanTokens {
	t.Helper()
	result := testFakePlanTokens{}
	form := url.Values{"grant_type": {FakeOauthGrantRefreshToken}, "client_id": {clientId}, "refresh_token": {token}}
	if issuer.Resource() != "" {
		form.Set("resource", issuer.Resource())
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	testFakePlanPost(t, client, issuer.TokenEndpoint(), form, status, &result)
	return result
}

func testFakePlanIssueCode(t *testing.T, issuer *FakePlanIssuer, client *http.Client) testFakePlanDevice {
	t.Helper()
	device := testFakePlanDevice{}
	testFakePlanPost(t, client, issuer.DeviceCodeEndpoint(), url.Values{
		"client_id": {issuer.DeviceClientId()}, "scope": {"openid offline_access fixture_plan"},
	}, http.StatusOK, &device)
	if device.DeviceCode == "" || device.UserCode == "" || device.Verify == "" || device.Expiry <= 0 || device.Interval <= 0 {
		t.Fatalf("device authorization is incomplete: %+v", device)
	}
	return device
}

func testFakePlanAnswerCode(t *testing.T, client *http.Client, device testFakePlanDevice, decision string, status int) {
	t.Helper()
	testFakePlanPost(t, client, device.Verify, url.Values{
		"user_code": {device.UserCode}, "person": {fakePlanTestPerson}, "decision": {decision},
	}, status, nil)
}

func testFakePlanPoll(t *testing.T, issuer *FakePlanIssuer, client *http.Client, device testFakePlanDevice, status int) testFakePlanTokens {
	t.Helper()
	result := testFakePlanTokens{}
	testFakePlanPost(t, client, issuer.TokenEndpoint(), url.Values{
		"grant_type": {fakePlanDeviceGrant}, "client_id": {issuer.DeviceClientId()}, "device_code": {device.DeviceCode},
	}, status, &result)
	return result
}

func TestFakePlanIssuerRegistersOncePerPerson(t *testing.T) {
	issuer, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	if err := issuer.AddPerson("another-person"); err != nil {
		t.Fatal(err)
	}
	first := testFakePlanRegister(t, issuer, fakePlanTestPerson, fakePlanTestHostA)
	repeated := testFakePlanRegister(t, issuer, fakePlanTestPerson, fakePlanTestHostA)
	secondHost := testFakePlanRegister(t, issuer, fakePlanTestPerson, fakePlanTestHostB)
	another := testFakePlanRegister(t, issuer, "another-person", fakePlanTestHostA)
	registration, ok := issuer.Registration(fakePlanTestPerson)
	if !ok || registration.ClientId != first || first != repeated || first != secondHost || first == another || first == FakePlanDynamicClient ||
		!slices.Equal(registration.HostIds, []string{fakePlanTestHostA, fakePlanTestHostB}) || !slices.Equal(registration.Names, []string{fakePlanTestApp}) {
		t.Fatalf("the issued client did not follow the person: %+v", registration)
	}
	registration.HostIds[0] = "changed"
	again, _ := issuer.Registration(fakePlanTestPerson)
	if again.HostIds[0] != fakePlanTestHostA {
		t.Fatal("the fixture let a caller change its recorded hosts")
	}

	code := testFakePlanBrowserCode(t, issuer, first)
	wrong := strings.Repeat("x", len(fakePlanTestVerifier))
	failed := testFakePlanExchange(t, issuer, client, first, code, wrong, http.StatusBadRequest)
	if failed.Error != FakeOauthInvalidGrant {
		t.Fatalf("exchanging with the wrong PKCE verifier answered %q", failed.Error)
	}
	if reused := testFakePlanExchange(t, issuer, client, first, code, fakePlanTestVerifier, http.StatusBadRequest); reused.Error != FakeOauthInvalidGrant {
		t.Fatalf("a spent code answered %q", reused.Error)
	}

	tokens := testFakePlanBrowserTokens(t, issuer, client, first)
	parts := strings.Split(tokens.Id, ".")
	if len(parts) != 3 || parts[2] == "" {
		t.Fatal("browser sign-in did not issue an ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	subject, _ := claims["sub"].(string)
	if claims["aud"] != first || claims["iss"] != issuer.oauth.Issuer() || claims["nonce"] != "fixture-nonce" || subject == "" {
		t.Fatalf("ID token did not carry the expected claims: %+v", claims)
	}
}

func TestFakePlanIssuerReuseEndsLogin(t *testing.T) {
	issuer, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	clientId := testFakePlanRegister(t, issuer, fakePlanTestPerson, fakePlanTestHostA)
	if err := issuer.AddPerson("another-person"); err != nil {
		t.Fatal(err)
	}
	otherClient := testFakePlanRegister(t, issuer, "another-person", fakePlanTestHostA)
	first := testFakePlanBrowserTokens(t, issuer, client, clientId)
	const invalidScope = "fixture_ungranted"
	invalid := testFakePlanRefreshScope(t, issuer, client, clientId, first.Refresh, invalidScope, http.StatusBadRequest)
	if invalid.Error != FakeOauthInvalidScope || !issuer.CheckAccessToken(first.Access) {
		t.Fatal("invalid scope ended a login using an unspent token")
	}
	rotated := testFakePlanRefresh(t, issuer, client, clientId, first.Refresh, http.StatusOK)
	if rotated.Refresh == "" || rotated.Refresh == first.Refresh || rotated.Access == first.Access ||
		!issuer.CheckAccessToken(first.Access) || !issuer.CheckAccessToken(rotated.Access) {
		t.Fatal("strict renewal did not rotate the token and keep the login")
	}
	foreign := testFakePlanRefreshScope(t, issuer, client, otherClient, first.Refresh, invalidScope, http.StatusBadRequest)
	if foreign.Error != FakeOauthInvalidGrant || !issuer.CheckAccessToken(rotated.Access) {
		t.Fatal("another client could end the login with the consumed token")
	}
	reused := testFakePlanRefreshScope(t, issuer, client, clientId, first.Refresh, invalidScope, http.StatusBadRequest)
	if reused.Error != FakePlanRefreshTokenReused || issuer.CheckAccessToken(first.Access) || issuer.CheckAccessToken(rotated.Access) {
		t.Fatalf("refresh replay [%s] did not end the login", reused.Error)
	}
	if ended := testFakePlanRefresh(t, issuer, client, clientId, rotated.Refresh, http.StatusBadRequest); ended.Error != FakeOauthInvalidGrant {
		t.Fatalf("the revoked successor answered %q", ended.Error)
	}
}

// A stop holds a plan's renewal once it is applied: released, the answer arrives; dropped, it is lost and the token spent.
func TestFakePlanIssuerStopHoldsRenewal(t *testing.T) {
	issuer, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	clientId := testFakePlanRegister(t, issuer, fakePlanTestPerson, fakePlanTestHostA)
	token := testFakePlanBrowserTokens(t, issuer, client, clientId).Refresh
	for _, dropped := range []bool{false, true} {
		stop := issuer.Oauth().StopAfterApplying(&FakeOauthStopMatch{GrantType: FakeOauthGrantRefreshToken})
		type answer struct {
			status int
			err    error
		}
		answered := make(chan answer, 1)
		go func() {
			response, err := client.PostForm(issuer.TokenEndpoint(), url.Values{
				"grant_type": {FakeOauthGrantRefreshToken}, "client_id": {clientId}, "refresh_token": {token},
				"resource": {issuer.Resource()},
			})
			if err != nil {
				answered <- answer{err: err}
				return
			}
			response.Body.Close()
			answered <- answer{status: response.StatusCode}
		}()
		select {
		case <-stop.Reached():
		case early := <-answered:
			t.Fatalf("the renewal went past the stop: %+v", early)
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
		if held := stop.Presentation(); held == nil || held.Token != token || !held.Accepted {
			t.Fatalf("the stop held %+v", held)
		}
		grant, _ := issuer.Oauth().Grant(token)
		if grant == nil || grant.Ended || grant.RefreshToken == token {
			t.Fatalf("the renewal was not applied before the stop: %+v", grant)
		}
		if dropped {
			stop.Drop()
		} else {
			stop.Release()
		}
		if end := <-answered; (end.err != nil) != dropped || !dropped && end.status != http.StatusOK {
			t.Fatalf("dropped %t: the renewal answered %+v", dropped, end)
		}
		if !dropped {
			token = grant.RefreshToken
		}
	}
	if reused := testFakePlanRefresh(t, issuer, client, clientId, token, http.StatusBadRequest); reused.Error != FakePlanRefreshTokenReused {
		t.Fatalf("a token whose answer was lost was answered %q", reused.Error)
	}
}

func TestFakePlanIssuerRevocationAndExpiry(t *testing.T) {
	settings := DefaultFakePlanIssuerSettings()
	issuer, clock, client := newTestFakePlanIssuer(t, FakePlanChatGpt, settings, nil)
	clientId := testFakePlanRegister(t, issuer, fakePlanTestPerson, fakePlanTestHostA)
	first := testFakePlanBrowserTokens(t, issuer, client, clientId)
	other := testFakePlanBrowserTokens(t, issuer, client, clientId)
	if first.Expiry != int64(settings.BrowserAccessLife/time.Second) {
		t.Fatalf("browser access expiry %d", first.Expiry)
	}
	testFakePlanPost(t, client, issuer.RevocationEndpoint(), url.Values{
		"client_id": {clientId}, "token": {first.Access},
	}, http.StatusOK, nil)
	if issuer.CheckAccessToken(first.Access) || !issuer.CheckAccessToken(other.Access) {
		t.Fatal("revocation did not select only the original login")
	}
	revocations := slices.DeleteFunc(issuer.Oauth().Presentations(), func(presentation *FakeOauthPresentation) bool {
		return presentation.Endpoint != FakeOauthEndpointRevocation
	})
	if len(revocations) != 1 || revocations[0].Token != first.Access || revocations[0].Kind != FakeOauthAccessToken || revocations[0].GrantId == "" || !revocations[0].Accepted {
		t.Fatalf("the log of the revocation: %+v", revocations)
	}
	if revoked := testFakePlanRefresh(t, issuer, client, clientId, first.Refresh, http.StatusBadRequest); revoked.Error != FakeOauthInvalidGrant {
		t.Fatalf("the revoked refresh token answered %q", revoked.Error)
	}
	clock.Advance(settings.BrowserAccessLife)
	if issuer.CheckAccessToken(other.Access) {
		t.Fatal("access token survived its exact lifetime")
	}
	clock.Advance(settings.BrowserRefreshLife - settings.BrowserAccessLife)
	if expired := testFakePlanRefresh(t, issuer, client, clientId, other.Refresh, http.StatusBadRequest); expired.Error != FakeOauthInvalidGrant {
		t.Fatalf("expired refresh token answered %q", expired.Error)
	}
}

func TestFakeDeviceCodePaceAndLapse(t *testing.T) {
	settings := DefaultFakePlanIssuerSettings()
	settings.DeviceCodeLife = 20 * time.Second
	issuer, clock, client := newTestFakePlanIssuer(t, FakePlanGrok, settings, nil)
	device := testFakePlanIssueCode(t, issuer, client)
	if device.Interval != int64(settings.DevicePollInterval/time.Second) || device.Expiry != 20 {
		t.Fatalf("unexpected advertised pacing or lifetime: %+v", device)
	}
	clock.Advance(settings.DevicePollInterval)
	if pending := testFakePlanPoll(t, issuer, client, device, http.StatusBadRequest); pending.Error != "authorization_pending" {
		t.Fatalf("on-time poll answered %q", pending.Error)
	}
	if early := testFakePlanPoll(t, issuer, client, device, http.StatusBadRequest); early.Error != "slow_down" {
		t.Fatalf("early poll answered %q", early.Error)
	}
	clock.Advance(settings.DevicePollInterval)
	if stillEarly := testFakePlanPoll(t, issuer, client, device, http.StatusBadRequest); stillEarly.Error != "slow_down" {
		t.Fatalf("old poll interval stayed valid: %q", stillEarly.Error)
	}
	clock.Advance(settings.DeviceCodeLife - 2*settings.DevicePollInterval)
	if expired := testFakePlanPoll(t, issuer, client, device, http.StatusBadRequest); expired.Error != "expired_token" {
		t.Fatalf("an exact deadline poll answered %q", expired.Error)
	}
	testFakePlanAnswerCode(t, client, device, "approve", http.StatusBadRequest)
}

func TestFakeDeviceCodeCollisionRetryAndReclaim(t *testing.T) {
	settings := DefaultFakePlanIssuerSettings()
	settings.DeviceUserCodeBytes = 1
	const codeSpace = 1 << 8
	settings.DeviceUserCodeMaxAttempts = codeSpace
	issuer, clock, client := newTestFakePlanIssuer(t, FakePlanGrok, settings, nil)

	userCodes := make(map[string]bool, codeSpace)
	var first testFakePlanDevice
	retried := false
	for range codeSpace {
		device := testFakePlanIssueCode(t, issuer, client)
		if userCodes[device.UserCode] {
			t.Fatalf("duplicate live user code %q", device.UserCode)
		}
		if len(userCodes) == 0 {
			first = device
		}
		candidate := strings.ToUpper(hex.EncodeToString(fakeBytes("plan-test", device.DeviceCode, settings.DeviceUserCodeBytes)))
		if userCodes[candidate] {
			retried = true
		}
		userCodes[device.UserCode] = true
	}
	if !retried {
		t.Fatal("the fixture did not exercise a collision with the seeded candidate")
	}
	full := testFakePlanTokens{}
	testFakePlanPost(t, client, issuer.DeviceCodeEndpoint(), url.Values{
		"client_id": {issuer.DeviceClientId()},
	}, http.StatusServiceUnavailable, &full)
	if full.Error != FakeOauthTemporarilyUnavailable {
		t.Fatalf("an exhausted user-code space answered %q", full.Error)
	}

	clock.Advance(settings.DeviceCodeLife)
	replacement := testFakePlanIssueCode(t, issuer, client)
	if !userCodes[replacement.UserCode] || replacement.DeviceCode == first.DeviceCode {
		t.Fatal("expiry did not release a user code for a distinct device code")
	}
	if expired := testFakePlanPoll(t, issuer, client, first, http.StatusBadRequest); expired.Error != "expired_token" {
		t.Fatalf("reclaim changed the prior device code's expiry result: %q", expired.Error)
	}
	testFakePlanAnswerCode(t, client, replacement, "approve", http.StatusNoContent)
	clock.Advance(settings.DevicePollInterval)
	accepted := testFakePlanPoll(t, issuer, client, replacement, http.StatusOK)
	if !issuer.CheckAccessToken(accepted.Access) {
		t.Fatal("the device grant using the reclaimed user code did not complete")
	}
}

func TestFakeDeviceCodeRejectsImpossiblePolling(t *testing.T) {
	settings := DefaultFakePlanIssuerSettings()
	for _, interval := range []time.Duration{settings.DeviceCodeLife, settings.DeviceCodeLife + time.Second} {
		settings.DevicePollInterval = interval
		issuer, err := NewFakePlanIssuer(&FakePlanIssuerArgs{Kind: FakePlanGrok, Settings: settings})
		if issuer != nil {
			issuer.Close()
		}
		if !errors.Is(err, ErrFakePlanArgs) {
			t.Fatalf("poll interval %s with code life %s returned %v", interval, settings.DeviceCodeLife, err)
		}
	}
}

func TestFakePlanDeviceConsentAndTier(t *testing.T) {
	settings := DefaultFakePlanIssuerSettings()
	issuer, clock, client := newTestFakePlanIssuer(t, FakePlanGrok, settings, nil)
	denied := testFakePlanIssueCode(t, issuer, client)
	testFakePlanAnswerCode(t, client, denied, "deny", http.StatusNoContent)
	testFakePlanAnswerCode(t, client, denied, "approve", http.StatusConflict)
	clock.Advance(settings.DevicePollInterval)
	if result := testFakePlanPoll(t, issuer, client, denied, http.StatusBadRequest); result.Error != FakeOauthAccessDenied {
		t.Fatalf("denied device code answered %q", result.Error)
	}

	approved := testFakePlanIssueCode(t, issuer, client)
	testFakePlanAnswerCode(t, client, approved, "approve", http.StatusNoContent)
	clock.Advance(settings.DevicePollInterval)
	tokens := testFakePlanPoll(t, issuer, client, approved, http.StatusOK)
	if tokens.Expiry != int64(settings.DeviceAccessLife/time.Second) || !issuer.CheckAccessToken(tokens.Access) {
		t.Fatal("device grant did not establish a live access token")
	}
	if reused := testFakePlanPoll(t, issuer, client, approved, http.StatusBadRequest); reused.Error != FakeOauthInvalidGrant {
		t.Fatalf("a device code redeemed twice: %q", reused.Error)
	}
	if err := issuer.SetTierAllowed(fakePlanTestPerson, false); err != nil {
		t.Fatal(err)
	}
	if result := testFakePlanRefresh(t, issuer, client, issuer.DeviceClientId(), tokens.Refresh, http.StatusForbidden); result.Error != FakePlanNotAllowed {
		t.Fatalf("refused device plan answered %q", result.Error)
	}
	if err := issuer.SetTierAllowed(fakePlanTestPerson, true); err != nil {
		t.Fatal(err)
	}
	rotated := testFakePlanRefresh(t, issuer, client, issuer.DeviceClientId(), tokens.Refresh, http.StatusOK)
	if rotated.Refresh == "" || rotated.Refresh == tokens.Refresh {
		t.Fatal("the tier refusal consumed the original refresh token")
	}
	if err := issuer.SetTierAllowed(fakePlanTestPerson, false); err != nil {
		t.Fatal(err)
	}
	reuse := testFakePlanRefreshScope(t, issuer, client, issuer.DeviceClientId(), tokens.Refresh, "fixture_ungranted", http.StatusBadRequest)
	if reuse.Error != FakeOauthInvalidGrant || issuer.CheckAccessToken(rotated.Access) {
		t.Fatal("device refresh replay did not end the login")
	}
}

func newTestFakePlanApi(t *testing.T, issuer *FakePlanIssuer, models []FakePlanModel) *FakePlanApi {
	t.Helper()
	api, err := NewFakePlanApi(&FakePlanApiArgs{Issuer: issuer, Models: models})
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func TestFakePlanApiUnscriptedFails(t *testing.T) {
	issuer, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	clientId := testFakePlanRegister(t, issuer, fakePlanTestPerson, fakePlanTestHostA)
	token := testFakePlanBrowserTokens(t, issuer, client, clientId).Access
	api := newTestFakePlanApi(t, issuer, nil)
	models := testFakePlanRequest(t, client, http.MethodGet, api.Url()+"/models", "", "", token)
	if body := testFakePlanRead(t, models, http.StatusInternalServerError); !strings.Contains(string(body), ErrFakePlanUnscripted.Error()) {
		t.Fatalf("unscripted model discovery returned %s", body)
	}
	body := `{"model":"fixture-visible","store":false,"stream":true}`
	request := testFakePlanRequest(t, client, http.MethodPost, api.Url()+"/responses", body, "application/json", token)
	if got := testFakePlanRead(t, request, http.StatusInternalServerError); !strings.Contains(string(got), ErrFakePlanUnscripted.Error()) {
		t.Fatalf("unscripted Responses request returned %s", got)
	}
}

func TestFakePlanApiStreamsBothKinds(t *testing.T) {
	chat, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	grok, clock, _ := newTestFakePlanIssuer(t, FakePlanGrok, nil, chat)
	clientId := testFakePlanRegister(t, chat, fakePlanTestPerson, fakePlanTestHostA)
	browserToken := testFakePlanBrowserTokens(t, chat, client, clientId).Access
	device := testFakePlanIssueCode(t, grok, client)
	testFakePlanAnswerCode(t, client, device, "approve", http.StatusNoContent)
	clock.Advance(time.Duration(device.Interval) * time.Second)
	deviceToken := testFakePlanPoll(t, grok, client, device, http.StatusOK).Access
	models := []FakePlanModel{
		{Id: fakePlanTestModel, Visible: true, ContextWindow: 16384},
		{Id: "fixture-hidden", Visible: false, ContextWindow: 8192},
	}
	for _, test := range []struct {
		issuer *FakePlanIssuer
		token  string
		other  string
	}{
		{issuer: chat, token: browserToken, other: deviceToken},
		{issuer: grok, token: deviceToken, other: browserToken},
	} {
		api := newTestFakePlanApi(t, test.issuer, models)
		refused := testFakePlanRequest(t, client, http.MethodGet, api.Url()+"/models", "", "", test.other)
		testFakePlanRead(t, refused, http.StatusUnauthorized)
		list := testFakePlanRequest(t, client, http.MethodGet, api.Url()+"/models", "", "", test.token)
		var catalog struct {
			Data   []FakePlanModel     `json:"data"`
			Models []map[string]string `json:"models"`
		}
		if err := json.Unmarshal(testFakePlanRead(t, list, http.StatusOK), &catalog); err != nil {
			t.Fatal(err)
		}
		if test.issuer == chat {
			if catalog.Data != nil || len(catalog.Models) != 2 || catalog.Models[0]["slug"] != fakePlanTestModel || catalog.Models[0]["visibility"] != "list" || catalog.Models[1]["visibility"] == "list" {
				t.Fatalf("the browser plan's own list: %v", catalog)
			}
		} else if !reflect.DeepEqual(catalog.Data, models) {
			t.Fatalf("%s omitted a catalog row: %v", test.issuer.kind, catalog.Data)
		}
		if err := api.Script(FakePlanTurn{
			Model: fakePlanTestModel, Reasoning: "fixture thought", EncryptedReasoning: "fixture-opaque",
			TextDeltas: []string{"first ", "second"},
			ToolCalls:  []FakePlanToolCall{{Id: "call_fixture", Name: "read", Arguments: `{"name":"sample"}`}},
			Usage:      FakeInferenceUsage{InputTokens: 12, OutputTokens: 4, CachedInputTokens: 2, ReasoningTokens: 1},
		}); err != nil {
			t.Fatal(err)
		}
		malformed := `{"model":"fixture-visible","store":true,"stream":true}`
		bad := testFakePlanRequest(t, client, http.MethodPost, api.Url()+"/responses", malformed, "application/json", test.token)
		testFakePlanRead(t, bad, http.StatusBadRequest)
		if api.Remaining() != 1 {
			t.Fatal("a malformed request consumed the scripted turn")
		}
		request := `{"model":"fixture-visible","store":false,"stream":true,"tools":[{"type":"function","name":"read"}]}`
		if test.issuer == chat {
			for _, spoiled := range []string{request, `{"model":"fixture-visible","store":false,"stream":true,"max_output_tokens":5}`,
				`{"model":"fixture-visible","store":false,"stream":true,"input":[{"role":"system","content":"x"}]}`} {
				testFakePlanRead(t, testFakePlanRequest(t, client, http.MethodPost, api.Url()+"/responses", spoiled, "application/json", test.token), http.StatusBadRequest)
			}
			request = `{"model":"fixture-visible","store":false,"stream":true,"tools":[{"type":"namespace","name":"fixture","tools":[{"type":"function","name":"read"}]}]}`
		}
		stream := testFakePlanRequest(t, client, http.MethodPost, api.Url()+"/responses", request, "application/json", test.token)
		if !strings.HasPrefix(stream.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatal("the plan response did not stream")
		}
		answer := string(testFakePlanRead(t, stream, http.StatusOK))
		testFakePlanReadStream(t, answer)
		if strings.Contains(answer, `"namespace":"fixture"`) != (test.issuer == chat) {
			t.Fatal("a function's call came back in another namespace than it was offered in")
		}
		if api.Remaining() != 0 {
			t.Fatal("the expected Responses request was not consumed")
		}
	}
}

func testFakePlanReadStream(t *testing.T, body string) {
	t.Helper()
	scan := bufio.NewScanner(strings.NewReader(body))
	index := 0
	var kind string
	var events []string
	var completed string
	for scan.Scan() {
		line := scan.Text()
		if name, ok := strings.CutPrefix(line, "event: "); ok {
			kind = name
		}
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		var event struct {
			Type     string          `json:"type"`
			Sequence int             `json:"sequence_number"`
			Response json.RawMessage `json:"response"`
		}
		if err := json.Unmarshal([]byte(data), &event); err != nil || event.Type != kind || event.Sequence != index {
			t.Fatalf("invalid SSE event at index %d: %q (%v)", index, data, err)
		}
		index++
		events = append(events, event.Type)
		if event.Type == "response.completed" {
			completed = string(event.Response)
		}
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
	required := []string{"response.created", "response.reasoning_summary_text.delta", "response.output_text.delta",
		"response.function_call_arguments.delta", "response.completed"}
	after := 0
	for _, event := range required {
		i := slices.Index(events[after:], event)
		if i < 0 {
			t.Fatalf("event %q was out of order or absent: %v", event, events)
		}
		after += i + 1
	}
	for _, needle := range []string{`"type":"reasoning"`, `"encrypted_content":"fixture-opaque"`, `"text":"first second"`,
		`"type":"function_call"`, `"call_id":"call_fixture"`, `"input_tokens":12`, `"output_tokens":4`} {
		if !strings.Contains(completed, needle) {
			t.Fatalf("completed response omitted %s: %s", needle, completed)
		}
	}
	if after != len(events) {
		t.Fatalf("events continued past completion: %v", events[after:])
	}
}

// Requests with a lapsed token are refused once all of the group have come, and later ones on their own.
func TestFakePlanApiRefusesTogether(t *testing.T) {
	issuer, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	api := newTestFakePlanApi(t, issuer, nil)
	const count = 3
	if err := api.RefuseTogether(0); err == nil {
		t.Fatal("a group of none was taken")
	}
	if err := api.RefuseTogether(count); err != nil {
		t.Fatal(err)
	}
	if err := api.RefuseTogether(count); err == nil {
		t.Fatal("a second group began inside the first")
	}
	type answer struct {
		status int
		before int
		err    error
	}
	answers := make(chan answer, count)
	for range count {
		go func() {
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, api.Url()+"/models", nil)
			if err != nil {
				answers <- answer{err: err}
				return
			}
			request.Header.Set("Authorization", "Bearer lapsed")
			response, err := client.Do(request)
			if err != nil {
				answers <- answer{err: err}
				return
			}
			response.Body.Close()
			answers <- answer{status: response.StatusCode, before: len(api.Requests())}
		}()
	}
	for range count {
		if one := <-answers; one.err != nil || one.status != http.StatusUnauthorized || one.before != count {
			t.Fatalf("a request of the group was answered %+v", one)
		}
	}
	alone := testFakePlanRequest(t, client, http.MethodGet, api.Url()+"/models", "", "", "lapsed")
	testFakePlanRead(t, alone, http.StatusUnauthorized)
}

func TestFakePlanApiRefusalsAndReset(t *testing.T) {
	issuer, clock, client := newTestFakePlanIssuer(t, FakePlanGrok, nil, nil)
	device := testFakePlanIssueCode(t, issuer, client)
	testFakePlanAnswerCode(t, client, device, "approve", http.StatusNoContent)
	clock.Advance(time.Duration(device.Interval) * time.Second)
	token := testFakePlanPoll(t, issuer, client, device, http.StatusOK).Access
	browser, _, _ := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, issuer)
	browserToken := testFakePlanBrowserTokens(t, browser, client, FakePlanDynamicClient).Access
	api, browserApi := newTestFakePlanApi(t, issuer, nil), newTestFakePlanApi(t, browser, nil)
	reset := clock.Now().Add(15 * time.Second)
	turn := func(status int, reset time.Time) FakePlanTurn {
		return FakePlanTurn{Model: fakePlanTestModel, Status: status, ResetAt: reset}
	}
	if !errors.Is(browserApi.Script(turn(http.StatusTooManyRequests, reset)), ErrFakePlanArgs) || !errors.Is(api.Script(turn(http.StatusTooManyRequests, time.Time{})), ErrFakePlanArgs) {
		t.Fatal("a limit names a reset where its company names none, or none where it does")
	}
	refusals := []FakePlanTurn{turn(http.StatusUnauthorized, time.Time{}), turn(http.StatusForbidden, time.Time{})}
	if err := api.Script(append(slices.Clone(refusals), turn(http.StatusTooManyRequests, reset))...); err != nil {
		t.Fatal(err)
	}
	if err := browserApi.Script(append(slices.Clone(refusals), turn(http.StatusTooManyRequests, time.Time{}))...); err != nil {
		t.Fatal(err)
	}
	request := `{"model":"fixture-visible","store":false,"stream":true}`
	for _, plan := range []struct {
		api   *FakePlanApi
		token string
		reset int64
		after string
	}{{api: api, token: token, reset: reset.Unix(), after: "15"}, {api: browserApi, token: browserToken}} {
		for _, test := range []struct {
			status int
			code   string
		}{
			{status: http.StatusUnauthorized, code: FakeOauthInvalidToken},
			{status: http.StatusForbidden, code: FakePlanNotAllowed},
			{status: http.StatusTooManyRequests, code: FakePlanLimit},
		} {
			response := testFakePlanRequest(t, client, http.MethodPost, plan.api.Url()+"/responses", request, "application/json", plan.token)
			var refusal struct {
				Error struct {
					Code    string `json:"code"`
					ResetAt int64  `json:"reset_at"`
				} `json:"error"`
			}
			if err := json.Unmarshal(testFakePlanRead(t, response, test.status), &refusal); err != nil || refusal.Error.Code != test.code {
				t.Fatalf("status %d returned an unexpected refusal: %+v (%v)", test.status, refusal, err)
			}
			if test.status == http.StatusTooManyRequests && (refusal.Error.ResetAt != plan.reset || response.Header.Get("Retry-After") != plan.after) {
				t.Fatal("the limit response's reset time")
			}
		}
		if plan.api.Remaining() != 0 {
			t.Fatal("not every scripted refusal was consumed")
		}
	}
}

// A browser sign-in is held to what the company documents, and an app it does not take gets its refusal by redirect.
func TestFakePlanBrowserHoldsTheRequest(t *testing.T) {
	issuer, _, _ := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	for name, change := range map[string]func(query url.Values){
		"no install":        func(query url.Values) { query.Del("ext_agent_host_id") },
		"a bare install":    func(query url.Values) { query.Set("ext_agent_host_id", "00112233445546778899aabbccddeeff") },
		"no API":            func(query url.Values) { query.Del("resource") },
		"another API":       func(query url.Values) { query.Set("resource", "https://api.other.example/v1") },
		"no name":           func(query url.Values) { query.Del("agent_name_hint") },
		"localhost by name": func(query url.Values) { query.Set("redirect_uri", "http://localhost:43137/fixture-callback") },
		"an app's scheme":   func(query url.Values) { query.Set("redirect_uri", "test.example:/cb/chatgpt") },
		"a repeated member": func(query url.Values) { query.Add("scope", "openid") },
	} {
		if redirect := testFakePlanAuthorize(t, issuer, FakePlanDynamicClient, fakePlanTestPerson, fakePlanTestHostA, change); redirect.PageStatus != http.StatusBadRequest || redirect.Url != "" {
			t.Errorf("%s: %+v", name, redirect)
		}
	}
	clientId := testFakePlanRegister(t, issuer, fakePlanTestPerson, fakePlanTestHostA)
	named := testFakePlanAuthorize(t, issuer, clientId, fakePlanTestPerson, fakePlanTestHostA, func(query url.Values) { query.Set("agent_name_hint", fakePlanTestApp) })
	if named.PageStatus != http.StatusBadRequest {
		t.Error("a later sign-in named the app again")
	}
	issuer.RefuseApp(true)
	for _, client := range []string{FakePlanDynamicClient, clientId} {
		if refused := testFakePlanAuthorize(t, issuer, client, fakePlanTestPerson, fakePlanTestHostA, nil); refused.Error != FakeOauthUnauthorizedClient || refused.Code != "" {
			t.Errorf("an app the company does not take: %+v", refused)
		}
	}
	issuer.RefuseApp(false)
	if testFakePlanBrowserCode(t, issuer, clientId) == "" {
		t.Error("the app taken again")
	}
}

func TestExitRecorderSeesOneAddress(t *testing.T) {
	issuer, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	token := testFakePlanBrowserTokens(t, issuer, client, FakePlanDynamicClient).Access
	api, err := NewFakePlanApi(&FakePlanApiArgs{Issuer: issuer, Models: []FakePlanModel{}, Recorder: issuer.recorder})
	if err != nil {
		t.Fatal(err)
	}
	models := testFakePlanRequest(t, client, http.MethodGet, api.Url()+"/models", "", "", token)
	testFakePlanRead(t, models, http.StatusOK)
	raw := "{ \"model\": \"fixture-visible\", \"store\": false, \"stream\": true }\n"
	response := testFakePlanRequest(t, client, http.MethodPost, api.Url()+"/responses?fixture=yes", raw, "application/json", token)
	testFakePlanRead(t, response, http.StatusInternalServerError)
	receipts := api.Requests()
	if len(receipts) != 4 {
		t.Fatalf("expected two issuer and two API requests, got %d", len(receipts))
	}
	observed := receipts[len(receipts)-2:]
	if !observed[0].Peer.Addr().IsLoopback() || observed[1].Peer.Addr() != observed[0].Peer.Addr() ||
		observed[0].Peer.Port() == 0 || observed[0].ConnectionId == 0 ||
		string(observed[1].Body) != raw || observed[1].RawQuery != "fixture=yes" ||
		observed[1].Header.Get("X-Forwarded-For") != "203.0.113.250" {
		t.Fatalf("recorder lost the socket peer or original request: %+v", observed)
	}
	for _, request := range receipts {
		if request.Peer.Addr() != observed[0].Peer.Addr() {
			t.Fatalf("issuer saw another exit: %v", request.Peer)
		}
	}
	observed[1].Body[0] = '!'
	observed[1].Header.Set("X-Forwarded-For", "changed")
	recorded := api.Requests()[len(receipts)-1]
	if string(recorded.Body) != raw || recorded.Header.Get("X-Forwarded-For") != "203.0.113.250" {
		t.Fatal("the returned observations were mutable")
	}
}

func TestFakePlanIssuerDiscoveryDescribesMode(t *testing.T) {
	browser, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	device, _, _ := newTestFakePlanIssuer(t, FakePlanGrok, nil, browser)
	scopes := []string{"openid", "profile", "email", "offline_access", "fixture_plan"}
	for _, test := range []struct {
		issuer *FakePlanIssuer
		fields map[string]string
		grants []string
		absent []string
	}{
		{
			issuer: browser,
			fields: map[string]string{
				"authorization_endpoint": browser.AuthorizationEndpoint(),
				"revocation_endpoint":    browser.RevocationEndpoint(),
			},
			grants: []string{FakeOauthGrantAuthorizationCode, FakeOauthGrantRefreshToken},
			absent: []string{"device_authorization_endpoint", "registration_endpoint"},
		},
		{
			issuer: device,
			fields: map[string]string{"device_authorization_endpoint": device.DeviceCodeEndpoint()},
			grants: []string{fakePlanDeviceGrant, FakeOauthGrantRefreshToken},
			absent: []string{
				"authorization_endpoint", "authorization_response_iss_parameter_supported",
				"registration_endpoint", "revocation_endpoint", "response_modes_supported",
				"response_types_supported", "code_challenge_methods_supported",
			},
		},
	} {
		response := testFakePlanRequest(t, client, http.MethodGet, test.issuer.DiscoveryUrl(), "", "", "")
		document := map[string]json.RawMessage{}
		if err := json.Unmarshal(testFakePlanRead(t, response, http.StatusOK), &document); err != nil {
			t.Fatal(err)
		}
		test.fields["token_endpoint"] = test.issuer.TokenEndpoint()
		for key, want := range test.fields {
			var received string
			if err := json.Unmarshal(document[key], &received); err != nil || received != want {
				t.Fatalf("%s discovery gives %q for %s, want %q (%v)", test.issuer.kind, received, key, want, err)
			}
		}
		for key, want := range map[string][]string{
			"grant_types_supported":                 test.grants,
			"scopes_supported":                      scopes,
			"token_endpoint_auth_methods_supported": {"none"},
		} {
			var received []string
			if err := json.Unmarshal(document[key], &received); err != nil || !slices.Equal(received, want) {
				t.Fatalf("%s discovery gives %v for %s, want %v (%v)", test.issuer.kind, received, key, want, err)
			}
		}
		for _, key := range test.absent {
			if _, exists := document[key]; exists {
				t.Fatalf("%s discovery advertised %s", test.issuer.kind, key)
			}
		}
	}
	browserEndpoint := testFakePlanRequest(t, client, http.MethodGet, device.oauth.AuthorizationEndpoint(), "", "", "")
	testFakePlanRead(t, browserEndpoint, http.StatusNotFound)
}

func TestFakesUseExampleHostsOnly(t *testing.T) {
	chat, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, nil, nil)
	grok, _, _ := newTestFakePlanIssuer(t, FakePlanGrok, nil, chat)
	chatApi := newTestFakePlanApi(t, chat, nil)
	grokApi := newTestFakePlanApi(t, grok, nil)
	device := testFakePlanIssueCode(t, grok, client)
	for _, address := range []string{
		chat.DiscoveryUrl(), chat.Resource(), chat.AuthorizationEndpoint(), chat.TokenEndpoint(),
		chat.RevocationEndpoint(), grok.DiscoveryUrl(), grok.DeviceCodeEndpoint(), grok.TokenEndpoint(),
		device.Verify, chatApi.Url(), grokApi.Url(),
	} {
		parsed, err := url.Parse(address)
		if err != nil || parsed.Scheme != "https" || !strings.HasSuffix(parsed.Hostname(), ".example") {
			t.Fatalf("fixture advertised a non-test endpoint: %q", address)
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://unserved.plan.example/fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(req)
	if response != nil {
		response.Body.Close()
	}
	if !errors.Is(err, ErrFakeHostUnserved) {
		t.Fatalf("an unregistered host did not fail at the fake dialer: %v", err)
	}
}

func TestFakePlanRequestBodyBound(t *testing.T) {
	settings := DefaultFakePlanIssuerSettings()
	settings.BodyMaxByteCount = 512
	issuer, _, client := newTestFakePlanIssuer(t, FakePlanChatGpt, settings, nil)
	raw := strings.Repeat("x", int(settings.BodyMaxByteCount)+1)
	response := testFakePlanRequest(t, client, http.MethodPost, issuer.TokenEndpoint(), raw, "application/x-www-form-urlencoded", "")
	testFakePlanRead(t, response, http.StatusRequestEntityTooLarge)
	observed := issuer.Requests()
	if len(observed) != 1 || !observed[0].BodyTruncated || len(observed[0].Body) != int(settings.BodyMaxByteCount) {
		t.Fatalf("oversize request was not kept within the observation bound: %+v", observed)
	}
}
