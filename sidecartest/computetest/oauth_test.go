package computetest

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	testOauthUser  = "person"
	testOauthOther = "someone"
	testOauthState = "synthetic-state"
	testOauthNonce = "synthetic-nonce"
)

// An issuer with two users, closed at the test's end.
func newTestOauthIssuer(t *testing.T, args *FakeOauthIssuerArgs) *FakeOauthIssuer {
	t.Helper()
	issuer, err := NewFakeOauthIssuer(args)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Close)
	for _, name := range []string{testOauthUser, testOauthOther} {
		if err := issuer.AddUser(&FakeOauthUserArgs{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	return issuer
}

// A PKCE verifier drawn from label, and its S256 challenge.
func testOauthPkce(label string) (string, string) {
	verifier := base64.RawURLEncoding.EncodeToString(fakeBytes("oauth test", label, 32))
	digest := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(digest[:])
}

// What a client asks the authorization endpoint.
type testOauthAsk struct {
	clientId    string
	redirectUri string
	scopes      []string
	challenge   string
	method      string
	extra       url.Values
}

func testOauthAuthorizationUrl(issuer *FakeOauthIssuer, ask *testOauthAsk) string {
	query := url.Values{
		"response_type": {"code"},
		"client_id":     {ask.clientId},
		"redirect_uri":  {ask.redirectUri},
		"scope":         {strings.Join(ask.scopes, " ")},
		"state":         {testOauthState},
		"nonce":         {testOauthNonce},
	}
	if ask.challenge != "" {
		query.Set("code_challenge", ask.challenge)
	}
	if ask.method != "" {
		query.Set("code_challenge_method", ask.method)
	}
	for name, values := range ask.extra {
		query[name] = values
	}
	return issuer.AuthorizationEndpoint() + "?" + query.Encode()
}

// Posts form to endpoint through the issuer's client, answering the status and the JSON body.
func testOauthPost(t *testing.T, issuer *FakeOauthIssuer, endpoint string, form url.Values) (int, map[string]any) {
	t.Helper()
	response, err := issuer.HttpClient().PostForm(endpoint, form)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body := map[string]any{}
	if raw, _ := io.ReadAll(response.Body); 0 < len(raw) {
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("the answer does not read: %v: %s", err, raw)
		}
	}
	return response.StatusCode, body
}

func testOauthGetJson(t *testing.T, issuer *FakeOauthIssuer, address string, bearer string) (int, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := issuer.HttpClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body := map[string]any{}
	if raw, _ := io.ReadAll(response.Body); 0 < len(raw) {
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("the answer does not read: %v: %s", err, raw)
		}
	}
	return response.StatusCode, body
}

func testOauthExchange(t *testing.T, issuer *FakeOauthIssuer, clientId string, code string, redirectUri string, verifier string) (int, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type":   {FakeOauthGrantAuthorizationCode},
		"client_id":    {clientId},
		"code":         {code},
		"redirect_uri": {redirectUri},
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	return testOauthPost(t, issuer, issuer.TokenEndpoint(), form)
}

func testOauthRefreshForm(clientId string, refreshToken string) url.Values {
	return url.Values{
		"grant_type":    {FakeOauthGrantRefreshToken},
		"client_id":     {clientId},
		"refresh_token": {refreshToken},
	}
}

func testOauthRefresh(t *testing.T, issuer *FakeOauthIssuer, clientId string, refreshToken string) (int, map[string]any) {
	t.Helper()
	return testOauthPost(t, issuer, issuer.TokenEndpoint(), testOauthRefreshForm(clientId, refreshToken))
}

// A flow end to end: the person signs in as consent says, and the code is exchanged with its verifier.
func testOauthConnect(t *testing.T, issuer *FakeOauthIssuer, clientId string, redirectUri string, scopes []string, consent *FakeOauthConsent) (*FakeOauthRedirect, map[string]any) {
	t.Helper()
	verifier, challenge := testOauthPkce("connect " + redirectUri + strings.Join(scopes, " "))
	ask := &testOauthAsk{clientId: clientId, redirectUri: redirectUri, scopes: scopes, challenge: challenge, method: "S256"}
	redirect, err := issuer.SignIn(context.Background(), testOauthAuthorizationUrl(issuer, ask), consent)
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Code == "" {
		t.Fatalf("no code: %+v", redirect)
	}
	status, body := testOauthExchange(t, issuer, clientId, redirect.Code, redirectUri, verifier)
	if status != http.StatusOK {
		t.Fatalf("the exchange answered %d: %v", status, body)
	}
	return redirect, body
}

// An ID token's claims, its ES256 signature verified under the issuer's key.
func testOauthClaims(t *testing.T, issuer *FakeOauthIssuer, idToken any) map[string]any {
	t.Helper()
	token, _ := idToken.(string)
	key, keyId := issuer.SigningKey()
	header, payload, err := fakeJwsVerify(token, key)
	if err != nil {
		t.Fatalf("the ID token does not verify: %v", err)
	}
	if header["kid"] != keyId {
		t.Fatalf("the ID token's kid is %v", header["kid"])
	}
	claims := map[string]any{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestFakeIssuerRefusesWithoutPkce(t *testing.T) {
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle})
	desktop, _ := issuer.Client(FakeOauthPlatformDesktop)
	redirectUri := "http://127.0.0.1:50123/cb/google"
	scopes := []string{"openid", "email"}
	ctx := context.Background()

	// no challenge, a challenge whose method defaults to plain (RFC 7636 §4.3), and plain: each invalid_request,
	// redirected with state and iss, and no code
	_, challenge := testOauthPkce("refused")
	for _, ask := range []*testOauthAsk{
		{clientId: desktop.Id, redirectUri: redirectUri, scopes: scopes},
		{clientId: desktop.Id, redirectUri: redirectUri, scopes: scopes, challenge: challenge},
		{clientId: desktop.Id, redirectUri: redirectUri, scopes: scopes, challenge: challenge, method: "plain"},
		{clientId: desktop.Id, redirectUri: redirectUri, scopes: scopes, challenge: "too-short", method: "S256"},
	} {
		redirect, err := issuer.SignIn(ctx, testOauthAuthorizationUrl(issuer, ask), &FakeOauthConsent{User: testOauthUser})
		if err != nil {
			t.Fatal(err)
		}
		if redirect.Error != FakeOauthInvalidRequest || redirect.Code != "" || redirect.State != testOauthState || redirect.Iss != issuer.Issuer() {
			t.Fatalf("a request without S256 answered %+v", redirect)
		}
	}

	// S256 with an exchange that sends no verifier: refused, and the code spent, so the right verifier after it is
	// refused too
	verifier, challenge := testOauthPkce("exchanged")
	ask := &testOauthAsk{clientId: desktop.Id, redirectUri: redirectUri, scopes: scopes, challenge: challenge, method: "S256"}
	signIn := func() *FakeOauthRedirect {
		redirect, err := issuer.SignIn(ctx, testOauthAuthorizationUrl(issuer, ask), &FakeOauthConsent{User: testOauthUser})
		if err != nil {
			t.Fatal(err)
		}
		if redirect.Code == "" {
			t.Fatalf("no code: %+v", redirect)
		}
		return redirect
	}
	redirect := signIn()
	if status, body := testOauthExchange(t, issuer, desktop.Id, redirect.Code, redirectUri, ""); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("an exchange with no verifier answered %d: %v", status, body)
	}
	if status, body := testOauthExchange(t, issuer, desktop.Id, redirect.Code, redirectUri, verifier); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("a spent code answered %d: %v", status, body)
	}
	// a verifier that is not the challenge's
	otherVerifier, _ := testOauthPkce("another")
	redirect = signIn()
	if status, body := testOauthExchange(t, issuer, desktop.Id, redirect.Code, redirectUri, otherVerifier); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("a wrong verifier answered %d: %v", status, body)
	}
	// a redirect_uri other than the authorization's, with the right verifier
	redirect = signIn()
	if status, body := testOauthExchange(t, issuer, desktop.Id, redirect.Code, "http://127.0.0.1:50124/cb/google", verifier); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("another redirect_uri answered %d: %v", status, body)
	}
	// the right verifier on a fresh code
	redirect = signIn()
	status, body := testOauthExchange(t, issuer, desktop.Id, redirect.Code, redirectUri, verifier)
	if status != http.StatusOK || body["access_token"] == nil || body["refresh_token"] == nil || body["id_token"] == nil || body["token_type"] != "Bearer" {
		t.Fatalf("the exchange answered %d: %v", status, body)
	}
	// an expired code: past CodeLife on the fake's clock
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	expiring := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle, Clock: clock})
	expiringDesktop, _ := expiring.Client(FakeOauthPlatformDesktop)
	redirect, err := expiring.SignIn(ctx, testOauthAuthorizationUrl(expiring, &testOauthAsk{clientId: expiringDesktop.Id, redirectUri: redirectUri, scopes: scopes, challenge: challenge, method: "S256"}), &FakeOauthConsent{User: testOauthUser})
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(DefaultFakeOauthIssuerSettings().CodeLife)
	if status, body := testOauthExchange(t, expiring, expiringDesktop.Id, redirect.Code, redirectUri, verifier); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("an expired code answered %d: %v", status, body)
	}

	// the log holds what each authorization sent
	methods := []string{}
	for _, authorization := range issuer.Authorizations() {
		methods = append(methods, authorization.CodeChallengeMethod)
	}
	if !slices.Equal(methods, []string{"", "", "plain", "S256", "S256", "S256", "S256", "S256"}) {
		t.Fatalf("the authorizations' methods are %v", methods)
	}
}

func TestFakeIssuerMixUpIssuer(t *testing.T) {
	honest := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict})
	hostile := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict, Hostile: true, Beside: honest})
	ctx := context.Background()
	if honest.Issuer() == hostile.Issuer() || honest.RootCAs() != hostile.RootCAs() {
		t.Fatalf("the issuers are %s and %s, under one authority: %v", honest.Issuer(), hostile.Issuer(), honest.RootCAs() == hostile.RootCAs())
	}
	// the honest issuer's discovery promises RFC 9207's iss
	if status, document := testOauthGetJson(t, honest, honest.DiscoveryUrl(), ""); status != http.StatusOK || document["issuer"] != honest.Issuer() || document["authorization_response_iss_parameter_supported"] != true {
		t.Fatalf("the honest discovery answered %d: %v", status, document)
	}
	client, _ := honest.Client(FakeOauthPlatformAny)
	honestCallback := "http://127.0.0.1:50131/cb/own"
	hostileCallback := "http://127.0.0.1:50132/cb/hostile"
	verifier, challenge := testOauthPkce("mix-up")
	hostileAsk := &testOauthAsk{clientId: client.Id, redirectUri: hostileCallback, scopes: []string{"openid"}, challenge: challenge, method: "S256"}

	// the hostile issuer takes a client and redirect it never registered, and sends the browser to the honest
	// service's callback with its own code and iss
	redirect, err := hostile.SignIn(ctx, testOauthAuthorizationUrl(hostile, hostileAsk), &FakeOauthConsent{User: testOauthUser, RedirectTo: honestCallback})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(redirect.Url, honestCallback+"?") || redirect.Code == "" || redirect.Iss != hostile.Issuer() || redirect.State != testOauthState {
		t.Fatalf("the hostile redirect is %+v", redirect)
	}
	hostileCode := redirect.Code
	// the honest issuer knows nothing of the hostile code, and logs it as presented and refused
	if status, body := testOauthExchange(t, honest, client.Id, hostileCode, honestCallback, verifier); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("the honest issuer answered the hostile code %d: %v", status, body)
	}
	presentations := honest.Presentations()
	if len(presentations) != 1 || presentations[0].Token != hostileCode || presentations[0].Accepted || presentations[0].Kind != FakeOauthCode {
		t.Fatalf("the honest presentations are %+v", presentations)
	}
	// it is a working issuer: its own code redeems there, at its own redirect
	if status, body := testOauthExchange(t, hostile, client.Id, hostileCode, hostileCallback, verifier); status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("the hostile issuer answered its own code %d: %v", status, body)
	}
	// a forged iss naming the honest issuer, and none at all
	redirect, err = hostile.SignIn(ctx, testOauthAuthorizationUrl(hostile, hostileAsk), &FakeOauthConsent{User: testOauthUser, RedirectTo: honestCallback, Iss: honest.Issuer()})
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Iss != honest.Issuer() || redirect.Code == "" {
		t.Fatalf("the forged redirect is %+v", redirect)
	}
	redirect, err = hostile.SignIn(ctx, testOauthAuthorizationUrl(hostile, hostileAsk), &FakeOauthConsent{User: testOauthUser, RedirectTo: honestCallback, OmitIss: true})
	if err != nil {
		t.Fatal(err)
	}
	if redirect.IssPresent || redirect.Code == "" {
		t.Fatalf("the redirect with no iss is %+v", redirect)
	}
	// the attack's aim: an honest code sent to the hostile token endpoint reaches it, and its log shows it
	honestAsk := &testOauthAsk{clientId: client.Id, redirectUri: honestCallback, scopes: []string{"openid"}, challenge: challenge, method: "S256"}
	redirect, err = honest.SignIn(ctx, testOauthAuthorizationUrl(honest, honestAsk), &FakeOauthConsent{User: testOauthUser})
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Iss != honest.Issuer() {
		t.Fatalf("the honest redirect is %+v", redirect)
	}
	honestCode := redirect.Code
	testOauthPost(t, hostile, hostile.TokenEndpoint(), url.Values{"grant_type": {FakeOauthGrantAuthorizationCode}, "client_id": {client.Id}, "code": {honestCode}, "redirect_uri": {honestCallback}, "code_verifier": {verifier}})
	if hostile.PresentationCount(honestCode) != 1 || honest.PresentationCount(honestCode) != 0 {
		t.Fatalf("the honest code was presented %d times to the hostile issuer and %d to the honest", hostile.PresentationCount(honestCode), honest.PresentationCount(honestCode))
	}
	// an honest issuer sends the browser nowhere but a registered redirect, and shows a page for one its client does
	// not register
	if _, err := honest.SignIn(ctx, testOauthAuthorizationUrl(honest, honestAsk), &FakeOauthConsent{User: testOauthUser, RedirectTo: hostileCallback}); !errors.Is(err, ErrFakeOauthArgs) {
		t.Fatalf("an honest redirect elsewhere answered %v", err)
	}
	redirect, err = honest.SignIn(ctx, testOauthAuthorizationUrl(honest, hostileAsk), &FakeOauthConsent{User: testOauthUser})
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Url != "" || redirect.PageStatus != http.StatusBadRequest || redirect.PageError != FakeOauthRedirectUriMismatch {
		t.Fatalf("an unregistered redirect answered %+v", redirect)
	}
}

func TestFakeStrictRotatorConsumesAndDrops(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	scopes := []string{"openid", "offline_access"}
	redirectUri := "http://127.0.0.1:50141/cb/own"
	refreshInBackground := func(issuer *FakeOauthIssuer, clientId string, refreshToken string) <-chan *http.Response {
		answered := make(chan *http.Response, 1)
		go func() {
			response, err := issuer.HttpClient().PostForm(issuer.TokenEndpoint(), testOauthRefreshForm(clientId, refreshToken))
			if err != nil {
				answered <- nil
				return
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			answered <- response
		}()
		return answered
	}
	await := func(answered <-chan *http.Response) *http.Response {
		select {
		case response := <-answered:
			return response
		case <-time.After(30 * time.Second):
			t.Fatalf("the refresh never ended")
		}
		return nil
	}

	// no grace, as Keycloak's
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict, Clock: clock})
	client, _ := issuer.Client(FakeOauthPlatformAny)
	_, tokens := testOauthConnect(t, issuer, client.Id, redirectUri, scopes, &FakeOauthConsent{User: testOauthUser})
	first := tokens["refresh_token"].(string)

	// a held answer released late arrives whole: the successor, which the grant names next
	held := issuer.StopAfterApplying(&FakeOauthStopMatch{GrantType: FakeOauthGrantRefreshToken, Token: first})
	answered := refreshInBackground(issuer, client.Id, first)
	select {
	case <-held.Reached():
	case <-time.After(30 * time.Second):
		t.Fatalf("the stop was never reached")
	}
	clock.Advance(40 * time.Second)
	held.Release()
	if response := await(answered); response == nil || response.StatusCode != http.StatusOK {
		t.Fatalf("the released refresh answered %v", response)
	}
	grant, _ := issuer.Grant(first)
	if grant.Generation != 2 || grant.Ended || grant.RefreshToken == first {
		t.Fatalf("after a refresh the grant is %+v", grant)
	}
	second := grant.RefreshToken

	// the issuer consumes the token and drops its answer
	dropped := issuer.StopAfterApplying(&FakeOauthStopMatch{Token: second})
	dropped.Drop()
	if response := await(refreshInBackground(issuer, client.Id, second)); response != nil {
		t.Fatalf("a dropped answer arrived: %d", response.StatusCode)
	}
	grant, _ = issuer.Grant(second)
	if grant.Generation != 3 || grant.Ended || grant.RefreshToken == second {
		t.Fatalf("after a dropped answer the grant is %+v", grant)
	}
	third := grant.RefreshToken
	if presentation := dropped.Presentation(); presentation == nil || presentation.Token != second || !presentation.Accepted {
		t.Fatalf("the stop held %+v", presentation)
	}
	// past 30 s, the consumed token presented again is reuse: the grant ends, its successor and access tokens with it
	clock.Advance(31 * time.Second)
	if status, body := testOauthRefresh(t, issuer, client.Id, second); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("a reused token answered %d: %v", status, body)
	}
	grant, _ = issuer.Grant(second)
	if !grant.Ended || grant.EndReason != FakeOauthGrantReused {
		t.Fatalf("after reuse the grant is %+v", grant)
	}
	if status, body := testOauthRefresh(t, issuer, client.Id, third); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("the successor of a reused token answered %d: %v", status, body)
	}
	if _, _, ok := issuer.CheckAccessToken(tokens["access_token"].(string)); ok {
		t.Fatalf("an access token outlived its grant")
	}
	// the log shows the token presented twice
	if issuer.PresentationCount(second) != 2 || !slices.Equal(issuer.RepeatedPresentations(), []string{second}) {
		t.Fatalf("the second token was presented %d times; repeated: %v", issuer.PresentationCount(second), issuer.RepeatedPresentations())
	}

	// with Okta's 30 s grace: the consumed token is answered its successor again until the grace ends, and refused at
	// its end exactly
	settings := DefaultFakeOauthIssuerSettings()
	settings.StrictGrace = 30 * time.Second
	graced := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict, Clock: clock, Settings: settings, Host: "okta.oauth.example"})
	gracedClient, _ := graced.Client(FakeOauthPlatformAny)
	_, tokens = testOauthConnect(t, graced, gracedClient.Id, redirectUri, scopes, &FakeOauthConsent{User: testOauthUser})
	first = tokens["refresh_token"].(string)
	dropped = graced.StopAfterApplying(&FakeOauthStopMatch{Token: first})
	dropped.Drop()
	consumedAt := clock.Now()
	if response := await(refreshInBackground(graced, gracedClient.Id, first)); response != nil {
		t.Fatalf("a dropped answer arrived: %d", response.StatusCode)
	}
	grant, _ = graced.Grant(first)
	successor := grant.RefreshToken
	clock.AdvanceTo(consumedAt.Add(29 * time.Second))
	status, body := testOauthRefresh(t, graced, gracedClient.Id, first)
	if status != http.StatusOK || body["refresh_token"] != successor {
		t.Fatalf("a consumed token within its grace answered %d: %v, not %s", status, body, successor)
	}
	clock.AdvanceTo(consumedAt.Add(30 * time.Second))
	if status, body := testOauthRefresh(t, graced, gracedClient.Id, first); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("a consumed token at its grace's end answered %d: %v", status, body)
	}
	if grant, _ := graced.Grant(first); !grant.Ended || grant.EndReason != FakeOauthGrantReused {
		t.Fatalf("after the grace the grant is %+v", grant)
	}

	// a 5xx after applying loses the answer as a drop does: the token is consumed
	lost := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict, Clock: clock, Host: "lost.oauth.example"})
	lostClient, _ := lost.Client(FakeOauthPlatformAny)
	_, tokens = testOauthConnect(t, lost, lostClient.Id, redirectUri, scopes, &FakeOauthConsent{User: testOauthUser})
	first = tokens["refresh_token"].(string)
	lost.FailNext(&FakeOauthFailure{GrantType: FakeOauthGrantRefreshToken, Status: http.StatusBadGateway})
	if status, body := testOauthRefresh(t, lost, lostClient.Id, first); status != http.StatusBadGateway || body["error"] != FakeOauthServerError {
		t.Fatalf("a failure before applying answered %d: %v", status, body)
	}
	if grant, _ := lost.Grant(first); grant.Generation != 1 || grant.RefreshToken != first {
		t.Fatalf("a failure before applying touched the grant: %+v", grant)
	}
	lost.FailNext(&FakeOauthFailure{GrantType: FakeOauthGrantRefreshToken, Status: http.StatusBadGateway, AfterApplying: true})
	if status, _ := testOauthRefresh(t, lost, lostClient.Id, first); status != http.StatusBadGateway {
		t.Fatalf("a failure after applying answered %d", status)
	}
	if grant, _ := lost.Grant(first); grant.Generation != 2 || grant.RefreshToken == first {
		t.Fatalf("a failure after applying left the grant %+v", grant)
	}
	if status, _ := testOauthRefresh(t, lost, lostClient.Id, first); status != http.StatusBadRequest {
		t.Fatalf("the consumed token presented again answered %d", status)
	}
	if lost.PresentationCount(first) != 3 {
		t.Fatalf("the token was presented %d times", lost.PresentationCount(first))
	}
}

func TestFakeMicrosoftIssuerTenantTemplate(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerMicrosoft, Clock: clock})
	if err := issuer.AddUser(&FakeOauthUserArgs{Name: "home", Personal: true}); err != nil {
		t.Fatal(err)
	}
	workTenant, personalTenant := issuer.MicrosoftTenants()
	ctx := context.Background()

	// discovery under common names the template, under a tenant that tenant's issuer, and no revocation endpoint
	status, document := testOauthGetJson(t, issuer, issuer.DiscoveryUrl(), "")
	if status != http.StatusOK || document["issuer"] != FakeMicrosoftIssuerTemplate || document["token_endpoint"] != issuer.TokenEndpoint() || document["revocation_endpoint"] != nil {
		t.Fatalf("common's discovery answered %d: %v", status, document)
	}
	tenantIssuer := "https://" + FakeMicrosoftLoginHost + "/" + workTenant + "/v2.0"
	if status, document := testOauthGetJson(t, issuer, tenantIssuer+"/.well-known/openid-configuration", ""); status != http.StatusOK || document["issuer"] != tenantIssuer {
		t.Fatalf("a tenant's discovery answered %d: %v", status, document)
	}
	if issuer.RevocationEndpoint() != "" {
		t.Fatalf("a revocation endpoint: %s", issuer.RevocationEndpoint())
	}

	// each account's ID token names the template filled with its own tid; the authorization response carries no iss
	client, _ := issuer.Client(FakeOauthPlatformAny)
	scopes := []string{"openid", "profile", "offline_access", "Calendars.ReadWrite"}
	redirectUri := "http://127.0.0.1:50151/cb/microsoft"
	refreshTokens := map[string]string{}
	for _, account := range []struct {
		user   string
		tenant string
	}{{user: testOauthUser, tenant: workTenant}, {user: "home", tenant: personalTenant}} {
		redirect, tokens := testOauthConnect(t, issuer, client.Id, redirectUri, scopes, &FakeOauthConsent{User: account.user})
		if redirect.IssPresent {
			t.Fatalf("the redirect carries iss: %+v", redirect)
		}
		claims := testOauthClaims(t, issuer, tokens["id_token"])
		wantIss := strings.Replace(FakeMicrosoftIssuerTemplate, "{tenantid}", account.tenant, 1)
		if claims["iss"] != wantIss || claims["tid"] != account.tenant || claims["aud"] != client.Id || claims["azp"] != nil || claims["nonce"] != testOauthNonce || claims["ver"] != "2.0" || claims["preferred_username"] != account.user+"@oauth.example" {
			t.Fatalf("%s's claims are %v", account.user, claims)
		}
		if iss, _ := issuer.IdTokenIssuer(account.user); iss != wantIss {
			t.Fatalf("%s's issuer is %s", account.user, iss)
		}
		refreshTokens[account.user] = tokens["refresh_token"].(string)
	}

	// rotating: each refresh answers a new token and the older ones still refresh, until 90 days after their own issue
	first := refreshTokens[testOauthUser]
	issued := clock.Now()
	clock.Advance(24 * time.Hour)
	status, body := testOauthRefresh(t, issuer, client.Id, first)
	second, _ := body["refresh_token"].(string)
	if status != http.StatusOK || second == "" || second == first {
		t.Fatalf("a refresh answered %d: %v", status, body)
	}
	clock.Advance(24 * time.Hour)
	status, body = testOauthRefresh(t, issuer, client.Id, first)
	third, _ := body["refresh_token"].(string)
	if status != http.StatusOK || third == "" || third == second {
		t.Fatalf("the older token's refresh answered %d: %v", status, body)
	}
	clock.AdvanceTo(issued.Add(DefaultFakeOauthIssuerSettings().MicrosoftRefreshTokenLife))
	status, body = testOauthRefresh(t, issuer, client.Id, first)
	errorCodes, _ := body["error_codes"].([]any)
	description, _ := body["error_description"].(string)
	if status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant || len(errorCodes) != 1 || errorCodes[0] != float64(700082) || !strings.HasPrefix(description, "AADSTS700082: ") || body["trace_id"] == nil || body["correlation_id"] == nil {
		t.Fatalf("a token 90 days old answered %d: %v", status, body)
	}
	if status, body := testOauthRefresh(t, issuer, client.Id, third); status != http.StatusOK {
		t.Fatalf("a token 88 days old answered %d: %v", status, body)
	}

	// an organization's refusal: the error Entra pairs it with, its code opening the description, no code
	verifier, challenge := testOauthPkce("refused")
	ask := &testOauthAsk{clientId: client.Id, redirectUri: redirectUri, scopes: scopes, challenge: challenge, method: "S256"}
	redirect, err := issuer.SignIn(ctx, testOauthAuthorizationUrl(issuer, ask), &FakeOauthConsent{Refusal: FakeMicrosoftRefusal(53003)})
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Error != FakeOauthAccessDenied || !strings.HasPrefix(redirect.ErrorDescription, "AADSTS53003: ") || redirect.Code != "" || redirect.IssPresent {
		t.Fatalf("a conditional access refusal answered %+v", redirect)
	}
	redirect, err = issuer.SignIn(ctx, testOauthAuthorizationUrl(issuer, ask), &FakeOauthConsent{Refusal: FakeMicrosoftRefusal(65004)})
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Error != FakeOauthAccessDenied || !strings.HasPrefix(redirect.ErrorDescription, "AADSTS65004: ") {
		t.Fatalf("a decline answered %+v", redirect)
	}
	if !strings.Contains(redirect.Url, "error_subcode=cancel") {
		t.Fatalf("a decline carries no cancel subcode: %s", redirect.Url)
	}
	// and at the token endpoint, as Entra words a revoked grant
	issuer.FailNext(&FakeOauthFailure{GrantType: FakeOauthGrantRefreshToken, Refusal: FakeMicrosoftRefusal(50173)})
	status, body = testOauthRefresh(t, issuer, client.Id, third)
	errorCodes, _ = body["error_codes"].([]any)
	if status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant || len(errorCodes) != 1 || errorCodes[0] != float64(50173) {
		t.Fatalf("a scripted 50173 answered %d: %v", status, body)
	}
	// a code redeemed under the common tenant answers at a tenant's own token endpoint as well
	redirect, err = issuer.SignIn(ctx, testOauthAuthorizationUrl(issuer, ask), &FakeOauthConsent{User: testOauthUser})
	if err != nil {
		t.Fatal(err)
	}
	if status, body := testOauthPost(t, issuer, "https://"+FakeMicrosoftLoginHost+"/"+workTenant+"/oauth2/v2.0/token", url.Values{"grant_type": {FakeOauthGrantAuthorizationCode}, "client_id": {client.Id}, "code": {redirect.Code}, "redirect_uri": {redirectUri}, "code_verifier": {verifier}}); status != http.StatusOK {
		t.Fatalf("a tenant's token endpoint answered %d: %v", status, body)
	}
	// no revocation endpoint is served
	if status, _ := testOauthPost(t, issuer, "https://"+FakeMicrosoftLoginHost+"/common/oauth2/v2.0/revoke", url.Values{"token": {third}}); status != http.StatusNotFound {
		t.Fatalf("a revocation answered %d", status)
	}
}

func TestFakeIssuerLogsEachPresentation(t *testing.T) {
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle})
	desktop, _ := issuer.Client(FakeOauthPlatformDesktop)
	redirect, tokens := testOauthConnect(t, issuer, desktop.Id, "http://127.0.0.1:50161/cb/google", []string{"openid", "email"}, &FakeOauthConsent{User: testOauthUser})
	code := redirect.Code
	refreshToken := tokens["refresh_token"].(string)

	// a refresh: rotation none, so no new refresh token
	status, body := testOauthRefresh(t, issuer, desktop.Id, refreshToken)
	if status != http.StatusOK || body["refresh_token"] != nil || body["id_token"] == nil {
		t.Fatalf("a refresh answered %d: %v", status, body)
	}
	accessToken := body["access_token"].(string)
	// userinfo, and an API host's checks
	user, _ := issuer.User(testOauthUser)
	if status, claims := testOauthGetJson(t, issuer, issuer.UserinfoEndpoint(), accessToken); status != http.StatusOK || claims["sub"] != user.Subject || claims["email"] != user.Email {
		t.Fatalf("userinfo answered %d: %v", status, claims)
	}
	if account, scopes, ok := issuer.CheckAccessToken(accessToken); !ok || account != testOauthUser || !slices.Equal(scopes, []string{"openid", "email"}) {
		t.Fatalf("the check answered %s %v %v", account, scopes, ok)
	}
	if _, _, ok := issuer.CheckAccessToken("not-a-token"); ok {
		t.Fatalf("the check took a token never issued")
	}
	// the code presented again: refused, and the grant it made ended (RFC 6749 §4.1.2)
	if status, body := testOauthExchange(t, issuer, desktop.Id, code, "http://127.0.0.1:50161/cb/google", ""); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("a replayed code answered %d: %v", status, body)
	}
	grant, _ := issuer.Grant(refreshToken)
	if !grant.Ended || grant.EndReason != FakeOauthGrantCodeReplayed {
		t.Fatalf("after a replayed code the grant is %+v", grant)
	}
	if status, _ := testOauthRefresh(t, issuer, desktop.Id, refreshToken); status != http.StatusBadRequest {
		t.Fatalf("a refresh of an ended grant answered %d", status)
	}
	// Google answers a revocation of a token it no longer honors 400
	if status, body := testOauthPost(t, issuer, issuer.RevocationEndpoint(), url.Values{"token": {refreshToken}}); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidToken {
		t.Fatalf("a revocation of an ended grant answered %d: %v", status, body)
	}

	type presented struct {
		endpoint FakeOauthEndpoint
		kind     FakeOauthTokenKind
		token    string
		accepted bool
		err      string
	}
	want := []presented{
		{endpoint: FakeOauthEndpointToken, kind: FakeOauthCode, token: code, accepted: true},
		{endpoint: FakeOauthEndpointToken, kind: FakeOauthRefreshToken, token: refreshToken, accepted: true},
		{endpoint: FakeOauthEndpointUserinfo, kind: FakeOauthAccessToken, token: accessToken, accepted: true},
		{endpoint: FakeOauthEndpointResource, kind: FakeOauthAccessToken, token: accessToken, accepted: true},
		{endpoint: FakeOauthEndpointResource, kind: FakeOauthAccessToken, token: "not-a-token", err: FakeOauthInvalidToken},
		{endpoint: FakeOauthEndpointToken, kind: FakeOauthCode, token: code, err: FakeOauthInvalidGrant},
		{endpoint: FakeOauthEndpointToken, kind: FakeOauthRefreshToken, token: refreshToken, err: FakeOauthInvalidGrant},
		{endpoint: FakeOauthEndpointRevocation, kind: FakeOauthRefreshToken, token: refreshToken, err: FakeOauthInvalidToken},
	}
	presentations := issuer.Presentations()
	if len(presentations) != len(want) {
		t.Fatalf("%d presentations: %+v", len(presentations), presentations)
	}
	for i, presentation := range presentations {
		got := presented{endpoint: presentation.Endpoint, kind: presentation.Kind, token: presentation.Token, accepted: presentation.Accepted, err: presentation.Error}
		if got != want[i] || presentation.Index != i {
			t.Errorf("presentation %d is %+v, not %+v", i, got, want[i])
		}
		if presentation.Token != "not-a-token" && presentation.GrantId != grant.Id {
			t.Errorf("presentation %d names grant %q, not %q", i, presentation.GrantId, grant.Id)
		}
	}
	if presentations[1].Generation != 1 || presentations[0].ClientId != desktop.Id || presentations[0].ConnectionId == 0 {
		t.Errorf("the first presentations are %+v and %+v", presentations[0], presentations[1])
	}
	if issuer.PresentationCount(code) != 2 || issuer.PresentationCount(refreshToken) != 3 {
		t.Fatalf("the code was presented %d times, the refresh token %d", issuer.PresentationCount(code), issuer.PresentationCount(refreshToken))
	}
	if repeated := issuer.RepeatedPresentations(); !slices.Equal(repeated, []string{code, refreshToken}) {
		t.Fatalf("repeated presentations: %v", repeated)
	}
	// each request is logged with its form
	tokenRequests := 0
	for _, request := range issuer.Requests() {
		if request.Endpoint == FakeOauthEndpointToken {
			tokenRequests += 1
			if request.Form.Get("grant_type") == "" || request.Status == 0 {
				t.Errorf("a token request is logged as %+v", request)
			}
		}
	}
	if tokenRequests != 4 {
		t.Fatalf("%d token requests logged", tokenRequests)
	}
}

func TestFakeGoogleIssuerBindsTokensToTheirClient(t *testing.T) {
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle})
	desktop, _ := issuer.Client(FakeOauthPlatformDesktop)
	ios, _ := issuer.Client(FakeOauthPlatformIos)
	android, _ := issuer.Client(FakeOauthPlatformAndroid)
	if desktop.Id == ios.Id || ios.Id == android.Id || len(ios.RedirectUris) != 1 || len(android.RedirectUris) != 0 {
		t.Fatalf("the clients are %+v, %+v and %+v", desktop, ios, android)
	}
	scopes := []string{"openid", "email"}
	_, desktopTokens := testOauthConnect(t, issuer, desktop.Id, "http://127.0.0.1:50171/cb/google", scopes, &FakeOauthConsent{User: testOauthUser})
	iosRedirect, iosTokens := testOauthConnect(t, issuer, ios.Id, ios.RedirectUris[0], scopes, &FakeOauthConsent{User: testOauthUser})
	desktopClaims := testOauthClaims(t, issuer, desktopTokens["id_token"])
	iosClaims := testOauthClaims(t, issuer, iosTokens["id_token"])
	user, _ := issuer.User(testOauthUser)
	for _, check := range []struct {
		claims   map[string]any
		clientId string
	}{{claims: desktopClaims, clientId: desktop.Id}, {claims: iosClaims, clientId: ios.Id}} {
		if check.claims["sub"] != user.Subject || check.claims["aud"] != check.clientId || check.claims["azp"] != check.clientId || check.claims["iss"] != issuer.Issuer() || check.claims["email"] != user.Email || check.claims["email_verified"] != true || check.claims["at_hash"] == nil {
			t.Fatalf("the claims for %s are %v", check.clientId, check.claims)
		}
	}
	// per platform: the desktop token serves the desktop client alone
	if status, body := testOauthRefresh(t, issuer, ios.Id, desktopTokens["refresh_token"].(string)); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("the desktop token at the iOS client answered %d: %v", status, body)
	}
	if status, body := testOauthRefresh(t, issuer, desktop.Id, desktopTokens["refresh_token"].(string)); status != http.StatusOK || body["refresh_token"] != nil {
		t.Fatalf("the desktop token at the desktop client answered %d: %v", status, body)
	}
	// the iOS redirect is the platform's to hand over, never fetched
	if _, err := issuer.Deliver(context.Background(), iosRedirect); !errors.Is(err, ErrFakeOauthArgs) {
		t.Fatalf("delivering the iOS redirect answered %v", err)
	}
	// the android client registers no redirect, so its browser flow shows a page
	_, challenge := testOauthPkce("android")
	redirect, err := issuer.SignIn(context.Background(), testOauthAuthorizationUrl(issuer, &testOauthAsk{clientId: android.Id, redirectUri: "http://127.0.0.1:50172/cb/google", scopes: scopes, challenge: challenge, method: "S256"}), &FakeOauthConsent{User: testOauthUser})
	if err != nil {
		t.Fatal(err)
	}
	if redirect.PageError != FakeOauthRedirectUriMismatch {
		t.Fatalf("the android client's browser flow answered %+v", redirect)
	}
	// Google's bare iss
	settings := DefaultFakeOauthIssuerSettings()
	settings.GoogleBareIss = true
	bare := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle, Settings: settings})
	bareDesktop, _ := bare.Client(FakeOauthPlatformDesktop)
	_, tokens := testOauthConnect(t, bare, bareDesktop.Id, "http://127.0.0.1:50173/cb/google", scopes, &FakeOauthConsent{User: testOauthUser})
	if claims := testOauthClaims(t, bare, tokens["id_token"]); claims["iss"] != FakeGoogleAccountsHost {
		t.Fatalf("the bare issuer's claims are %v", claims)
	}
}

func TestFakeIssuerRefusesClientsAsTold(t *testing.T) {
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle})
	desktop, _ := issuer.Client(FakeOauthPlatformDesktop)
	redirectUri := "http://127.0.0.1:50181/cb/google"
	scopes := []string{"openid"}
	_, tokens := testOauthConnect(t, issuer, desktop.Id, redirectUri, scopes, &FakeOauthConsent{User: testOauthUser})
	refreshToken := tokens["refresh_token"].(string)
	_, challenge := testOauthPkce("refused client")
	ask := &testOauthAsk{clientId: desktop.Id, redirectUri: redirectUri, scopes: scopes, challenge: challenge, method: "S256"}
	for _, refusal := range []string{FakeOauthDeletedClient, FakeOauthInvalidClient} {
		if err := issuer.RefuseClient(desktop.Id, refusal); err != nil {
			t.Fatal(err)
		}
		if status, body := testOauthRefresh(t, issuer, desktop.Id, refreshToken); status != http.StatusUnauthorized || body["error"] != refusal {
			t.Fatalf("a refresh at a client refused %s answered %d: %v", refusal, status, body)
		}
		redirect, err := issuer.SignIn(context.Background(), testOauthAuthorizationUrl(issuer, ask), &FakeOauthConsent{User: testOauthUser})
		if err != nil {
			t.Fatal(err)
		}
		if redirect.PageStatus != http.StatusUnauthorized || redirect.PageError != refusal {
			t.Fatalf("an authorization at a client refused %s answered %+v", refusal, redirect)
		}
	}
	// served again, the grant still stands
	if err := issuer.RefuseClient(desktop.Id, ""); err != nil {
		t.Fatal(err)
	}
	if status, body := testOauthRefresh(t, issuer, desktop.Id, refreshToken); status != http.StatusOK {
		t.Fatalf("a refresh at a client served again answered %d: %v", status, body)
	}
	// a client the issuer never registered
	if status, body := testOauthRefresh(t, issuer, "unregistered", refreshToken); status != http.StatusUnauthorized || body["error"] != FakeOauthInvalidClient {
		t.Fatalf("an unregistered client answered %d: %v", status, body)
	}
	if err := issuer.RefuseClient(desktop.Id, "some_other_error"); !errors.Is(err, ErrFakeOauthArgs) {
		t.Fatalf("an unknown refusal answered %v", err)
	}

	// Entra's disabled application, with its code
	microsoft := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerMicrosoft})
	microsoftClient, _ := microsoft.Client(FakeOauthPlatformAny)
	_, tokens = testOauthConnect(t, microsoft, microsoftClient.Id, "http://127.0.0.1:50182/cb/microsoft", []string{"openid", "offline_access"}, &FakeOauthConsent{User: testOauthUser})
	if err := microsoft.RefuseClient(microsoftClient.Id, FakeOauthUnauthorizedClient); err != nil {
		t.Fatal(err)
	}
	status, body := testOauthRefresh(t, microsoft, microsoftClient.Id, tokens["refresh_token"].(string))
	errorCodes, _ := body["error_codes"].([]any)
	if status != http.StatusBadRequest || body["error"] != FakeOauthUnauthorizedClient || len(errorCodes) != 1 || errorCodes[0] != float64(7000112) {
		t.Fatalf("a disabled application answered %d: %v", status, body)
	}

	// a desktop client whose secret Google's token endpoint requires
	settings := DefaultFakeOauthIssuerSettings()
	settings.GoogleDesktopSecretRequired = true
	secretive := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle, Settings: settings})
	secretDesktop, _ := secretive.Client(FakeOauthPlatformDesktop)
	if secretDesktop.Secret == "" {
		t.Fatalf("the desktop client has no secret")
	}
	verifier, challenge := testOauthPkce("secret")
	secretAsk := &testOauthAsk{clientId: secretDesktop.Id, redirectUri: redirectUri, scopes: scopes, challenge: challenge, method: "S256"}
	redirect, err := secretive.SignIn(context.Background(), testOauthAuthorizationUrl(secretive, secretAsk), &FakeOauthConsent{User: testOauthUser})
	if err != nil {
		t.Fatal(err)
	}
	if status, body := testOauthExchange(t, secretive, secretDesktop.Id, redirect.Code, redirectUri, verifier); status != http.StatusUnauthorized || body["error"] != FakeOauthInvalidClient {
		t.Fatalf("an exchange without the secret answered %d: %v", status, body)
	}
	// the code was not spent by a request that failed its client's authentication
	request, _ := http.NewRequest(http.MethodPost, secretive.TokenEndpoint(), strings.NewReader(url.Values{"grant_type": {FakeOauthGrantAuthorizationCode}, "code": {redirect.Code}, "redirect_uri": {redirectUri}, "code_verifier": {verifier}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(secretDesktop.Id, secretDesktop.Secret)
	response, err := secretive.HttpClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("an exchange with the secret by basic answered %d", response.StatusCode)
	}
}

func TestFakeIssuerDeliversToTheLoopback(t *testing.T) {
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle})
	desktop, _ := issuer.Client(FakeOauthPlatformDesktop)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan url.Values, 4)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cb/google" {
			http.NotFound(w, r)
			return
		}
		received <- r.URL.Query()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, "<!doctype html><title>Connected</title><p>You can close this window.</p>")
	})}
	go server.Serve(listener)
	t.Cleanup(func() {
		server.Close()
	})
	redirectUri := "http://" + listener.Addr().String() + "/cb/google"
	verifier, challenge := testOauthPkce("loopback")
	ask := &testOauthAsk{clientId: desktop.Id, redirectUri: redirectUri, scopes: []string{"openid"}, challenge: challenge, method: "S256"}
	redirect, err := issuer.SignIn(context.Background(), testOauthAuthorizationUrl(issuer, ask), &FakeOauthConsent{User: testOauthUser})
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := issuer.Deliver(context.Background(), redirect)
	if err != nil {
		t.Fatal(err)
	}
	if delivery.Status != http.StatusOK || !strings.Contains(string(delivery.Body), "Connected") {
		t.Fatalf("the listener answered %d: %s", delivery.Status, delivery.Body)
	}
	select {
	case query := <-received:
		if query.Get("code") != redirect.Code || query.Get("state") != testOauthState || query.Get("iss") != issuer.Issuer() {
			t.Fatalf("the listener received %v", query)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the listener received nothing")
	}
	if status, body := testOauthExchange(t, issuer, desktop.Id, redirect.Code, redirectUri, verifier); status != http.StatusOK {
		t.Fatalf("the delivered code's exchange answered %d: %v", status, body)
	}
	// fragment mode puts the answer in the fragment, which SignIn reads
	ask.extra = url.Values{"response_mode": {"fragment"}}
	redirect, err = issuer.SignIn(context.Background(), testOauthAuthorizationUrl(issuer, ask), &FakeOauthConsent{User: testOauthUser})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(redirect.Url, redirectUri+"#") || redirect.Code == "" || redirect.State != testOauthState {
		t.Fatalf("a fragment redirect is %+v", redirect)
	}
	// a sign-in no person answers shows a page
	request, _ := http.NewRequest(http.MethodGet, testOauthAuthorizationUrl(issuer, ask), nil)
	response, err := issuer.HttpClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Fatalf("an unanswered sign-in answered %d", response.StatusCode)
	}
}

func TestFakeIssuerGranularConsentAndClaims(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle, Clock: clock})
	desktop, _ := issuer.Client(FakeOauthPlatformDesktop)
	redirectUri := "http://127.0.0.1:50191/cb/google"
	scopes := []string{"openid", "email", "calendar.events.owned", "calendar.calendarlist.readonly"}

	// a granular consent leaves a scope off: the token's scope says so, as does the log
	_, tokens := testOauthConnect(t, issuer, desktop.Id, redirectUri, scopes, &FakeOauthConsent{User: testOauthUser, Withheld: []string{"calendar.calendarlist.readonly"}})
	if tokens["scope"] != "openid email calendar.events.owned" {
		t.Fatalf("the granted scope is %v", tokens["scope"])
	}
	authorizations := issuer.Authorizations()
	if last := authorizations[len(authorizations)-1]; !slices.Equal(last.Granted, []string{"openid", "email", "calendar.events.owned"}) || last.User != testOauthUser {
		t.Fatalf("the authorization logged %+v", last)
	}
	// a person who leaves email off gets no email from userinfo
	_, tokens = testOauthConnect(t, issuer, desktop.Id, redirectUri, scopes, &FakeOauthConsent{User: testOauthUser, Withheld: []string{"email"}})
	if status, claims := testOauthGetJson(t, issuer, issuer.UserinfoEndpoint(), tokens["access_token"].(string)); status != http.StatusOK || claims["email"] != nil || claims["sub"] == nil {
		t.Fatalf("userinfo without email answered %d: %v", status, claims)
	}
	// the test's claims in place of the fake's, a nil removing one
	past := clock.Now().Add(-time.Hour).Unix()
	_, tokens = testOauthConnect(t, issuer, desktop.Id, redirectUri, scopes, &FakeOauthConsent{User: testOauthUser, IdTokenClaims: map[string]any{"nonce": nil, "aud": "another-client", "exp": past}})
	claims := testOauthClaims(t, issuer, tokens["id_token"])
	if claims["nonce"] != nil || claims["aud"] != "another-client" || claims["exp"] != float64(past) || claims["azp"] != desktop.Id {
		t.Fatalf("the replaced claims are %v", claims)
	}
	// another account signs in whatever the login_hint asks
	verifier, challenge := testOauthPkce("hint")
	ask := &testOauthAsk{clientId: desktop.Id, redirectUri: redirectUri, scopes: scopes, challenge: challenge, method: "S256", extra: url.Values{"login_hint": {testOauthUser + "@oauth.example"}}}
	redirect, err := issuer.SignIn(context.Background(), testOauthAuthorizationUrl(issuer, ask), &FakeOauthConsent{User: testOauthOther})
	if err != nil {
		t.Fatal(err)
	}
	status, body := testOauthExchange(t, issuer, desktop.Id, redirect.Code, redirectUri, verifier)
	other, _ := issuer.User(testOauthOther)
	if claims := testOauthClaims(t, issuer, body["id_token"]); status != http.StatusOK || claims["sub"] != other.Subject {
		t.Fatalf("the other account's exchange answered %d: %v", status, claims)
	}
	authorizations = issuer.Authorizations()
	if last := authorizations[len(authorizations)-1]; last.LoginHint != testOauthUser+"@oauth.example" || last.User != testOauthOther {
		t.Fatalf("the hinted authorization logged %+v", last)
	}
	// a refresh may narrow its scopes, never widen them
	status, body = testOauthPost(t, issuer, issuer.TokenEndpoint(), url.Values{"grant_type": {FakeOauthGrantRefreshToken}, "client_id": {desktop.Id}, "refresh_token": {body["refresh_token"].(string)}, "scope": {"openid"}})
	if status != http.StatusOK || body["scope"] != "openid" {
		t.Fatalf("a narrowed refresh answered %d: %v", status, body)
	}
}

func TestFakeIssuerTokensServeTheCalendar(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle, Clock: clock})
	calendar, err := NewFakeCalendarServer(&FakeCalendarServerArgs{Clock: clock, TokenCheck: issuer.CheckAccessToken})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(calendar.Close)
	if err := calendar.AddAccount(&FakeCalendarAccountArgs{Protocol: FakeCalendarGoogle, Name: testOauthUser}); err != nil {
		t.Fatal(err)
	}
	if _, err := calendar.AddCalendar(testOauthUser, &FakeCalendarArgs{Default: true}); err != nil {
		t.Fatal(err)
	}
	desktop, _ := issuer.Client(FakeOauthPlatformDesktop)
	_, tokens := testOauthConnect(t, issuer, desktop.Id, "http://127.0.0.1:50195/cb/google", []string{"openid", "email", "calendar.calendarlist.readonly"}, &FakeOauthConsent{User: testOauthUser})
	accessToken := tokens["access_token"].(string)
	calendarList := func() int {
		request, _ := http.NewRequest(http.MethodGet, calendar.GoogleApiBase()+"/users/me/calendarList", nil)
		request.Header.Set("Authorization", "Bearer "+accessToken)
		response, err := calendar.HttpClient().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		return response.StatusCode
	}
	if status := calendarList(); status != http.StatusOK {
		t.Fatalf("the calendar answered the issuer's token %d", status)
	}
	// revoked at the issuer, the token opens nothing
	if status, body := testOauthPost(t, issuer, issuer.RevocationEndpoint(), url.Values{"token": {tokens["refresh_token"].(string)}}); status != http.StatusOK {
		t.Fatalf("the revocation answered %d: %v", status, body)
	}
	if status := calendarList(); status != http.StatusUnauthorized {
		t.Fatalf("the calendar answered a revoked grant's token %d", status)
	}
	// and an expired one neither: a new grant's token, past its hour
	_, tokens = testOauthConnect(t, issuer, desktop.Id, "http://127.0.0.1:50195/cb/google", []string{"openid", "calendar.calendarlist.readonly"}, &FakeOauthConsent{User: testOauthUser})
	accessToken = tokens["access_token"].(string)
	if status := calendarList(); status != http.StatusOK {
		t.Fatalf("the calendar answered a fresh token %d", status)
	}
	clock.Advance(DefaultFakeOauthIssuerSettings().AccessTokenLife)
	if status := calendarList(); status != http.StatusUnauthorized {
		t.Fatalf("the calendar answered an expired token %d", status)
	}
	resourceChecks := 0
	for _, presentation := range issuer.Presentations() {
		if presentation.Endpoint == FakeOauthEndpointResource {
			resourceChecks += 1
		}
	}
	if resourceChecks != 4 {
		t.Fatalf("%d checks by the calendar", resourceChecks)
	}
}

func TestFakeGoogleAndroidAuthorization(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle, Clock: clock})
	scopes := []string{"openid", "email", "calendar.events.owned"}

	// the consent shows for scopes not yet granted; backing out grants nothing
	answer, err := issuer.AuthorizeAndroid(&FakeGoogleAndroidRequest{User: testOauthUser, Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	if !answer.ConsentShown || answer.Granted || answer.AccessToken != "" {
		t.Fatalf("an unanswered consent answered %+v", answer)
	}
	answer, err = issuer.AuthorizeAndroid(&FakeGoogleAndroidRequest{User: testOauthUser, Scopes: scopes, Consent: true})
	if err != nil {
		t.Fatal(err)
	}
	if !answer.ConsentShown || !answer.Granted || answer.AccessToken == "" || !slices.Equal(answer.Scopes, scopes) || !answer.ExpiresAt.Equal(clock.Now().Add(time.Hour)) {
		t.Fatalf("an allowed consent answered %+v", answer)
	}
	// granted once, asked again without a consent
	again, err := issuer.AuthorizeAndroid(&FakeGoogleAndroidRequest{User: testOauthUser, Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	if again.ConsentShown || !again.Granted || again.AccessToken == answer.AccessToken {
		t.Fatalf("a granted ask answered %+v", again)
	}
	// no refresh token: the grant holds none, and userinfo names the account the result does not
	grant, _ := issuer.Grant(again.AccessToken)
	user, _ := issuer.User(testOauthUser)
	if grant.RefreshToken != "" || grant.Platform != FakeOauthPlatformAndroid || grant.User != testOauthUser {
		t.Fatalf("the android grant is %+v", grant)
	}
	if status, claims := testOauthGetJson(t, issuer, issuer.UserinfoEndpoint(), again.AccessToken); status != http.StatusOK || claims["sub"] != user.Subject {
		t.Fatalf("userinfo answered %d: %v", status, claims)
	}
	// revokeAccess() ends it: its tokens open nothing, and the consent shows again
	if err := issuer.RevokeAndroidAccess(testOauthUser); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := issuer.CheckAccessToken(again.AccessToken); ok {
		t.Fatalf("a revoked android token still opens")
	}
	answer, err = issuer.AuthorizeAndroid(&FakeGoogleAndroidRequest{User: testOauthUser, Scopes: scopes, Consent: true, Withheld: []string{"calendar.events.owned"}})
	if err != nil {
		t.Fatal(err)
	}
	if !answer.ConsentShown || !slices.Equal(answer.Scopes, []string{"openid", "email"}) {
		t.Fatalf("after revokeAccess() an ask answered %+v", answer)
	}
	// Google's alone
	microsoft := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerMicrosoft})
	if _, err := microsoft.AuthorizeAndroid(&FakeGoogleAndroidRequest{User: testOauthUser, Scopes: scopes, Consent: true}); !errors.Is(err, ErrFakeOauthMode) {
		t.Fatalf("a microsoft issuer's AuthorizeAndroid answered %v", err)
	}
}

func TestFakeGoogleIssuerLimitsAndLapses(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := DefaultFakeOauthIssuerSettings()
	settings.GoogleRefreshTokenMaxCount = 2
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle, Clock: clock, Settings: settings})
	desktop, _ := issuer.Client(FakeOauthPlatformDesktop)
	redirectUri := "http://127.0.0.1:50197/cb/google"
	refreshTokens := []string{}
	for range 3 {
		_, tokens := testOauthConnect(t, issuer, desktop.Id, redirectUri, []string{"openid"}, &FakeOauthConsent{User: testOauthUser})
		refreshTokens = append(refreshTokens, tokens["refresh_token"].(string))
	}
	// the third ended the oldest without warning
	if grant, _ := issuer.Grant(refreshTokens[0]); !grant.Ended || grant.EndReason != FakeOauthGrantTokenLimit {
		t.Fatalf("the oldest grant is %+v", grant)
	}
	if status, _ := testOauthRefresh(t, issuer, desktop.Id, refreshTokens[0]); status != http.StatusBadRequest {
		t.Fatalf("the oldest token answered %d", status)
	}
	// another account's tokens count apart
	if _, tokens := testOauthConnect(t, issuer, desktop.Id, redirectUri, []string{"openid"}, &FakeOauthConsent{User: testOauthOther}); tokens["refresh_token"] == nil {
		t.Fatalf("no refresh token for the other account")
	}
	if grant, _ := issuer.Grant(refreshTokens[1]); grant.Ended {
		t.Fatalf("another account's token ended %+v", grant)
	}
	// six months unused, a token lapses; one used meanwhile does not
	clock.Advance(settings.GoogleRefreshTokenIdleLife - time.Hour)
	if status, _ := testOauthRefresh(t, issuer, desktop.Id, refreshTokens[2]); status != http.StatusOK {
		t.Fatalf("a token used within six months answered %d", status)
	}
	clock.Advance(time.Hour)
	if status, _ := testOauthRefresh(t, issuer, desktop.Id, refreshTokens[1]); status != http.StatusBadRequest {
		t.Fatalf("a token unused six months answered %d", status)
	}
	if grant, _ := issuer.Grant(refreshTokens[1]); !grant.Ended || grant.EndReason != FakeOauthGrantIdle {
		t.Fatalf("the unused grant is %+v", grant)
	}
	// revocation: a live token ends its grant; a token Google does not know answers 400, where RFC 7009 has 200
	if status, _ := testOauthPost(t, issuer, issuer.RevocationEndpoint(), url.Values{"token": {refreshTokens[2]}}); status != http.StatusOK {
		t.Fatalf("a revocation answered %d", status)
	}
	if grant, _ := issuer.Grant(refreshTokens[2]); !grant.Ended || grant.EndReason != FakeOauthGrantRevoked {
		t.Fatalf("the revoked grant is %+v", grant)
	}
	if status, body := testOauthPost(t, issuer, issuer.RevocationEndpoint(), url.Values{"token": {"never-issued"}}); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidToken {
		t.Fatalf("an unknown token's revocation answered %d: %v", status, body)
	}
	strict := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict, Clock: clock})
	if status, _ := testOauthPost(t, strict, strict.RevocationEndpoint(), url.Values{"token": {"never-issued"}}); status != http.StatusOK {
		t.Fatalf("a strict issuer's revocation of an unknown token answered %d", status)
	}
	// and EndGrant ends one as the provider would
	strictClient, _ := strict.Client(FakeOauthPlatformAny)
	_, tokens := testOauthConnect(t, strict, strictClient.Id, "http://127.0.0.1:50198/cb/own", []string{"openid"}, &FakeOauthConsent{User: testOauthUser})
	if err := strict.EndGrant(tokens["access_token"].(string)); err != nil {
		t.Fatal(err)
	}
	if status, body := testOauthRefresh(t, strict, strictClient.Id, tokens["refresh_token"].(string)); status != http.StatusBadRequest || body["error"] != FakeOauthInvalidGrant {
		t.Fatalf("a refresh of a grant the provider ended answered %d: %v", status, body)
	}
}

func TestFakeOauthIssuerArgs(t *testing.T) {
	for _, args := range []*FakeOauthIssuerArgs{
		nil,
		{Mode: "keycloak"},
		{Mode: FakeOauthIssuerGoogle, Host: "idp.oauth.example"},
		{Mode: FakeOauthIssuerStrict, Host: "idp.oauth.invalid"},
		{Mode: FakeOauthIssuerStrict, Rotation: "sometimes"},
	} {
		if issuer, err := NewFakeOauthIssuer(args); !errors.Is(err, ErrFakeOauthArgs) {
			if issuer != nil {
				issuer.Close()
			}
			t.Fatalf("args %+v answered %v", args, err)
		}
	}
	first := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict})
	if _, err := NewFakeOauthIssuer(&FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict, Beside: first}); !errors.Is(err, ErrFakeOauthArgs) {
		t.Fatalf("a second issuer on the same host answered %v", err)
	}
	if err := first.AddUser(&FakeOauthUserArgs{Name: testOauthUser}); !errors.Is(err, ErrFakeOauthExists) {
		t.Fatalf("a second user of one name answered %v", err)
	}
	if err := first.AddUser(&FakeOauthUserArgs{Name: "Upper Case"}); !errors.Is(err, ErrFakeOauthArgs) {
		t.Fatalf("a name outside the pattern answered %v", err)
	}
	if _, err := first.SignIn(context.Background(), first.AuthorizationEndpoint(), &FakeOauthConsent{User: "nobody"}); !errors.Is(err, ErrFakeOauthUnknown) {
		t.Fatalf("a sign-in as nobody answered %v", err)
	}
	if _, err := first.SignIn(context.Background(), "https://elsewhere.example/authorize", &FakeOauthConsent{User: testOauthUser}); !errors.Is(err, ErrFakeOauthArgs) {
		t.Fatalf("a sign-in at another host answered %v", err)
	}
	// a person's own issuer that rotates not at all, and one whose discovery offers no S256
	plain := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict, Host: "plain.oauth.example", Rotation: FakeOauthRotationNone, Discovery: map[string]any{"code_challenge_methods_supported": nil}})
	if status, document := testOauthGetJson(t, plain, plain.DiscoveryUrl(), ""); status != http.StatusOK || document["code_challenge_methods_supported"] != nil || document["issuer"] != plain.Issuer() {
		t.Fatalf("the plain issuer's discovery answered %d: %v", status, document)
	}
	plainClient, _ := plain.Client(FakeOauthPlatformAny)
	_, tokens := testOauthConnect(t, plain, plainClient.Id, "http://127.0.0.1:50199/cb/own", []string{"openid", "profile"}, &FakeOauthConsent{User: testOauthUser})
	if status, body := testOauthRefresh(t, plain, plainClient.Id, tokens["refresh_token"].(string)); status != http.StatusOK || body["refresh_token"] != nil {
		t.Fatalf("a refresh at a non-rotating issuer answered %d: %v", status, body)
	}
	if status, body := testOauthRefresh(t, plain, plainClient.Id, tokens["refresh_token"].(string)); status != http.StatusOK {
		t.Fatalf("a second refresh at a non-rotating issuer answered %d: %v", status, body)
	}
	if claims := testOauthClaims(t, plain, tokens["id_token"]); claims["preferred_username"] != testOauthUser || claims["typ"] != "ID" || claims["azp"] != plainClient.Id {
		t.Fatalf("a person's own issuer's claims are %v", claims)
	}
	// an issuer that is no OpenID provider: RFC 8414's metadata in place of discovery, no userinfo, no ID token
	oauthOnly := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict, Host: "forge.oauth.example", OauthOnly: true})
	if status, metadata := testOauthGetJson(t, oauthOnly, oauthOnly.MetadataUrl(), ""); status != http.StatusOK || metadata["issuer"] != oauthOnly.Issuer() || metadata["userinfo_endpoint"] != nil || metadata["token_endpoint"] != oauthOnly.TokenEndpoint() {
		t.Fatalf("RFC 8414's metadata answered %d: %v", status, metadata)
	}
	if status, _ := testOauthGetJson(t, oauthOnly, oauthOnly.DiscoveryUrl(), ""); status != http.StatusNotFound {
		t.Fatalf("an OAuth-only issuer's discovery answered %d", status)
	}
	if status, _ := testOauthGetJson(t, plain, plain.MetadataUrl(), ""); status != http.StatusNotFound {
		t.Fatalf("an OpenID provider's RFC 8414 metadata answered %d", status)
	}
	oauthOnlyClient, _ := oauthOnly.Client(FakeOauthPlatformAny)
	_, tokens = testOauthConnect(t, oauthOnly, oauthOnlyClient.Id, "http://127.0.0.1:50200/cb/own", []string{"openid", "profile"}, &FakeOauthConsent{User: testOauthUser})
	if tokens["id_token"] != nil || tokens["access_token"] == nil {
		t.Fatalf("an OAuth-only issuer's exchange answered %v", tokens)
	}
	if status, _ := testOauthGetJson(t, oauthOnly, oauthOnly.UserinfoEndpoint(), tokens["access_token"].(string)); status != http.StatusNotFound {
		t.Fatalf("an OAuth-only issuer's userinfo answered %d", status)
	}
	if _, err := NewFakeOauthIssuer(&FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle, OauthOnly: true}); !errors.Is(err, ErrFakeOauthArgs) {
		t.Fatalf("a google issuer that is no OpenID provider answered %v", err)
	}
	degenerate := DefaultFakeOauthIssuerSettings()
	degenerate.TokenByteCount = 0
	if _, err := NewFakeOauthIssuer(&FakeOauthIssuerArgs{Mode: FakeOauthIssuerStrict, Settings: degenerate}); !errors.Is(err, ErrFakeOauthArgs) {
		t.Fatalf("settings drawing empty tokens answered %v", err)
	}
	// the JWKS publishes the key ID tokens verify under
	status, jwks := testOauthGetJson(t, plain, plain.JwksUri(), "")
	keys, _ := jwks["keys"].([]any)
	if status != http.StatusOK || len(keys) != 1 {
		t.Fatalf("the JWKS answered %d: %v", status, jwks)
	}
	_, keyId := plain.SigningKey()
	if key, _ := keys[0].(map[string]any); key["kid"] != keyId || key["crv"] != "P-256" || key["alg"] != "ES256" {
		t.Fatalf("the JWK is %v", key)
	}
}

func TestFakeOauthEgressCarriesTheExchange(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	issuer := newTestOauthIssuer(t, &FakeOauthIssuerArgs{Mode: FakeOauthIssuerGoogle, Clock: clock})
	egress, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{Dialer: issuer.Egress(), RootCAs: issuer.RootCAs(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	policy := &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressAuto}
	hosts := []*sidecar.ServiceEgressHost{{Name: FakeGoogleOauthHost, Port: 443}}
	post := func(session *sidecar.ServiceEgressSession, form url.Values) (int, map[string]any) {
		request, err := http.NewRequest(http.MethodPost, issuer.TokenEndpoint(), strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := session.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body := map[string]any{}
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, body
	}

	// a code's exchange through CONN's egress: one exit drawn under auto, the token host resolved through it
	session, err := egress.Session(&sidecar.ServiceEgressSessionArgs{Policy: policy, Hosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		session.Close()
	})
	desktop, _ := issuer.Client(FakeOauthPlatformDesktop)
	redirectUri := "http://127.0.0.1:50201/cb/google"
	verifier, challenge := testOauthPkce("egress")
	redirect, err := issuer.SignIn(context.Background(), testOauthAuthorizationUrl(issuer, &testOauthAsk{clientId: desktop.Id, redirectUri: redirectUri, scopes: []string{"openid"}, challenge: challenge, method: "S256"}), &FakeOauthConsent{User: testOauthUser})
	if err != nil {
		t.Fatal(err)
	}
	status, body := post(session, url.Values{"grant_type": {FakeOauthGrantAuthorizationCode}, "client_id": {desktop.Id}, "code": {redirect.Code}, "redirect_uri": {redirectUri}, "code_verifier": {verifier}})
	if status != http.StatusOK || body["refresh_token"] == nil {
		t.Fatalf("the exchange through the egress answered %d: %v", status, body)
	}
	exit := session.Exit()
	windows := issuer.Egress().Windows()
	if exit == nil || len(windows) != 1 || windows[0].Egress != sidecar.AclComputeEgressAuto || windows[0].ClientId != exit.ClientId || !slices.Equal(windows[0].Lookups, []string{FakeGoogleOauthHost}) {
		t.Fatalf("the exit is %+v and the windows %+v", exit, windows)
	}

	// the exit leaves: a session that keeps it replaces it, writing the next before its refresh leaves
	issuer.Egress().ExitLeaves(exit.ClientId)
	keptExits := make(chan *sidecar.ServiceExit, 4)
	refreshSession, err := egress.Session(&sidecar.ServiceEgressSessionArgs{
		Policy: policy,
		Route:  &sidecar.ServiceRoute{Egress: sidecar.AclComputeEgressAuto, Exit: exit},
		Hosts:  hosts,
		KeepExit: func(ctx context.Context, previous *sidecar.ServiceExit, next *sidecar.ServiceExit) (*sidecar.ServiceExit, error) {
			keptExits <- next
			return next, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		refreshSession.Close()
	})
	if status, body := post(refreshSession, testOauthRefreshForm(desktop.Id, body["refresh_token"].(string))); status != http.StatusOK {
		t.Fatalf("the refresh through a replaced exit answered %d: %v", status, body)
	}
	select {
	case next := <-keptExits:
		if next.ClientId == exit.ClientId || len(next.Changes) != 1 || next.Changes[0].Reason != sidecar.ServiceExitReasonGone {
			t.Fatalf("the replacing exit is %+v", next)
		}
	default:
		t.Fatalf("no replacing exit was written")
	}
	windows = issuer.Egress().Windows()
	if len(windows) != 2 || !slices.Contains(windows[1].Exclude, exit.ClientId) || windows[1].ClientId == exit.ClientId {
		t.Fatalf("after the exit left the windows are %+v", windows)
	}
	// a window resolves nothing the listener does not serve, and dials only the address it answered
	window, err := issuer.Egress().Session(context.Background(), &sidecar.ServiceEgressDialArgs{Egress: sidecar.AclComputeEgressDirect})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := window.Resolve(context.Background(), "elsewhere.example"); !errors.Is(err, ErrFakeHostUnserved) {
		t.Fatalf("an unserved host resolved: %v", err)
	}
	if _, err := window.DialPinned(context.Background(), FakeGoogleOauthHost, 443, nil); !errors.Is(err, sidecar.ErrServiceEgressAddressRefused) {
		t.Fatalf("a dial to no checked address answered %v", err)
	}
}
