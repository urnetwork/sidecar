//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Google sign-in for setup (DESIGN-COMPUTE.md §11.3's setup sign-in, §25.5's flow; DESIGN-UI CL2; STORAGE-814 T66): the
// person's own Google sign-in on this device for the cloud-platform scope, which making the stack's IAM and workload
// identity needs and no narrower scope covers. It reuses connect's pieces (CONN-M13-05): the request's PKCE S256
// verifier and single-use state (ConnectRequest), and on a desktop the loopback on 127.0.0.1 (ConnectLoopback); an app
// hands its own callback instead.
//
//	request    response_type code, the one scope, access_type online so Google issues no refresh token, and no
//	           include_granted_scopes, so nothing the person granted another client rides along
//	redirect   its scheme, host and path the flow's own; state compared in constant time and spent at the first
//	           redirect, whatever it holds; RFC 9207's iss required and Google's, since Google sends it; an error ends
//	           the sign-in naming its code alone
//	exchange   the code, the verifier and the redirect at Google's token endpoint, from this device
//	browser    ur.io's page can keep no client's secret, which Google asks of a web application for a code. So it asks
//	           for what Google documents for one without a server: response_type token, and the token comes in the
//	           fragment of the redirect, which no server is sent. No code and no refresh token are made. State, issuer,
//	           scope and the token's place are as below. The browser keeps that address in its history, so the token
//	           is ended at Google once the setup needs it no more (cloud_gcp_revoke.go). The page around it sees the
//	           state, so a script there could send another account's token back: this sign-in asks for the account's
//	           address too (openid, email), and the key origin's sheet names it before anything is made (cloud_confirm.go).
//	           One that Google doesn't tell, or hasn't confirmed, ends the sign-in
//	token      held in memory alone (cloudGcpSetupToken) until setup ends or it lapses, never saved, never in the
//	           kept credential, a record, a log line, an event or an error; a refresh token Google sends anyway is
//	           cleared unread; an answer that does not grant cloud-platform is refused
//
// After the sign-in the person picks the project (projects) and sees whether billing is on there (billingEnabled),
// both read with the setup token. A sign-in's methods are safe for concurrent use; stateLock guards its single use.

package sidecar

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The service id a desktop sign-in's loopback path names: /cb/gcp.
const cloudGcpLoopbackService = "gcp"

// One setup sign-in, from its authorization url to its token.
type cloudGcpSignIn struct {
	api     *cloudGcpApi
	oauth   *OauthSettings
	request *ConnectRequest
	// The desktop's loopback, nil where the app hands the redirect.
	loopback *ConnectLoopback
	// A page's, whose redirect brings the token itself (the file's header).
	browser          bool
	redirectUri      string
	authorizationUrl string

	stateLock sync.Mutex
	spent     bool
}

// Begins a sign-in. redirectUri is the app's own callback, or "" for the desktop loopback, which listens at once until
// close. A page's has no loopback.
func newCloudGcpSignIn(api *cloudGcpApi, oauth *OauthSettings, redirectUri string, browser bool) (*cloudGcpSignIn, error) {
	if oauth == nil {
		oauth = DefaultOauthSettings()
	}
	if !api.settings.signsIn(browser) {
		return nil, fmt.Errorf("%w: no oauth client in this build", errCloudGcpSettings)
	}
	authorize, err := api.endpoint(CloudGcpServiceOauthAuthorize)
	if err != nil {
		return nil, err
	}
	if _, err := api.endpoint(CloudGcpServiceOauthToken); err != nil {
		return nil, err
	}
	request, err := newConnectRequest(oauth, api.clock.Now())
	if err != nil {
		return nil, err
	}
	signIn := &cloudGcpSignIn{api: api, oauth: oauth, request: request, browser: browser, redirectUri: redirectUri}
	if redirectUri == "" && !browser {
		loopback, err := NewConnectLoopback(cloudGcpLoopbackService, oauth)
		if err != nil {
			request.clear()
			return nil, err
		}
		signIn.loopback = loopback
		signIn.redirectUri = loopback.RedirectUri()
	} else if parsed, err := url.Parse(redirectUri); err != nil || parsed.Scheme == "" || parsed.RawQuery != "" ||
		parsed.Fragment != "" {
		request.clear()
		return nil, fmt.Errorf("%w: the app's callback does not read", errCloudGcpSettings)
	}
	query := url.Values{}
	query.Set("client_id", api.settings.oauthClientId(browser))
	query.Set("redirect_uri", signIn.redirectUri)
	query.Set("scope", cloudGcpScopeCloudPlatform)
	query.Set("state", request.State())
	if browser {
		query.Set("scope", cloudGcpBrowserScopes)
		query.Set("response_type", "token")
	} else {
		query.Set("response_type", "code")
		query.Set("code_challenge", request.Challenge())
		query.Set("code_challenge_method", "S256")
		query.Set("access_type", "online")
	}
	signIn.authorizationUrl = authorize + "/o/oauth2/v2/auth?" + query.Encode()
	return signIn, nil
}

// The url the person opens in the system browser.
func (self *cloudGcpSignIn) AuthorizationUrl() string {
	return self.authorizationUrl
}

// The redirect the loopback took, once; nil without a loopback.
func (self *cloudGcpSignIn) Taken() <-chan *url.URL {
	if self.loopback == nil {
		return nil
	}
	return self.loopback.Taken()
}

// Ends the sign-in: its loopback and its verifier.
func (self *cloudGcpSignIn) close() {
	if self.loopback != nil {
		self.loopback.Close()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.spent = true
	self.request.clear()
}

// What Google answers a sign-in with: its token endpoint's JSON, or a page's redirect.
type cloudGcpSignInToken struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
}

// Takes the redirect (the file's header) and exchanges its code for the setup token, which a page's brings itself. The sign-in is spent by the
// first redirect, whatever it holds.
func (self *cloudGcpSignIn) complete(ctx context.Context, redirectUrl string) (*cloudGcpSetupToken, error) {
	spent := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		spent := self.spent
		self.spent = true
		return spent
	}()
	if spent {
		return nil, fmt.Errorf("%w: the sign-in was used", errCloudGcpSignIn)
	}
	defer self.request.clear()
	if !self.api.clock.Now().Before(self.request.ExpiresAt()) {
		return nil, fmt.Errorf("%w: the sign-in lapsed", errCloudGcpSignIn)
	}
	redirect, err := url.Parse(redirectUrl)
	expected, expectedErr := url.Parse(self.redirectUri)
	if err != nil || expectedErr != nil || redirect.Scheme != expected.Scheme || redirect.Host != expected.Host ||
		redirect.Path != expected.Path {
		return nil, fmt.Errorf("%w: the redirect is not this sign-in's", errCloudGcpSignIn)
	}
	query := redirect.Query()
	if self.browser {
		// as it came, since a parsed fragment is decoded once already
		_, fragment, _ := strings.Cut(redirectUrl, "#")
		values, err := url.ParseQuery(fragment)
		if err != nil || redirect.RawQuery != "" {
			return nil, fmt.Errorf("%w: the redirect's values are not in its fragment", errCloudGcpSignIn)
		}
		query = values
	}
	state := query.Get("state")
	if subtle.ConstantTimeCompare([]byte(state), []byte(self.request.State())) != 1 {
		return nil, fmt.Errorf("%w: the redirect's state is not this sign-in's", errCloudGcpSignIn)
	}
	// Google documents no iss for a page's token, so there only another's is refused. The state alone binds it: this
	// flow asks one issuer
	if issuer := self.api.settings.OauthIssuer; issuer == "" || query.Get("iss") != issuer && (!self.browser || query.Has("iss")) {
		return nil, fmt.Errorf("%w: the redirect is not Google's", errCloudGcpSignIn)
	}
	if code := query.Get("error"); code != "" {
		if !cloudGcpIsOauthErrorCode(code) {
			code = "error"
		}
		return nil, fmt.Errorf("%w: google answered %s", errCloudGcpSignIn, code)
	}
	read := &cloudGcpSignInToken{}
	if self.browser {
		read.AccessToken, read.TokenType, read.Scope = query.Get("access_token"), query.Get("token_type"), query.Get("scope")
		read.ExpiresIn, _ = strconv.ParseInt(query.Get("expires_in"), 10, 64)
		if !query.Has("scope") {
			// RFC 6749 section 4.2.2: left out only where it is what was asked
			read.Scope = cloudGcpScopeCloudPlatform
		}
	} else if err := self.exchange(ctx, query.Get("code"), read); err != nil {
		return nil, err
	}
	// a refresh token is never asked for and never kept
	read.RefreshToken = ""
	if read.AccessToken == "" || !strings.EqualFold(read.TokenType, "bearer") || read.ExpiresIn <= 0 {
		return nil, fmt.Errorf("%w: google's answer holds no token", errCloudGcpSignIn)
	}
	if !slices.Contains(strings.Fields(read.Scope), cloudGcpScopeCloudPlatform) {
		return nil, fmt.Errorf("%w: the person did not grant cloud-platform", errCloudGcpSignIn)
	}
	token := []byte(read.AccessToken)
	testHookSecret(cloudGcpSetupTokenSecretKind, token)
	lifetime := self.oauth.AccessTokenMaxAge
	if read.ExpiresIn <= int64(lifetime/time.Second) {
		lifetime = time.Duration(read.ExpiresIn) * time.Second
	}
	now := self.api.clock.Now()
	setup := &cloudGcpSetupToken{token: token, expiresAt: now.Add(lifetime), usedAt: now}
	// The person can put the app away after choosing a project. Expiry needs no further adapter call.
	stop := self.api.clock.AfterFunc(lifetime, setup.erase)
	setup.stateLock.Lock()
	setup.stop = stop
	setup.stateLock.Unlock()
	return setup, nil
}

// Exchanges the redirect's code at Google's token endpoint, into read.
func (self *cloudGcpSignIn) exchange(ctx context.Context, code string, read *cloudGcpSignInToken) error {
	if code == "" {
		return fmt.Errorf("%w: the redirect holds no code", errCloudGcpSignIn)
	}
	codeBytes := []byte(code)
	testHookSecret(connectCodeSecretKind, codeBytes)
	defer clear(codeBytes)
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", string(self.request.verifier))
	form.Set("redirect_uri", self.redirectUri)
	form.Set("client_id", self.api.settings.OauthClientId)
	if self.api.settings.OauthClientSecret != "" {
		form.Set("client_secret", self.api.settings.OauthClientSecret)
	}
	err := self.api.call(ctx, nil, http.MethodPost, CloudGcpServiceOauthToken, "/token", form, read)
	if errors.Is(err, errCloudGcpRefused) || errors.Is(err, errCloudGcpDenied) {
		return fmt.Errorf("%w: google refused the code", errCloudGcpSignIn)
	}
	return err
}

// The longest address of an account that is taken (RFC 5321's path).
const cloudGcpPersonMaxByteCount = 254

// The address of the account that token is of, as Google confirmed it to be that person's.
func (self *cloudGcpApi) person(ctx context.Context, token []byte) (string, error) {
	read := &struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}{}
	err := self.call(ctx, token, http.MethodGet, CloudGcpServiceOpenidConnect, "/v1/userinfo", nil, read)
	if err != nil && !errors.Is(err, errCloudGcpDenied) {
		return "", cloudGcpEngineError(err)
	}
	printable := func(letter rune) bool { return ' ' < letter && letter != 0x7f }
	if err != nil || read.Email == "" || !read.EmailVerified || cloudGcpPersonMaxByteCount < len(read.Email) ||
		strings.ContainsFunc(read.Email, func(letter rune) bool { return !printable(letter) }) {
		return "", cloudRefusal(CloudCodeSignIn, "Google didn't say whose account this is: sign in again and let Google share its email address")
	}
	return read.Email, nil
}

// Whether code reads as an OAuth error code (RFC 6749 section 4.1.2.1's set), so nothing else is shown.
func cloudGcpIsOauthErrorCode(code string) bool {
	if code == "" || 64 < len(code) {
		return false
	}
	for _, letter := range code {
		if (letter < 'a' || 'z' < letter) && letter != '_' {
			return false
		}
	}
	return true
}

// The setup token, in memory alone (the file's header). Safe for concurrent use.
type cloudGcpSetupToken struct {
	stateLock sync.Mutex
	token     []byte
	expiresAt time.Time
	stop      func() bool
	// no act gets it any more, and Google is to end it (cloud_gcp_revoke.go)
	ended bool
	// when its last act ended, or it came
	usedAt time.Time
}

// A copy of the token, refused once it lapsed or was erased.
func (self *cloudGcpSetupToken) use(now time.Time) ([]byte, error) {
	if self == nil {
		return nil, fmt.Errorf("%w: no sign-in", errCloudGcpSignIn)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.token == nil || self.ended || !now.Before(self.expiresAt) {
		return nil, fmt.Errorf("%w: the sign-in lapsed", errCloudGcpSignIn)
	}
	return append([]byte{}, self.token...), nil
}

// Zeroes the token, as setup's end does.
func (self *cloudGcpSetupToken) erase() {
	if self == nil {
		return
	}
	stop := func() func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		clear(self.token)
		self.token = nil
		stop := self.stop
		self.stop = nil
		return stop
	}()
	if stop != nil {
		stop()
	}
}

// A project the person may pick, as Resource Manager lists it.
type cloudGcpProject struct {
	ProjectId     string `json:"projectId"`
	ProjectNumber string `json:"-"`
	DisplayName   string `json:"displayName"`
}

// The active projects the setup token reaches, at most ProjectListMaxCount, for the person to pick one.
func (self *cloudGcpApi) projects(ctx context.Context, token []byte) ([]*cloudGcpProject, error) {
	projects := []*cloudGcpProject{}
	pageToken := ""
	for range self.settings.ListPageMaxCount {
		query := url.Values{}
		query.Set("query", "state:ACTIVE")
		if pageToken != "" {
			query.Set("pageToken", pageToken)
		}
		page := &struct {
			Projects []struct {
				Name        string `json:"name"`
				ProjectId   string `json:"projectId"`
				DisplayName string `json:"displayName"`
				State       string `json:"state"`
			} `json:"projects"`
			NextPageToken string `json:"nextPageToken"`
		}{}
		if err := self.call(ctx, token, http.MethodGet, CloudGcpServiceResourceManager, "/v3/projects:search?"+query.Encode(),
			nil, page); err != nil {
			return nil, err
		}
		for _, project := range page.Projects {
			number, ok := strings.CutPrefix(project.Name, "projects/")
			if !ok || project.ProjectId == "" || project.State != "ACTIVE" {
				continue
			}
			if self.settings.ProjectListMaxCount <= len(projects) {
				return nil, fmt.Errorf("%w: past %d projects", errCloudGcpResponse, self.settings.ProjectListMaxCount)
			}
			projects = append(projects, &cloudGcpProject{
				ProjectId: project.ProjectId, ProjectNumber: number, DisplayName: project.DisplayName,
			})
		}
		if page.NextPageToken == "" {
			return projects, nil
		}
		pageToken = page.NextPageToken
	}
	return nil, fmt.Errorf("%w: past %d pages", errCloudGcpResponse, self.settings.ListPageMaxCount)
}

// Whether billing is on for project, which a VM needs; CL2 shows it before create.
func (self *cloudGcpApi) billingEnabled(ctx context.Context, token []byte, project string) (bool, error) {
	read := &struct {
		BillingEnabled bool `json:"billingEnabled"`
	}{}
	path := "/v1/projects/" + url.PathEscape(project) + "/billingInfo"
	if err := self.call(ctx, token, http.MethodGet, CloudGcpServiceCloudBilling, path, nil, read); err != nil {
		return false, err
	}
	return read.BillingEnabled, nil
}

// Whether the token is held and has not lapsed at now.
func (self *cloudGcpSetupToken) live(now time.Time) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.token != nil && !self.ended && now.Before(self.expiresAt)
}
