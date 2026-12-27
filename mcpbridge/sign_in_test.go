package mcpbridge

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The enclave's own sign-in, as a person's computer serves it: a code for the client that asked, with its PKCE verifier,
// and refresh tokens that are good once.
type testSignIn struct {
	stateLock sync.Mutex
	challenge string
	redirect  string
	refresh   string
	// each token request's form
	asked []url.Values
	// in place of the token endpoint's own answer
	answer func(w http.ResponseWriter) bool
	// an address in the metadata that isn't the enclave's
	tokenEndpoint string
}

func (self *testSignIn) serve(w http.ResponseWriter, r *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	origin := "https://" + testInnerName
	answer := func(status int, value map[string]any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(value)
	}
	switch r.URL.Path {
	case signInMetadataPath:
		tokenEndpoint := origin + "/token"
		if self.tokenEndpoint != "" {
			tokenEndpoint = self.tokenEndpoint
		}
		answer(http.StatusOK, map[string]any{"issuer": origin, "authorization_endpoint": origin + "/authorize",
			"token_endpoint": tokenEndpoint, "registration_endpoint": origin + "/register"})
	case "/register":
		record := struct {
			Name      string   `json:"client_name"`
			Redirects []string `json:"redirect_uris"`
		}{}
		json.NewDecoder(r.Body).Decode(&record)
		if record.Name != "ur on a computer" || len(record.Redirects) != 1 {
			answer(http.StatusBadRequest, map[string]any{"error": "invalid_client_metadata"})
			return
		}
		self.redirect = record.Redirects[0]
		answer(http.StatusCreated, map[string]any{"client_id": "client-1"})
	case "/token":
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		self.asked = append(self.asked, form)
		if self.answer != nil && self.answer(w) {
			return
		}
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		good := form.Get("client_id") == "client-1" && form.Get("resource") == origin+"/mcp"
		switch form.Get("grant_type") {
		case "authorization_code":
			good = good && form.Get("code") == "code-1" && form.Get("redirect_uri") == self.redirect &&
				base64.RawURLEncoding.EncodeToString(sum[:]) == self.challenge
		case "refresh_token":
			good = good && form.Get("refresh_token") == self.refresh
		default:
			good = false
		}
		if !good {
			answer(http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
		self.refresh += "+"
		answer(http.StatusOK, map[string]any{"access_token": "access" + self.refresh, "token_type": "Bearer", "expires_in": 3600, "refresh_token": self.refresh})
	default:
		http.NotFound(w, r)
	}
}

// Checks the fake enclave and answers its carrier, with signIn behind its other addresses.
func (self *testSignIn) carrier(t *testing.T) *Carrier {
	t.Helper()
	enclave := newTestEnclave(t, true)
	inner := enclave.server.Config.Handler
	enclave.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == AttestationPath || r.URL.Path == "/mcp" {
			inner.ServeHTTP(w, r)
			return
		}
		self.serve(w, r)
	})
	carrier, err := enclave.bridge(false).Check(t.Context(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return carrier
}

const testSignInRedirect = "http://127.0.0.1:17000/callback"

// The whole sign-in over the checked connection: the page has PKCE, a state and the enclave as the resource; a return with
// another state changes nothing, a no is a no, the code is changed once, and a refresh token gives the next one.
func TestSignInAtTheEnclave(t *testing.T) {
	enclave := &testSignIn{refresh: "refresh"}
	carrier := enclave.carrier(t)
	attempt, err := carrier.SignInStart(t.Context(), "ur on a computer", testSignInRedirect)
	if err != nil {
		t.Fatal(err)
	}
	page, err := url.Parse(attempt.AuthorizeUrl)
	if err != nil || page.Host != testInnerName || page.Path != "/authorize" {
		t.Fatalf("the page %s: %v", attempt.AuthorizeUrl, err)
	}
	query := page.Query()
	if query.Get("code_challenge_method") != "S256" || query.Get("resource") != carrier.Resource() || query.Get("redirect_uri") != testSignInRedirect || len(query.Get("state")) < 32 ||
		strings.Contains(attempt.AuthorizeUrl, attempt.verifier) {
		t.Fatalf("the page asks %v", query)
	}
	enclave.challenge = query.Get("code_challenge")

	returned := func(with url.Values) url.Values {
		values := url.Values{"state": {query.Get("state")}, "iss": {carrier.Origin()}}
		for name, value := range with {
			values[name] = value
		}
		return values
	}
	for _, c := range []struct {
		name  string
		query url.Values
		want  error
	}{
		{"another state", returned(url.Values{"code": {"code-1"}, "state": {"other"}}), ErrSignInAnswer},
		{"another issuer", returned(url.Values{"code": {"code-1"}, "iss": {"https://auth.example"}}), ErrSignInAnswer},
		{"a no", returned(url.Values{"error": {"access_denied"}}), ErrSignInRefused},
	} {
		if _, err := carrier.SignInFinish(t.Context(), attempt, c.query); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if len(enclave.asked) != 0 {
		t.Fatalf("the token endpoint was asked %v", enclave.asked)
	}
	tokens, err := carrier.SignInFinish(t.Context(), attempt, returned(url.Values{"code": {"code-1"}}))
	if err != nil || tokens.AccessToken != "accessrefresh+" || tokens.RefreshToken != "refresh+" || tokens.ExpiresIn.Seconds() != 3600 {
		t.Fatalf("the code: %+v %v", tokens, err)
	}
	next, err := carrier.SignInRefresh(t.Context(), attempt.ClientId, tokens.RefreshToken)
	if err != nil || next.RefreshToken != "refresh++" {
		t.Fatalf("a refresh: %+v %v", next, err)
	}
	if _, err := carrier.SignInRefresh(t.Context(), attempt.ClientId, tokens.RefreshToken); !errors.Is(err, ErrSignInOver) {
		t.Errorf("a refresh token twice: %v", err)
	}
}

// A refresh token whose answer never came isn't sent again: the sign-in counts as over. One that the enclave says it
// didn't take may be tried again.
func TestSignInRefreshIsSentOnce(t *testing.T) {
	enclave := &testSignIn{refresh: "refresh"}
	carrier := enclave.carrier(t)
	enclave.answer = func(w http.ResponseWriter) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		io.WriteString(w, `{"error":"temporarily_unavailable"}`)
		return true
	}
	if _, err := carrier.SignInRefresh(t.Context(), "client-1", "refresh"); err == nil || errors.Is(err, ErrSignInOver) {
		t.Errorf("one that was not taken: %v", err)
	}
	enclave.answer = func(w http.ResponseWriter) bool {
		// taken, and the connection ends before the answer
		panic(http.ErrAbortHandler)
	}
	if _, err := carrier.SignInRefresh(t.Context(), "client-1", "refresh"); !errors.Is(err, ErrSignInOver) {
		t.Errorf("a lost answer: %v", err)
	}
	if count := len(slices.DeleteFunc(slices.Clone(enclave.asked), func(form url.Values) bool { return form.Get("refresh_token") != "refresh" })); count != 2 {
		t.Errorf("the refresh token went out %d times", count)
	}
}

// Metadata that names another address than the enclave's is refused, before a client's record, a code or a token goes there.
func TestSignInStaysAtTheEnclave(t *testing.T) {
	for _, endpoint := range []string{"https://auth.example/token", "http://" + testInnerName + "/token", "https://" + testInnerName + ":8443/token"} {
		enclave := &testSignIn{refresh: "refresh", tokenEndpoint: endpoint}
		carrier := enclave.carrier(t)
		if _, err := carrier.SignInStart(t.Context(), "ur on a computer", testSignInRedirect); !errors.Is(err, ErrSignInAnswer) {
			t.Errorf("a start with %s: %v", endpoint, err)
		}
		if _, err := carrier.SignInRefresh(t.Context(), "client-1", "refresh"); !errors.Is(err, ErrSignInAnswer) {
			t.Errorf("a refresh with %s: %v", endpoint, err)
		}
		if len(enclave.asked) != 0 || enclave.redirect != "" {
			t.Errorf("%s was asked", endpoint)
		}
	}
}
