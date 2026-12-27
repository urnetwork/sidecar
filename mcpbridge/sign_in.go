package mcpbridge

// Signing in at the enclave (DESIGN-MCP.md §51.9; owner decision 1596). A token for the network's private tools comes from
// the enclave that serves them, after the person's yes on a device of theirs, never from URnetwork's servers. Everything
// here goes over the carrier's own connection, whose evidence was checked and whose key is pinned:
//
//	start    the enclave's OAuth metadata (RFC 8414), every address of which must be its own; a client's record with it
//	         (RFC 7591); and the page that the person opens in a browser, with PKCE and a state
//	finish   what the browser brought back to 127.0.0.1, changed for a token and a refresh token
//	refresh  a refresh token, sent once: one that comes twice ends the sign-in, so a request that may have arrived is never
//	         sent again, and is answered ErrSignInOver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

var (
	// The sign-in ended, or may have: the person signs in anew.
	ErrSignInOver = errors.New("the sign-in at the enclave is over")
	// The person said no, or nobody answered.
	ErrSignInRefused = errors.New("the enclave let nobody in: the person said no, or nobody answered in time")
	// The enclave answers something else than MCP's authorization.
	ErrSignInAnswer = errors.New("the enclave's sign-in answers what ur can't read")
)

const (
	signInMetadataPath   = "/.well-known/oauth-authorization-server"
	signInAnswerMaxBytes = 64 * 1024
)

// A sign-in that waits for the person. Verifier and State stay with who started it.
type SignInAttempt struct {
	// The page to open in the person's browser.
	AuthorizeUrl string
	ClientId     string

	redirectUri string
	state       string
	verifier    string
	issuer      string
}

// What the enclave gave.
type SignInTokens struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    time.Duration
}

type signInMetadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	RegistrationEndpoint  string `json:"registration_endpoint"`
}

// The checked enclave's origin, https://<host>.
func (self *Carrier) Origin() string {
	return self.resource
}

// What the enclave's tokens are for, its MCP address.
func (self *Carrier) Resource() string {
	return self.endpoint.String()
}

// Ends the connections that no request uses. The carrier stays good: a later request opens another, checked as before.
func (self *Carrier) CloseIdle() {
	self.client.CloseIdleConnections()
}

func signInText() string {
	b := make([]byte, 32)
	// never fails: since Go 1.24 a broken system generator crashes the program instead
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Sends request over the checked connection and reads a JSON answer into out. The status is the caller's to read.
func (self *Carrier) signInDo(request *http.Request, out any) (int, error) {
	ctx, cancel := context.WithTimeout(request.Context(), self.timeout)
	defer cancel()
	request.Header.Set("Accept", "application/json")
	response, err := self.client.Do(request.WithContext(ctx))
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, signInAnswerMaxBytes))
	if err != nil {
		return response.StatusCode, err
	}
	if json.Unmarshal(body, out) != nil {
		return response.StatusCode, ErrSignInAnswer
	}
	return response.StatusCode, nil
}

// The enclave's own metadata. An address of it that isn't the enclave's is refused: a code or a token goes nowhere else.
func (self *Carrier) signInMetadata(ctx context.Context) (*signInMetadata, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, self.Origin()+signInMetadataPath, nil)
	if err != nil {
		return nil, err
	}
	metadata := &signInMetadata{}
	if status, err := self.signInDo(request, metadata); err != nil {
		return nil, err
	} else if status != http.StatusOK || metadata.Issuer != self.Origin() {
		return nil, ErrSignInAnswer
	}
	for _, endpoint := range []string{metadata.AuthorizationEndpoint, metadata.TokenEndpoint, metadata.RegistrationEndpoint} {
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Scheme != "https" || parsed.Host != self.endpoint.Host || parsed.User != nil || parsed.Fragment != "" {
			return nil, ErrSignInAnswer
		}
	}
	return metadata, nil
}

// Starts a sign-in whose browser comes back to redirectUri, an address of 127.0.0.1. name is what the person reads on
// their device.
func (self *Carrier) SignInStart(ctx context.Context, name string, redirectUri string) (*SignInAttempt, error) {
	metadata, err := self.signInMetadata(ctx)
	if err != nil {
		return nil, err
	}
	record, err := json.Marshal(map[string]any{"client_name": name, "redirect_uris": []string{redirectUri}})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, metadata.RegistrationEndpoint, strings.NewReader(string(record)))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	registered := struct {
		ClientId string `json:"client_id"`
	}{}
	if status, err := self.signInDo(request, &registered); err != nil {
		return nil, err
	} else if status != http.StatusCreated || registered.ClientId == "" {
		return nil, fmt.Errorf("%w (the client's record: %d)", ErrSignInAnswer, status)
	}
	attempt := &SignInAttempt{
		ClientId: registered.ClientId, redirectUri: redirectUri, state: signInText(), verifier: signInText(), issuer: metadata.Issuer,
	}
	challenge := sha256.Sum256([]byte(attempt.verifier))
	query := url.Values{
		"response_type": {"code"}, "client_id": {attempt.ClientId}, "redirect_uri": {redirectUri}, "state": {attempt.state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
		"resource": {self.Resource()},
	}
	page, err := url.Parse(metadata.AuthorizationEndpoint)
	if err != nil {
		return nil, ErrSignInAnswer
	}
	page.RawQuery = query.Encode()
	attempt.AuthorizeUrl = page.String()
	return attempt, nil
}

// Whether a browser's return is this sign-in's. Another one's changes nothing.
func (self *SignInAttempt) Returned(query url.Values) bool {
	return subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(self.state)) == 1
}

// Changes what the browser brought back for tokens. ErrSignInRefused where it brought a no.
func (self *Carrier) SignInFinish(ctx context.Context, attempt *SignInAttempt, query url.Values) (*SignInTokens, error) {
	if !attempt.Returned(query) || query.Get("iss") != "" && query.Get("iss") != attempt.issuer {
		return nil, ErrSignInAnswer
	}
	if query.Get("error") != "" || query.Get("code") == "" {
		return nil, ErrSignInRefused
	}
	return self.signInTokens(ctx, url.Values{
		"grant_type": {"authorization_code"}, "code": {query.Get("code")}, "redirect_uri": {attempt.redirectUri},
		"client_id": {attempt.ClientId}, "code_verifier": {attempt.verifier}, "resource": {self.Resource()},
	})
}

// Changes refreshToken for the next ones. ErrSignInOver where the enclave refuses it, or where it may have taken it and
// its answer never came. Any other error means that it was never sent, and may be tried again.
func (self *Carrier) SignInRefresh(ctx context.Context, clientId string, refreshToken string) (*SignInTokens, error) {
	return self.signInTokens(ctx, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "client_id": {clientId}, "resource": {self.Resource()},
	})
}

func (self *Carrier) signInTokens(ctx context.Context, form url.Values) (*SignInTokens, error) {
	metadata, err := self.signInMetadata(ctx)
	if err != nil {
		return nil, err
	}
	sent := &atomic.Bool{}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { sent.Store(true) }})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, metadata.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// the transport sends no request a second time by itself without a way to read its body again
	request.GetBody = nil
	answer := struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		Error        string `json:"error"`
	}{}
	status, err := self.signInDo(request, &answer)
	switch {
	case err != nil && !sent.Load():
		return nil, err
	case err == nil && status == http.StatusServiceUnavailable:
		// it says that it changed nothing
		return nil, fmt.Errorf("the enclave can't keep a sign-in now (%d): try again", status)
	case err != nil || status != http.StatusOK || answer.AccessToken == "" || answer.RefreshToken == "" ||
		!strings.EqualFold(answer.TokenType, "Bearer") || answer.ExpiresIn <= 0:
		return nil, ErrSignInOver
	}
	return &SignInTokens{AccessToken: answer.AccessToken, RefreshToken: answer.RefreshToken, ExpiresIn: time.Duration(answer.ExpiresIn) * time.Second}, nil
}
