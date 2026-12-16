//go:build !ios_extension && !sidecar_http && !sidecar_page

// The kept credential on Google Cloud (DESIGN-COMPUTE.md §11.3, D-ENC-21; FS-144; STORAGE-814 T66): X.509 workload
// identity federation. The device presents its leaf, issued by its own stack CA (cloud_ca.go), over mTLS to the STS's
// mTLS endpoint, which trusts it through the device's provider in the stack's pool and answers a federated token; that
// token's principal, a member of the pool, impersonates the stack's service account through generateAccessToken for
// CloudGcpSettings.TokenLifetime, 900 s, and the access token acts on the stack alone (cloud_gcp_iam.go's roles).
//
//	exchange   RFC 8693 token exchange, its subject token type urn:ietf:params:oauth:token-type:mtls and its subject
//	           token the presented chain, a JSON list of each certificate's DER in base64, leaf first, as Google's
//	           X.509 credential configuration sends it
//	memory     the tokens live in this process's memory alone until they lapse, never in a store, a record, a log line
//	           or an error; testHookSecret sees each one received
//	refusal    the STS refusing the exchange, or IAM the impersonation or a call, means the provider, the pool, the
//	           binding or the account was removed in the console: errCloudGcpAccessRemoved, which the app shows as its
//	           access removed there, offering the sign-in again; the cached token is dropped
//
// Safe for concurrent use: stateLock guards the cached token and is never held across I/O, so two callers that find it
// lapsed may both fetch one, and the later answer stands.

package sidecar

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// RFC 8693's names and Google's for the X.509 exchange: identifiers.
const (
	cloudGcpGrantTokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange"
	cloudGcpTokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	cloudGcpTokenTypeMtls        = "urn:ietf:params:oauth:token-type:mtls"
	cloudGcpAudiencePrefix       = "//iam.googleapis.com/"
)

// One device's kept credential for one stack: its token, fetched again before it lapses.
type cloudGcpKeptCredential struct {
	api        *cloudGcpApi
	stack      *cloudGcpStack
	providerId string
	// The device's leaf and chain, with its signer, presented to the STS alone.
	certificate *tls.Certificate
	// The client the exchange goes through, presenting certificate.
	stsClient *http.Client

	stateLock sync.Mutex
	token     []byte
	expiresAt time.Time
}

// The kept credential of the device whose stack CA's SHA-256 is certificateSha256, presenting certificate. transport
// makes the exchange's round tripper for the certificate; nil makes one of its own with no proxy from the environment.
func newCloudGcpKeptCredential(api *cloudGcpApi, stack *cloudGcpStack, certificateSha256 string,
	certificate *tls.Certificate, transport func(certificate *tls.Certificate) http.RoundTripper) (*cloudGcpKeptCredential, error) {
	providerId, err := cloudGcpProviderId(certificateSha256)
	if err != nil {
		return nil, err
	}
	if certificate == nil || len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return nil, fmt.Errorf("%w: no device certificate", errCloudGcpSettings)
	}
	if stack == nil || stack.ProjectNumber == "" {
		return nil, fmt.Errorf("%w: the stack's project number is missing", errCloudGcpSettings)
	}
	if api.settings.TokenLifetime <= 0 || api.settings.TokenRenewBefore < 0 || api.settings.TokenClockSkew < 0 ||
		api.settings.TokenLifetime <= api.settings.TokenRenewBefore {
		return nil, fmt.Errorf("%w: the token's lifetime", errCloudGcpSettings)
	}
	var roundTripper http.RoundTripper
	if transport != nil {
		roundTripper = transport(certificate)
	} else {
		roundTripper = &http.Transport{
			Proxy:             nil,
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{*certificate},
				MinVersion:   tls.VersionTLS12,
			},
		}
	}
	client := &http.Client{
		Transport: roundTripper,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &cloudGcpKeptCredential{
		api:         api,
		stack:       stack,
		providerId:  providerId,
		certificate: certificate,
		stsClient:   client,
	}, nil
}

// The STS audience: the device's provider in the stack's pool.
func (self *cloudGcpKeptCredential) audience() string {
	return cloudGcpAudiencePrefix + self.stack.poolResource() + "/providers/" + self.providerId
}

// A copy of the cached token while it has longer than TokenRenewBefore to run, else a fresh one.
func (self *cloudGcpKeptCredential) accessToken(ctx context.Context) ([]byte, error) {
	now := self.api.clock.Now()
	cached := func() []byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.token == nil || !now.Add(self.api.settings.TokenRenewBefore).Before(self.expiresAt) {
			return nil
		}
		return append([]byte{}, self.token...)
	}()
	if cached != nil {
		return cached, nil
	}
	federated, err := self.exchange(ctx)
	if err != nil {
		return nil, err
	}
	defer clear(federated)
	token, expiresAt, err := self.impersonate(ctx, federated)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.token)
	self.token, self.expiresAt = token, expiresAt
	return append([]byte{}, token...), nil
}

// Drops the cached token, as a refusal of it does.
func (self *cloudGcpKeptCredential) drop() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.token)
	self.token, self.expiresAt = nil, time.Time{}
}

// Exchanges the device's chain over mTLS for a federated token.
func (self *cloudGcpKeptCredential) exchange(ctx context.Context) ([]byte, error) {
	chain := []string{}
	for _, der := range self.certificate.Certificate {
		chain = append(chain, base64.StdEncoding.EncodeToString(der))
	}
	subjectToken, err := json.Marshal(chain)
	if err != nil {
		return nil, fmt.Errorf("%w: the chain does not encode", errCloudGcpSettings)
	}
	form := url.Values{}
	form.Set("grant_type", cloudGcpGrantTokenExchange)
	form.Set("audience", self.audience())
	form.Set("scope", cloudGcpScopeCloudPlatform)
	form.Set("requested_token_type", cloudGcpTokenTypeAccessToken)
	form.Set("subject_token", string(subjectToken))
	form.Set("subject_token_type", cloudGcpTokenTypeMtls)
	base, err := self.api.settings.endpoint(CloudGcpServiceSts)
	if err != nil {
		return nil, err
	}
	requestCtx, end := self.api.requestContext(ctx)
	defer end()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, base+"/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: the sts url does not read", errCloudGcpSettings)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", connectUserAgent())
	response, err := self.stsClient.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: the exchange did not complete", errCloudGcpUnavailable)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, self.api.settings.ResponseMaxByteCount+1))
	if err != nil {
		return nil, fmt.Errorf("%w: the exchange's answer did not arrive whole", errCloudGcpUnavailable)
	}
	defer clear(data)
	if self.api.settings.ResponseMaxByteCount < int64(len(data)) {
		return nil, fmt.Errorf("%w: an answer past %d bytes", errCloudGcpResponse, self.api.settings.ResponseMaxByteCount)
	}
	read := &struct {
		AccessToken     string `json:"access_token"`
		IssuedTokenType string `json:"issued_token_type"`
		TokenType       string `json:"token_type"`
		Error           string `json:"error"`
	}{}
	readErr := json.Unmarshal(data, read)
	switch {
	case response.StatusCode == http.StatusOK:
	case response.StatusCode == http.StatusBadRequest && readErr == nil &&
		(read.Error == "invalid_grant" || read.Error == "unauthorized_client" || read.Error == "invalid_target"),
		response.StatusCode == http.StatusUnauthorized, response.StatusCode == http.StatusForbidden:
		// the provider, its trust store or the pool is gone or refuses the chain
		return nil, fmt.Errorf("%w: the sts refused the device's certificate (%d)", errCloudGcpAccessRemoved,
			response.StatusCode)
	default:
		return nil, cloudGcpRefusal(response.StatusCode, nil)
	}
	if readErr != nil || read.AccessToken == "" || read.IssuedTokenType != cloudGcpTokenTypeAccessToken ||
		!strings.EqualFold(read.TokenType, "bearer") {
		return nil, fmt.Errorf("%w: the exchange's answer holds no access token", errCloudGcpResponse)
	}
	token := []byte(read.AccessToken)
	testHookSecret(cloudGcpFederatedTokenSecretKind, token)
	return token, nil
}

// Impersonates the stack's service account with the federated token for TokenLifetime, answering the access token
// and when it lapses.
func (self *cloudGcpKeptCredential) impersonate(ctx context.Context, federated []byte) ([]byte, time.Time, error) {
	read := &struct {
		AccessToken string `json:"accessToken"`
		ExpireTime  string `json:"expireTime"`
	}{}
	body := map[string]any{
		"scope":    []string{cloudGcpScopeCloudPlatform},
		"lifetime": fmt.Sprintf("%ds", int64(self.api.settings.TokenLifetime/time.Second)),
	}
	path := "/v1/projects/-/serviceAccounts/" + url.PathEscape(self.stack.ServiceAccountEmail()) + ":generateAccessToken"
	err := self.api.call(ctx, federated, http.MethodPost, CloudGcpServiceIamCredentials, path, body, read)
	if errors.Is(err, errCloudGcpDenied) || errors.Is(err, errCloudGcpNotFound) {
		// the binding or the account is gone
		return nil, time.Time{}, fmt.Errorf("%w: %w", errCloudGcpAccessRemoved, err)
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, read.ExpireTime)
	now := self.api.clock.Now()
	latest := now.Add(self.api.settings.TokenLifetime)
	if err != nil || read.AccessToken == "" || !now.Before(expiresAt) ||
		latest.Add(self.api.settings.TokenClockSkew).Before(expiresAt) {
		return nil, time.Time{}, fmt.Errorf("%w: the impersonation's answer does not read", errCloudGcpResponse)
	}
	// held at most the lifetime asked, by this device's clock
	if latest.Before(expiresAt) {
		expiresAt = latest
	}
	token := []byte(read.AccessToken)
	testHookSecret(cloudGcpAccessTokenSecretKind, token)
	return token, expiresAt, nil
}

// Runs call with the kept token, turning Google's refusal of it into errCloudGcpAccessRemoved and dropping the token.
func (self *cloudGcpKeptCredential) run(ctx context.Context, call func(token []byte) error) error {
	token, err := self.accessToken(ctx)
	if err != nil {
		if errors.Is(err, errCloudGcpAccessRemoved) {
			self.drop()
		}
		return err
	}
	defer clear(token)
	err = call(token)
	if errors.Is(err, errCloudGcpDenied) {
		self.drop()
		return fmt.Errorf("%w: %w", errCloudGcpAccessRemoved, err)
	}
	return err
}
