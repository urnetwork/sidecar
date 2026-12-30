//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// How an outside assistant signs in at a person's own computer (DESIGN-MCP.md §51.30; owner decisions 1596 and 1597): OAuth
// 2.1 as MCP's authorization has it, with this computer as the resource and as the one that gives the sign-in. Our servers
// give none, so none of ours opens anything here.
//
//	GET  /.well-known/oauth-protected-resource[/mcp]    RFC 9728: this address, and this computer as its issuer
//	GET  /.well-known/oauth-authorization-server[/mcp]  RFC 8414
//	POST /register    RFC 7591: a client's name and the places its answer may go to. Nothing is kept: the id is the record
//	                  itself under this computer's key
//	GET  /authorize   the page on which the person picks what the assistant may do, and until when
//	POST /authorize   asks their devices (kind 35), from that page alone
//	GET  /wait        the page that shows the code and waits. The yes takes the browser back to the assistant
//	POST /token       the code, once, with its PKCE verifier; or a refresh token, once
//	POST /revoke      RFC 7009: the assistant leaves
//	     /mcp         the tools, for a sign-in that stands
//
// What comes from outside is text to show, never to follow: no address in a client's record is fetched, and no page
// here runs a script. The yes is given on a device of the person's, never on these pages.

package sidecar

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	cryptorand "crypto/rand"
)

const (
	assistantPathResource  = "/.well-known/oauth-protected-resource"
	assistantPathIssuer    = "/.well-known/oauth-authorization-server"
	assistantPathRegister  = "/register"
	assistantPathAuthorize = "/authorize"
	assistantPathWait      = "/wait"
	assistantPathToken     = "/token"
	assistantPathRevoke    = "/revoke"
	assistantAskCookie     = "__Host-assistant"

	assistantSealClient = "client"
	assistantSealForm   = "form"

	// The bounds of what a client may name.
	assistantRedirectMaxCount     = 8
	assistantRedirectMaxByteCount = 2048
	assistantStateMaxByteCount    = 2048
	assistantClientMaxByteCount   = 8192
	// How often the waiting page looks again.
	assistantWaitSeconds = 3
)

// A client as its id says it.
type assistantClient struct {
	Name      string   `json:"n"`
	Redirects []string `json:"r"`
}

// The page's form, as this computer made it.
type assistantForm struct {
	ClientId  string `json:"c"`
	Redirect  string `json:"r"`
	State     string `json:"s,omitempty"`
	Challenge string `json:"p"`
	EndMs     int64  `json:"e"`
}

// Where an assistant's request to sign in stands until the person answers it.
type assistantAskState string

const (
	assistantAskWaits   assistantAskState = "waits"
	assistantAskLet     assistantAskState = "let"
	assistantAskRefused assistantAskState = "refused"
	assistantAskOver    assistantAskState = "over"
)

// One assistant's request while the person decides.
type assistantAsk struct {
	use    *AssistantUse
	form   *assistantForm
	secret string
	cancel context.CancelFunc
	state  assistantAskState
	// the yes, once it was given and the assistant is let in
	approvalId Id
}

// The code that the browser takes to the assistant.
type assistantCode struct {
	approvalId Id
	form       *assistantForm
	end        time.Time
}

// The requests at this computer's address. serverNames are the names it answers to, the first the one it is known by.
func (self *AssistantServer) Handler(serverNames []string) http.Handler {
	issuer := "https://" + serverNames[0]
	mux := http.NewServeMux()
	get := func(path string, serve func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc("GET "+path, self.strangers(serve))
	}
	post := func(path string, serve func(w http.ResponseWriter, r *http.Request)) {
		mux.HandleFunc("POST "+path, self.strangers(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, self.args.Settings.FormByteCount)
			serve(w, r)
		}))
	}
	for _, end := range []string{"", AssistantMcpPath} {
		get(assistantPathResource+end, func(w http.ResponseWriter, r *http.Request) {
			assistantJson(w, http.StatusOK, map[string]any{"resource": issuer + AssistantMcpPath, "authorization_servers": []string{issuer},
				"bearer_methods_supported": []string{"header"}, "scopes_supported": assistantScopes(), "resource_name": "URnetwork"})
		})
		get(assistantPathIssuer+end, func(w http.ResponseWriter, r *http.Request) {
			assistantJson(w, http.StatusOK, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + assistantPathAuthorize,
				"token_endpoint": issuer + assistantPathToken, "registration_endpoint": issuer + assistantPathRegister,
				"revocation_endpoint": issuer + assistantPathRevoke, "scopes_supported": assistantScopes(),
				"response_types_supported": []string{"code"}, "response_modes_supported": []string{"query"},
				"grant_types_supported": []string{"authorization_code", "refresh_token"}, "token_endpoint_auth_methods_supported": []string{"none"},
				"revocation_endpoint_auth_methods_supported": []string{"none"}, "code_challenge_methods_supported": []string{"S256"},
				"authorization_response_iss_parameter_supported": true})
		})
	}
	post(assistantPathRegister, self.register)
	get(assistantPathAuthorize, func(w http.ResponseWriter, r *http.Request) { self.authorizePage(w, r, issuer) })
	post(assistantPathAuthorize, func(w http.ResponseWriter, r *http.Request) { self.authorizeAsk(w, r, issuer) })
	get(assistantPathWait, func(w http.ResponseWriter, r *http.Request) { self.wait(w, r, issuer) })
	post(assistantPathToken, func(w http.ResponseWriter, r *http.Request) { self.token(w, r, issuer) })
	post(assistantPathRevoke, self.revoke)
	mux.HandleFunc(AssistantMcpPath, func(w http.ResponseWriter, r *http.Request) { self.tools(w, r, issuer) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("X-Content-Type-Options", "nosniff")
		// with no-referrer a browser would name no origin for the page's own form, which authorizeAsk asks for
		header.Set("Referrer-Policy", "same-origin")
		header.Set("Cache-Control", "no-store")
		header.Set("X-Robots-Tag", "noindex, nofollow")
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if !slices.Contains(serverNames, strings.ToLower(host)) {
			http.Error(w, "misdirected", http.StatusMisdirectedRequest)
			return
		}
		if !self.serving(self.args.Clock.Now()) {
			header.Set("Connection", "close")
			http.Error(w, "off", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Every scope there is.
func assistantScopes() []string {
	scopes := []string{}
	for _, area := range AssistantAreas {
		scopes = append(scopes, string(area))
	}
	return append(scopes, assistantScopeChange)
}

// Counts the requests of whoever has no sign-in: past the bound they wait, and an assistant's own calls go on.
func (self *AssistantServer) strangers(serve func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !self.takeStrange() {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		serve(w, r)
	}
}

// Whether one more request from an unknown caller is within this minute's allowance, counting it if so.
func (self *AssistantServer) takeStrange() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.strange.take(self.args.Clock.Now(), self.args.Settings.StrangeMinuteCount)
}

// Writes a value as a JSON answer with the given status.
func assistantJson(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// An error as OAuth names it.
func assistantError(w http.ResponseWriter, status int, code string, description string) {
	assistantJson(w, status, map[string]string{"error": code, "error_description": description})
}

// Whether asks are taken now.
func (self *AssistantServer) window() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.onWithLock() && self.args.Clock.Now().Before(self.windowEnd)
}

const assistantWindowClosed = "This computer isn't taking new assistants now. In URnetwork on this computer, choose Connect an assistant, and try again."

// See the file header. Only while asks are taken, so that a client's name is never read at any other time.
func (self *AssistantServer) register(w http.ResponseWriter, r *http.Request) {
	if !self.window() {
		assistantError(w, http.StatusForbidden, "access_denied", assistantWindowClosed)
		return
	}
	asked := struct {
		RedirectUris []string `json:"redirect_uris"`
		ClientName   string   `json:"client_name"`
	}{}
	if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
		assistantError(w, http.StatusBadRequest, "invalid_client_metadata", "This isn't a client's record.")
		return
	}
	client := &assistantClient{Name: AssistantNameOf(asked.ClientName, self.args.Settings.Use), Redirects: asked.RedirectUris}
	if len(client.Redirects) == 0 || assistantRedirectMaxCount < len(client.Redirects) {
		assistantError(w, http.StatusBadRequest, "invalid_redirect_uri", fmt.Sprintf("Name 1 to %d redirect URIs.", assistantRedirectMaxCount))
		return
	}
	for _, redirect := range client.Redirects {
		site, err := AssistantRedirectSite(redirect, self.args.Settings.Use)
		if err != nil || assistantRedirectMaxByteCount < len(redirect) {
			assistantError(w, http.StatusBadRequest, "invalid_redirect_uri", "A redirect URI is https on a public name, http on localhost, or an app's own scheme.")
			return
		}
		if client.Name == "" {
			client.Name = AssistantNameOf(site, self.args.Settings.Use)
		}
	}
	clientId, err := func() (string, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.book.seal(assistantSealClient, client)
	}()
	if err != nil || assistantClientMaxByteCount < len(clientId) {
		assistantError(w, http.StatusBadRequest, "invalid_client_metadata", "This client's record is too long.")
		return
	}
	assistantJson(w, http.StatusCreated, map[string]any{"client_id": clientId, "client_name": client.Name, "redirect_uris": client.Redirects,
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "token_endpoint_auth_method": "none"})
}

// The client an id stands for, nil for one this computer didn't make since it was turned on.
func (self *AssistantServer) client(clientId string) *assistantClient {
	if clientId == "" || assistantClientMaxByteCount < len(clientId) {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	client := &assistantClient{}
	if !self.book.unseal(assistantSealClient, clientId, client) {
		return nil
	}
	return client
}

// Whether redirect is one the client named. A program on the person's own computer takes a free port each time (RFC 8252
// §7.3), so there the port may differ and nothing else.
func (self *assistantClient) returnsTo(redirect string) bool {
	if slices.Contains(self.Redirects, redirect) {
		return true
	}
	asked, err := url.Parse(redirect)
	if err != nil || asked.Scheme != "http" || asked.User != nil || asked.Fragment != "" {
		return false
	}
	return slices.ContainsFunc(self.Redirects, func(named string) bool {
		held, err := url.Parse(named)
		return err == nil && held.Scheme == "http" && held.Hostname() == asked.Hostname() && held.EscapedPath() == asked.EscapedPath() &&
			held.RawQuery == asked.RawQuery && slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, held.Hostname())
	})
}

// Sends the browser back to the assistant with values.
func assistantReturn(w http.ResponseWriter, r *http.Request, form *assistantForm, issuer string, values map[string]string) {
	target, err := url.Parse(form.Redirect)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	query := target.Query()
	for name, value := range values {
		query.Set(name, value)
	}
	if form.State != "" {
		query.Set("state", form.State)
	}
	query.Set("iss", issuer)
	target.RawQuery = query.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// See the file header.
func (self *AssistantServer) authorizePage(w http.ResponseWriter, r *http.Request, issuer string) {
	query := r.URL.Query()
	client := self.client(query.Get("client_id"))
	form := &assistantForm{ClientId: query.Get("client_id"), Redirect: query.Get("redirect_uri"), State: query.Get("state"), Challenge: query.Get("code_challenge")}
	if client == nil {
		self.page(w, http.StatusBadRequest, assistantPageUnknown, nil)
		return
	}
	if form.Redirect == "" && len(client.Redirects) == 1 {
		form.Redirect = client.Redirects[0]
	}
	if !client.returnsTo(form.Redirect) {
		self.page(w, http.StatusBadRequest, assistantPageUnknown, nil)
		return
	}
	site, err := AssistantRedirectSite(form.Redirect, self.args.Settings.Use)
	if err != nil {
		self.page(w, http.StatusBadRequest, assistantPageUnknown, nil)
		return
	}
	challenge, err := base64.RawURLEncoding.DecodeString(form.Challenge)
	resource := query.Get("resource")
	switch {
	case assistantStateMaxByteCount < len(form.State):
		self.page(w, http.StatusBadRequest, assistantPageUnknown, nil)
		return
	case query.Get("response_type") != "code":
		assistantReturn(w, r, form, issuer, map[string]string{"error": "unsupported_response_type"})
		return
	case query.Get("code_challenge_method") != "S256" || err != nil || len(challenge) != sha256.Size:
		assistantReturn(w, r, form, issuer, map[string]string{"error": "invalid_request", "error_description": "PKCE with S256 is needed."})
		return
	case resource != "" && strings.TrimSuffix(resource, "/") != issuer && resource != issuer+AssistantMcpPath:
		assistantReturn(w, r, form, issuer, map[string]string{"error": "invalid_target"})
		return
	case !self.window():
		self.page(w, http.StatusForbidden, assistantPageClosed, nil)
		return
	}
	form.EndMs = self.args.Clock.Now().Add(self.args.Settings.FormTimeout).UnixMilli()
	sealed, err := func() (string, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.book.seal(assistantSealForm, form)
	}()
	if err != nil {
		self.page(w, http.StatusInternalServerError, assistantPageUnknown, nil)
		return
	}
	self.page(w, http.StatusOK, assistantPageAsk, &assistantPageData{Name: client.Name, Site: site, Form: sealed, Days: self.args.Settings.Use.Days, DefaultDay: self.args.Settings.Use.DefaultDay})
}

// See the file header.
func (self *AssistantServer) authorizeAsk(w http.ResponseWriter, r *http.Request, issuer string) {
	// another site's page can't press this button
	if origin := r.Header.Get("Origin"); origin != issuer && !(origin == "" && r.Header.Get("Sec-Fetch-Site") == "same-origin") {
		self.page(w, http.StatusForbidden, assistantPageUnknown, nil)
		return
	}
	if err := r.ParseForm(); err != nil {
		self.page(w, http.StatusBadRequest, assistantPageUnknown, nil)
		return
	}
	now := self.args.Clock.Now()
	form := &assistantForm{}
	sealed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.book.unseal(assistantSealForm, r.PostForm.Get("form"), form)
	}()
	client := self.client(form.ClientId)
	if !sealed || form.EndMs <= now.UnixMilli() || client == nil {
		self.page(w, http.StatusBadRequest, assistantPageLate, nil)
		return
	}
	if r.PostForm.Get("act") == "no" {
		// by way of the page that waits: a browser lets no form lead to another site
		self.hold(w, r, NewId(), &assistantAsk{form: form, cancel: func() {}, state: assistantAskRefused})
		return
	}
	site, err := AssistantRedirectSite(form.Redirect, self.args.Settings.Use)
	if err != nil {
		self.page(w, http.StatusBadRequest, assistantPageUnknown, nil)
		return
	}
	days, err := strconv.Atoi(r.PostForm.Get("days"))
	if err != nil || !slices.Contains(self.args.Settings.Use.Days, days) {
		days = self.args.Settings.Use.DefaultDay
	}
	code, err := cryptorand.Int(self.args.Random, big.NewInt(1000000))
	if err != nil {
		self.page(w, http.StatusInternalServerError, assistantPageUnknown, nil)
		return
	}
	use := &AssistantUse{RequestId: NewId(), Name: client.Name, Site: site, SidecarId: self.args.SidecarId, Address: issuer + AssistantMcpPath,
		Change: r.PostForm.Get("change") == "yes", Days: days, Code: fmt.Sprintf("%06d", code)}
	for _, area := range AssistantAreas {
		if slices.Contains(r.PostForm["area"], string(area)) {
			use.Areas = append(use.Areas, area)
		}
	}
	if len(use.Areas) == 0 {
		self.page(w, http.StatusOK, assistantPageAsk, &assistantPageData{Name: client.Name, Site: site, Form: r.PostForm.Get("form"),
			Days: self.args.Settings.Use.Days, DefaultDay: days, Change: use.Change, NoArea: true})
		return
	}
	askCtx, cancel := context.WithTimeout(self.ctx, self.args.Settings.AskTimeout)
	ask := &assistantAsk{use: use, form: form, cancel: cancel, state: assistantAskWaits}
	if !self.hold(w, r, use.RequestId, ask) {
		cancel()
		return
	}
	go self.decide(askCtx, ask)
	self.args.Changed()
}

// Keeps ask for the browser that made it and sends that to the page that waits. False where there is no room for it, which
// the browser is told.
func (self *AssistantServer) hold(w http.ResponseWriter, r *http.Request, askId Id, ask *assistantAsk) bool {
	random := make([]byte, assistantTokenByteCount)
	if _, err := io.ReadFull(self.args.Random, random); err != nil {
		self.page(w, http.StatusInternalServerError, assistantPageUnknown, nil)
		return false
	}
	ask.secret = base64.RawURLEncoding.EncodeToString(random)
	now := self.args.Clock.Now()
	refused := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		waiting := 0
		for id, held := range self.asks {
			if held.state == assistantAskWaits {
				waiting += 1
			} else if held.form.EndMs <= now.UnixMilli() {
				delete(self.asks, id)
			}
		}
		switch {
		case !self.onWithLock() || !now.Before(self.windowEnd):
			return assistantPageClosed
		case self.args.Settings.AskCount <= waiting, 4*self.args.Settings.AskCount <= len(self.asks):
			return assistantPageBusy
		case self.args.Settings.GrantCount <= len(self.book.file.Grants):
			return assistantPageFull
		}
		self.asks[askId] = ask
		return ""
	}()
	if refused != "" {
		self.page(w, http.StatusForbidden, refused, nil)
		return false
	}
	http.SetCookie(w, &http.Cookie{Name: assistantAskCookie, Value: ask.secret, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(self.args.Settings.FormTimeout / time.Second)})
	http.Redirect(w, r, assistantPathWait+"?ask="+askId.String(), http.StatusSeeOther)
	return true
}

// Asks the person's devices, and lets the assistant in with their yes. One that nobody answers in time is taken back, so
// that no card is left for an answer that nothing waits for.
func (self *AssistantServer) decide(ctx context.Context, ask *assistantAsk) {
	defer ask.cancel()
	pendingId, err := self.approve(ctx, ask)
	state := assistantAskLet
	switch {
	case err == nil:
	case errors.Is(err, errAssistantRefused):
		state = assistantAskRefused
	default:
		state = assistantAskOver
		self.args.Log.V(1).Infof("[assistants]an assistant wasn't let in: %T", err)
		if pendingId != (Id{}) {
			self.args.Tell(pendingId)
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if ask.state = state; state == assistantAskRefused {
			if self.deniedCount += 1; self.args.Settings.DeniedCount <= self.deniedCount {
				self.windowEnd = time.Time{}
			}
		}
	}()
	self.args.Changed()
}

var errAssistantRefused = errors.New("assistants: the person said no")

// Waits for the person's yes and spends it. pendingId is the request that was filed, zero for none.
func (self *AssistantServer) approve(ctx context.Context, ask *assistantAsk) (pendingId Id, err error) {
	stored, err := NewAssistantUseAction(ask.use)
	if err != nil {
		return Id{}, err
	}
	approvals, err := self.args.Approvals()
	if err != nil {
		return Id{}, err
	}
	moved := make(chan struct{}, 1)
	defer approvals.AddUpdateCallback(func(approvalId Id) {
		select {
		case moved <- struct{}{}:
		default:
		}
	})()
	for {
		action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskHigh, nil, nil)
		if err != nil {
			return pendingId, err
		}
		action.asksPerson = true
		action.Effect = &assistantLetEffect{server: self, ask: ask}
		err = self.args.Authorize(ctx, action)
		pending := &ApprovalPendingError{}
		if err == nil {
			if action.Outcome == nil || action.Outcome.State != ApprovalOutcomeDone {
				return pendingId, ErrSidecarGateDenied
			}
			return pendingId, nil
		}
		if !errors.As(err, &pending) {
			return pendingId, err
		}
		pendingId = pending.ApprovalId
		for {
			status, err := approvals.Status(pendingId)
			if err != nil {
				return pendingId, err
			}
			if status.State == ApprovalStatusDenied {
				return pendingId, errAssistantRefused
			}
			if status.State == ApprovalStatusCancelled || status.State == ApprovalStatusExpired {
				return Id{}, ErrSidecarGateDenied
			}
			if status.State != ApprovalStatusPending {
				break
			}
			select {
			case <-moved:
			case <-ctx.Done():
				return pendingId, context.Cause(ctx)
			}
		}
	}
}

// What the yes does: it lets this one assistant in, on this computer.
type assistantLetEffect struct {
	server *AssistantServer
	ask    *assistantAsk
}

// See SidecarEffect. The same yes again finds the assistant it let in.
func (self *assistantLetEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	server, use := self.server, self.ask.use
	spend, ok := ApprovalSpendFromContext(ctx)
	if !ok || spend.ApprovalId == (Id{}) {
		return nil, fmt.Errorf("%w: an assistant needs a person's own yes", ErrSidecarEffectNotDone)
	}
	server.stateLock.Lock()
	defer server.stateLock.Unlock()
	if !server.onWithLock() || ctx.Err() != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, ErrAssistantOff)
	}
	nowMs := server.args.Clock.Now().UnixMilli()
	err := server.book.change(func(file *assistantBookFile) error {
		if slices.ContainsFunc(file.Grants, func(grant *assistantGrant) bool { return grant.Use.RequestId == use.RequestId }) {
			return nil
		}
		if server.args.Settings.GrantCount <= len(file.Grants) {
			return ErrAssistantCount
		}
		file.Grants = append(file.Grants, &assistantGrant{ApprovalId: spend.ApprovalId, Use: use, StartMs: nowMs, EndMs: assistantUseEnd(use, nowMs), ClientId: self.ask.form.ClientId})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarEffectNotDone, err)
	}
	self.ask.approvalId = spend.ApprovalId
	return use.RequestId.Bytes(), nil
}

// Where a yes stands whose use nobody saw the end of: by this computer's own file.
func (self *AssistantServer) lookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	stored, err := ParseStoredCanonicalAction(canonical)
	if err != nil {
		return nil, err
	}
	use, err := parseAssistantUse(stored.Action.GetDeviceAction())
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.book.load(); err != nil {
		return nil, err
	}
	if slices.ContainsFunc(self.book.file.Grants, func(grant *assistantGrant) bool { return grant.Use.RequestId == use.RequestId }) {
		return &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: use.RequestId.Bytes()}, nil
	}
	return &SidecarOutcome{State: ApprovalOutcomeNotDone}, nil
}

// See the file header.
func (self *AssistantServer) wait(w http.ResponseWriter, r *http.Request, issuer string) {
	askId, err := ParseId(r.URL.Query().Get("ask"))
	cookie, cookieErr := r.Cookie(assistantAskCookie)
	if err != nil || cookieErr != nil {
		self.page(w, http.StatusBadRequest, assistantPageLate, nil)
		return
	}
	code, kept, err := func() (string, string, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.book.token("")
	}()
	if err != nil {
		self.page(w, http.StatusInternalServerError, assistantPageLate, nil)
		return
	}
	ask, state := func() (*assistantAsk, assistantAskState) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		ask := self.asks[askId]
		if ask == nil || subtle.ConstantTimeCompare([]byte(ask.secret), []byte(cookie.Value)) != 1 {
			return nil, ""
		}
		if ask.state != assistantAskWaits {
			// each answer is taken once
			delete(self.asks, askId)
		}
		if ask.state == assistantAskLet {
			self.codes[kept] = &assistantCode{approvalId: ask.approvalId, form: ask.form, end: self.args.Clock.Now().Add(self.args.Settings.CodeTimeout)}
		}
		return ask, ask.state
	}()
	switch state {
	case assistantAskWaits:
		w.Header().Set("Refresh", strconv.Itoa(assistantWaitSeconds))
		self.page(w, http.StatusOK, assistantPageWait, &assistantPageData{Name: ask.use.Name, Site: ask.use.Site, Code: ask.use.Code})
	case assistantAskLet:
		assistantReturn(w, r, ask.form, issuer, map[string]string{"code": code})
	case assistantAskRefused:
		assistantReturn(w, r, ask.form, issuer, map[string]string{"error": "access_denied"})
	default:
		self.page(w, http.StatusOK, assistantPageLate, nil)
	}
}

// See the file header.
func (self *AssistantServer) token(w http.ResponseWriter, r *http.Request, issuer string) {
	if err := r.ParseForm(); err != nil {
		assistantError(w, http.StatusBadRequest, "invalid_request", "This isn't a form.")
		return
	}
	resource := r.PostForm.Get("resource")
	if resource != "" && strings.TrimSuffix(resource, "/") != issuer && resource != issuer+AssistantMcpPath {
		assistantError(w, http.StatusBadRequest, "invalid_target", "This computer gives sign-ins for itself alone.")
		return
	}
	now := self.args.Clock.Now()
	clientId := r.PostForm.Get("client_id")
	var tokens *assistantTokens
	var err error
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])
		kept := assistantTokenSha256(r.PostForm.Get("code"))
		tokens, err = func() (*assistantTokens, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			code := self.codes[kept]
			// good for one try, right or wrong
			delete(self.codes, kept)
			if code == nil || !now.Before(code.end) || code.form.ClientId != clientId || code.form.Redirect != r.PostForm.Get("redirect_uri") ||
				subtle.ConstantTimeCompare([]byte(challenge), []byte(code.form.Challenge)) != 1 || !self.onWithLock() {
				return nil, ErrAssistantToken
			}
			return self.book.first(code.approvalId, clientId, now)
		}()
	case "refresh_token":
		var ended *assistantGrant
		tokens, ended, err = func() (*assistantTokens, *assistantGrant, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if !self.onWithLock() {
				return nil, nil, ErrAssistantToken
			}
			return self.book.refresh(r.PostForm.Get("refresh_token"), clientId, now)
		}()
		if ended != nil {
			self.args.Log.Warningf("[assistants]a sign-in came a second time, so its assistant was removed")
			self.drop(ended.ApprovalId, true)
		}
	default:
		assistantError(w, http.StatusBadRequest, "unsupported_grant_type", "Use authorization_code or refresh_token.")
		return
	}
	if errors.Is(err, ErrAssistantToken) {
		assistantError(w, http.StatusBadRequest, "invalid_grant", "This sign-in is over. Connect the assistant again.")
		return
	}
	if err != nil {
		w.Header().Set("Retry-After", "5")
		assistantError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "This computer can't keep the sign-in now.")
		return
	}
	assistantJson(w, http.StatusOK, tokens)
}

// See the file header. The answer is the same for a token that stands for nothing.
func (self *AssistantServer) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		assistantError(w, http.StatusBadRequest, "invalid_request", "This isn't a form.")
		return
	}
	kept := assistantTokenSha256(r.PostForm.Get("token"))
	grant := func() *assistantGrant {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.book.load() != nil {
			return nil
		}
		return self.book.file.grant(func(grant *assistantGrant) bool {
			return grant.Refresh == kept || slices.ContainsFunc(grant.Access, func(token assistantAccessToken) bool { return token.Sha256 == kept })
		}, self.args.Clock.Now())
	}()
	if grant != nil {
		self.drop(grant.ApprovalId, true)
	}
	w.WriteHeader(http.StatusOK)
}

// The tools, for a sign-in that stands: see the server's file header for what each call asks.
func (self *AssistantServer) tools(w http.ResponseWriter, r *http.Request, issuer string) {
	signIn := func(code string) {
		if !self.takeStrange() {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		challenge := `Bearer resource_metadata="` + issuer + assistantPathResource + AssistantMcpPath + `"`
		if code != "" {
			challenge += `, error="` + code + `"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
		assistantError(w, http.StatusUnauthorized, "invalid_token", "Sign in: connect this assistant again.")
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(token, assistantAccessPrefix) {
		signIn("")
		return
	}
	now := self.args.Clock.Now()
	var grant *assistantGrant
	settings := self.args.Settings
	known, fits := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		held, err := self.book.access(token, now)
		if err != nil {
			return false, false
		}
		grant = held
		pace := self.paces[held.ApprovalId]
		if pace == nil {
			pace = &assistantPace{}
			self.paces[held.ApprovalId] = pace
		}
		// a stream that only listens runs as long as it likes and isn't a call
		if r.Method != http.MethodGet && settings.CallCount <= pace.running || !pace.take(now, settings.CallMinuteCount) {
			return true, false
		}
		if r.Method != http.MethodGet {
			pace.running += 1
		}
		return true, true
	}()
	switch {
	case !known:
		signIn("invalid_token")
		return
	case !fits:
		w.Header().Set("Retry-After", "10")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	if r.Method != http.MethodGet {
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if pace := self.paces[grant.ApprovalId]; pace != nil && 0 < pace.running {
				pace.running -= 1
			}
		}()
	}
	if err := self.holds(r.Context(), grant.ApprovalId); errors.Is(err, ErrAssistantToken) {
		signIn("invalid_token")
		return
	} else if err != nil {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "this computer can't check now whether you still allow this", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, settings.CallByteCount)
	inner := r.Clone(r.Context())
	// the sign-in is this file's alone
	inner.Header.Del("Authorization")
	inner.Header.Del("Cookie")
	self.args.Tools.ServeAssistant(w, inner, &AssistantAccess{NetworkId: self.args.NetworkId, ApprovalId: grant.ApprovalId, Use: grant.Use, EndMs: grant.EndMs,
		Holds: func(ctx context.Context) error { return self.holds(ctx, grant.ApprovalId) }})
}
