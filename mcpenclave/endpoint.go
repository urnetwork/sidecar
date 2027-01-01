// Package mcpenclave is the MCP enclave's own part of the agent track
// (DESIGN-MCP.md §51.6, §51.7, §51.9, §51.11; CO-149, CO-155, CO-161,
// CO-162; D-AG-4 to D-AG-8, D-AG-15, D-AG-16).
//
// The MCP enclave is an agents' enclave whose image profile adds `ur mcp`
// over MCP's streamable HTTP transport at its system name, mcp.<net>.<root>,
// beside §7.10's remote Harness. This package holds what that profile adds,
// each part behind interfaces so it plugs into the enclave image, the
// daemon's catalog and the Harness as the second pass leaves them:
//
//   - Endpoint: the enclave's OAuth 2.1 resource server. A token must be
//     bound to the enclave's own resource (RFC 8707) and to its own network;
//     any other audience is refused. It serves the protected resource
//     metadata and the evidence (/.well-known/ur-attestation), and marks a
//     session the plain front relays, which may neither complete a birth nor
//     carry a recovery code.
//   - UrTool: the `ur` tool, one ur command at the tier of the catalog tool
//     it maps to, never a shell (ur.go).
//   - Authority: an agent-only network's authority, born in the enclave,
//     its make-before-break replacement, no idle stop, recovery by code with
//     no veto window while alone, and a person attaching (authority.go).
//   - AgentAcks: disclosure_ack and approval_answer, in an agent-only
//     network only (acks.go).
//   - HarnessHandoff: harness_run with on: "enclave", the enclave's Harness
//     on a private model, its progress, approvals and result on the same
//     session (handoff.go).
//
// Nothing here logs a command, a result, a token or an address.
package mcpenclave

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// The header the plain front sets on each relayed request (server
// mcp.PlainFrontHeader). A session carrying it is read by the front.
const PlainFrontHeader = "X-UR-Mcp-Front"

// The paths the endpoint serves beside the MCP path.
const (
	ResourceMetadataPath = "/.well-known/oauth-protected-resource"
	AttestationPath      = "/.well-known/ur-attestation"
	McpPath              = "/mcp"
)

// A verified access token's claims. The verifier checks the signature
// against URnetwork's published keys, the issuer and the expiry; the
// endpoint checks the audience and the network.
type TokenClaims struct {
	Subject   string
	NetworkId string
	ClientId  string
	// The signed agent key claim, if this is a key-backed session.
	ApiKeyId string
	Audience []string
	Scopes   []string
	Expiry   time.Time
}

// Verifies a bearer token's signature, issuer and expiry.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (*TokenClaims, error)
}

// The enclave's evidence, served to anyone: it binds the enclave's TLS key,
// and in an agent-only network the network's keys, to the measured image
// (§11.4, §51.6). On Cathedral as offered there is none of the room's own.
type EvidenceSource interface {
	Evidence(ctx context.Context) ([]byte, error)
}

// One MCP session at the enclave, as the endpoint admitted it.
type Session struct {
	NetworkId string
	Subject   string
	ClientId  string
	// The signed agent key claim, if this is a key-backed session.
	ApiKeyId string
	Scopes   []string
	// relayed by the plain front, which reads every message: no birth and
	// no recovery code on it
	Fronted bool
}

type sessionKey struct{}

// The session the endpoint admitted, from a request's context.
func SessionFromContext(ctx context.Context) (*Session, bool) {
	session, ok := ctx.Value(sessionKey{}).(*Session)
	return session, ok
}

// A context carrying session, for callers below the endpoint and tests.
func WithSession(ctx context.Context, session *Session) context.Context {
	return context.WithValue(ctx, sessionKey{}, session)
}

// What the endpoint is built from.
type EndpointConfig struct {
	// the network the enclave serves
	NetworkId string
	// https://mcp.<net>.<root>, the audience its tokens are bound to
	Resource string
	// URnetwork's authorization server, the issuer
	AuthorizationServer string
	Scopes              []string
	Verifier            TokenVerifier
	Evidence            EvidenceSource
	// `ur mcp` over streamable HTTP, the catalog's server
	Mcp http.Handler
	// A host with a credit ledger serves paid work here, after the token
	// verifier has established the network and client.
	InlineCredit func(*Session, http.Handler) http.Handler
	// the daemon's clock
	Now func() time.Time
}

var ErrWrongAudience = errors.New("the token is not bound to this enclave")
var ErrWrongNetwork = errors.New("the token is for another network")

// Checks verified claims against the enclave: its resource among the
// audiences, its network, an expiry in the future.
func (self *EndpointConfig) Admit(claims *TokenClaims, now time.Time) error {
	if claims == nil {
		return errors.New("no token")
	}
	if !slices.Contains(claims.Audience, strings.TrimSuffix(self.Resource, "/")) {
		return ErrWrongAudience
	}
	if claims.NetworkId != self.NetworkId {
		return ErrWrongNetwork
	}
	if !now.Before(claims.Expiry) {
		return errors.New("the token has expired")
	}
	return nil
}

// The endpoint: the protected resource metadata and the evidence, open; the
// MCP path, behind a token for this enclave.
func NewEndpoint(config *EndpointConfig) http.Handler {
	mux := http.NewServeMux()
	resourceMetadataUrl := strings.TrimSuffix(config.Resource, "/") + ResourceMetadataPath
	mux.HandleFunc(ResourceMetadataPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"resource":                 strings.TrimSuffix(config.Resource, "/"),
			"authorization_servers":    []string{config.AuthorizationServer},
			"scopes_supported":         config.Scopes,
			"bearer_methods_supported": []string{"header"},
		})
	})
	mux.HandleFunc(AttestationPath, func(w http.ResponseWriter, r *http.Request) {
		if config.Evidence == nil {
			http.Error(w, "no evidence", http.StatusNotFound)
			return
		}
		evidence, err := config.Evidence.Evidence(r.Context())
		if err != nil {
			http.Error(w, "no evidence", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(evidence)
	})
	challenge := func(w http.ResponseWriter, reason string) {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer error=%q, resource_metadata=%q", reason, resourceMetadataUrl))
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
	mux.HandleFunc(McpPath, func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			challenge(w, "invalid_request")
			return
		}
		claims, err := config.Verifier.Verify(r.Context(), token)
		if err != nil {
			challenge(w, "invalid_token")
			return
		}
		if err := config.Admit(claims, config.Now()); err != nil {
			challenge(w, "invalid_token")
			return
		}
		session := &Session{
			NetworkId: claims.NetworkId,
			Subject:   claims.Subject,
			ClientId:  claims.ClientId,
			ApiKeyId:  claims.ApiKeyId,
			Scopes:    slices.Clone(claims.Scopes),
			Fronted:   r.Header.Get(PlainFrontHeader) != "",
		}
		handler := config.Mcp
		if config.InlineCredit != nil {
			handler = config.InlineCredit(session, handler)
		}
		handler.ServeHTTP(w, r.WithContext(WithSession(r.Context(), session)))
	})
	return mux
}
