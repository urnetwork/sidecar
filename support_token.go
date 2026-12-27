//go:build !ios_extension && !sidecar_http

// The support client's token (DESIGN-COMPUTE §28.10, D-SUP-7, R-CTX-9; FB section 5; SUP-M13-08): a service token of
// the feedback audience from the token exchange every other service's comes from (Sidecar.ServiceToken, §7.8: 15
// minutes, owner decision 2, under §28.10's hour), bound to this sidecar's key by the exchange's DPoP proof, held by the
// support client and never in an agent's environment, a reply, a log or a support-log field (I-7).
//
// Its resource is the feedback service's origin, https://<host>, the host the newest verified policy's support line
// names, so the token is for the one service a message may go to. Its scopes are asked by who this sidecar is to the
// exchange's table (AclFeedbackScopes): every scope a member's device or an agents' enclave takes, of which a tagged
// sidecar is granted send and its own items alone. The source asks again for exactly what the exchange last granted, so
// a partial grant is kept as a whole one is, and asks for them all again once the service refuses the token.
//
// A token the service refuses, its 401, is forgotten at once (ForgetSupportToken, through Sidecar.ForgetServiceToken), so
// the next call exchanges again. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
)

// The scopes a support client asks: those a member's device takes, the most any sender is granted.
var supportTokenScopes = []string{AclFeedbackScopeSend, AclFeedbackScopeAuto, AclFeedbackScopeReadOwn, AclFeedbackScopeReadMember}

// A token source that drops a token the feedback service refused, so its next SupportToken exchanges again.
type SupportTokenForgetter interface {
	ForgetSupportToken()
}

// A token source that knows what its last token was granted, so a client reads no more events than the token may.
type SupportEventsScoper interface {
	// member for a token that reads its member's whole conversation, mine for one that reads its sidecar's own items
	SupportEventsScope() string
}

// The events source's last token may read: its member's, unless the source says that the grant is the sidecar's own.
func supportEventsScope(source SupportTokenSource) string {
	if scoper, ok := source.(SupportEventsScoper); ok {
		return scoper.SupportEventsScope()
	}
	return supportEventsMember
}

// Forgets the source's token when err is the service's refusal of it, a 401; any other answer keeps it.
func forgetRefusedSupportToken(source SupportTokenSource, err error) {
	if err == nil || supportServiceResultOf(err) != SupportLogPostResultUnauthorized {
		return
	}
	var serviceError *supportServiceError
	if !errors.As(err, &serviceError) || serviceError.status == 0 {
		// no answer of the service's: no token was presented, so none is forgotten
		return
	}
	if forgetter, ok := source.(SupportTokenForgetter); ok {
		forgetter.ForgetSupportToken()
	}
}

// What the source asks of the Sidecar's token keeper: Sidecar.GrantedServiceToken and ForgetServiceToken.
type supportServiceTokens interface {
	GrantedServiceToken(ctx context.Context, resource string, scopes []string) (string, []string, error)
	ForgetServiceToken(resource string, scopes []string)
}

// A token for the support client from the Sidecar's exchange.
type sidecarSupportTokenSource struct {
	tokens supportServiceTokens
	// where the service's host comes from: the newest verified policy's support line
	policy SupportPolicySource
	// what of the scopes this device may ask for by its own log, or why it may ask for none; nil asks for them all
	permitted func(scopes []string) ([]string, error)

	stateLock sync.Mutex
	// the resource and scopes of the last grant, asked again while its resource stands; nil asks supportTokenScopes
	resource string
	scopes   []string
}

// A source over tokens, reading the host from policy at each use.
func newSidecarSupportTokenSource(tokens supportServiceTokens, policy SupportPolicySource) *sidecarSupportTokenSource {
	return &sidecarSupportTokenSource{tokens: tokens, policy: policy}
}

// The feedback service's origin, the token's resource (RFC 8707), from the policy's support line.
func supportTokenResource(policy SupportPolicySource) (string, error) {
	line, err := supportLine(policy)
	if err != nil {
		return "", err
	}
	return "https://" + line.Host, nil
}

// See SupportTokenSource. Refuses SupportRefusalNoHost while the policy names no host, the exchange's refusal as the
// Sidecar answers it, and ErrSupportTokenNoScope for a grant of no feedback scope.
func (self *sidecarSupportTokenSource) SupportToken(ctx context.Context) (string, error) {
	resource, err := supportTokenResource(self.policy)
	if err != nil {
		return "", err
	}
	scopes := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.resource != resource || len(self.scopes) == 0 {
			return slices.Clone(supportTokenScopes)
		}
		return slices.Clone(self.scopes)
	}()
	if self.permitted != nil {
		if scopes, err = self.permitted(scopes); err != nil {
			return "", err
		}
	}
	token, granted, err := self.tokens.GrantedServiceToken(ctx, resource, scopes)
	if err != nil {
		return "", err
	}
	if token == "" || len(granted) == 0 {
		self.tokens.ForgetServiceToken(resource, scopes)
		return "", ErrSupportTokenNoScope
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.resource = resource
		self.scopes = slices.Clone(granted)
	}()
	return token, nil
}

// See SupportEventsScoper. The exchange grants a tagged sidecar no feedback:read:member, and the service refuses
// scope=member without it, so such a sidecar reads its own items (§28.9, Q-SUP-9). Before a first grant it is member's.
func (self *sidecarSupportTokenSource) SupportEventsScope() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < len(self.scopes) && !slices.Contains(self.scopes, AclFeedbackScopeReadMember) {
		return supportEventsMine
	}
	return supportEventsMember
}

// See SupportTokenForgetter: the kept token for the last grant's resource and scopes goes, and the next call asks every
// scope again.
func (self *sidecarSupportTokenSource) ForgetSupportToken() {
	resource, scopes := func() (string, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		resource, scopes := self.resource, self.scopes
		self.resource, self.scopes = "", nil
		return resource, scopes
	}()
	if resource != "" {
		self.tokens.ForgetServiceToken(resource, scopes)
	}
}

// The exchange granted no feedback scope: the support client posts and reads nothing under such a token.
var ErrSupportTokenNoScope = errors.New("support: the exchange granted no feedback scope")
