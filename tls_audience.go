//go:build !sidecar_http && !ios_extension

// §13.7's audience check (R-TLS-5, D-TLS-5, D-TLS-13, D-TLS-14, FI-11, I-4, owner decisions 42 and 811): only the
// front enforces a publish grant's audience, and a modified sidecar skips it (§21.4), so the front makes no claim to
// any server and takes its grant from this device's own evaluation of its config (TlsFrontPolicy), never from the
// ticket or a server's answer. The check gives a pass bound to one connection, and only a pass opens the target
// (TlsFrontConn.openTarget), so no application byte reaches the local service before it, whatever the ALPN:
//
//	public          passes, explicitly
//	link            http: a __Host-ur-link cookie holding a TlsLinkToken that verifies (tls_link.go); raw: the
//	                handshake's client certificate hashing to the grant's pin over TLS 1.3
//	members         §7.8's edge login: a sealed __Host-ur-session naming a member this device's config holds now,
//	                checked on every request, so a removal ends the session at the next one
//	members-device  members' edge login and then a consented device's edge-login statement (tls_members_device.go):
//	                a session that names that device, which counts while the device stays consented for its member
//	                and the member a member, checked on every request
//	accounts        the edge login of any URnetwork account (owner decision 811): a session of the account kind
//	invited         the same, signed in under invited against the invite list the endpoint holds now: a session
//	                signed in against another list, or under accounts, does not count (tlsInviteListDigest)
//
// A members session never counts under accounts or invited, nor an account session under members or members-device,
// and a members session never under members-device; a members-device session counts under members.
//
// Under the four sign-in audiences each request takes its route's mode (§13.7's routes row), from the endpoint's
// table (TlsFrontRulesPolicy, or a system publish's built-in TlsFrontTarget.Routes) by TlsRouteMode on the request's
// path, and required for every route where the grant lacks open_routes:
//
//	required  a counted session passes with the visitor; without one a navigation goes to edge login under the
//	          endpoint's audience and anything else gets 401
//	optional  passes either way, with the visitor where a session counts and anonymous otherwise
//	public    passes with no visitor and reads no session, even a signed-in visitor's
//
// The pass carries the visitor on the request's context (TlsVisitorOf), which a component handler reads without a
// token, and the proxy hands the service as a TlsVisitorToken (tls_http.go, tls_visitor_token.go). The issuer's ID
// token is checked against this config's members too (§2.8 EX8), never trusted alone.
//
// NewTlsFrontConfigPolicy is the production policy, over the verified ConfigState: a grant is the set of this
// sidecar's publish rules that take the host and the endpoint's tls/ name for listen, or where none does, those that
// take the host and bind no socket at all, never one binding another port's name; rules that disagree on audience,
// mode, pin, open routes or visitors-pay mode give none, the closed direction, and so does a grant whose audience or
// visitors-pay mode this build does not name, or whose visitors pay or open routes §13.7 gives no meaning under its
// audience and mode (owner decisions 811, 812). ACL-M5-01's AclState.PublishGrant is meant to answer the same; until
// it lands this reads the rules itself. NewTlsFrontConfigPolicyWithLocal adds the endpoints' route tables and invite
// lists from the local policy the config head compiled to (AclLocalPolicy.TlsEndpointRules), which no row carries.
//
// Each check sits between barriers, tls.front_audience.before and .after, keyed by the connection's id. Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The tls/ name §13.9's system publish serves, and the receiver's listen grant that stands in for its grants.
const (
	tlsSystemPublishName   = "tls/443/mta-sts"
	tlsSystemPublishListen = "smtp/25/mx"
)

// One endpoint's publish grant as this device's evaluation holds it (§8.4): the audience, mode, pin, open routes and
// visitors-pay mode the front enforces. A copy, which the caller may keep.
type TlsPublishGrant struct {
	// The rule_ids of the rules that grant it, one but where several agree. A link token names one.
	GrantIds [][]byte
	// members, members-device, link, public, accounts or invited; unspecified reads as members and is never answered.
	Audience protocol.AclAudience
	// http or raw; unspecified reads as http and is never answered.
	AppMode protocol.AclAppMode
	// A raw link's pin, 32 bytes, else nil.
	LinkSpkiSha256 []byte
	// Whether some route of the endpoint's table is optional or public (§13.7; owner decision 811). Without it every
	// route is required, whatever the table says.
	OpenRoutes bool
	// off, ask or required (§13.7; owner decisions 812, 813); unspecified reads as off and is never answered.
	VisitorPays protocol.AclVisitorPays
	// When the last of the rules ends; zero for none.
	Expires time.Time
	// The config version the grant was read at, ConfigState.Pin's; 0 where the policy does not say.
	PolicyVersion uint64
}

// Whether grantId is one of the grant's rules.
func (self *TlsPublishGrant) holds(grantId []byte) bool {
	for _, held := range self.GrantIds {
		if bytes.Equal(held, grantId) {
			return true
		}
	}
	return false
}

// What the front reads of this device's own evaluation of its config (owner decisions 3, 6 and 42; §8.10). Each
// answer is the newest verified state's, at now. Safe for concurrent use.
type TlsFrontPolicy interface {
	// This sidecar's grant to publish host under the tls/ name, nil for none.
	PublishGrant(name string, host string, now time.Time) *TlsPublishGrant
	// signerId's grant of rule grantId to publish host under name, nil when that sidecar holds none by that rule:
	// whether a link token's signer is a sidecar the grant names.
	PublishGrantOf(signerId Id, grantId []byte, name string, host string, now time.Time) *TlsPublishGrant
	// Whether memberId is a member of this network now.
	MemberActive(memberId Id, now time.Time) bool
	// An admitted, unrevoked sidecar's identity public key, nil for any other.
	IdentityKey(sidecarId Id) []byte
	// Whether sidecarId is a device of memberId consented now (§8.5's consented(d, M)), and neither read_only, whose
	// statements every verifier refuses (§7.9), nor suspended: what may vouch for a members-device login.
	DeviceConsented(sidecarId Id, memberId Id, now time.Time) bool
}

// What a TlsFrontPolicy may also answer (owner decision 811): an endpoint's route table and invite list, which the
// config repo holds beside the network's policy and no server reads. A policy that answers none, as one written before
// it, gives every endpoint the default, every route required and no invite, the closed direction.
type TlsFrontRulesPolicy interface {
	// The rules of the endpoint named name, a tls/<port>/<host> name, as AclLocalPolicy.TlsEndpointRules answers them:
	// a copy, with "/" required where its table sets none, and the default for an endpoint the policy does not name.
	EndpointRules(name string) *AclTlsEndpoint
}

// What a TlsFrontPolicy may also answer where the paths of one endpoint take different visitors: a program share host's
// alone (program_share_serve.go), whose shares each have an audience of their own. The issuer holds one grant for the
// whole host, so a sign-in there asks for its path's audience (ur_audience), and its ID token names the one it was made
// for, which the callback holds to the path's. Such an endpoint takes members and accounts, nothing else.
type tlsFrontPathPolicy interface {
	// The audience path, decoded, signs its visitors in under now: accounts, or members, which any path with no
	// audience of its own takes.
	PathAudience(path string) protocol.AclAudience
}

// The policy over this device's verified config: state answers the newest ConfigState its config client holds, nil
// before the first, when every question refuses. It answers no endpoint's rules, so each endpoint takes the default.
func NewTlsFrontConfigPolicy(sidecarId Id, state func() *ConfigState) TlsFrontPolicy {
	return &tlsFrontConfigPolicy{sidecarId: sidecarId, state: state}
}

// NewTlsFrontConfigPolicy, its endpoints' rules from local: the local policy the newest config head compiled to
// (SidecarConfigFollower.AclLocal), nil before one did, when every endpoint takes the default.
func NewTlsFrontConfigPolicyWithLocal(sidecarId Id, state func() *ConfigState, local func() *AclLocalPolicy) TlsFrontPolicy {
	return &tlsFrontConfigPolicy{sidecarId: sidecarId, state: state, local: local}
}

// See NewTlsFrontConfigPolicy.
type tlsFrontConfigPolicy struct {
	sidecarId Id
	state     func() *ConfigState
	// nil for none
	local func() *AclLocalPolicy
}

var _ TlsFrontRulesPolicy = (*tlsFrontConfigPolicy)(nil)

// See TlsFrontRulesPolicy.
func (self *tlsFrontConfigPolicy) EndpointRules(name string) *AclTlsEndpoint {
	var local *AclLocalPolicy
	if self.local != nil {
		local = self.local()
	}
	return local.TlsEndpointRules(name)
}

// The newest state's ACL evaluation, nil when there is none.
func (self *tlsFrontConfigPolicy) acl() *AclState {
	state := self.state()
	if state == nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return nil
	}
	return acl
}

// See TlsFrontPolicy. The grant carries the version of the state it was read from.
func (self *tlsFrontConfigPolicy) PublishGrant(name string, host string, now time.Time) *TlsPublishGrant {
	state := self.state()
	if state == nil {
		return nil
	}
	acl, err := state.Acl()
	if err != nil {
		return nil
	}
	grant := tlsPublishGrantOf(acl, AclSidecarSubject(self.sidecarId), name, host, nil, now)
	if grant != nil {
		grant.PolicyVersion = state.Pin().GetVersion()
	}
	return grant
}

// See TlsFrontPolicy.
func (self *tlsFrontConfigPolicy) PublishGrantOf(signerId Id, grantId []byte, name string, host string, now time.Time) *TlsPublishGrant {
	if len(grantId) == 0 {
		return nil
	}
	return tlsPublishGrantOf(self.acl(), AclSidecarSubject(signerId), name, host, grantId, now)
}

// See TlsFrontPolicy.
func (self *tlsFrontConfigPolicy) MemberActive(memberId Id, now time.Time) bool {
	state := self.state()
	return state != nil && state.Member(memberId) != nil
}

// See TlsFrontPolicy.
func (self *tlsFrontConfigPolicy) DeviceConsented(sidecarId Id, memberId Id, now time.Time) bool {
	state := self.state()
	if state == nil {
		return false
	}
	acl, err := state.Acl()
	if err != nil {
		return false
	}
	row := state.SidecarRow(sidecarId)
	if row == nil || row.GetRevokedAt() != 0 || row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY) != 0 ||
		state.Suspended(sidecarId) {
		return false
	}
	return acl.ConsentedFor(sidecarId, memberId)
}

// See TlsFrontPolicy.
func (self *tlsFrontConfigPolicy) IdentityKey(sidecarId Id) []byte {
	state := self.state()
	if state == nil {
		return nil
	}
	// a revoked row signs nothing; with no row only the genesis owner has a key (ConfigState.IdentityKey)
	if row := state.SidecarRow(sidecarId); row != nil && row.GetRevokedAt() != 0 {
		return nil
	}
	return bytes.Clone(state.IdentityKey(sidecarId))
}

// The grant subject holds to publish host under name at now, by rule grantId alone when it is not nil: see the file
// header. The system publish stands on the receiver's smtp/25/mx listen grant, public, http and off (§13.9).
func tlsPublishGrantOf(state *AclState, subject AclSubject, name string, host string, grantId []byte, now time.Time) *TlsPublishGrant {
	if state == nil || host == "" {
		return nil
	}
	if name == tlsSystemPublishName {
		decision := state.MayListen(subject, AclSocketName{PublicName: tlsSystemPublishListen}, now)
		if !decision.Allowed || decision.Rule == nil || (grantId != nil && !bytes.Equal(decision.Rule.GetRuleId(), grantId)) {
			return nil
		}
		grant := &TlsPublishGrant{
			GrantIds:    [][]byte{bytes.Clone(decision.Rule.GetRuleId())},
			Audience:    protocol.AclAudience_ACL_AUDIENCE_PUBLIC,
			AppMode:     protocol.AclAppMode_ACL_APP_MODE_HTTP,
			VisitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF,
		}
		if expires := decision.Rule.GetExpires(); expires != 0 {
			grant.Expires = time.UnixMilli(expires)
		}
		return grant
	}
	nowMs := now.UnixMilli()
	resolved := state.resolve(&subject, nowMs)
	if resolved.deny != 0 {
		return nil
	}
	// rules that bind this name, and rules that bind no socket at all; a rule binding another socket is neither
	hostOnlyRules := []*aclRule{}
	boundRules := []*aclRule{}
	state.findResourceRule(&resolved, nowMs, protocol.AclAction_ACL_ACTION_PUBLISH, func(rule *aclRule) bool {
		if grantId != nil && !bytes.Equal(rule.row.GetRuleId(), grantId) {
			return false
		}
		coversHost := false
		coversName := false
		bindsSocket := false
		for _, pattern := range rule.publicNames {
			if strings.Contains(pattern, "/") {
				bindsSocket = true
				coversName = coversName || aclPublicSocketCovers(pattern, name)
			} else {
				coversHost = coversHost || aclDnsHostCovers(pattern, host)
			}
		}
		switch {
		case !coversHost:
		case coversName && rule.allows(protocol.AclAction_ACL_ACTION_LISTEN):
			boundRules = append(boundRules, rule)
		case !bindsSocket:
			hostOnlyRules = append(hostOnlyRules, rule)
		}
		// every rule is read, so the set is whole
		return false
	})
	rules := boundRules
	if len(rules) == 0 {
		rules = hostOnlyRules
	}
	if len(rules) == 0 {
		return nil
	}
	grant := &TlsPublishGrant{
		Audience:       tlsGrantAudience(rules[0].row.GetAudience()),
		AppMode:        tlsGrantAppMode(rules[0].row.GetAppMode()),
		LinkSpkiSha256: bytes.Clone(rules[0].row.GetLinkSpkiSha256()),
		OpenRoutes:     rules[0].row.GetOpenRoutes(),
		VisitorPays:    aclPublishVisitorPays(rules[0].row.GetVisitorPays()),
	}
	if _, known := protocol.AclAudience_name[int32(grant.Audience)]; !known ||
		!aclPublishVisitorPaysFits(grant.Audience, grant.AppMode, grant.VisitorPays) ||
		!aclPublishOpenRoutesFits(grant.Audience, grant.AppMode, grant.OpenRoutes) {
		// an audience or visitors-pay mode a newer build adds, or sign-in fields where they mean nothing: no grant
		return nil
	}
	unbounded := false
	for _, rule := range rules {
		if tlsGrantAudience(rule.row.GetAudience()) != grant.Audience || tlsGrantAppMode(rule.row.GetAppMode()) != grant.AppMode ||
			!bytes.Equal(rule.row.GetLinkSpkiSha256(), grant.LinkSpkiSha256) || rule.row.GetOpenRoutes() != grant.OpenRoutes ||
			aclPublishVisitorPays(rule.row.GetVisitorPays()) != grant.VisitorPays {
			// rules that disagree leave the front no audience, routes or payer to enforce, so none passes
			return nil
		}
		grant.GrantIds = append(grant.GrantIds, bytes.Clone(rule.row.GetRuleId()))
		if rule.expiresMs == 0 {
			unbounded = true
		} else if expires := time.UnixMilli(rule.expiresMs); expires.After(grant.Expires) {
			grant.Expires = expires
		}
	}
	if unbounded {
		grant.Expires = time.Time{}
	}
	return grant
}

// An audience with unspecified read as members (§8.4's default).
func tlsGrantAudience(audience protocol.AclAudience) protocol.AclAudience {
	if audience == protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED {
		return protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	}
	return audience
}

// An app mode with unspecified read as http (§8.4's default).
func tlsGrantAppMode(appMode protocol.AclAppMode) protocol.AclAppMode {
	if appMode == protocol.AclAppMode_ACL_APP_MODE_UNSPECIFIED {
		return protocol.AclAppMode_ACL_APP_MODE_HTTP
	}
	return appMode
}

// What one audience check gives one connection, and on http one request: the only key to its target.
type tlsAudiencePass struct {
	conn     *TlsFrontConn
	audience protocol.AclAudience
	// the grant the check passed under, which a reach receipt names (tls_reach_receipt.go)
	grant *TlsPublishGrant
	// members and members-device: who the session names
	memberId Id
	// the sign-in audiences: the route's mode the request passed under; zero under link and public, which take none
	route AclTlsRouteMode
	// the counted session the request passed with, nil for none: never on a public route
	session *tlsSession
	// the session bound the connection at tlsedge, so its network pays for the connection's bytes: the token's charge
	// visitor (tls_charge_bind.go; owner decision 812)
	charged bool
	// the TlsVisitorToken the proxy hands the service for the session, "" for none (tls_http.go)
	token string
}

// The signed-in visitor of a pass, nil for none.
func (self *tlsAudiencePass) visitor() *TlsVisitor {
	if self == nil || self.session == nil {
		return nil
	}
	session := self.session
	return &TlsVisitor{
		UserId:      session.userId,
		MemberId:    session.memberId,
		NetworkId:   session.networkId,
		NetworkName: session.networkName,
		ClientId:    session.clientId,
		Audience:    self.audience,
		Route:       self.route,
		Charged:     self.charged,
	}
}

// Carries a pass on a request's context, to the target's transport.
type tlsAudiencePassKey struct{}

// The pass ctx carries, nil for none.
func tlsAudiencePassOf(ctx context.Context) *tlsAudiencePass {
	pass, _ := ctx.Value(tlsAudiencePassKey{}).(*tlsAudiencePass)
	return pass
}

// The signed-in visitor a request passed the front with (§13.7's identity row; owner decision 811), as a component
// handler reads it from the request's context with no token (§13.9's system publishes): what the request's
// TlsVisitorToken says. A copy.
type TlsVisitor struct {
	// The visitor's user. A legacy member session with no user can reach an in-process component with
	// this field zero. The proxy requires a fresh sign-in before issuing a token (QD-2171).
	UserId Id
	// members and members-device: the member the session names; zero under accounts and invited.
	MemberId Id
	// The visitor's network: this network under members and members-device.
	NetworkId Id
	// That network's name as the issuer named it, "" where the session holds none.
	NetworkName string
	// The client that signed in, zero for none (tls-signin-plan-client-claim).
	ClientId Id
	// The endpoint's audience the request passed under.
	Audience protocol.AclAudience
	// The route's mode the request passed under, required or optional.
	Route AclTlsRouteMode
	// The visitor's network pays for the connection's bytes, which the visitor's session bound at tlsedge: the
	// token's charge visitor (owner decision 812). False for the token's none.
	Charged bool
}

// The signed-in visitor ctx's request passed the front with, nil for none: a public route's, an optional route's
// without a counted session, a link or public endpoint's, and a request that passed no check.
func TlsVisitorOf(ctx context.Context) *TlsVisitor {
	return tlsAudiencePassOf(ctx).visitor()
}

// How one HTTP request's check came out.
type tlsAudienceOutcome int

const (
	// The request reaches the service with the pass.
	tlsAudiencePassed tlsAudienceOutcome = iota + 1
	// A sign-in audience's required route, no counted session, on a navigation: edge login.
	tlsAudienceLogin
	// A sign-in audience's required route, no counted session, not a navigation: 401.
	tlsAudienceUnauthorized
	// Anything else: 403.
	tlsAudienceForbidden
)

// One HTTP request's verdict.
type tlsAudienceVerdict struct {
	outcome tlsAudienceOutcome
	// set when passed
	pass *tlsAudiencePass
	// the grant the check read, nil when there was none
	grant *TlsPublishGrant
}

// One front's check.
type tlsAudienceCheck struct {
	front *TlsFront
}

// The endpoint's grant at now, for the mode the registration signed, nil for none or another mode.
func (self *tlsAudienceCheck) grant(appMode protocol.AclAppMode, now time.Time) *TlsPublishGrant {
	target := self.front.target
	grant := self.front.policy.PublishGrant(target.Name, target.host(), now)
	if grant == nil || grant.AppMode != appMode {
		return nil
	}
	return grant
}

// The endpoint's route table and invite list (§13.7): the policy's (TlsFrontRulesPolicy), the default where it answers
// none, its routes the target's built-in table where the target has one. A copy.
func (self *TlsFront) endpointRules() *AclTlsEndpoint {
	var rules *AclTlsEndpoint
	if rulesPolicy, ok := self.policy.(TlsFrontRulesPolicy); ok {
		rules = rulesPolicy.EndpointRules(self.target.Name)
	}
	if rules == nil {
		rules = (*AclLocalPolicy)(nil).TlsEndpointRules(self.target.Name)
	}
	if self.target.Routes != nil {
		rules.Routes = slices.Clone(self.target.Routes)
	}
	return rules
}

// grant as path takes it, and whether the endpoint's paths have audiences of their own (tlsFrontPathPolicy): a copy
// with the path's, members for any but accounts; grant itself anywhere else.
func (self *TlsFront) pathGrant(grant *TlsPublishGrant, path string) (*TlsPublishGrant, bool) {
	paths, ok := self.policy.(tlsFrontPathPolicy)
	if !ok || grant == nil {
		return grant, false
	}
	pathGrant := *grant
	pathGrant.Audience = protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	if paths.PathAudience(path) == protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS {
		pathGrant.Audience = protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS
	}
	return &pathGrant, true
}

// raw: public passes; link needs the handshake's client certificate to hash to the grant's pin, over TLS 1.3.
func (self *tlsAudienceCheck) checkRaw(conn *TlsFrontConn) *tlsAudiencePass {
	testHookBarrier("tls.front_audience.before", conn.barrierKey)
	defer testHookBarrier("tls.front_audience.after", conn.barrierKey)
	return self.rawPass(conn)
}

// checkRaw's own reading, which a connection that goes on is held to again (TlsFrontConn.recheck).
func (self *tlsAudienceCheck) rawPass(conn *TlsFrontConn) *tlsAudiencePass {
	grant := self.grant(protocol.AclAppMode_ACL_APP_MODE_RAW, self.front.clock.Now())
	if grant == nil {
		return nil
	}
	switch grant.Audience {
	case protocol.AclAudience_ACL_AUDIENCE_PUBLIC:
	case protocol.AclAudience_ACL_AUDIENCE_LINK:
		if tlsLinkPinCheck(conn.ConnectionState(), grant.LinkSpkiSha256) != nil {
			return nil
		}
	default:
		return nil
	}
	return &tlsAudiencePass{conn: conn, audience: grant.Audience, grant: grant}
}

// http: one request's check, on view's counted cookies (§13.7's other-origins row).
func (self *tlsAudienceCheck) checkHttp(r *http.Request, conn *TlsFrontConn, view *tlsHttpSessionView) *tlsAudienceVerdict {
	testHookBarrier("tls.front_audience.before", conn.barrierKey)
	defer testHookBarrier("tls.front_audience.after", conn.barrierKey)
	return self.httpVerdict(r, conn, view)
}

// Whether the request that pass let through would pass now, as the visitor it passed as: a WebSocket or a long answer
// goes on no longer than a new request could begin. A visitor who signed in and no longer counts ends on an optional
// route too, where the service still takes them for who they were. A public route or endpoint takes anyone.
func (self *tlsAudienceCheck) stillPasses(r *http.Request, conn *TlsFrontConn, view *tlsHttpSessionView, pass *tlsAudiencePass) bool {
	verdict := self.httpVerdict(r, conn, view)
	if verdict.outcome != tlsAudiencePassed {
		return false
	}
	return pass.session == nil || verdict.pass.session != nil || verdict.pass.route != AclTlsRouteModeOptional
}

// checkHttp's own reading of a request.
func (self *tlsAudienceCheck) httpVerdict(r *http.Request, conn *TlsFrontConn, view *tlsHttpSessionView) *tlsAudienceVerdict {
	now := self.front.clock.Now()
	grant := self.grant(protocol.AclAppMode_ACL_APP_MODE_HTTP, now)
	if grant == nil {
		return &tlsAudienceVerdict{outcome: tlsAudienceForbidden}
	}
	grant, _ = self.front.pathGrant(grant, r.URL.Path)
	switch grant.Audience {
	case protocol.AclAudience_ACL_AUDIENCE_PUBLIC:
		return &tlsAudienceVerdict{outcome: tlsAudiencePassed, grant: grant, pass: &tlsAudiencePass{conn: conn, audience: grant.Audience, grant: grant}}
	case protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE,
		protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED:
		return self.checkSignIn(r, conn, view, grant, now)
	case protocol.AclAudience_ACL_AUDIENCE_LINK:
		if _, err := self.linkUntil(view.link, conn, grant, now); err == nil {
			return &tlsAudienceVerdict{outcome: tlsAudiencePassed, grant: grant, pass: &tlsAudiencePass{conn: conn, audience: grant.Audience, grant: grant}}
		}
		return &tlsAudienceVerdict{outcome: tlsAudienceForbidden, grant: grant}
	}
	// nothing else is an audience
	return &tlsAudienceVerdict{outcome: tlsAudienceForbidden, grant: grant}
}

// A sign-in audience's request: its route's mode, then the session where the mode reads one (the file header).
func (self *tlsAudienceCheck) checkSignIn(r *http.Request, conn *TlsFrontConn, view *tlsHttpSessionView, grant *TlsPublishGrant, now time.Time) *tlsAudienceVerdict {
	rules := self.front.endpointRules()
	route := AclTlsRouteModeRequired
	if grant.OpenRoutes {
		route = TlsRouteMode(rules.Routes, r.URL.EscapedPath())
	}
	pass := &tlsAudiencePass{conn: conn, audience: grant.Audience, grant: grant, route: route}
	if route == AclTlsRouteModePublic {
		// no session is read: the visitor's own headers pass as sent, and no token goes with them
		return &tlsAudienceVerdict{outcome: tlsAudiencePassed, grant: grant, pass: pass}
	}
	origin := tlsEdgeLoginOrigin(conn)
	session := self.front.sessions.openSession(view.session, origin, now)
	if session != nil && self.counts(session, grant, rules, origin, now) {
		// A counted legacy member must sign in again before charging or proxying, even on an
		// optional route. The service subject always names a user (QD-2171). A component handler
		// still sees its separate member and user fields on the request context.
		if self.front.target.Handler == nil && session.userId == (Id{}) {
			if view.navigation {
				return &tlsAudienceVerdict{outcome: tlsAudienceLogin, grant: grant}
			}
			return &tlsAudienceVerdict{outcome: tlsAudienceUnauthorized, grant: grant}
		}
		pass.session = session
		pass.memberId = session.memberId
		return &tlsAudienceVerdict{outcome: tlsAudiencePassed, grant: grant, pass: pass}
	}
	switch {
	case route == AclTlsRouteModeOptional:
		return &tlsAudienceVerdict{outcome: tlsAudiencePassed, grant: grant, pass: pass}
	case view.navigation:
		return &tlsAudienceVerdict{outcome: tlsAudienceLogin, grant: grant}
	}
	return &tlsAudienceVerdict{outcome: tlsAudienceUnauthorized, grant: grant}
}

// Whether session counts under grant's audience at now (the file header): a member's standing, and a members-device
// session's device's, are this config's now; an invited session's list is the one rules hold now.
func (self *tlsAudienceCheck) counts(session *tlsSession, grant *TlsPublishGrant, rules *AclTlsEndpoint, origin string, now time.Time) bool {
	policy := self.front.policy
	kind := session.effectiveKind()
	member := func() bool {
		return session.networkId == self.front.networkId && session.memberId != (Id{}) && policy.MemberActive(session.memberId, now)
	}
	switch grant.Audience {
	case protocol.AclAudience_ACL_AUDIENCE_MEMBERS:
		return (kind == tlsSessionKindMembers || kind == tlsSessionKindMembersDevice) && member()
	case protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE:
		// a members session names no device, and a device that lost its standing vouches for nothing now
		return kind == tlsSessionKindMembersDevice && session.deviceSidecarId != (Id{}) && member() &&
			policy.DeviceConsented(session.deviceSidecarId, session.memberId, now)
	case protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS:
		if _, paths := self.front.pathGrant(grant, ""); paths && kind == tlsSessionKindMembers {
			// a member signed in for another path of the endpoint has an account too
			return member()
		}
		return kind == tlsSessionKindAccount
	case protocol.AclAudience_ACL_AUDIENCE_INVITED:
		return kind == tlsSessionKindAccount && session.audience == protocol.AclAudience_ACL_AUDIENCE_INVITED &&
			session.inviteDigest == tlsInviteListDigest(origin, rules.Invites)
	}
	return false
}
