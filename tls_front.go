//go:build !sidecar_http && !ios_extension

// §13.7's TLS front (R-TLS-4, R-TLS-5, R-TLS-7, D-TLS-5, D-TLS-13, X1, I-5): TLS ends here, in the listening sidecar,
// on the device key (§13.8), for one tls/ registration's streams. tlsedge routed each visitor's ClientHello by SNI
// without terminating it (§13.5), and the front runs crypto/tls over the SocketConn the listener admitted (§9.6), so
// the edge sees only records and the key never leaves this device. early_data is the hello's first bytes, so the
// handshake reads the stream from its first byte and nothing precedes it.
//
// Each accepted stream goes through, in order:
//
//	1  the ticket's dialer_network_id is urnetwork-edge, the open's metadata a TlsEdgeOpen whose expiry is the
//	   ticket's grant expiry and whose server name this endpoint serves; anything else resets (§13.5's last line)
//	2  the visitor's /64 or /32 holds below its share of the endpoint's max_streams (tls_front_limits.go)
//	3  the handshake within HandshakeTimeout, TLS 1.2 or 1.3, X25519MLKEM768 first, dispatched by the signed
//	   registration's AppMode and never by ALPN's absence (tls_dispatch.go, D-TLS-13)
//	4  by route: acme-tls/1 to the responder, which answers in the handshake and closes (tls_alpn_responder.go);
//	   raw to the forward (tls_raw.go); http to the HTTP front (tls_http.go), which signs visitors in under the
//	   four sign-in audiences, applies the endpoint's route modes (tls_audience.go, tls_edge_login.go), binds a
//	   consenting visitor's connection at tlsedge where the endpoint's visitors pay (tls_charge_bind.go; owner
//	   decisions 812, 813) and hands a signed-in visitor to the service as a TlsVisitorToken (tls_visitor_token.go;
//	   owner decision 811)
//	5  a connection whose pass opened the target counts toward its grant's reach receipt, its bytes once it ends
//	   (tls_reach_receipt.go)
//
// FI-11 is built into TlsFrontConn: its only way to the target is openTarget, which takes the pass only
// tlsAudienceCheck gives, for that connection, so whatever the ALPN no application byte reaches the local service
// before its audience check. The audience comes from this device's own evaluation of its config (TlsFrontPolicy),
// never from the ticket or a server's answer. A modified sidecar skips all of it (§21.4), so the front makes no claim
// to any server.
//
// The target drives serving: while the local service refuses connections the listener takes no tickets (§9.9's
// SetServing), so tlsedge tries a backup rather than a target that refuses. A probe connects and closes, carrying no
// byte.
//
// Custom hosts and aliases (DESIGN-DETAILS 17.2.10, TLS-M6-08): a front given a TlsFrontCustomSource serves each custom
// name the source lists beside the network's own, presenting the certificate installed for it on this device's key,
// and for a custom name with none, or one past its not_after, it fails the handshake with unrecognized_name: never the
// self-signed leaf and never the network's wildcard, which name another host. It keeps its registration's lists in
// step through UpdateTls: the ALPN ids its mode and pending challenges give, the endpoint's name under each of the
// network's aliases, which tlsedge's Find reaches only where a registration lists it and which the sockets service
// keeps for a device whose certificate names the alias's pair (TLS-M6-03), each custom name from its certificate's
// install until not_after less CertifiedMargin or until the source drops it (its row no longer custom_issued), and
// each name it answers TLS-ALPN-01 for under a claim (SetCustomAlpnChallenge), sending a change at once.
//
// Nothing here logs a name, an address or a URL (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The open is not one the front trusts or can serve: a ticket from another dialer, metadata that is no
	// TlsEdgeOpen, or a server name this endpoint does not serve.
	errTlsFrontUntrusted = errors.New("tls front refused the open")
	// A dial of the target without the pass of an audience check for this connection (FI-11).
	errTlsFrontNoPass = errors.New("tls front target needs an audience pass")
	// The target is not one the front can forward to.
	errTlsFrontTarget = fmt.Errorf("%w: a tls front target", errInvalidSettings)
)

// §13.7's limits on one endpoint, defaults as the design gives them or, where it gives none, as each field says.
// A front refuses settings whose times or counts are not positive, but where a field says otherwise.
type TlsFrontSettings struct {
	// From a stream's accept to the handshake's end: 10 s (§13.7's slow visitors row). Past it the stream resets
	// with RST_PEER_TIMEOUT.
	HandshakeTimeout time.Duration
	// From the handshake's end to an HTTP visitor's first request: 30 s (§13.7). Past it the stream resets with
	// RST_PEER_TIMEOUT.
	FirstRequestTimeout time.Duration
	// One visitor holds at most 1 / this of the endpoint's max_streams: 8 (§13.7), and at least one stream.
	VisitorShareDivisor int
	// A visitor is its address's /32 on IPv4 (§13.7).
	VisitorIpv4PrefixBitCount int
	// And its /64 on IPv6 (§13.7).
	VisitorIpv6PrefixBitCount int
	// The longest one dial of the local service takes before it counts as refusing: 5 s, a reading.
	TargetDialTimeout time.Duration
	// How often the front probes the local service for serving: 10 s, a reading. Non-positive disables the probe,
	// and serving stays as the listener began.
	TargetProbeInterval time.Duration
	// How often it probes a local service that did not answer, so visitors reach an app soon after it restarts: 2 s, as
	// a listen forward does (SidecarSocketForwardSettings.TargetProbeInterval). TargetProbeInterval bounds it.
	TargetProbeAwayInterval time.Duration
	// The least time between two probes, so a run of failing dials probes at most this often: 1 s, a reading.
	TargetProbeMinInterval time.Duration
	// net/http's bound on a request's headers after the first request, which FirstRequestTimeout bounds: 30 s,
	// a reading.
	RequestHeaderTimeout time.Duration
	// How long an idle HTTP connection, the visitor's or the target's, stays open: 5 min, a reading inside the lb's
	// 15 min stream idle (§13.3).
	IdleTimeout time.Duration
	// The most a request's headers take: 64 KiB, a reading.
	MaxHeaderByteCount int
	// Idle connections to the target one visitor's connection keeps: 4, a reading. Connections are never shared
	// between visitors, so a PROXY header and the pass stay one visitor's.
	TargetIdleConnectionCount int
	// How far before its making a TLS-ALPN-01 certificate's validity starts, for a validator whose clock runs
	// behind: 1 h, a reading.
	ChallengeBackdate time.Duration

	// A session's life, whatever its kind: 12 h (§7.8).
	SessionLifetime time.Duration
	// A pending edge login's life, its state and its __Host-ur-pre cookie: 10 min, a reading.
	PreLoginLifetime time.Duration
	// Pending edge logins one endpoint holds; past it the oldest is dropped: 4,096, a reading.
	PendingLoginMaxCount int
	// The longest life an ID token may claim, exp less iat: 5 min, a reading past the issuer's 60 s (§7.8).
	IdTokenMaxLifetime time.Duration
	// How far the issuer's clock may run from this device's on an ID token's times: 1 min, a reading.
	IdTokenClockSkew time.Duration
	// One call to the issuer, a code's redemption or a JWKS fetch: 10 s, a reading.
	IssuerRequestTimeout time.Duration
	// The most of an issuer's answer the front reads: 64 KiB, a reading past any token or key set it answers.
	IssuerResponseMaxByteCount int64
	// How long the issuer's id- key set is used before it is fetched again: 1 h, a reading.
	JwksLifetime time.Duration
	// How long after a fetch that gave the key set a kid it lacks fetches it again, so tokens under unknown kids fetch at
	// most this often: 1 min, a reading. A fetch that failed starts no wait for a kid the set lacks, and has the key held
	// under a known one used this long past JwksLifetime before the next.
	JwksRefetchMinInterval time.Duration
	// The longest path and query a login returns the visitor to; a longer one returns to /: 2 KiB, a reading.
	ReturnPathMaxByteCount int

	// How long a members-device login waits for its device's statement, its nonce and its __Host-ur-device-pre
	// cookie: 10 min, a reading, as a pending edge login.
	DeviceLoginLifetime time.Duration
	// The most an edge-login statement's Signed takes: 4 KiB, a reading past a TlsEdgeLogin's ~3.6 KB signed, the
	// identity key's double signature 3,373 B of it (owner decision 821).
	EdgeLoginMaxByteCount int

	// Reach receipts one endpoint holds in memory before it writes them all early, never dropping one: 4,096, a
	// reading.
	ReachReceiptMaxCount int

	// Bytes per full session or link cookie. This wire width leaves room within 4 KiB for
	// the name, suffix and attributes. Listeners must agree on it to find the last part.
	// A different value is invalid.
	CookiePartByteCount int
	// A __Host-ur-link cookie's life, capped by its token's expiry: 12 h (QD-134).
	LinkCookieLifetime time.Duration
	// The most a link token's Signed takes: 4 KiB, a reading past a TlsLinkToken's ~3.6 KB signed, the identity key's
	// double signature 3,373 B of it (owner decision 821).
	LinkTokenMaxByteCount int

	// The longest a TlsVisitorToken lives, exp less its minting: §13.7's 5 min, and never past its session's end
	// (owner decision 811).
	VisitorTokenLifetime time.Duration
	// The window in which requests of one session, route and charge state reuse one token: §13.7's minute. At most
	// VisitorTokenLifetime.
	VisitorTokenReuse time.Duration
	// Tokens one endpoint keeps for reuse; past it the past windows' go first, then any: 4,096, a reading, as
	// PendingLoginMaxCount. Non-positive keeps none, and each request mints its own.
	VisitorTokenCacheMaxCount int
	// The most invites an invited endpoint's sign-in sends the issuer as ur_invite: 64, the tls block's own bound
	// (AclTlsBlockSettings.InviteMaxCount, the one default; tls-signin-plan-invite-identity). An endpoint holding more
	// signs no one in.
	InviteMaxCount int
	// The longest charge grant a session keeps from the token response, for the charge binds (tls_charge_bind.go):
	// 8 KiB, the format's own bound (TlsChargeGrantSettings.MaxByteCount, the one default). A longer one is dropped and
	// counted, and the session holds none. A session holding one takes its cookie's parts (tls_session.go).
	ChargeGrantMaxByteCount int
	// The longest a request waits for its connection's charge bind, and the longest the bind's call to tlsedge runs:
	// 5 s, the plan's (tls-signin plan section 3), at most MaxCallTimeout. Past it the bind counts as unanswered: under
	// ask the request passes unbound, under required it answers 503.
	ChargeBindTimeout time.Duration
	// Under required, how long a bind another try may change, BALANCE_EMPTY, an Error or no answer, stands before a
	// request sends another on its connection: 5 s, doubled for each in a row up to 1 min, both readings. A 503 names
	// what is left as Retry-After. Under ask a session binds a connection once.
	ChargeBindRetryInterval    time.Duration
	ChargeBindRetryMaxInterval time.Duration
	// Under required, the least age of a session the front sends to sign in again for its charge grant: 1 min, a
	// reading, long enough that a sign-in giving no grant tlsedge binds never loops, and short for a visitor whose
	// address just moved. A younger session answers 503, or the top-up page where it holds no grant.
	ChargeSignInMinInterval time.Duration
	// The same under ask, where a visitor outside the grant's prefix renews it: 10 min, a reading. The site pays
	// meanwhile, so a visitor whose addresses at the issuer and at the site differ is seldom sent.
	ChargeRenewMinInterval time.Duration
	// The longest network name a session keeps from an ID token: 128 bytes, a reading past ValidateNetworkName's 50 for
	// names an older rule allowed, within the session format's 255. An ID token naming a longer one signs no one in.
	NetworkNameMaxByteCount int

	// How often a request or raw connection that goes on is held to the rules again, so the longest a visitor stays on
	// an open one after they lost their way in: 10 s, a reading, as the target's probe.
	AudienceRecheckInterval time.Duration
	// How long a visitor's acceptance of the Community notice is kept: 30 days, a reading.
	NoticeLifetime time.Duration
	// How long before a custom certificate's not_after its listener stops listing the name as certified, and
	// ValidateListen stops keeping it: 1 h (DESIGN-DETAILS 17.2.10, 17.2.15). Both sides read this one default.
	CertifiedMargin time.Duration
	// How long the network's tier is used before it is read again, for the notice: 5 min, a reading.
	LimitsCacheTimeout time.Duration
	// One read of the network's tier: 5 s, a reading. One that fails reads as Community, which shows the notice.
	LimitsRequestTimeout time.Duration
}

// A fresh value each call.
func DefaultTlsFrontSettings() *TlsFrontSettings {
	return &TlsFrontSettings{
		HandshakeTimeout:           10 * time.Second,
		FirstRequestTimeout:        30 * time.Second,
		VisitorShareDivisor:        8,
		VisitorIpv4PrefixBitCount:  32,
		VisitorIpv6PrefixBitCount:  64,
		TargetDialTimeout:          5 * time.Second,
		TargetProbeInterval:        10 * time.Second,
		TargetProbeAwayInterval:    2 * time.Second,
		TargetProbeMinInterval:     1 * time.Second,
		AudienceRecheckInterval:    10 * time.Second,
		RequestHeaderTimeout:       30 * time.Second,
		IdleTimeout:                5 * time.Minute,
		MaxHeaderByteCount:         64 * 1024,
		TargetIdleConnectionCount:  4,
		ChallengeBackdate:          1 * time.Hour,
		SessionLifetime:            12 * time.Hour,
		PreLoginLifetime:           10 * time.Minute,
		PendingLoginMaxCount:       4096,
		IdTokenMaxLifetime:         5 * time.Minute,
		IdTokenClockSkew:           1 * time.Minute,
		IssuerRequestTimeout:       10 * time.Second,
		IssuerResponseMaxByteCount: 64 * 1024,
		JwksLifetime:               1 * time.Hour,
		JwksRefetchMinInterval:     1 * time.Minute,
		ReturnPathMaxByteCount:     2 * 1024,
		DeviceLoginLifetime:        10 * time.Minute,
		EdgeLoginMaxByteCount:      4 * 1024,
		ReachReceiptMaxCount:       4096,
		CookiePartByteCount:        3840,
		LinkCookieLifetime:         12 * time.Hour,
		LinkTokenMaxByteCount:      4 * 1024,
		VisitorTokenLifetime:       tlsVisitorTokenMaxLifetime,
		VisitorTokenReuse:          tlsVisitorTokenMaxReuse,
		VisitorTokenCacheMaxCount:  4096,
		InviteMaxCount:             DefaultAclTlsBlockSettings().InviteMaxCount,
		ChargeGrantMaxByteCount:    DefaultTlsChargeGrantSettings().MaxByteCount,
		ChargeBindTimeout:          5 * time.Second,
		ChargeBindRetryInterval:    5 * time.Second,
		ChargeBindRetryMaxInterval: 1 * time.Minute,
		ChargeSignInMinInterval:    1 * time.Minute,
		ChargeRenewMinInterval:     10 * time.Minute,
		NetworkNameMaxByteCount:    128,
		NoticeLifetime:             30 * 24 * time.Hour,
		CertifiedMargin:            1 * time.Hour,
		LimitsCacheTimeout:         5 * time.Minute,
		LimitsRequestTimeout:       5 * time.Second,
	}
}

// Refuses what the front cannot run on.
func (self *TlsFrontSettings) validate() error {
	positiveTimes := []time.Duration{
		self.HandshakeTimeout, self.FirstRequestTimeout, self.TargetDialTimeout, self.TargetProbeMinInterval,
		self.TargetProbeAwayInterval,
		self.RequestHeaderTimeout, self.IdleTimeout, self.ChallengeBackdate, self.SessionLifetime, self.PreLoginLifetime,
		self.IdTokenMaxLifetime, self.IssuerRequestTimeout, self.JwksLifetime, self.JwksRefetchMinInterval,
		self.DeviceLoginLifetime, self.LinkCookieLifetime, self.NoticeLifetime, self.LimitsCacheTimeout,
		self.LimitsRequestTimeout, self.CertifiedMargin, self.VisitorTokenLifetime, self.VisitorTokenReuse,
		self.ChargeBindTimeout, self.ChargeBindRetryInterval, self.ChargeBindRetryMaxInterval, self.ChargeSignInMinInterval,
		self.ChargeRenewMinInterval, self.AudienceRecheckInterval,
	}
	for _, positiveTime := range positiveTimes {
		if positiveTime <= 0 {
			return fmt.Errorf("%w: a tls front time is positive", errInvalidSettings)
		}
	}
	switch {
	case self.IdTokenClockSkew < 0:
		return fmt.Errorf("%w: a clock skew is not negative", errInvalidSettings)
	case self.VisitorShareDivisor < 1, self.MaxHeaderByteCount < 1, self.TargetIdleConnectionCount < 1,
		self.PendingLoginMaxCount < 1, self.IssuerResponseMaxByteCount < 1, self.ReturnPathMaxByteCount < 1,
		self.LinkTokenMaxByteCount < 1, self.EdgeLoginMaxByteCount < 1, self.ReachReceiptMaxCount < 1,
		self.InviteMaxCount < 0, self.ChargeGrantMaxByteCount < 0, self.NetworkNameMaxByteCount < 1:
		return fmt.Errorf("%w: a tls front count is positive", errInvalidSettings)
	case self.CookiePartByteCount != DefaultTlsFrontSettings().CookiePartByteCount:
		return fmt.Errorf("%w: the cookie part width is fixed across listeners", errInvalidSettings)
	case tlsVisitorTokenMaxLifetime < self.VisitorTokenLifetime || tlsVisitorTokenMaxReuse < self.VisitorTokenReuse:
		return fmt.Errorf("%w: a visitor token exceeds its lifetime or reuse limit", errInvalidSettings)
	case self.VisitorTokenLifetime < self.VisitorTokenReuse:
		return fmt.Errorf("%w: a visitor token is reused within its life", errInvalidSettings)
	case MaxCallTimeout < self.ChargeBindTimeout:
		return fmt.Errorf("%w: a charge bind is a call within its maximum", errInvalidSettings)
	case self.ChargeBindRetryMaxInterval < self.ChargeBindRetryInterval:
		return fmt.Errorf("%w: a charge bind's retries back off from their first interval", errInvalidSettings)
	case math.MaxUint8 < self.NetworkNameMaxByteCount, math.MaxUint16 < self.ChargeGrantMaxByteCount:
		return fmt.Errorf("%w: a session holds what its format can", errInvalidSettings)
	case self.VisitorIpv4PrefixBitCount < 1 || 32 < self.VisitorIpv4PrefixBitCount,
		self.VisitorIpv6PrefixBitCount < 1 || 128 < self.VisitorIpv6PrefixBitCount:
		return fmt.Errorf("%w: a visitor prefix fits its family", errInvalidSettings)
	}
	return nil
}

// One endpoint as the front serves it: the signed registration's name and mode, the names visitors reach it by, and
// the local service behind it.
type TlsFrontTarget struct {
	// The registration's name, tls/<port>/<host> (§9.4).
	Name string
	// The DNS names visitors reach it by, lowercase: <host>.<net>.<root>, or <net>.<root> for @, then each live
	// alias's (§13.5), as tlsPublishServerNames orders them. A hello's SNI is one of them, or the front refuses it.
	ServerNames []string
	// The signed registration's AppMode (§9.5): "http", the default, or "raw".
	AppMode string
	// raw: the ALPN ids the forward takes besides none.
	Alpn []string
	// The local service, <local ip>:<local port> (§13.10).
	LocalAddress string
	// A PROXY v2 header with the visitor's address ahead of each connection's bytes (§13.7's visitor address row).
	ProxyProtocol bool
	// http: a Forwarded header with the visitor's address on each request.
	Forwarded bool
	// The registration's max_streams, whose share one visitor may hold. 0 takes §9.5's 256.
	MaxStreams int
	// §13.9's system publish of tls/443/mta-sts, or of a program share host, tls/443/programs-<h>[.<scope>]
	// (DESIGN-COMPUTE §29.11), and no other name, which never shows the Community notice and is served by Handler.
	SystemPublish bool
	// The system publish's component, which answers each request in place of a local port: a mail receiver's MTA-STS
	// policy (TLS-M8-02, §15.5), or ProgramShareServer's page (PROG-M13-16). Set exactly with SystemPublish, and then
	// LocalAddress is empty, since no request reaches a port, and the visitor's address goes nowhere.
	Handler http.Handler
	// A built-in route table, which overrides the config repo's for this endpoint (§13.7's routes row): the seam for a
	// system publish's fixed routes, an exception to §13.7's config-repo routes (DESIGN-COMPUTE §29.11's share page;
	// §13.9). Nil reads the endpoint's table from the policy (TlsFrontRulesPolicy). Each prefix is the tls block's
	// grammar and each mode one it names, or the target is refused. As for any table, a route opens only under a grant
	// with open_routes, so a system publish's grant must carry it for an optional or public route.
	Routes []AclTlsRoute
}

// --proxy-protocol's behavior (§13.10, a reading): a PROXY v2 header on raw, a Forwarded header on http, where the
// service reads requests. Either is off without the flag, so the visitor's address reaches the service only on
// request.
func TlsFrontVisitorAddressOptions(appMode string, proxyProtocol bool) (proxyV2 bool, forwarded bool) {
	if !proxyProtocol {
		return false, false
	}
	if appMode == socketListenTlsAppModeRaw {
		return true, false
	}
	return false, true
}

// A checked copy of target, its defaults applied and its names lowercase.
func newTlsFrontTarget(target *TlsFrontTarget) (*TlsFrontTarget, error) {
	if target == nil {
		return nil, errTlsFrontTarget
	}
	copied := *target
	copied.ServerNames = make([]string, 0, len(target.ServerNames))
	for _, serverName := range target.ServerNames {
		serverName = strings.ToLower(serverName)
		if !tlsDnsNameCanonical(serverName) {
			return nil, fmt.Errorf("%w: a server name", errTlsFrontTarget)
		}
		copied.ServerNames = append(copied.ServerNames, serverName)
	}
	copied.Alpn = slices.Clone(target.Alpn)
	if target.Routes != nil {
		copied.Routes = slices.Clone(target.Routes)
		prefixes := map[string]bool{}
		for _, route := range copied.Routes {
			if !aclTlsRoutePrefixWellFormed(route.Prefix) || route.Mode.String() == "" || prefixes[route.Prefix] {
				return nil, fmt.Errorf("%w: a built-in route", errTlsFrontTarget)
			}
			prefixes[route.Prefix] = true
		}
	}
	if copied.AppMode == "" {
		copied.AppMode = socketListenDefaultTlsAppMode
	}
	if copied.MaxStreams == 0 {
		copied.MaxStreams = DefaultSocketFormatSettings().DefaultMaxStreams
	}
	name, namespace, err := ParseSocketName(copied.Name)
	if err != nil || namespace != SocketNamespaceTls {
		return nil, fmt.Errorf("%w: a tls/<port>/<host> name", errTlsFrontTarget)
	}
	copied.Name = name
	switch {
	case len(copied.ServerNames) == 0:
		return nil, fmt.Errorf("%w: no server name", errTlsFrontTarget)
	case copied.AppMode != socketListenDefaultTlsAppMode && copied.AppMode != socketListenTlsAppModeRaw:
		return nil, fmt.Errorf("%w: an app mode is http or raw", errTlsFrontTarget)
	case copied.AppMode == socketListenDefaultTlsAppMode && 0 < len(copied.Alpn):
		return nil, fmt.Errorf("%w: http serves h2 and http/1.1 alone", errTlsFrontTarget)
	case copied.AppMode == socketListenTlsAppModeRaw && copied.Forwarded:
		return nil, fmt.Errorf("%w: a Forwarded header is http's", errTlsFrontTarget)
	case copied.AppMode == socketListenTlsAppModeRaw && copied.Routes != nil:
		return nil, fmt.Errorf("%w: routes are http's", errTlsFrontTarget)
	case slices.Contains(copied.Alpn, tlsAlpnAcme), slices.Contains(copied.Alpn, ""):
		return nil, fmt.Errorf("%w: an ALPN id", errTlsFrontTarget)
	case copied.MaxStreams < 1:
		return nil, fmt.Errorf("%w: max_streams", errTlsFrontTarget)
	case copied.SystemPublish != (copied.Name == tlsSystemPublishName || socketComponentHostName(copied.Name)):
		// no other name takes the system publish's path (§13.9; DESIGN-COMPUTE §29.11)
		return nil, fmt.Errorf("%w: the system publish is tls/443/mta-sts, a share host or an assistants' address alone", errTlsFrontTarget)
	case copied.SystemPublish != (copied.Handler != nil):
		return nil, fmt.Errorf("%w: a component handler serves the system publish alone", errTlsFrontTarget)
	case copied.SystemPublish && (copied.AppMode != socketListenDefaultTlsAppMode || copied.LocalAddress != "" ||
		copied.ProxyProtocol || copied.Forwarded):
		return nil, fmt.Errorf("%w: the system publish is http to its handler, with no port and no visitor address", errTlsFrontTarget)
	}
	if copied.Handler == nil {
		if _, err := netip.ParseAddrPort(copied.LocalAddress); err != nil {
			return nil, fmt.Errorf("%w: a local ip and port", errTlsFrontTarget)
		}
	}
	return &copied, nil
}

// The host the name publishes, its last segment (§13.9's dns:<host>).
func (self *TlsFrontTarget) host() string {
	return socketTlsHost(self.Name)
}

// The port the name listens on.
func (self *TlsFrontTarget) port() uint16 {
	segments, err := socketSegments(self.Name)
	if err != nil || len(segments) != 3 {
		return 0
	}
	port, err := strconv.ParseUint(segments[1], 10, 16)
	if err != nil {
		return 0
	}
	return uint16(port)
}

// Whether visitors reach this endpoint by serverName, lowercase.
func (self *TlsFrontTarget) serves(serverName string) bool {
	return slices.Contains(self.ServerNames, serverName)
}

// What the front accepts from: a SocketListener on a tls/ name (Sidecar.Listen), or a test's queue.
type tlsFrontListener interface {
	AcceptSocket(ctx context.Context) (*SocketConn, error)
	SetServing(serving bool)
	Close() error
	// The urnetwork-edge network as the registrar's newest answer names it, which admission's step 3 held the
	// ticket to; false before an answer names it.
	tlsEdgeNetworkId() (Id, bool)
}

// See tlsFrontListener.
func (self *SocketListener) tlsEdgeNetworkId() (Id, bool) {
	admission := self.component.registrar.admission()
	if admission == nil || admission.urnetworkEdge == nil {
		return Id{}, false
	}
	return *admission.urnetworkEdge, true
}

// One custom host or alias a front serves (17.2.10): the certificate installed for it on this device's key while its
// row reads custom_issued, nil while none is, and that certificate's not_after.
type TlsFrontCustomCertificate struct {
	// Canonical, lowercase.
	Name        string
	Certificate *tls.Certificate
	NotAfter    time.Time
}

// What a front reads its custom names from: TLS-M5-18's certificate manager, or a test's fake. Safe for concurrent
// use.
type TlsFrontCustomSource interface {
	// Each custom host or alias mapped to the endpoint's owner, with its installed certificate or none.
	CustomCertificates() []*TlsFrontCustomCertificate
	// A channel that closes at the next change of what CustomCertificates answers.
	CustomChanged() <-chan struct{}
}

// The three fields of a registration a front keeps in step (17.2.10), which SocketListener.UpdateTls sends.
type TlsFrontUpdate struct {
	Alpn           []string
	CertifiedNames []string
	AcmeNames      []*SocketAcmeName
}

// Whether two updates register alike.
func (self *TlsFrontUpdate) equal(other *TlsFrontUpdate) bool {
	if other == nil || !slices.Equal(self.Alpn, other.Alpn) || !slices.Equal(self.CertifiedNames, other.CertifiedNames) ||
		len(self.AcmeNames) != len(other.AcmeNames) {
		return false
	}
	for index, acmeName := range self.AcmeNames {
		if *acmeName != *other.AcmeNames[index] {
			return false
		}
	}
	return true
}

// What NewTlsFront takes.
type TlsFrontArgs struct {
	// Nil takes DefaultTlsFrontSettings.
	Settings *TlsFrontSettings
	Target   *TlsFrontTarget
	// The registration's listener, which the front owns from here: its Close closes it.
	Listener tlsFrontListener
	// This sidecar's network and sidecar, the subject of the endpoint's own grant.
	NetworkId Id
	SidecarId Id
	// This device's own evaluation of its config (NewTlsFrontConfigPolicy), and where it is a TlsFrontRulesPolicy each
	// endpoint's route table and invite list (NewTlsFrontConfigPolicyWithLocal).
	Policy TlsFrontPolicy
	// The certificate this device presents for a visitor's server name, on its own key (Sidecar.TlsDeviceCertificate
	// for the names that cover it).
	Certificate func(serverName string) (*tls.Certificate, error)
	// The tls namespace of this network's keychain.ur, which holds the root sessions are sealed under.
	Secrets SidecarSecrets
	// Per-network private TLS directory on the desktop. Empty refuses signed-in proxy requests,
	// except when an in-process service provides its own dialer and verifies using this front.
	VisitorTokenDirectory string
	// Explicitly binds a trusted in-process DialTarget to VerifyVisitorToken. Never set for a remote service.
	VisitorTokenInProcess bool
	// Supplies verified grant changes for immediate retirement without waiting for the next request.
	visitorConfig *ConfigClient
	// The endpoint makes its own links, one at a time (tls_publish_link.go), so no link token that this sidecar signed
	// counts.
	ownLinks bool
	// The edge-login issuer, SidecarSettings.AuthUrl: absolute, no trailing slash. Empty refuses every sign-in, under
	// members, members-device, accounts and invited alike.
	IssuerUrl string
	// What reaches the issuer. Nil takes a client of its own.
	IssuerClient *http.Client
	// GET /sidecar/limits, which says whether the network is on Community, for the notice. Nil reads as Community.
	Limits func(ctx context.Context) (*QuotaLimits, error)
	// Dials the local service. Nil dials Target.LocalAddress over TCP.
	DialTarget func(ctx context.Context) (net.Conn, error)
	// Called when the registration's ALPN list changes, as a TLS-ALPN-01 challenge starts or ends, so the owner
	// registers again with ListenSettings. Nil: nothing to tell.
	AlpnChanged func()
	// The custom hosts and aliases the endpoint serves (17.2.10). Nil: the network's own names alone.
	Custom TlsFrontCustomSource
	// Sends the registration's ALPN ids, certified names and ACME names, at once, under the same listen_id
	// (SocketListener.UpdateTls): called at start and at each change. Nil: nothing to send.
	UpdateTls func(update *TlsFrontUpdate) error
	// The network's record writer (SidecarRecord.Writer()), which the endpoint's reach receipts go through (§16.8).
	// Nil writes none.
	Record RecordWriter
	// The record's settings, whose ReachReceiptCoalesce is a receipt's window. Nil takes the defaults.
	RecordSettings *SidecarRecordSettings
	// Nil is real time.
	Clock Clock
	// Nil is the default logger.
	Log Logger
}

// §13.7's front for one endpoint. NewTlsFront makes one, running.
type TlsFront struct {
	ctx         context.Context
	cancel      context.CancelFunc
	settings    *TlsFrontSettings
	target      *TlsFrontTarget
	listener    tlsFrontListener
	networkId   Id
	sidecarId   Id
	policy      TlsFrontPolicy
	ownLinks    bool
	certificate func(serverName string) (*tls.Certificate, error)
	dialTarget  func(ctx context.Context) (net.Conn, error)
	alpnChanged func()
	custom      TlsFrontCustomSource
	updateTls   func(update *TlsFrontUpdate) error
	clock       Clock
	log         Logger
	// what makes runUpdates look again: a challenge set or cleared
	updateWake chan struct{}

	dispatch  *tlsDispatch
	responder *tlsAlpnResponder
	visitors  *tlsFrontVisitors
	audience  *tlsAudienceCheck
	sessions  *tlsSessionSealer
	tokens    *tlsVisitorTokens
	login     *tlsEdgeLogin
	device    *tlsMembersDevice
	charges   *tlsChargeBinds
	reach     *tlsReachReceipts
	http      *tlsHttpFront
	// Successful visitor handshakes using an older group, for Publish (§13.7).
	olderTlsSessionCount atomic.Uint64
	// a visitor's dial failed, so the probe runs early
	probeWake chan struct{}
	// closed once runProbe has returned
	probeDone chan struct{}
	// closed once runUpdates has returned, at once where the front runs none
	updatesDone chan struct{}

	stateLock sync.Mutex
	closed    bool
	// what the front last told the listener, true as the listener begins
	serving   bool
	liveConns map[*TlsFrontConn]bool
	// under ownLinks, the link that counts, nil for none
	link *tlsFrontLink
	// the claim each custom name's pending TLS-ALPN-01 challenge is answered under (SetCustomAlpnChallenge)
	acmeNameClaimSeqs map[string]uint64
}

// A front on args' listener, accepting at once. Settings, target and args are checked first, and nothing runs when
// one is refused.
func NewTlsFront(ctx context.Context, args *TlsFrontArgs) (*TlsFront, error) {
	if args == nil || args.Listener == nil || args.Policy == nil || args.Certificate == nil || args.Secrets == nil {
		return nil, fmt.Errorf("%w: a tls front needs its listener, policy, certificate and secrets", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultTlsFrontSettings()
	}
	if err := settings.validate(); err != nil {
		return nil, err
	}
	target, err := newTlsFrontTarget(args.Target)
	if err != nil {
		return nil, err
	}
	sessions, err := newTlsSessionSealer(args.Secrets, args.NetworkId)
	if err != nil {
		return nil, err
	}
	var service *TlsVisitorService
	address, _ := netip.ParseAddrPort(target.LocalAddress)
	if !args.VisitorTokenInProcess || args.DialTarget == nil || args.VisitorTokenDirectory != "" || (target.LocalAddress != tlsListenerTargetAddress && !address.Addr().IsLoopback()) {
		service = &TlsVisitorService{Name: target.Name, LocalAddress: target.LocalAddress}
		if !args.VisitorTokenInProcess && args.NetworkId != (Id{}) && filepath.Base(args.VisitorTokenDirectory) == args.NetworkId.String() {
			service.Directory = args.VisitorTokenDirectory
		}
	}
	tokens := newTlsVisitorTokens(settings, service)
	if custom := args.Custom; custom != nil {
		tokens.customWatch = func(origin string) <-chan struct{} {
			if target.serves(tlsVisitorOrigin(origin, target)) {
				return nil
			}
			return custom.CustomChanged()
		}
	}
	dialTarget := args.DialTarget
	if dialTarget == nil {
		localAddress := target.LocalAddress
		dialTarget = func(ctx context.Context) (net.Conn, error) {
			dialer := &net.Dialer{}
			return dialer.DialContext(ctx, "tcp", localAddress)
		}
	}
	alpnChanged := args.AlpnChanged
	if alpnChanged == nil {
		alpnChanged = func() {}
	}
	clock := clockOrReal(args.Clock)
	log := loggerOrDefault(args.Log)
	frontCtx, cancel := context.WithCancel(ctx)
	reach, err := newTlsReachReceipts(frontCtx, &tlsReachReceiptsArgs{
		Writer:         args.Record,
		RecordSettings: args.RecordSettings,
		Settings:       settings,
		Secrets:        args.Secrets,
		NetworkId:      args.NetworkId,
		SidecarId:      args.SidecarId,
		Clock:          clock,
		Log:            log,
	})
	if err != nil {
		cancel()
		tokens.close()
		return nil, err
	}
	self := &TlsFront{
		ctx:         frontCtx,
		cancel:      cancel,
		settings:    settings,
		target:      target,
		listener:    args.Listener,
		networkId:   args.NetworkId,
		sidecarId:   args.SidecarId,
		policy:      args.Policy,
		ownLinks:    args.ownLinks,
		certificate: args.Certificate,
		dialTarget:  dialTarget,
		alpnChanged: alpnChanged,
		custom:      args.Custom,
		updateTls:   args.UpdateTls,
		clock:       clock,
		log:         log,
		updateWake:  make(chan struct{}, 1),
		sessions:    sessions,
		tokens:      tokens,
		reach:       reach,
		probeWake:   make(chan struct{}, 1),
		probeDone:   make(chan struct{}),
		updatesDone: make(chan struct{}),
		serving:     true,
		liveConns:   map[*TlsFrontConn]bool{},

		acmeNameClaimSeqs: map[string]uint64{},
	}
	self.dispatch = &tlsDispatch{front: self}
	self.responder = newTlsAlpnResponder(self.clock, settings, self.alpnChallengeChanged)
	self.visitors = newTlsFrontVisitors(settings, target.MaxStreams)
	self.audience = &tlsAudienceCheck{front: self}
	self.login = newTlsEdgeLogin(self, args.IssuerUrl, args.IssuerClient)
	self.device = newTlsMembersDevice(self)
	self.charges = &tlsChargeBinds{front: self}
	self.http = newTlsHttpFront(self, args.Limits)
	if args.visitorConfig != nil {
		remove := args.visitorConfig.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
			self.wakeUpdates()
		})
		context.AfterFunc(frontCtx, remove)
	}
	go self.run()
	go self.runProbe()
	if self.updateTls != nil || args.Custom != nil || args.visitorConfig != nil || (service != nil && service.Directory != "") {
		go self.runUpdates()
	} else {
		close(self.updatesDone)
	}
	return self, nil
}

// Whether visitors reach this endpoint by serverName, lowercase: one of the network's names, or a custom name the source
// lists, whatever its certificate.
func (self *TlsFront) serves(serverName string) bool {
	return self.target.serves(serverName) || self.customEntry(serverName) != nil
}

// The source's entry for a custom name, nil for a name it does not list.
func (self *TlsFront) customEntry(serverName string) *TlsFrontCustomCertificate {
	if self.custom == nil || self.target.serves(serverName) {
		return nil
	}
	for _, entry := range self.custom.CustomCertificates() {
		if entry != nil && entry.Name == serverName {
			return entry
		}
	}
	return nil
}

// The certificate a hello for the custom name gets at now: the installed one while its not_after is ahead, else nil,
// and the handshake fails with unrecognized_name (17.2.10).
func (self *TlsFront) customCertificate(serverName string, now time.Time) *tls.Certificate {
	entry := self.customEntry(serverName)
	if entry == nil || entry.Certificate == nil || !now.Before(entry.NotAfter) {
		return nil
	}
	return entry.Certificate
}

// What the registration should list at now (17.2.10): the mode's ALPN ids, the endpoint's name under each alias and each
// custom name with a certificate whose not_after is past now plus CertifiedMargin, sorted, and each pending custom
// challenge with its claim, sorted by name.
// The time the custom list next changes by the clock alone, zero for never.
func (self *TlsFront) update(now time.Time) (*TlsFrontUpdate, time.Time) {
	// after the network's own name, which needs no listing
	update := &TlsFrontUpdate{Alpn: self.ListenSettings().Alpn, CertifiedNames: slices.Clone(self.target.ServerNames[1:])}
	next := time.Time{}
	if self.custom != nil {
		for _, entry := range self.custom.CustomCertificates() {
			if entry == nil || entry.Certificate == nil || self.target.serves(entry.Name) {
				continue
			}
			listedUntil := entry.NotAfter.Add(-self.settings.CertifiedMargin)
			if now.Before(listedUntil) {
				update.CertifiedNames = append(update.CertifiedNames, entry.Name)
				if next.IsZero() || listedUntil.Before(next) {
					next = listedUntil
				}
			}
		}
	}
	slices.Sort(update.CertifiedNames)
	update.CertifiedNames = slices.Compact(update.CertifiedNames)
	nameClaimSeqs := func() map[string]uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return maps.Clone(self.acmeNameClaimSeqs)
	}()
	for name, claimSeq := range nameClaimSeqs {
		if self.customEntry(name) == nil || self.responder.certificate(name, now) == nil {
			// its mapping was withdrawn, or its challenge ended or expired
			continue
		}
		update.AcmeNames = append(update.AcmeNames, &SocketAcmeName{Name: name, ClaimSeq: claimSeq})
	}
	slices.SortFunc(update.AcmeNames, func(a *SocketAcmeName, b *SocketAcmeName) int {
		return strings.Compare(a.Name, b.Name)
	})
	return update, next
}

// Keeps the registration's lists in step until the front closes: sends the update at start and whenever it changes, on
// the source's change, a challenge's, or the clock reaching a name's margin. A send that fails is tried again at the
// next change or after TargetProbeMinInterval. No look starts once the front has ended, a wake or a timer taken as it
// ended included, so no update goes after the end.
func (self *TlsFront) runUpdates() {
	defer close(self.updatesDone)
	var sent *TlsFrontUpdate
	// select takes any of its ready cases at random: a wake or a timer taken as the front ended reads as the end
	for self.ctx.Err() == nil {
		var changed <-chan struct{}
		if self.custom != nil {
			changed = self.custom.CustomChanged()
		}
		var zoneChanged <-chan struct{}
		var cutoff time.Time
		if mail, ok := self.custom.(*mailMtaStsHosts); ok {
			_, zoneChanged, cutoff = mail.snapshot()
		}
		now := self.clock.Now()
		update, next := self.update(now)
		if !cutoff.IsZero() && (next.IsZero() || cutoff.Before(next)) {
			next = cutoff
		}
		if end := self.refreshVisitorTokens(update, now); !end.IsZero() && (next.IsZero() || end.Before(next)) {
			next = end
		}
		retry := false
		if self.updateTls != nil && !update.equal(sent) {
			if err := self.updateTls(update); err != nil {
				retry = true
			} else {
				sent = update
			}
		}
		if self.ctx.Err() != nil {
			// a front that ended as the update went asks the clock for nothing
			return
		}
		var at <-chan time.Time
		switch {
		case retry:
			at = self.clock.After(self.settings.TargetProbeMinInterval)
		case !next.IsZero():
			at = ClockAfterAt(self.clock, next)
		}
		select {
		case <-self.ctx.Done():
		case <-changed:
		case <-zoneChanged:
		case <-self.updateWake:
		case <-at:
		}
	}
}

// Asks runUpdates to look again.
func (self *TlsFront) wakeUpdates() {
	select {
	case self.updateWake <- struct{}{}:
	default:
	}
}

// The listen settings the registration takes now (§9.5, §13.7): protocol tls, the signed AppMode, max_streams, and
// the ALPN ids the mode serves, acme-tls/1 among them while a TLS-ALPN-01 challenge is pending.
func (self *TlsFront) ListenSettings() *SocketListenSettings {
	return TlsFrontListenSettings(self.target, self.responder.pending(self.clock.Now()))
}

// The listen settings for target, with acme-tls/1 while a challenge is pending.
func TlsFrontListenSettings(target *TlsFrontTarget, challengePending bool) *SocketListenSettings {
	appMode := target.AppMode
	if appMode == "" {
		appMode = socketListenDefaultTlsAppMode
	}
	alpns := []string{}
	if appMode == socketListenDefaultTlsAppMode {
		alpns = append(alpns, tlsAlpnH2, tlsAlpnHttp11)
	} else {
		alpns = append(alpns, target.Alpn...)
	}
	if challengePending {
		alpns = append(alpns, tlsAlpnAcme)
	}
	return &SocketListenSettings{
		Protocol:   socketListenTlsProtocol,
		Alpn:       alpns,
		AppMode:    appMode,
		MaxStreams: target.MaxStreams,
	}
}

// Sets a pending TLS-ALPN-01 challenge for one of the endpoint's server names (RFC 8737), answered until expireTime
// or ClearAlpnChallenge: keyAuthorization is the ACME token's key authorization, whose digest the certificate
// carries. The registration's ALPN gains acme-tls/1 (AlpnChanged).
func (self *TlsFront) SetAlpnChallenge(serverName string, keyAuthorization string, expireTime time.Time) error {
	serverName = strings.ToLower(serverName)
	if !self.serves(serverName) {
		return fmt.Errorf("%w: a challenge for a name this endpoint serves", errInvalidSettings)
	}
	return self.responder.set(serverName, keyAuthorization, expireTime)
}

// SetAlpnChallenge for a custom name, answered under the account lock's claim claimSeq (17.2.6, 17.2.10): the name goes
// on the registration's ACME names with its claim at once, so Find routes the CA's validation here, and leaves them
// when the challenge ends.
func (self *TlsFront) SetCustomAlpnChallenge(serverName string, keyAuthorization string, expireTime time.Time, claimSeq uint64) error {
	serverName = strings.ToLower(serverName)
	if self.customEntry(serverName) == nil || claimSeq == 0 {
		return fmt.Errorf("%w: a claimed challenge for a custom name this endpoint serves", errInvalidSettings)
	}
	// the claim first, so no update lists the challenge without it
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.acmeNameClaimSeqs[serverName] = claimSeq
	}()
	if err := self.responder.set(serverName, keyAuthorization, expireTime); err != nil {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.acmeNameClaimSeqs, serverName)
		}()
		return err
	}
	self.wakeUpdates()
	return nil
}

// Ends a pending challenge, if there is one.
func (self *TlsFront) ClearAlpnChallenge(serverName string) {
	serverName = strings.ToLower(serverName)
	self.responder.clear(serverName)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.acmeNameClaimSeqs, serverName)
	}()
	self.wakeUpdates()
}

// The responder's pending set moved between some and none.
func (self *TlsFront) alpnChallengeChanged() {
	self.alpnChanged()
	self.wakeUpdates()
}

// Stops accepting, closes the listener and every connection, ends the HTTP front, and writes the reach receipts it
// holds. A second Close does nothing.
func (self *TlsFront) Close() error {
	conns, first := func() ([]*TlsFrontConn, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, false
		}
		self.closed = true
		conns := make([]*TlsFrontConn, 0, len(self.liveConns))
		for conn := range self.liveConns {
			conns = append(conns, conn)
		}
		return conns, true
	}()
	if !first {
		return nil
	}
	self.cancel()
	self.tokens.close()
	err := self.listener.Close()
	self.http.close()
	for _, conn := range conns {
		conn.reset(protocol.StreamResetCode_RST_CANCELLED)
	}
	self.reach.close()
	return err
}

// Whether the front was closed.
func (self *TlsFront) isClosed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed
}

// Accepts until the listener closes, the front does or its context ends, and then closes the front, so an end from
// outside stops the probe and the HTTP front too.
func (self *TlsFront) run() {
	defer self.Close()
	for {
		socketConn, err := self.listener.AcceptSocket(self.ctx)
		if err != nil {
			return
		}
		go self.serve(socketConn)
	}
}

// The number of visitor sessions on this front that negotiated an older TLS
// group (§13.7). No visitor or request data accompanies this local count.
func (self *TlsFront) OlderTlsSessionCount() uint64 {
	return self.olderTlsSessionCount.Load()
}

// One stream, from step 1 to its end.
func (self *TlsFront) serve(socketConn *SocketConn) {
	open, code := self.trust(socketConn)
	if code != protocol.StreamResetCode_RST_UNSPECIFIED {
		socketConn.reset(code)
		return
	}
	release, ok := self.visitors.take(open.GetClientIp())
	if !ok {
		socketConn.reset(protocol.StreamResetCode_RST_CANCELLED)
		return
	}
	defer release()
	conn := newTlsFrontConn(self, socketConn, open)
	if !self.track(conn) {
		socketConn.reset(protocol.StreamResetCode_RST_CANCELLED)
		return
	}
	defer self.untrack(conn)
	// after the close below, so the stream's every byte is counted
	defer conn.noteReachEnd()
	defer conn.close()
	if !conn.handshake(self.ctx) {
		return
	}
	if conn.route != tlsFrontRouteAcme && !isServiceKeyExchangeGroup(conn.ConnectionState().CurveID) {
		self.olderTlsSessionCount.Add(1)
	}
	switch conn.route {
	case tlsFrontRouteRaw:
		self.serveRaw(conn)
	case tlsFrontRouteHttp:
		self.http.serve(conn)
	}
	// tlsFrontRouteAcme: the responder answered in the handshake, and the validator closes, as this end does
}

// Step 1: the open's metadata as TlsEdgeOpen, trusted only from a ticket whose dialer is urnetwork-edge, which
// admission's step 3 checked against the session's source (§9.6), with its grant expiry and a server name this
// endpoint serves. The code to reset with otherwise.
func (self *TlsFront) trust(socketConn *SocketConn) (*protocol.TlsEdgeOpen, protocol.StreamResetCode) {
	edgeNetworkId, known := self.listener.tlsEdgeNetworkId()
	ticket := socketConn.Ticket()
	if !known || ticket == nil || !bytes.Equal(ticket.GetDialerNetworkId(), edgeNetworkId.Bytes()) {
		return nil, protocol.StreamResetCode_RST_IDENTITY
	}
	open, err := ParseTlsEdgeOpen(socketConn.OpenMetadata())
	if err != nil {
		return nil, protocol.StreamResetCode_RST_PROTOCOL
	}
	if open.GetExpireTimeMillis() != ticket.GetGrantExpireTimeMillis() || !self.serves(open.GetServerName()) {
		return nil, protocol.StreamResetCode_RST_PROTOCOL
	}
	return open, protocol.StreamResetCode_RST_UNSPECIFIED
}

// Counts conn among the live ones, false once the front closed.
func (self *TlsFront) track(conn *TlsFrontConn) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return false
	}
	self.liveConns[conn] = true
	return true
}

// Takes conn out of the live ones.
func (self *TlsFront) untrack(conn *TlsFrontConn) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.liveConns, conn)
}

// The endpoint's own link, nil for none. It is never changed.
func (self *TlsFront) currentLink() *tlsFrontLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.link
}

// Makes link the one that counts, nil for none, and ends every connection there is, a WebSocket with it:
// whoever is on one came before this link. What comes after is held to it.
func (self *TlsFront) setLink(link *tlsFrontLink) {
	conns := func() []*TlsFrontConn {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.link = link
		return slices.Collect(maps.Keys(self.liveConns))
	}()
	for _, conn := range conns {
		conn.reset(protocol.StreamResetCode_RST_REVOKED)
	}
}

// A dial of the target failed, so the probe runs now rather than at its interval.
func (self *TlsFront) targetRefused() {
	select {
	case self.probeWake <- struct{}{}:
	default:
	}
}

// Probes the target until the front closes: serving follows whether it accepts a connection (§9.9's SetServing). A
// component's handler is in this process and always answers, so it is never probed. No probe starts once the front
// has ended, a timer or a refused dial's wake taken as it ended included, a probe whose dial ended with the front
// tells the listener nothing, and an ended front asks the clock for nothing.
func (self *TlsFront) runProbe() {
	defer close(self.probeDone)
	if self.settings.TargetProbeInterval <= 0 || self.target.Handler != nil {
		return
	}
	// select takes any of its ready cases at random: a timer or a wake taken as the front ended reads as the end
	for self.ctx.Err() == nil {
		serving := self.probeTarget()
		if self.ctx.Err() != nil {
			return
		}
		self.setServing(serving)
		interval := self.settings.TargetProbeInterval
		if !serving {
			// no visitor's dial wakes the probe of a front that does not serve
			interval = min(interval, self.settings.TargetProbeAwayInterval)
		}
		select {
		case <-self.ctx.Done():
		case <-self.clock.After(self.settings.TargetProbeMinInterval):
		}
		if self.ctx.Err() != nil {
			return
		}
		select {
		case <-self.ctx.Done():
		case <-self.clock.After(max(0, interval-self.settings.TargetProbeMinInterval)):
		case <-self.probeWake:
		}
	}
}

// Whether the target accepts a connection, which closes at once with no byte sent.
func (self *TlsFront) probeTarget() bool {
	ctx, cancel := context.WithCancel(self.ctx)
	defer cancel()
	stop := self.clock.AfterFunc(self.settings.TargetDialTimeout, cancel)
	defer stop()
	target, err := self.dialTarget(ctx)
	if err != nil {
		return false
	}
	target.Close()
	return true
}

// Tells the listener, when it changed.
func (self *TlsFront) setServing(serving bool) {
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.serving == serving {
			return false
		}
		self.serving = serving
		return true
	}()
	if changed {
		self.listener.SetServing(serving)
	}
}

// The stream under a visitor's tls.Conn: its SocketConn, closing once whichever way it ends, so the front knows when a
// connection the HTTP front or a hijack holds has ended, and counting the bytes it carries either way, records
// included, for the reach receipt.
type tlsFrontStream struct {
	*SocketConn
	endOnce sync.Once
	// closed once the stream has ended
	done      chan struct{}
	byteCount atomic.Uint64
}

var _ net.Conn = (*tlsFrontStream)(nil)

// See net.Conn.
func (self *tlsFrontStream) Read(b []byte) (int, error) {
	n, err := self.SocketConn.Read(b)
	self.byteCount.Add(uint64(max(n, 0)))
	return n, err
}

// See net.Conn.
func (self *tlsFrontStream) Write(b []byte) (int, error) {
	n, err := self.SocketConn.Write(b)
	self.byteCount.Add(uint64(max(n, 0)))
	return n, err
}

// Marks the stream ended.
func (self *tlsFrontStream) end() {
	self.endOnce.Do(func() {
		close(self.done)
	})
}

// See net.Conn. The stream ends.
func (self *tlsFrontStream) Close() error {
	defer self.end()
	return self.SocketConn.Close()
}

// How one handshake routed.
type tlsFrontRoute int

const (
	// Not routed: the handshake failed or has not finished.
	tlsFrontRouteNone tlsFrontRoute = iota
	// acme-tls/1, to the responder.
	tlsFrontRouteAcme
	// AppMode http, to the HTTP front.
	tlsFrontRouteHttp
	// AppMode raw, to the forward.
	tlsFrontRouteRaw
)

// One visitor's connection through the front: its stream, what the edge said of the visitor, and the handshake.
// The only way from it to the target is openTarget, which takes the pass only tlsAudienceCheck gives for this
// connection (FI-11). Safe for concurrent use once the handshake has ended.
type TlsFrontConn struct {
	front  *TlsFront
	stream *tlsFrontStream
	open   *protocol.TlsEdgeOpen
	// hex of connection_id: the barriers' key, opaque and random (I-13)
	barrierKey string
	tlsConn    *tls.Conn
	// written by dispatch during the handshake, on the handshake's goroutine, and read only after it
	route      tlsFrontRoute
	serverName string
	// an HTTP request has arrived, which stops the first-request bound
	requestSeen atomic.Bool
	// the grant the first target connection opened under, which the connection's reach counts toward
	reachGrant atomic.Pointer[TlsPublishGrant]
	// who pays for the connection's bytes, and its latest charge bind (tls_charge_bind.go)
	charge tlsChargeConn

	transportOnce sync.Once
	transport     *http.Transport
}

// A connection over socketConn for open, its handshake not begun.
func newTlsFrontConn(front *TlsFront, socketConn *SocketConn, open *protocol.TlsEdgeOpen) *TlsFrontConn {
	stream := &tlsFrontStream{SocketConn: socketConn, done: make(chan struct{})}
	conn := &TlsFrontConn{
		front:      front,
		stream:     stream,
		open:       open,
		barrierKey: hex.EncodeToString(open.GetConnectionId()),
	}
	conn.tlsConn = tls.Server(stream, front.dispatch.config(conn))
	return conn
}

// Runs the handshake within HandshakeTimeout, resetting the stream with RST_PEER_TIMEOUT past it. Whether it ended
// in time and routed.
func (self *TlsFrontConn) handshake(ctx context.Context) bool {
	timedOut := atomic.Bool{}
	stop := self.front.clock.AfterFunc(self.front.settings.HandshakeTimeout, func() {
		timedOut.Store(true)
		self.reset(protocol.StreamResetCode_RST_PEER_TIMEOUT)
	})
	err := self.tlsConn.HandshakeContext(ctx)
	stop()
	return err == nil && !timedOut.Load() && self.route != tlsFrontRouteNone
}

// The SNI the handshake took, lowercase: one of the endpoint's server names.
func (self *TlsFrontConn) ServerName() string {
	return self.serverName
}

// The handshake's state.
func (self *TlsFrontConn) ConnectionState() tls.ConnectionState {
	return self.tlsConn.ConnectionState()
}

// The visitor's address as the edge saw it (TlsEdgeOpen's client_ip and client_port): for a PROXY or Forwarded
// header the service asked for, and never for a log or a record (I-13).
func (self *TlsFrontConn) VisitorAddr() netip.AddrPort {
	addr, ok := netip.AddrFromSlice(self.open.GetClientIp())
	if !ok {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(self.open.GetClientPort()))
}

// A copy of the edge's connection_id, which joins abuse reports for 24 h (§13.9).
func (self *TlsFrontConn) ConnectionId() []byte {
	return bytes.Clone(self.open.GetConnectionId())
}

// The ended channel: closed once the stream has ended, however.
func (self *TlsFrontConn) done() <-chan struct{} {
	return self.stream.done
}

// Resets the stream with code: both directions end at once.
func (self *TlsFrontConn) reset(code protocol.StreamResetCode) {
	self.stream.SocketConn.reset(code)
	self.stream.end()
	self.closeTransport()
}

// Asks passes every AudienceRecheckInterval until the stop it answers is called or the connection ends, and resets
// the stream with RST_REVOKED once it answers no, as setLink does: the visitor's other requests on it come anew, each
// checked as it comes.
func (self *TlsFrontConn) recheck(passes func() bool) (stop func()) {
	stateLock := sync.Mutex{}
	stopped := false
	stopTimer := func() bool { return false }
	var arm func()
	arm = func() {
		stateLock.Lock()
		defer stateLock.Unlock()
		if stopped {
			return
		}
		stopTimer = self.front.clock.AfterFunc(self.front.settings.AudienceRecheckInterval, func() {
			select {
			case <-self.done():
				return
			default:
			}
			if !passes() {
				self.reset(protocol.StreamResetCode_RST_REVOKED)
				return
			}
			arm()
		})
	}
	arm()
	return func() {
		stateLock.Lock()
		defer stateLock.Unlock()
		stopped = true
		stopTimer()
	}
}

// Sends close_notify and closes the stream.
func (self *TlsFrontConn) close() {
	self.tlsConn.Close()
	self.stream.end()
	self.closeTransport()
}

// Ends this direction: close_notify, then the stream's FIN, reading on.
func (self *TlsFrontConn) closeWrite() {
	self.tlsConn.CloseWrite()
	self.stream.SocketConn.CloseWrite()
}

// The target, through pass, the audience check's for this connection (FI-11). With PROXY v2 on, the header goes
// ahead of every byte. A failed dial runs the probe early, so serving follows a target that refuses.
func (self *TlsFrontConn) openTarget(ctx context.Context, pass *tlsAudiencePass) (net.Conn, error) {
	testHookBarrier("tls.front_target.before", self.barrierKey)
	defer testHookBarrier("tls.front_target.after", self.barrierKey)
	if pass == nil || pass.conn != self {
		return nil, errTlsFrontNoPass
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.front.clock.AfterFunc(self.front.settings.TargetDialTimeout, cancel)
	defer stop()
	target, err := self.front.dialTarget(dialCtx)
	if err != nil {
		self.front.targetRefused()
		return nil, err
	}
	if self.front.target.ProxyProtocol {
		if _, err := target.Write(tlsProxyV2Header(self.VisitorAddr(), self.front.target.port())); err != nil {
			target.Close()
			return nil, err
		}
	}
	// the visitor reached the service: the connection counts once, under the grant of its first pass
	if pass.grant != nil && self.reachGrant.CompareAndSwap(nil, pass.grant) {
		self.front.reach.note(pass.grant, self.open.GetClientIp(), self.serverName, 1, 0)
	}
	return target, nil
}

// Counts the ended connection's bytes toward its reach, when its pass opened the target.
func (self *TlsFrontConn) noteReachEnd() {
	if grant := self.reachGrant.Load(); grant != nil {
		self.front.reach.note(grant, self.open.GetClientIp(), self.serverName, 0, self.stream.byteCount.Load())
	}
}

// This connection's own transport to the target, made on first use: its connections serve this visitor alone, each
// dialed through openTarget with the pass its request carries.
func (self *TlsFrontConn) targetTransport() *http.Transport {
	self.transportOnce.Do(func() {
		settings := self.front.settings
		self.transport = &http.Transport{
			DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
				return self.openTarget(ctx, tlsAudiencePassOf(ctx))
			},
			MaxIdleConns:        settings.TargetIdleConnectionCount,
			MaxIdleConnsPerHost: settings.TargetIdleConnectionCount,
			IdleConnTimeout:     settings.IdleTimeout,
			DisableCompression:  true,
		}
	})
	return self.transport
}

// Closes the target connections this visitor's requests left idle.
func (self *TlsFrontConn) closeTransport() {
	self.transportOnce.Do(func() {})
	if self.transport != nil {
		self.transport.CloseIdleConnections()
	}
}
