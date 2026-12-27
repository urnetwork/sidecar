//go:build !sidecar_http && !ios_extension

// §13.10's publish (TLS-M5-23; R-TLS-5, R-TLS-7, D-TLS-5, D-TLS-13, I-7, I-8, I-9, X1): what `ur bridge public-tls`,
// the daemon's tls.publish and the tls_publish tool all run, in the section's four steps.
//
//  1. The host is checked against §9.4's grammar, §7.7's client names and §13.9's system host, and the port against
//     the four, before anything is filed.
//  2. The publish passes §5.4's gate (I-8). Its CanonicalAction is built here, never from an agent's words: host, port,
//     audience, app_mode and a raw link's pin, with the grant {dst: [dns:<host>, sock:tls/<port>/<host>], allow:
//     [publish, listen], expires} filled from the requests rule that takes it. With no active approved grant the gate
//     files the request and answers *ApprovalPendingError, which a caller shows as `ur approve <id>` and waits on; the
//     same call made again after the decision spends it, since the action is kept as its request was filed until its
//     expiry (GrantActionKeeper, acl_grant_keep.go), where a fresh build would ask a later expiry and file anew. A kept
//     action whose decision's grant has since ended is asked afresh. A publish no requests rule takes names no rule and
//     no expiry: a standing grant that gives its audience, app mode and pin passes it, a standing name of §8.5's, and
//     with none it is refused, filing nothing. A use that came to not_done refuses the publish, and an uncertain one
//     answers unavailable, which the same publish asked again completes under its key (AU4). Once the publish's grant
//     stands, this device's own earlier grants for the name with other fields are revoked: a daemon that stopped with
//     its publish leaves one, and the front takes a name's grant only where every rule for it agrees.
//  3. The device's certificate is got if missing, the target is probed (tls_probe.go), and the listener and its front
//     start: Listen("tls/<port>/<host>") with the ALPN ids and the app mode, then §13.7's front on it. The listen asks
//     its own grant at the gate, which the publish's grant covers, so it carries no decision of the publish's; and the
//     publish's use is done only once this device's engine holds the grant it activated (AclGrantFiler.awaitGrant, the
//     one wait MCP's socket_listen and Sidecar.Listen's own tls/ and smtp/ listens take), so the listen right after it
//     finds the grant rather than being refused or filing a request of its own. Where this step fails, the grant stays
//     for the very same publish alone (tls_publish_unopened.go).
//  4. The result is the URL, the expiry, the audience and "passthrough: key on this device"; for a raw link the path
//     of the client-certificate file.
//
// D-TLS-13: the registration's app mode is bound here. raw registers only under public or a certificate-pinned link,
// and nothing about ALPN picks a less restrictive path. The default audience is members.
//
// Sign-in at the TLS edge (owner decisions 811 to 813; §13.10's --sign-in, --route and --visitors-pay): the action
// also carries open_routes, true where some route of the endpoint's table is optional or public, and visitor_pays, off,
// ask or required, at CanonicalAction version 6 when it sets either, and at its own version otherwise, so an approver
// built before version 6 still approves every publish that sets neither. SignIn takes accounts where no audience is
// named. Both fields mean something only on an http endpoint whose audience signs visitors in (members,
// members-device, accounts or invited), so they are refused under link, public and raw before anything is filed, as
// the policy check refuses such a grant (aclPublishOpenRoutesFits, aclPublishVisitorPaysFits). The route table and
// invite list themselves are the config repo's, which a publish never writes: tls_publish_rules.go writes them, on the
// person's confirmation alone.
//
// A raw link writes the one secret a publish makes: a client key and its certificate, in one file of mode 0600, whose
// SPKI pin the request carries. The file's path goes to the caller, its bytes to nobody (I-7). The file is written
// before the request is filed, so the call made again after the approval pins the same key, and it is removed when
// the publish is ended. One a stopped daemon left is used again while its certificate runs. Past that, once the
// publish's listener ended, and at its unpublish, it stays while another grant in force names its key: a standing rule
// takes no other, and the front asks a guest for the key and never for the certificate's dates. It gives way to a new
// key only once a requests rule takes the publish under that one, so a rule edited away for a while costs no key.
//
// A scoped host uses its verified owner's certificate set. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §13.10 step 4's line: the visitor's TLS ends on this device's key (X1).
const TlsPublishPassthrough = "passthrough: key on this device"

// The audiences a publish names (§13.7; owner decision 811's accounts and invited).
const (
	TlsPublishAudienceMembers       = "members"
	TlsPublishAudienceMembersDevice = "members-device"
	TlsPublishAudienceLink          = "link"
	TlsPublishAudiencePublic        = "public"
	TlsPublishAudienceAccounts      = "accounts"
	TlsPublishAudienceInvited       = "invited"
)

// The visitors-pay modes a publish names (§13.7; owner decisions 812, 813), as the policy writes them.
const (
	TlsPublishVisitorPaysOff      = "off"
	TlsPublishVisitorPaysAsk      = "ask"
	TlsPublishVisitorPaysRequired = "required"
)

// The app modes a registration binds (§9.5, D-TLS-13).
const (
	TlsPublishAppModeHttp = "http"
	TlsPublishAppModeRaw  = "raw"
)

var (
	// The publish cannot be one: its host, port, target, audience or mode is refused before anything is filed.
	ErrTlsPublishInvalid = errors.New("tls publish refused")
	// The host is a client's name (§7.7) or the system publish's (§13.9).
	ErrTlsPublishHostTaken = errors.New("tls publish: the host is taken")
	// This device already publishes the name.
	ErrTlsPublishPublished = errors.New("tls publish: already published")
	// This device publishes no such name.
	ErrTlsPublishAbsent = errors.New("tls publish: not published")
	// Something a publish needs is not there to ask: verified config, the grant filer or the sockets.
	ErrTlsPublishUnavailable = errors.New("tls publish: unavailable")
)

// One publish as its caller asks for it: §13.10's argument and flags.
type TlsPublishSettings struct {
	// <host>: a label, or @ for the network's own name.
	Host string
	// --port: 443, 8443, 8883 or 5671. 0 takes 443.
	Port int
	// [<local ip>:]<local port>; the ip is 127.0.0.1 where none is given.
	Target string
	// --audience: members, members-device, link, public, accounts or invited. Empty takes members, or accounts with
	// SignIn.
	Audience string
	// --sign-in, the one switch (owner decision 811): visitors sign in, under accounts where Audience names none, or
	// under Audience's choice, which must sign visitors in.
	SignIn bool
	// Some route of the endpoint's table is optional or public (§13.7's routes row), which the grant carries so §21's
	// checks read the name as reachable by anyone. Without it the front serves every route required.
	OpenRoutes bool
	// --visitors-pay: off, ask or required (owner decisions 812, 813). Empty takes off.
	VisitorPays string
	// --tcp: the registration's app mode is raw, and the local service sees the visitor's bytes after TLS.
	Tcp bool
	// --alpn: the ALPN ids served by raw TCP, with an empty list meaning none.
	// HTTP uses h2 and http/1.1 and accepts that same list explicitly.
	Alpn []string
	// --proxy-protocol: the visitor's address reaches the service, as a PROXY v2 header on raw and a Forwarded
	// header on http.
	ProxyProtocol bool
	// --expires: how long the grant asked for lasts. 0 takes the rule's default, or ExpiresAt. AclMaxExpiryNone asks for
	// one with no end, which an agent's publish can't.
	Expires time.Duration
	// The grant's end as a time, which a tool's call names (RFC 3339), so the call made again asks the same end where
	// a time from now would ask a later one each call. Zero takes Expires; both set is refused.
	ExpiresAt time.Time
	// The run and agent a decision binds, and the agent's own words and asked risk, for a tool's call. Nil and
	// empty from a person's terminal.
	RunId     *Id
	AgentId   *Id
	Summary   string
	AskedRisk SidecarRisk
	// The publish's ApprovalDecision, when the caller holds one. nil lets the gate find a grant or a recorded
	// decision. The publish's listen spends none: it asks its own grant, which the publish's covers.
	Decision *bridge.Signed

	// a program of this app's accepts the visitors' connections, so there is no Target (tls_publish_listen.go)
	inProcess bool
	// A person answers this very publish: no grant that stands already covers it, and no rule or classifier answers for
	// them. One that no requests rule takes is refused (tls_names.go).
	asksPerson bool
	// Told what the publish came to once its grant stands, and again once the certificate is there. Nil tells nobody: only
	// a name that an app gave, or that comes back after a start, has one.
	progress func(result *TlsPublishResult, certified bool)
	// It comes back after a start of ur, as long as the grant that its approval activated stands (tls_names_back.go).
	stays bool
}

// What a publish came to: §13.10 step 4's lines.
type TlsPublishResult struct {
	// The registration's name, tls/<port>/<host>.
	Name string
	// https://<name>[:<port>] for http, <name>:<port> for raw.
	Url string
	// The names visitors reach it by.
	ServerNames []string
	// The grant the publish runs under where its approval activated one; empty under a standing grant.
	GrantId []byte
	// When the grant ends. Zero for a standing name, and for a grant with no end.
	Expires  time.Time
	Audience string
	AppMode  string
	// The grant's open_routes, and its visitors-pay mode's word: off, ask or required.
	OpenRoutes  bool
	VisitorPays string
	// A re-file turned visitors' paying off, and api has not ended yet what they agreed to pay (tls_publish_refile.go's
	// step 4; QD-1868).
	ChargesToEnd bool
	// TlsPublishPassthrough.
	Passthrough string
	// A raw link: the client key and certificate's file, mode 0600. Empty otherwise.
	ClientCertificateFile string
	// The target took the probe's connection.
	Serving bool
	// How many visitors' sessions its front served without the post-quantum key exchange, their software lacking it,
	// since it began to serve (§13.7): only a list fills it in.
	OlderTlsSessionCount uint64
}

// What a publish runs on: the Sidecar's parts, or a test's. Safe for concurrent use.
type tlsPublishBackend interface {
	// The network and sidecar publishing.
	identity() (networkId Id, sidecarId Id, err error)
	// The network's root, label and aliases.
	names(ctx context.Context) (*TlsCertNames, error)
	// §7.7's client names at the newest verified state. An error when no verified state is there to read.
	clientNames() ([]string, error)
	// AclGrantFiler.Action and Effect, the effect confirming its grant where the publish's listen reads it.
	grantAction(ctx context.Context, base *protocol.CanonicalAction, request *AclGrantRequest, now time.Time) (*StoredCanonicalAction, error)
	grantEffect(action *StoredCanonicalAction) SidecarEffect
	// AclEngine.ActiveGrant for this sidecar: whether a standing grant covers an action no requests rule takes.
	standingGrant(action *StoredCanonicalAction, now time.Time) bool
	// AclGrantFiler.priorGrant: the grant a decision on action already activated, and whether it still stands.
	priorGrant(action *StoredCanonicalAction, detail *SidecarActionDetail, runId *Id, agentId *Id, now time.Time) ([]byte, bool)
	// Takes a person's request back, answered or not. An error where a use of it may still open something.
	withdraw(ctx context.Context, approvalId Id) error
	// Sidecar.Authorize.
	authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error
	// Sidecar.EnsureTlsCertificate.
	ensureCertificate(ctx context.Context) error
	// The daemon's API and MCP ports, which the probe refuses.
	daemonPorts() []int
	// The longest a name holds on the network's plan and in its first days, 0 for no bound beyond the rules'.
	planLongest(ctx context.Context) time.Duration
	// Records a probe's refusal.
	recordProbeRefusal(refusal TlsProbeRefusal)
	// Sidecar.Listen and NewTlsFront on it: the endpoint, serving.
	serve(ctx context.Context, target *TlsFrontTarget, settings *SocketListenSettings) (tlsPublishEndpoint, error)
	// AclGrantFiler.Revoke as the grant's subject, an own-resource filing from any origin (§8.8).
	revokeGrant(ctx context.Context, grantId []byte, origin SidecarActOrigin) error
	// This sidecar's own requested grants for the name a publish action asks that give its front other fields, at the
	// newest state this device's engine holds (AclState.tlsPublishSupersededGrants).
	supersededGrants(action *protocol.CanonicalAction, now time.Time) [][]byte
	// The grant in force a publish action passes the gate on, at the newest state this device's engine holds
	// (tlsPublishGrantAt).
	publishGrant(action *protocol.CanonicalAction, now time.Time) (grantId []byte, expiresMs int64, stands bool)
	// The grants in force that give this sidecar's raw link publish of name to the client key spkiSha256 names, at the
	// newest state this device's engine holds (AclState.tlsPublishLinkKeyGrants).
	linkKeyGrants(name string, spkiSha256 []byte, now time.Time) [][]byte
	// A re-file's precondition at the newest state this device's engine holds (AclState.tlsPublishRefilePredecessor):
	// the expiry and the visitors-pay mode of grantId, this sidecar's exact live grant for name, or why it is none
	// (tls_publish_refile.go).
	refilePredecessor(name string, grantId []byte, now time.Time) (expiresMs int64, visitorPays protocol.AclVisitorPays, err error)
	// Reads the network's log to its end, once what this device still had to file of a grant is filed. This device's
	// engine holds the log then. An error where that can't be.
	catchUp(ctx context.Context) error
	// Whether this device's engine holds grantId in force at now.
	grantStands(grantId []byte, now time.Time) bool
	// Whether this device's engine holds successor active at now and predecessor no more: a re-file's verified
	// cutover.
	refileCurrent(successor []byte, predecessor []byte, now time.Time) bool
	// Where a raw link's client-certificate file goes.
	clientCertificateDirectory() (string, error)
	now() time.Time
}

// What keeps a publication that comes back after a start of ur or the app (tls_names_back.go).
type tlsPublishKeeper interface {
	// A publication of name, or a change of who may open it, is about to be asked for. An error where a grant with no end
	// that an earlier start left could still cover it: it isn't asked then.
	publishStarting(ctx context.Context, name string) error
	// The publication of name opened, or its grant, who may open it or its link changed.
	publishChanged(name string)
	// The link of name's publication is about to be replaced. On an error it isn't.
	publishLinkEnding(name string) error
	// The publication of name is being ended on purpose.
	publishEnding(name string)
	// It is closed, and whether the revoke of its grant went through.
	publishEnded(grantId []byte, revoked bool)
}

// A publish's listener and front.
type tlsPublishEndpoint interface {
	Close() error
}

// One live publish, and the key its action is kept by.
type tlsPublish struct {
	result   *TlsPublishResult
	endpoint tlsPublishEndpoint
	key      tlsPublishActionKey
	// its host label, its port at the edge and the local address its visitors' connections reach, as its plan held
	// them: what the listeners list reads (TlsComponent.Publishes)
	host         string
	port         int
	localAddress netip.AddrPort
	// the ALPN ids its request bound, which a re-file's request binds again
	alpn          []string
	proxyProtocol bool
	// TlsPublishSettings.stays
	stays bool
	// an app's name, which its own run follows and ends (tls_names.go)
	followed bool
	// 16 random bytes naming this one live publication, which a re-file's action carries (publish_generation; QD-1867)
	generation []byte
	// what the newest request of each re-file named (refileSaid)
	refileRequests map[tlsRefileActionKey]tlsRefileAsked
	// the link that opens it, a secret, empty for none (tls_publish_link.go)
	link string
}

// Whether the publish is over though nobody ended it here: its grant ran out, was revoked or left with its rule, and
// its listener closed with it, and the front with the listener.
func (self *tlsPublish) isOver() bool {
	endpoint, ok := self.endpoint.(interface{ isClosed() bool })
	return ok && endpoint.isClosed()
}

// What a publish's action is kept by (GrantActionKeeper): the name, audience, app mode and sign-in fields its action
// names, the local port and the ALPN ids its request binds beside it, and the end it asks as its caller gave it, so
// the same publish asked again finds the action its request was filed with and one asking another end, or other
// sign-in fields, asks afresh.
type tlsPublishActionKey struct {
	name        string
	audience    protocol.AclAudience
	appMode     protocol.AclAppMode
	openRoutes  bool
	visitorPays protocol.AclVisitorPays
	localPort   uint16
	// the ids in order, each ended by a NUL
	alpn        string
	expires     time.Duration
	expiresAtMs int64
}

// The publishes of one network on this device.
type tlsPublisher struct {
	backend  tlsPublishBackend
	settings *SidecarTlsSettings
	// each publish's action as its request was filed (the file header's step 2)
	kept *GrantActionKeeper[tlsPublishActionKey]
	// each re-file's action as its request was filed (tls_publish_refile.go)
	refiles *GrantActionKeeper[tlsRefileActionKey]
	// told of what lasts over a start; set before the first publish, nil for nobody
	keeper tlsPublishKeeper
	// on an agents' enclave, what its names are held to; set before the first publish, nil elsewhere
	container *TlsPublishContainer

	// one link is made at a time, so that the last one made is the one kept; taken before stateLock
	linkLock sync.Mutex

	stateLock sync.Mutex
	// by registration name; nil while a publish of the name is on its way
	publishes map[string]*tlsPublish
	// by registration name, the grants of this run's publishes that stand with no publication (tls_publish_unopened.go)
	unopened map[string][]tlsPublishUnopened
}

// A publisher on backend. nil settings take the defaults.
func newTlsPublisher(backend tlsPublishBackend, settings *SidecarTlsSettings) *tlsPublisher {
	if settings == nil {
		settings = DefaultSidecarTlsSettings()
	}
	return &tlsPublisher{
		backend: backend, settings: settings, kept: NewGrantActionKeeper[tlsPublishActionKey](),
		refiles: NewGrantActionKeeper[tlsRefileActionKey](), publishes: map[string]*tlsPublish{}, unopened: map[string][]tlsPublishUnopened{},
	}
}

// A publish's settings checked and resolved, before anything is filed.
type tlsPublishPlan struct {
	name         string
	host         string
	port         int
	localAddress netip.AddrPort
	audience     protocol.AclAudience
	audienceText string
	appMode      protocol.AclAppMode
	appModeText  string
	alpn         []string
	// the sign-in fields; unspecified for off, which the action leaves unset
	openRoutes      bool
	visitorPays     protocol.AclVisitorPays
	visitorPaysText string
}

// A publish's audience word as its protocol value, false for a word that is none.
func tlsPublishAudienceOf(text string) (protocol.AclAudience, bool) {
	switch text {
	case TlsPublishAudienceMembers:
		return protocol.AclAudience_ACL_AUDIENCE_MEMBERS, true
	case TlsPublishAudienceMembersDevice:
		return protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE, true
	case TlsPublishAudienceLink:
		return protocol.AclAudience_ACL_AUDIENCE_LINK, true
	case TlsPublishAudiencePublic:
		return protocol.AclAudience_ACL_AUDIENCE_PUBLIC, true
	case TlsPublishAudienceAccounts:
		return protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, true
	case TlsPublishAudienceInvited:
		return protocol.AclAudience_ACL_AUDIENCE_INVITED, true
	}
	return protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED, false
}

// The word a publish names an audience by, "" for a value this build does not name.
func tlsPublishAudienceWord(audience protocol.AclAudience) string {
	switch audience {
	case protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED, protocol.AclAudience_ACL_AUDIENCE_MEMBERS:
		return TlsPublishAudienceMembers
	case protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE:
		return TlsPublishAudienceMembersDevice
	case protocol.AclAudience_ACL_AUDIENCE_LINK:
		return TlsPublishAudienceLink
	case protocol.AclAudience_ACL_AUDIENCE_PUBLIC:
		return TlsPublishAudiencePublic
	case protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS:
		return TlsPublishAudienceAccounts
	case protocol.AclAudience_ACL_AUDIENCE_INVITED:
		return TlsPublishAudienceInvited
	}
	return ""
}

// A visitors-pay word as its protocol value, empty taking off, which reads as unspecified so the action leaves it
// unset (parseAclVisitorPays); false for a word that is none.
func tlsPublishVisitorPaysOf(text string) (protocol.AclVisitorPays, bool) {
	if text == "" {
		text = TlsPublishVisitorPaysOff
	}
	visitorPays, err := parseAclVisitorPays(text)
	return visitorPays, err == nil
}

// Whether a publish's audience signs visitors in, so its routes, invites and visitors pay apply: members,
// members-device, accounts or invited (§13.7's routes row), as aclPublishAudienceSignsIn reads a grant.
func tlsPublishAudienceSignsIn(audience protocol.AclAudience) bool {
	return audience != protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED && aclPublishAudienceSignsIn(audience)
}

// Step 1's checks that need no state: the name's grammar, the four ports, the system host, the target, the audience,
// D-TLS-13's mode rule and where the sign-in fields mean something (the file header).
func newTlsPublishPlan(settings *TlsPublishSettings) (*tlsPublishPlan, error) {
	if settings == nil {
		return nil, fmt.Errorf("%w: no settings", ErrTlsPublishInvalid)
	}
	port := settings.Port
	if port == 0 {
		port = 443
	}
	// §9.4's grammar, and the four ports, refused before any filing
	name, namespace, err := ParseSocketName("tls/" + strconv.Itoa(port) + "/" + settings.Host)
	if err != nil || namespace != SocketNamespaceTls {
		return nil, fmt.Errorf("%w: a host is a label or @, on port 443, 8443, 8883 or 5671", ErrTlsPublishInvalid)
	}
	host := socketTlsHost(name)
	if host == socketTlsHost(tlsSystemPublishName) {
		return nil, fmt.Errorf("%w: the system publish's", ErrTlsPublishHostTaken)
	}
	plan := &tlsPublishPlan{name: name, host: host, port: port}

	if settings.inProcess {
		// a program of this app's accepts the connections (tls_publish_listen.go): no port of the device is involved
		if settings.Target != "" || settings.Tcp {
			return nil, fmt.Errorf("%w: a program that serves its own name has no target", ErrTlsPublishInvalid)
		}
	} else {
		target := settings.Target
		if !strings.Contains(target, ":") {
			target = "127.0.0.1:" + target
		}
		plan.localAddress, err = netip.ParseAddrPort(target)
		if err != nil || plan.localAddress.Port() == 0 {
			return nil, fmt.Errorf("%w: a target is [<local ip>:]<local port>", ErrTlsPublishInvalid)
		}
	}

	plan.audienceText = settings.Audience
	if plan.audienceText == "" {
		plan.audienceText = TlsPublishAudienceMembers
		if settings.SignIn {
			// the one switch publishes under accounts (owner decision 811)
			plan.audienceText = TlsPublishAudienceAccounts
		}
	}
	var known bool
	if plan.audience, known = tlsPublishAudienceOf(plan.audienceText); !known {
		return nil, fmt.Errorf("%w: an audience is members, members-device, link, public, accounts or invited", ErrTlsPublishInvalid)
	}
	if settings.SignIn && !tlsPublishAudienceSignsIn(plan.audience) {
		return nil, fmt.Errorf("%w: --sign-in takes an audience that signs visitors in: members, members-device, accounts or invited", ErrTlsPublishInvalid)
	}

	plan.appMode, plan.appModeText = protocol.AclAppMode_ACL_APP_MODE_HTTP, TlsPublishAppModeHttp
	if settings.Tcp {
		plan.appMode, plan.appModeText = protocol.AclAppMode_ACL_APP_MODE_RAW, TlsPublishAppModeRaw
		if settings.SignIn {
			return nil, fmt.Errorf("%w: --sign-in is the HTTP front's, and --tcp has none", ErrTlsPublishInvalid)
		}
		// D-TLS-13: a login the front runs needs HTTP, so raw takes only public or a pinned link
		if plan.audience != protocol.AclAudience_ACL_AUDIENCE_PUBLIC && plan.audience != protocol.AclAudience_ACL_AUDIENCE_LINK {
			return nil, fmt.Errorf("%w: --tcp takes --audience public or link", ErrTlsPublishInvalid)
		}
		plan.alpn = slices.Clone(settings.Alpn)
	} else {
		plan.alpn = TlsFrontListenSettings(&TlsFrontTarget{AppMode: plan.appModeText}, false).Alpn
		if len(settings.Alpn) != 0 && !slices.Equal(settings.Alpn, plan.alpn) {
			return nil, fmt.Errorf("%w: http serves h2 and http/1.1 alone", ErrTlsPublishInvalid)
		}
	}

	// the sign-in fields, each only where §13.7 gives it a meaning, as the policy check holds a grant
	if plan.visitorPays, known = tlsPublishVisitorPaysOf(settings.VisitorPays); !known {
		return nil, fmt.Errorf("%w: visitors pay off, ask or required", ErrTlsPublishInvalid)
	}
	plan.visitorPaysText = aclVisitorPaysWord(plan.visitorPays)
	if !aclPublishVisitorPaysFits(plan.audience, plan.appMode, plan.visitorPays) {
		return nil, fmt.Errorf("%w: visitors pay only on an http endpoint whose audience signs visitors in: members, members-device, accounts or invited", ErrTlsPublishInvalid)
	}
	plan.openRoutes = settings.OpenRoutes
	if !aclPublishOpenRoutesFits(plan.audience, plan.appMode, plan.openRoutes) {
		return nil, fmt.Errorf("%w: routes apply only on an http endpoint whose audience signs visitors in: members, members-device, accounts or invited", ErrTlsPublishInvalid)
	}
	// the registration's bounds, which the listen holds it to again
	format := DefaultSocketFormatSettings()
	if format.AlpnMaxCount < len(plan.alpn) {
		return nil, fmt.Errorf("%w: too many ALPN ids", ErrTlsPublishInvalid)
	}
	for _, id := range plan.alpn {
		if id == "" || format.AlpnMaxByteCount < len(id) {
			return nil, fmt.Errorf("%w: an ALPN id is 1 to %d bytes", ErrTlsPublishInvalid, format.AlpnMaxByteCount)
		}
	}
	if settings.Expires < 0 {
		return nil, fmt.Errorf("%w: --expires is a time from now", ErrTlsPublishInvalid)
	}
	if settings.Expires != 0 && !settings.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("%w: an expiry is a time from now or an end, not both", ErrTlsPublishInvalid)
	}
	return plan, nil
}

// The key the plan's action is kept by, as settings ask it.
func (self *tlsPublishPlan) actionKey(settings *TlsPublishSettings) tlsPublishActionKey {
	key := tlsPublishActionKey{
		name:        self.name,
		audience:    self.audience,
		appMode:     self.appMode,
		openRoutes:  self.openRoutes,
		visitorPays: self.visitorPays,
		localPort:   self.localAddress.Port(),
		expires:     settings.Expires,
	}
	for _, id := range self.alpn {
		key.alpn += id + "\x00"
	}
	if !settings.ExpiresAt.IsZero() {
		key.expiresAtMs = settings.ExpiresAt.UnixMilli()
	}
	return key
}

// What the plan's request binds beside its action.
func (self *tlsPublishPlan) detail() *SidecarActionDetail {
	return &SidecarActionDetail{LocalPort: uint32(self.localAddress.Port()), Alpn: slices.Clone(self.alpn)}
}

// An ask that is none, whatever the rules say.
var errTlsPublishAsk = errors.New("tls publish: the ask is none")

// The requests rule that takes the plan's publish from sidecarId at state and now, and the longest it lets a grant run.
func tlsPublishRequestRule(state *AclState, sidecarId Id, plan *tlsPublishPlan, now time.Time) ([]byte, time.Duration, error) {
	ask, err := ParseAclGrantAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionPublish), Version: 1, Host: plan.host, Port: uint32(plan.port),
		Audience: uint32(plan.audience), AppMode: uint32(plan.appMode), Subject: sidecarId.Bytes(), GrantDst: []string{"dns:" + plan.host, "sock:" + plan.name},
		GrantAllow: []string{"publish", "listen"}, RuleId: make([]byte, aclAtomByteCount)})
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errTlsPublishAsk, err)
	}
	ask.RuleId = nil
	rule, longest, err := longestAclRequest(state, ask, now)
	if err != nil {
		return nil, 0, err
	}
	return slices.Clone(rule.GetRuleId()), longest, nil
}

// The end of a grant asked at now to last for length: AclGrantNoEnd's for AclMaxExpiryNone, which asks for no end.
func tlsPublishEnd(now time.Time, length time.Duration) time.Time {
	if length == AclMaxExpiryNone {
		return AclGrantNoEnd(now)
	}
	return now.Add(length)
}

// When a publish's grant ends, as TlsPublishResult.Expires says it: zero for a grant with no end.
func tlsPublishExpires(expiresMs int64) time.Time {
	if AclGrantHasNoEnd(expiresMs) {
		return time.Time{}
	}
	return time.UnixMilli(expiresMs).UTC()
}

// The names visitors reach host by: <host>.<label>.<root>, or <label>.<root> for @, and each alias's.
func tlsPublishServerNames(host string, names *TlsCertNames) ([]string, error) {
	if names == nil || names.Root == "" || names.Label == "" {
		return nil, fmt.Errorf("%w: the network has no name yet", ErrTlsPublishUnavailable)
	}
	_, scope, scoped := strings.Cut(host, ".")
	if scoped && scope != names.Scope || !scoped && names.Scope != "" {
		return nil, fmt.Errorf("%w: the device does not hold this scope", ErrTlsPublishInvalid)
	}
	labels := []string{names.Label}
	if !scoped {
		labels = append(labels, names.Aliases...)
	}
	serverNames := []string{}
	for _, label := range labels {
		if label == "" {
			continue
		}
		if host == "@" {
			serverNames = append(serverNames, label+"."+names.Root)
		} else {
			serverNames = append(serverNames, host+"."+label+"."+names.Root)
		}
	}
	return serverNames, nil
}

// The file a raw link's client key and certificate are kept in, by the registration's name.
func tlsPublishClientCertificateFile(directory string, plan *tlsPublishPlan) string {
	host := plan.host
	if host == "@" {
		host = "apex"
	}
	return filepath.Join(directory, "link-"+strconv.Itoa(plan.port)+"-"+host+".pem")
}

// A raw link's client key and certificate at path: read back while the file holds a whole pair whose certificate has not
// ended, so the call made again after an approval pins the same key; else made and written, mode 0600. A file a crash
// cut short holds no key a guest could use, and one past its certificate's end, left by a daemon that stopped with its
// publish, or whose publish is over, its listener ended, holds a key an earlier publish's guests were given: each gives
// way to a new key, and an endpoint whose file is damaged is never refused for good. A whole pair stays all the same
// while pinStands says a grant in force names it: a standing rule that names the pin takes no other key, and a second
// grant under a new one would close the name to everyone beside the first. It stays too where pinTaken answers that no
// publish is asked under the new key, whose error is the answer. Answers the key's SPKI pin.
func tlsPublishClientCertificate(path string, serverName string, now time.Time, lifetime time.Duration, over bool,
	pinStands func(spkiSha256 []byte) bool, pinTaken func(spkiSha256 []byte) error) ([]byte, error) {
	earlier, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: the client-certificate file does not read back", ErrTlsPublishUnavailable)
	}
	stands := err == nil
	earlierSpkiSha256, end := tlsPublishClientCertificatePin(earlier)
	if earlierSpkiSha256 != nil && (!over && now.Before(end) || pinStands(earlierSpkiSha256)) {
		return earlierSpkiSha256, nil
	}
	encoded, spkiSha256, err := newTlsPublishClientCertificate(serverName, now, lifetime)
	if err != nil {
		return nil, err
	}
	if earlierSpkiSha256 != nil {
		if err := pinTaken(spkiSha256); err != nil {
			return nil, err
		}
	}
	if stands {
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("%w: the ended client-certificate file cannot be replaced", ErrTlsPublishUnavailable)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("%w: the client-certificate file cannot be written", ErrTlsPublishUnavailable)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: the client-certificate file cannot be written", ErrTlsPublishUnavailable)
	}
	_, writeErr := file.Write(encoded)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("%w: the client-certificate file cannot be written", ErrTlsPublishUnavailable)
	}
	return spkiSha256, nil
}

// A new client key and its certificate for a raw link's guests, which runs for lifetime, as the file holds them, and the
// key's SPKI pin.
func newTlsPublishClientCertificate(serverName string, now time.Time, lifetime time.Duration) (encoded []byte, spkiSha256 []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), cryptorand.Reader)
	if err != nil {
		return nil, nil, err
	}
	keyDer, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	testHookSecret("tls_link_client_key", keyDer)
	serial, err := cryptorand.Int(cryptorand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "link " + serverName},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(lifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certificateDer, err := x509.CreateCertificate(cryptorand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	certificate, err := x509.ParseCertificate(certificateDer)
	if err != nil {
		return nil, nil, err
	}
	encoded = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDer})
	encoded = append(encoded, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDer})...)
	pin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return encoded, pin[:], nil
}

// The SPKI pin of the client certificate encoded holds with its key, and the certificate's end, or nil when it holds no
// whole pair.
func tlsPublishClientCertificatePin(encoded []byte) (spkiSha256 []byte, end time.Time) {
	pair, err := tls.X509KeyPair(encoded, encoded)
	if err != nil {
		return nil, time.Time{}
	}
	certificate, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, time.Time{}
	}
	pin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	return pin[:], certificate.NotAfter
}

// Removes the client-certificate file of an ended raw link publish, unless a grant in force names its key that is none of
// ended, the publish's own, which end with it: a standing rule takes no other key, so the next publish under it goes on
// with this one, and so does every guest who was given the file.
func (self *tlsPublisher) dropLinkKey(result *TlsPublishResult, ended [][]byte, now time.Time) {
	if result.ClientCertificateFile == "" {
		return
	}
	if encoded, err := os.ReadFile(result.ClientCertificateFile); err == nil {
		spkiSha256, _ := tlsPublishClientCertificatePin(encoded)
		stands := func(grantId []byte) bool {
			return !slices.ContainsFunc(ended, func(endedId []byte) bool { return bytes.Equal(endedId, grantId) })
		}
		if spkiSha256 != nil && slices.ContainsFunc(self.backend.linkKeyGrants(result.Name, spkiSha256, now), stands) {
			return
		}
	}
	os.Remove(result.ClientCertificateFile)
}

// Holds name for a publish on its way; false when the name is published or another publish of it is running. One that
// is over (isOver) gives the name up and is answered, its client-certificate file still there: publish says whether its
// key goes on. Its grant, where the listener ended before it did, is remembered as one with no open name: the same
// publish goes on under it, and any other ends it first (starting). An app's name is its own run's until that ended it.
func (self *tlsPublisher) reserve(name string) (over *tlsPublish, reserved bool) {
	over, reserved = func() (*tlsPublish, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		publish, ok := self.publishes[name]
		if ok && (publish == nil || publish.followed || !publish.isOver()) {
			return nil, false
		}
		self.publishes[name] = nil
		if publish != nil && !slices.ContainsFunc(self.unopened[name], func(unopened tlsPublishUnopened) bool {
			return bytes.Equal(unopened.grantId, publish.result.GrantId)
		}) {
			self.rememberWithLock(name, tlsPublishUnopened{key: publish.key, grantId: publish.result.GrantId})
		}
		return publish, true
	}()
	if over != nil {
		self.kept.Forget(over.key)
	}
	return over, reserved
}

// Ends a reservation, with the publish that came of it or with none.
func (self *tlsPublisher) settle(name string, publish *tlsPublish) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if publish == nil {
		delete(self.publishes, name)
		return
	}
	self.publishes[name] = publish
	if !publish.isOver() {
		self.dropWithLock(name, publish.result.GrantId)
	}
}

// Tells the keeper that publish is open under name, nil for none, in the place of before, the ended one that reserve
// answered, nil for none. What the keeper has of that one leads to its own port, which a start would open under the new
// one's grant, so it goes.
func (self *tlsPublisher) opened(name string, publish *tlsPublish, before *tlsPublish) {
	if publish == nil || self.keeper == nil {
		return
	}
	if before != nil {
		self.keeper.publishEnding(name)
		self.keeper.publishEnded(before.result.GrantId, true)
	}
	if publish.stays {
		self.keeper.publishChanged(name)
	}
}

// Step 1: the plan and the names it is served by, checked at the newest verified state before anything is filed.
func (self *tlsPublisher) plan(ctx context.Context, settings *TlsPublishSettings) (*tlsPublishPlan, []string, error) {
	plan, err := newTlsPublishPlan(settings)
	if err != nil {
		return nil, nil, err
	}
	if err := self.container.hold(plan); err != nil {
		return nil, nil, err
	}
	if _, _, err := self.backend.identity(); err != nil {
		return nil, nil, err
	}
	clientNames, err := self.backend.clientNames()
	if err != nil {
		// with no names to check against, the check has not passed
		return nil, nil, fmt.Errorf("%w: no verified config to check the host against", ErrTlsPublishUnavailable)
	}
	if slices.Contains(clientNames, plan.host) {
		return nil, nil, fmt.Errorf("%w: a client's name", ErrTlsPublishHostTaken)
	}
	names, err := self.backend.names(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: the network's names cannot be read", ErrTlsPublishUnavailable)
	}
	serverNames, err := tlsPublishServerNames(plan.host, names)
	if err != nil {
		return nil, nil, err
	}
	return plan, serverNames, nil
}

// Step 2, and step 4's lines: the publish past the gate, its grant in force where its listen reads it, and what it
// came to. The caller holds the plan's name. over is the ended publish that reserve answered for it, nil once this one
// settled its key.
func (self *tlsPublisher) grant(ctx context.Context, plan *tlsPublishPlan, serverNames []string, settings *TlsPublishSettings, over **tlsPublish) (*TlsPublishResult, error) {
	_, sidecarId, err := self.backend.identity()
	if err != nil {
		return nil, err
	}
	now := self.backend.now()
	if !settings.ExpiresAt.IsZero() && !now.Before(settings.ExpiresAt) {
		return nil, fmt.Errorf("%w: an end that is not ahead", ErrTlsPublishInvalid)
	}

	base := &protocol.CanonicalAction{
		Kind:        uint32(SidecarActionPublish),
		Version:     1,
		Host:        plan.host,
		Port:        uint32(plan.port),
		Audience:    uint32(plan.audience),
		AppMode:     uint32(plan.appMode),
		OpenRoutes:  plan.openRoutes,
		VisitorPays: uint32(plan.visitorPays),
	}
	if plan.openRoutes || plan.visitorPays != protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED {
		// a publish setting a sign-in field is version 6, which an approver built before it refuses whole (QD-1510)
		base.Version = canonicalActionVersionTlsSignIn
	}
	request := &AclGrantRequest{
		Subject:    sidecarId,
		GrantDst:   []string{"dns:" + plan.host, "sock:" + plan.name},
		GrantAllow: []string{"publish", "listen"},
	}
	switch {
	case !settings.ExpiresAt.IsZero():
		request.ExpiresMs = settings.ExpiresAt.UnixMilli()
	case 0 < settings.Expires:
		request.ExpiresMs = tlsPublishEnd(now, settings.Expires).UnixMilli()
	}
	if request.ExpiresMs != 0 {
		// the rules may give more than the network's plan holds a name for: nobody is asked for what no server opens
		bound, whose := self.backend.planLongest(ctx), "the network's plan, or its first days, let a public name last"
		if longest := time.Duration(aclRequestMaxExpiryMs) * time.Millisecond; (settings.RunId != nil || settings.AgentId != nil) && (bound == 0 || longest < bound) {
			// a person's own name may stay until they end it, and an agent's ends by itself
			bound, whose = longest, "an agent's public name lasts"
		}
		if bound != 0 && now.Add(bound).UnixMilli() < request.ExpiresMs {
			longest := fmt.Sprintf("%d days", int(bound/(24*time.Hour)))
			if bound < 48*time.Hour {
				longest = fmt.Sprintf("%d hours", int(bound/time.Hour))
			}
			return nil, fmt.Errorf("%w: %s %s at most", ErrTlsPublishInvalid, whose, longest)
		}
	}
	clientCertificateFile := ""
	if plan.appMode == protocol.AclAppMode_ACL_APP_MODE_RAW && plan.audience == protocol.AclAudience_ACL_AUDIENCE_LINK {
		directory, err := self.backend.clientCertificateDirectory()
		if err != nil {
			return nil, err
		}
		clientCertificateFile = tlsPublishClientCertificateFile(directory, plan)
		lifetime := settings.Expires
		if !settings.ExpiresAt.IsZero() {
			lifetime = settings.ExpiresAt.Sub(now)
		}
		if lifetime <= 0 {
			lifetime = self.settings.PublishLinkCertificateLifetime
		}
		pinStands := func(spkiSha256 []byte) bool {
			return 0 < len(self.backend.linkKeyGrants(plan.name, spkiSha256, now))
		}
		pinTaken := func(spkiSha256 []byte) error {
			// what the gate would be asked with it; no standing grant names a key just made
			base.LinkSpkiSha256 = spkiSha256
			_, err := self.backend.grantAction(ctx, base, request, now)
			return err
		}
		base.LinkSpkiSha256, err = tlsPublishClientCertificate(clientCertificateFile, serverNames[0], now, lifetime, *over != nil, pinStands, pinTaken)
		if err != nil {
			return nil, err
		}
	}
	if clientCertificateFile != "" || *over != nil && (*over).result.ClientCertificateFile == "" {
		// its key, if any, is this publish's now or gave way, and a call made again keeps what this one files
		*over = nil
	}
	// the port and the ALPN ids ride the request, so the approval is of this target and these protocols
	key, detail := plan.actionKey(settings), plan.detail()
	stored, effect, err := self.grantAction(ctx, key, base, request, detail, settings, now)
	if err != nil {
		return nil, err
	}
	action, err := NewSidecarAction(stored, SidecarRiskNormal, settings.AskedRisk, settings.RunId, settings.AgentId)
	if err != nil {
		return nil, err
	}
	action.Detail = detail
	action.Summary = settings.Summary
	action.asksPerson = settings.asksPerson
	action.Effect = effect
	if err := self.backend.authorize(ctx, action, settings.Decision); err != nil {
		// pending, with the request's id, or refused
		return nil, err
	}
	// the gate ran the publish's effect: its grant stands where its listen reads it, or the use says why not
	if err := tlsPublishOutcomeError(action.Outcome); err != nil {
		if unconfirmed := (*AclGrantUnconfirmedError)(nil); errors.As(err, &unconfirmed) {
			self.remember(plan.name, tlsPublishUnopened{key: key, grantId: unconfirmed.GrantId})
		}
		return nil, err
	}
	result := newTlsPublishResult(plan, serverNames)
	result.ClientCertificateFile = clientCertificateFile
	if action.Outcome != nil {
		result.GrantId = slices.Clone(action.Outcome.EffectRef)
	}
	if len(result.GrantId) == 0 && len(stored.Action.GetRuleId()) != 0 {
		// passed under the grant its own decision activated, which the gate takes as standing (§16.6's step 2), as
		// the same publish asked again after an uncertain use does: the publish names that grant, so its end revokes it
		if grantId, stands := self.backend.priorGrant(stored, detail, settings.RunId, settings.AgentId, now); stands {
			result.GrantId = grantId
		}
	}
	// until the name is open, also where an earlier grant can't be ended now
	self.remember(plan.name, tlsPublishUnopened{key: key, grantId: result.GrantId})
	supersededGrantIds, err := self.endSuperseded(ctx, plan.name, stored.Action, now)
	if err != nil {
		return nil, err
	}
	if *over != nil {
		// a raw link's that this publish, which is none, takes the name from. Its own grant was ended first (starting)
		self.dropLinkKey((*over).result, append(supersededGrantIds, (*over).result.GrantId), now)
		*over = nil
	}
	if len(result.GrantId) == 0 {
		// passed under what another caller's very same publish left: the end of this one ends it
		result.GrantId = self.unopenedGrant(plan.name, key, now)
	}
	expiresMs := stored.Action.GetExpiresMillis()
	if action.Outcome == nil || len(action.Outcome.EffectRef) == 0 {
		// passed under a grant that stood already, an earlier publish's whose daemon stopped, say, or the config's: it ends
		// when that one does, not when a grant asked now would
		if grantId, grantExpiresMs, stands := self.backend.publishGrant(stored.Action, now); stands {
			if len(result.GrantId) == 0 {
				result.GrantId = grantId
			}
			expiresMs = grantExpiresMs
		}
	}
	self.remember(plan.name, tlsPublishUnopened{key: key, grantId: result.GrantId})
	result.Expires = tlsPublishExpires(expiresMs)
	return result, nil
}

// Ends this device's own earlier grants for name with other fields than action's, which would close the name to everyone
// while they run, each until this device's engine has it in force no more. Only a grant's subject, an approver or an admin
// can end it; no person confirmed ending these, and a subject's own needs none (§8.8). One that can't be ended stays
// remembered as being ended, so the next publish of the name, or its end, ends it before anything else. Answers their ids.
func (self *tlsPublisher) endSuperseded(ctx context.Context, name string, action *protocol.CanonicalAction, now time.Time) ([][]byte, error) {
	grantIds := self.backend.supersededGrants(action, now)
	ending := []tlsPublishUnopened{}
	for _, grantId := range grantIds {
		unopened := tlsPublishUnopened{grantId: grantId, ended: true}
		self.remember(name, unopened)
		ending = append(ending, unopened)
	}
	if _, err := self.endUnopened(ctx, name, ending, SidecarActUnconfirmed); err != nil {
		return nil, fmt.Errorf("%w: an earlier publish's grant for the name has not ended yet: ask again: %w", ErrTlsPublishUnavailable, err)
	}
	return grantIds, nil
}

// What a publish of plan comes to, but for its grant and what step 3 finds.
func newTlsPublishResult(plan *tlsPublishPlan, serverNames []string) *TlsPublishResult {
	result := &TlsPublishResult{
		Name:        plan.name,
		ServerNames: serverNames,
		Audience:    plan.audienceText,
		AppMode:     plan.appModeText,
		OpenRoutes:  plan.openRoutes,
		VisitorPays: plan.visitorPaysText,
		Passthrough: TlsPublishPassthrough,
	}
	if plan.appMode == protocol.AclAppMode_ACL_APP_MODE_RAW {
		result.Url = serverNames[0] + ":" + strconv.Itoa(plan.port)
	} else if plan.port == 443 {
		result.Url = "https://" + serverNames[0]
	} else {
		result.Url = "https://" + serverNames[0] + ":" + strconv.Itoa(plan.port)
	}
	return result
}

// §13.10's four steps. *ApprovalPendingError while the request waits for a person: the same call made again after
// the decision carries on from there.
func (self *tlsPublisher) publish(ctx context.Context, settings *TlsPublishSettings) (*TlsPublishResult, error) {
	plan, serverNames, err := self.plan(ctx, settings)
	if err != nil {
		return nil, err
	}
	over, reserved := self.reserve(plan.name)
	if !reserved {
		return nil, ErrTlsPublishPublished
	}
	before := over
	var publish *tlsPublish
	defer func() {
		// with none, the ended publish whose key this one did not come to settle, which the next call reads again
		self.settle(plan.name, cmp.Or(publish, over))
		self.opened(plan.name, publish, before)
	}()
	if err := self.starting(ctx, plan.name, plan.actionKey(settings)); err != nil {
		return nil, err
	}
	result, err := self.grant(ctx, plan, serverNames, settings, &over)
	if err != nil {
		return nil, err
	}
	if publish, err = self.open(ctx, plan, settings, result, ""); err != nil {
		return nil, err
	}
	copied := *result
	return &copied, nil
}

// Steps 3 and 4 for result, whose grant stands: the certificate, the probe, the listener, its front and the link. link is
// the one that opened the publication before a start, empty for a new one. The caller holds the plan's name.
func (self *tlsPublisher) open(ctx context.Context, plan *tlsPublishPlan, settings *TlsPublishSettings, result *TlsPublishResult, link string) (*tlsPublish, error) {
	progress := func(certified bool) {
		if settings.progress != nil {
			settings.progress(result, certified)
		}
	}
	progress(false)

	// step 3
	if err := self.backend.ensureCertificate(ctx); err != nil {
		return nil, err
	}
	progress(true)
	probe, err := tlsProbeTarget(ctx, &tlsProbeArgs{
		LocalAddress: plan.localAddress.String(),
		DaemonPorts:  self.backend.daemonPorts(),
		Settings:     self.settings,
		Record:       self.backend.recordProbeRefusal,
	})
	if err != nil {
		return nil, err
	}
	result.Serving = probe.Reachable
	proxyV2, forwarded := TlsFrontVisitorAddressOptions(plan.appModeText, settings.ProxyProtocol)
	frontTarget := &TlsFrontTarget{
		Name:          plan.name,
		ServerNames:   result.ServerNames,
		AppMode:       plan.appModeText,
		LocalAddress:  plan.localAddress.String(),
		ProxyProtocol: proxyV2,
		Forwarded:     forwarded,
	}
	if plan.appMode == protocol.AclAppMode_ACL_APP_MODE_RAW {
		frontTarget.Alpn = slices.Clone(plan.alpn)
	}
	endpoint, err := self.backend.serve(ctx, frontTarget, &SocketListenSettings{
		// the listen asks its own grant, which the publish's covers, and spends none of the publish's decisions
		Alpn:    slices.Clone(plan.alpn),
		AppMode: plan.appModeText,
	})
	if err != nil {
		return nil, err
	}

	// step 4
	generation := make([]byte, canonicalActionPublishGenerationByteCount)
	if _, err := cryptorand.Read(generation); err != nil {
		endpoint.Close()
		return nil, err
	}
	publish := &tlsPublish{
		result: result, endpoint: endpoint, key: plan.actionKey(settings), host: plan.host, port: plan.port, localAddress: plan.localAddress,
		alpn: slices.Clone(plan.alpn), proxyProtocol: settings.ProxyProtocol, stays: settings.stays,
		followed: settings.progress != nil && !settings.stays, generation: generation,
	}
	if maker, ok := endpoint.(tlsPublishLinkMaker); ok && result.opensByLink() {
		if publish.link, err = maker.makeLink(result.Url, self.settings.PublishLinkCertificateLifetime, link); err != nil {
			// it stands and lets nobody in: the person can ask for a link again (newLink)
			publish.link = ""
		}
	}
	return publish, nil
}

// Step 2's action and its effect (the file header): the grant's fields filled from the requests rule that takes the
// publish, kept under key as its request was filed while its expiry is ahead and its decision's grant has not ended,
// under the grant component's effect; or, where no requests rule takes the publish, naming no rule and no expiry, under
// the standing effect, while a standing grant covers it. With neither the publish is refused, filing nothing.
func (self *tlsPublisher) grantAction(ctx context.Context, key tlsPublishActionKey, base *protocol.CanonicalAction, request *AclGrantRequest,
	detail *SidecarActionDetail, settings *TlsPublishSettings, now time.Time) (*StoredCanonicalAction, SidecarEffect, error) {
	fresh, err := self.backend.grantAction(ctx, base, request, now)
	switch {
	case err == nil:
		stored := self.kept.Keep(key, fresh, now, func(kept *StoredCanonicalAction) bool {
			grantId, stands := self.backend.priorGrant(kept, detail, settings.RunId, settings.AgentId, now)
			return grantId != nil && !stands
		})
		return stored, self.backend.grantEffect(stored), nil
	case settings.asksPerson || !errors.Is(err, ErrAclRequestNoMatch):
		return nil, nil, err
	}
	// no requests rule takes it, so no decision could activate its grant: a standing grant alone passes it, a standing
	// name, and with none nothing is filed
	standing, buildErr := aclStandingGrantAction(base, request)
	if buildErr != nil {
		return nil, nil, buildErr
	}
	if !self.backend.standingGrant(standing, now) {
		return nil, nil, err
	}
	return standing, aclStandingGrantEffect{}, nil
}

// The grant state holds in force at now for sidecarId's publish action: when the last of its rules ends, in ms since the
// epoch, 0 where one never does, and which of them the publish's end revokes, the grant this sidecar asked for the
// publication alone, the last to end where it asked several, nil where the config's rules give it. false for no grant.
func tlsPublishGrantAt(state *AclState, sidecarId Id, action *protocol.CanonicalAction, now time.Time) (grantId []byte, expiresMs int64, stands bool) {
	if state == nil {
		return nil, 0, false
	}
	host := action.GetHost()
	name := "tls/" + strconv.FormatUint(uint64(action.GetPort()), 10) + "/" + host
	grant, _ := state.PublishGrant(AclSidecarSubject(sidecarId), name, protocol.AclAppMode(action.GetAppMode()), now)
	if grant == nil {
		return nil, 0, false
	}
	ruleExpiresMs := int64(0)
	for _, ruleId := range grant.GrantIds {
		rule := state.grantRule(ruleId)
		if rule == nil || len(rule.row.GetSourceRuleId()) == 0 || !aclTlsPublicationRule(rule, sidecarId, host, name) {
			continue
		}
		if grantId == nil || ruleExpiresMs < rule.expiresMs {
			grantId, ruleExpiresMs = bytes.Clone(ruleId), rule.expiresMs
		}
	}
	return grantId, grant.ExpiresMs, true
}

// What a publish the gate passed answers for its outcome, as a listen's does (socket_listen.go's
// socketListenOutcomeError): nil once its grant stands, a standing grant's included; refused where its use proved the
// grant did not activate; unavailable while that is uncertain, its GrantActivate's answer lost or the grant not yet in
// this device's engine, which the same publish asked again completes under its use's key (AU4). A gate that set no
// outcome passed it with nothing more to say.
func tlsPublishOutcomeError(outcome *SidecarOutcome) error {
	if outcome == nil {
		return nil
	}
	switch outcome.State {
	case ApprovalOutcomeDone:
		return nil
	case ApprovalOutcomeNotDone:
		return fmt.Errorf("%w: the publish's grant did not activate: %w", ErrAclGrantFile, errors.Join(outcome.Err, ErrSidecarEffectNotDone))
	}
	err := fmt.Errorf("%w: the publish's grant is not confirmed in this device's engine yet: ask again", ErrTlsPublishUnavailable)
	if outcome.Err != nil {
		err = fmt.Errorf("%w: %w", err, outcome.Err)
	}
	return err
}

// Ends the publish of host on port: the listener and its front at once, then the grant its approval activated, and a
// raw link's client-certificate file, which stays while another grant names its key (dropLinkKey). One that isn't open
// has the grant ended that this run left of it (tls_publish_unopened.go). ErrTlsPublishAbsent when this device has neither.
func (self *tlsPublisher) unpublish(ctx context.Context, host string, port int, origin SidecarActOrigin) error {
	if port == 0 {
		port = 443
	}
	name, namespace, err := ParseSocketName("tls/" + strconv.Itoa(port) + "/" + host)
	if err != nil || namespace != SocketNamespaceTls {
		return fmt.Errorf("%w: a host is a label or @, on port 443, 8443, 8883 or 5671", ErrTlsPublishInvalid)
	}
	publish, others := func() (*tlsPublish, []tlsPublishUnopened) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		publish := self.publishes[name]
		if publish == nil {
			return nil, nil
		}
		delete(self.publishes, name)
		// its own grant ends with it below
		self.dropWithLock(name, publish.result.GrantId)
		return publish, self.endingWithLock(name, nil)
	}()
	if publish == nil {
		return self.unpublishUnopened(ctx, name, origin)
	}
	if self.keeper != nil {
		// before all else, so that a start in between doesn't open it again
		self.keeper.publishEnding(name)
	}
	closeErr := publish.endpoint.Close()
	self.dropLinkKey(publish.result, [][]byte{publish.result.GrantId}, self.backend.now())
	// the publish asked again after its end asks afresh, whatever the engine holds of the revocation yet
	self.kept.Forget(publish.key)
	if len(publish.result.GrantId) == 0 {
		// a standing grant is the config's, and stays
		_, err := self.endUnopened(ctx, name, others, origin)
		return errors.Join(closeErr, err)
	}
	revokeErr := self.backend.revokeGrant(ctx, publish.result.GrantId, origin)
	if self.keeper != nil {
		self.keeper.publishEnded(publish.result.GrantId, revokeErr == nil)
	}
	if revokeErr != nil {
		self.remember(name, tlsPublishUnopened{key: publish.key, grantId: publish.result.GrantId, ended: true})
		return errors.Join(closeErr, revokeErr)
	}
	// a change of who may open it whose answer was lost left another one
	_, revokeErr = self.endUnopened(ctx, name, others, origin)
	return errors.Join(closeErr, revokeErr)
}

// Whether the name is published here or on its way.
func (self *tlsPublisher) holds(name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, held := self.publishes[name]
	return held
}

// The live publishes that lead to a port of this device, by name.
func (self *tlsPublisher) lives() map[string]*tlsPublish {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lives := map[string]*tlsPublish{}
	for name, publish := range self.publishes {
		if publish != nil && publish.localAddress.IsValid() {
			copied, result := *publish, *publish.result
			copied.result = &result
			lives[name] = &copied
		}
	}
	return lives
}

// The grant that a decision on these settings' request already activated and that still stands, nil for none.
func (self *tlsPublisher) priorGrant(settings *TlsPublishSettings) []byte {
	plan, err := newTlsPublishPlan(settings)
	if err != nil {
		return nil
	}
	now := self.backend.now()
	kept := self.kept.Kept(plan.actionKey(settings), now)
	if kept == nil {
		return nil
	}
	grantId, stands := self.backend.priorGrant(kept, plan.detail(), settings.RunId, settings.AgentId, now)
	if !stands {
		return nil
	}
	return grantId
}

// Drops the action these settings' request was filed with, so that the same publish asks afresh, under nothing that it
// left.
func (self *tlsPublisher) forget(settings *TlsPublishSettings) {
	if plan, err := newTlsPublishPlan(settings); err == nil {
		key := plan.actionKey(settings)
		self.kept.Forget(key)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.endingWithLock(plan.name, func(unopened tlsPublishUnopened) bool { return unopened.key != key })
	}
}

// The live publishes, by name.
func (self *tlsPublisher) list() []*TlsPublishResult {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	results := []*TlsPublishResult{}
	for _, publish := range self.publishes {
		if publish != nil && !publish.isOver() {
			copied := *publish.result
			if front, ok := publish.endpoint.(interface{ OlderTlsSessionCount() uint64 }); ok {
				copied.OlderTlsSessionCount = front.OlderTlsSessionCount()
			}
			results = append(results, &copied)
		}
	}
	slices.SortFunc(results, func(a *TlsPublishResult, b *TlsPublishResult) int {
		return strings.Compare(a.Name, b.Name)
	})
	return results
}

// Ends every publish's listener, as the component closes. Grants and files stay: the publishes were not unpublished.
func (self *tlsPublisher) close() {
	publishes := func() []*tlsPublish {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		publishes := []*tlsPublish{}
		for name, publish := range self.publishes {
			if publish != nil {
				publishes = append(publishes, publish)
				delete(self.publishes, name)
			}
		}
		return publishes
	}()
	for _, publish := range publishes {
		publish.endpoint.Close()
	}
}

// What a Sidecar's publishes need beyond the Sidecar itself, which the daemon's composition gives its tls component.
type TlsPublishArgs struct {
	// Builds and revokes the publish's grant (NewAclGrantFiler). nil refuses every publish.
	Grants *AclGrantFiler
	// §7.7's client names at the newest verified state. nil refuses every publish.
	ClientNames func() ([]string, error)
	// The daemon's API and MCP ports on this host.
	DaemonPorts func() []int
	// Private per-network TLS directory for raw links' client certificates and visitor service keys.
	ClientCertificateDirectory string
	// Records a probe's refusal. nil records none.
	RecordProbeRefusal func(refusal TlsProbeRefusal)
	// Gets certificates for hosts on the network's proved domains. nil gives no name an own address.
	Own TlsOwnCertificates
	// What Own does by itself, its orders and renewals: run while the names are held, until ctx ends. nil where the host
	// runs it.
	RunOwn func(ctx context.Context)
	// The network's verified config, which a publish's GrantActivate is waited on in before its listen
	// (AclGrantFiler.awaitGrant): a ConfigClient, whose follower installs each state in Grants' engine before WaitFor
	// answers. nil reads the Sidecar's standing config follower's client.
	Config TlsPublishConfig
	// On an agents' enclave, the container whose ports alone get a name. nil on every other computer.
	Container *TlsPublishContainer
}

// What a publish waits on for its grant to reach this device's engine: the config every grant-backed action's use
// waits on (AclGrantConfig), TEAM-M2-10's ConfigClient among them.
type TlsPublishConfig = AclGrantConfig

// The Sidecar's parts as a publish runs on them.
type sidecarTlsPublishBackend struct {
	sidecar *Sidecar
	args    *TlsPublishArgs
	// the tls component's; nil takes the defaults
	settings *SidecarTlsSettings
}

// A listener and the front on it.
type sidecarTlsPublishEndpoint struct {
	front *TlsFront
}

// Closes the front, which closes its listener.
func (self *sidecarTlsPublishEndpoint) Close() error {
	return self.front.Close()
}

// See tlsPublish.isOver.
func (self *sidecarTlsPublishEndpoint) isClosed() bool {
	return self.front.isClosed()
}

// See TlsPublishResult.OlderTlsSessionCount.
func (self *sidecarTlsPublishEndpoint) OlderTlsSessionCount() uint64 {
	return self.front.OlderTlsSessionCount()
}

// See tlsPublishBackend. ErrSidecarNoIdentity before enrollment.
func (self *sidecarTlsPublishBackend) identity() (Id, Id, error) {
	networkId := self.sidecar.enrolledNetworkId()
	identity := self.sidecar.currentIdentity()
	if networkId == nil || identity == nil {
		return Id{}, Id{}, ErrSidecarNoIdentity
	}
	return *networkId, identity.SidecarId, nil
}

// See tlsPublishBackend: the zone the DnsClient reads.
func (self *sidecarTlsPublishBackend) names(ctx context.Context) (*TlsCertNames, error) {
	return self.sidecar.tlsCertNames(ctx)
}

// See tlsPublishBackend. Refused until the composition gives a reader of the names.
func (self *sidecarTlsPublishBackend) clientNames() ([]string, error) {
	if self.args == nil || self.args.ClientNames == nil {
		return nil, ErrTlsPublishUnavailable
	}
	return self.args.ClientNames()
}

// See tlsPublishBackend. Refused with no grant filer.
func (self *sidecarTlsPublishBackend) grantAction(ctx context.Context, base *protocol.CanonicalAction, request *AclGrantRequest, now time.Time) (*StoredCanonicalAction, error) {
	if self.args == nil || self.args.Grants == nil {
		return nil, fmt.Errorf("%w: no grant filer", ErrTlsPublishUnavailable)
	}
	return self.args.Grants.Action(ctx, base, request, now)
}

// See tlsPublishBackend: the grant component, whose use is done only once this device's engine holds the grant it
// activated in force (AclGrantFiler.landedEffect). §13.10 step 3 listens right after step 2's grant activates, and that
// listen's own action and the gate's standing grants read this device's engine (socket_listen.go), which installs a
// state only as the device's config follows the log: until the engine holds the grant, the listen finds none and is
// refused, or files a request of its own. So the network's config, read as the post answers (config), is waited on
// within PublishGrantLandTimeout until it reaches the receipt's position, as a forward's is
// (BridgeFiler.confirmForwardGrant), whose follower installs each state in the engine before that position shows
// (acl_follow.go). A grant the engine does not hold by then answers uncertain, naming the grant, which the same publish
// asked again completes under its use's key, and no listen runs meanwhile. Called only after grantAction answered, so
// the filer is there.
func (self *sidecarTlsPublishBackend) grantEffect(action *StoredCanonicalAction) SidecarEffect {
	settings := self.settings
	if settings == nil {
		settings = DefaultSidecarTlsSettings()
	}
	return self.args.Grants.landedEffect(action, self.config, settings.PublishGrantLandTimeout)
}

// See tlsPublishBackend.
func (self *sidecarTlsPublishBackend) planLongest(ctx context.Context) time.Duration {
	return self.sidecar.publishPlanLongest(ctx)
}

// The longest a public name of this network holds, as the sockets service holds its registration
// (TlsNamespaceHooks.publishLifetimeCap): a day in the network's first days, whatever its plan, a week on Community, and
// 0, no bound, above it. A plan that can't be read counts as Community.
func (self *Sidecar) publishPlanLongest(ctx context.Context) time.Duration {
	var limits *QuotaLimits
	if self.sidecarApi != nil {
		limits, _ = self.sidecarApi.Limits(ctx)
	}
	return self.aclWriterSettings().publishPlanLongest(limits, self.clock.Now())
}

// See Sidecar.publishPlanLongest: limits is nil for a plan that can't be read.
func (self *SidecarAclWriterSettings) publishPlanLongest(limits *QuotaLimits, now time.Time) time.Duration {
	defaults := DefaultSidecarSettings().AclWriter
	switch {
	case limits != nil && limits.FirstDaysEndTime != nil && now.Before(*limits.FirstDaysEndTime):
		return cmp.Or(max(self.FirstDaysPublishMaxExpiry, 0), defaults.FirstDaysPublishMaxExpiry)
	case limits == nil || limits.Tier == "free":
		return cmp.Or(max(self.CommunityPublishMaxExpiry, 0), defaults.CommunityPublishMaxExpiry)
	}
	return 0
}

// See tlsPublishBackend: AclEngine.ActiveGrant on the grant filer's engine, for this sidecar. False with no filer or
// before enrollment.
func (self *sidecarTlsPublishBackend) standingGrant(action *StoredCanonicalAction, now time.Time) bool {
	if self.args == nil || self.args.Grants == nil {
		return false
	}
	engine := self.args.Grants.aclEngine()
	_, sidecarId, err := self.identity()
	if engine == nil || err != nil {
		return false
	}
	return engine.ActiveGrant(action, sidecarId, now)
}

// See tlsPublishBackend, on the grant filer's engine. None with no filer, no state or before enrollment.
func (self *sidecarTlsPublishBackend) supersededGrants(action *protocol.CanonicalAction, now time.Time) [][]byte {
	if self.args == nil || self.args.Grants == nil || self.args.Grants.engine == nil {
		return nil
	}
	_, sidecarId, err := self.identity()
	if err != nil {
		return nil
	}
	state := self.args.Grants.engine.State()
	if state == nil {
		return nil
	}
	return state.tlsPublishSupersededGrants(sidecarId, action, now.UnixMilli())
}

// See tlsPublishBackend, on the grant filer's engine. None with no filer, no state or before enrollment.
func (self *sidecarTlsPublishBackend) publishGrant(action *protocol.CanonicalAction, now time.Time) ([]byte, int64, bool) {
	if self.args == nil || self.args.Grants == nil || self.args.Grants.engine == nil {
		return nil, 0, false
	}
	_, sidecarId, err := self.identity()
	if err != nil {
		return nil, 0, false
	}
	return tlsPublishGrantAt(self.args.Grants.engine.State(), sidecarId, action, now)
}

// See tlsPublishBackend, on the grant filer's engine. None with no filer, no state or before enrollment.
func (self *sidecarTlsPublishBackend) linkKeyGrants(name string, spkiSha256 []byte, now time.Time) [][]byte {
	if self.args == nil || self.args.Grants == nil || self.args.Grants.engine == nil {
		return nil
	}
	_, sidecarId, err := self.identity()
	if err != nil {
		return nil
	}
	return self.args.Grants.engine.State().tlsPublishLinkKeyGrants(sidecarId, name, spkiSha256, now.UnixMilli())
}

// See tlsPublishBackend, on the grant filer's engine. Refused with no filer, no state or before enrollment.
func (self *sidecarTlsPublishBackend) refilePredecessor(name string, grantId []byte, now time.Time) (int64, protocol.AclVisitorPays, error) {
	if self.args == nil || self.args.Grants == nil || self.args.Grants.aclEngine() == nil {
		return 0, 0, fmt.Errorf("%w: no grant filer", ErrTlsPublishUnavailable)
	}
	_, sidecarId, err := self.identity()
	if err != nil {
		return 0, 0, err
	}
	return tlsRefilePredecessorAt(self.args.Grants.aclState(), sidecarId, name, grantId, now)
}

// See tlsPublishBackend, on the grant filer's engine. False with no filer or no state.
func (self *sidecarTlsPublishBackend) refileCurrent(successor []byte, predecessor []byte, now time.Time) bool {
	if self.args == nil || self.args.Grants == nil || self.args.Grants.aclEngine() == nil {
		return false
	}
	return tlsRefileCurrentAt(self.args.Grants.aclState(), successor, predecessor, now)
}

// See tlsPublishBackend: AclGrantFiler.priorGrant. None with no filer.
func (self *sidecarTlsPublishBackend) priorGrant(action *StoredCanonicalAction, detail *SidecarActionDetail, runId *Id, agentId *Id, now time.Time) ([]byte, bool) {
	if self.args == nil || self.args.Grants == nil {
		return nil, false
	}
	return self.args.Grants.priorGrant(action, detail, runId, agentId, now)
}

// The config a publish's grant is waited on in: TlsPublishArgs.Config, else the Sidecar's standing config follower's
// client. Nil for none.
func (self *sidecarTlsPublishBackend) config() TlsPublishConfig {
	if self.args != nil && self.args.Config != nil {
		return self.args.Config
	}
	if follower := self.sidecar.ConfigFollower(); follower != nil {
		if _, client := follower.StandingPolicy(); client != nil {
			return client
		}
	}
	return nil
}

// See tlsPublishBackend: §5.4's gate.
func (self *sidecarTlsPublishBackend) authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	return self.sidecar.Authorize(ctx, action, decision)
}

// See tlsPublishBackend. A use that is under way isn't taken back by it, so what stands after it is read.
func (self *sidecarTlsPublishBackend) withdraw(ctx context.Context, approvalId Id) error {
	gate, err := self.sidecar.ApprovalGate()
	if err != nil {
		return err
	}
	if err := gate.Inbox().Withdraw(Id{}, Id{}, approvalId, false); err != nil {
		return err
	}
	status, err := gate.Inbox().Status(approvalId)
	if err != nil {
		return err
	}
	switch status.State {
	case ApprovalStatusPending, ApprovalStatusApproved, ApprovalStatusUncertain:
		return fmt.Errorf("%w: an earlier answer is being carried out", ErrTlsPublishUnavailable)
	}
	return nil
}

// See tlsPublishBackend: the certificate manager's order, followed until it issues.
func (self *sidecarTlsPublishBackend) ensureCertificate(ctx context.Context) error {
	_, err := self.sidecar.EnsureTlsCertificate(ctx)
	return err
}

// See tlsPublishBackend. None where the composition names none.
func (self *sidecarTlsPublishBackend) daemonPorts() []int {
	if self.args == nil || self.args.DaemonPorts == nil {
		return nil
	}
	return self.args.DaemonPorts()
}

// See tlsPublishBackend.
func (self *sidecarTlsPublishBackend) recordProbeRefusal(refusal TlsProbeRefusal) {
	if self.args != nil && self.args.RecordProbeRefusal != nil {
		self.args.RecordProbeRefusal(refusal)
	}
}

// What this device's own evaluation of its config grants sidecarId's publishes: what a front judges visitors by, and
// what a guest link is signed under.
func (self *sidecarTlsPublishBackend) frontPolicy(sidecarId Id) TlsFrontPolicy {
	sidecar := self.sidecar
	return NewTlsFrontConfigPolicyWithLocal(sidecarId, func() *ConfigState {
		state, err := sidecar.configState()
		if err != nil {
			return nil
		}
		return state
	}, func() *AclLocalPolicy {
		// each endpoint's route table and invite list (owner decision 811), the default before a head compiled
		if follower := sidecar.ConfigFollower(); follower != nil {
			return follower.AclLocal()
		}
		return nil
	})
}

// See tlsPublishBackend: Sidecar.Listen, then §13.7's front on the listener, which presents an issued certificate
// alone and judges visitors by this device's own evaluation of its config.
func (self *sidecarTlsPublishBackend) serve(ctx context.Context, target *TlsFrontTarget, settings *SocketListenSettings) (tlsPublishEndpoint, error) {
	networkId, sidecarId, err := self.identity()
	if err != nil {
		return nil, err
	}
	_, secrets, err := self.sidecar.tlsDevice()
	if err != nil {
		return nil, err
	}
	sidecar := self.sidecar
	component := sidecar.tlsComponent()
	if component == nil {
		return nil, ErrTlsComponentAbsent
	}
	record, err := component.recordWriter()
	if err != nil {
		return nil, err
	}
	listener, err := sidecar.Listen(ctx, target.Name, settings)
	if err != nil {
		return nil, err
	}
	var visitorConfig *ConfigClient
	if follower := sidecar.ConfigFollower(); follower != nil {
		visitorConfig = follower.Client()
	}
	directory, _ := self.clientCertificateDirectory()
	front, err := NewTlsFront(component.ctx, &TlsFrontArgs{
		VisitorTokenDirectory: directory,
		visitorConfig:         visitorConfig,
		ownLinks:              true,
		Target:                target,
		Listener:              listener,
		NetworkId:             networkId,
		SidecarId:             sidecarId,
		Policy:                self.frontPolicy(sidecarId),
		Certificate: func(serverName string) (*tls.Certificate, error) {
			// an issued certificate alone: a visitor is never shown the self-signed leaf
			return component.manager.PublishCertificate([]string{serverName})
		},
		Custom:         &tlsFrontOwnerCertificates{manager: component.manager, owner: socketTlsHost(target.Name)},
		UpdateTls:      listener.updateTls,
		Limits:         component.limits,
		Secrets:        secrets,
		IssuerUrl:      sidecar.settings.AuthUrl,
		Record:         record,
		RecordSettings: component.recordSettings,
		Clock:          sidecar.clock,
		Log:            sidecar.log,
	})
	if err != nil {
		listener.Close()
		return nil, err
	}
	return &sidecarTlsPublishEndpoint{front: front}, nil
}

// See tlsPublishBackend. Refused with no grant filer.
func (self *sidecarTlsPublishBackend) revokeGrant(ctx context.Context, grantId []byte, origin SidecarActOrigin) error {
	if self.args == nil || self.args.Grants == nil {
		return fmt.Errorf("%w: no grant filer", ErrTlsPublishUnavailable)
	}
	// the subject's own filing, which needs no person's confirmation (§8.8)
	return self.args.Grants.Revoke(ctx, grantId, origin, nil)
}

// See tlsPublishBackend. Refused where the composition names no directory.
func (self *sidecarTlsPublishBackend) clientCertificateDirectory() (string, error) {
	if self.args == nil || self.args.ClientCertificateDirectory == "" {
		return "", fmt.Errorf("%w: no place for a client-certificate file", ErrTlsPublishUnavailable)
	}
	return self.args.ClientCertificateDirectory, nil
}

// See tlsPublishBackend.
func (self *sidecarTlsPublishBackend) now() time.Time {
	return self.sidecar.clock.Now()
}

// The Sidecar's publisher: its tls component's.
func (self *Sidecar) tlsPublisher() (*tlsPublisher, error) {
	component := self.tlsComponent()
	if component == nil || component.publisher == nil {
		return nil, ErrTlsComponentAbsent
	}
	return component.publisher, nil
}

// Publishes a local service on a name of this network (§13.10). *ApprovalPendingError while its request waits for a
// person; the same call made again after the decision carries on. ErrTlsComponentAbsent on a Sidecar that runs no
// tls component.
func (self *Sidecar) PublishTls(ctx context.Context, settings *TlsPublishSettings) (*TlsPublishResult, error) {
	publisher, err := self.tlsPublisher()
	if err != nil {
		return nil, err
	}
	return publisher.publish(ctx, settings)
}

// Ends this device's publish of host on port, 0 for 443: the listener at once, then the grant its approval
// activated, revoked as its subject's own filing from origin. One that waits to come back after a start ends the same way.
func (self *Sidecar) UnpublishTls(ctx context.Context, host string, port int, origin SidecarActOrigin) error {
	publisher, err := self.tlsPublisher()
	if err != nil {
		return err
	}
	return self.tlsComponent().given.unpublish(ctx, publisher, host, port, origin)
}

// This device's live publishes, by name.
func (self *Sidecar) TlsPublishes() []*TlsPublishResult {
	publisher, err := self.tlsPublisher()
	if err != nil {
		return nil
	}
	return publisher.list()
}

// The names this device's publishes serve, each once, sorted: with its app listeners' names, what D-TRUST-9's zone
// watch watches (dnsWatchPublishedHosts) and what says the CT watch's sidecar is listening (tlsListening).
func (self *Sidecar) TlsPublishedHosts() []string {
	hosts := []string{}
	for _, publish := range self.TlsPublishes() {
		hosts = append(hosts, publish.ServerNames...)
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}
