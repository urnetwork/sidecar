// The tls/ namespace on the engine: §13.9's ValidateListen (TLS-M5-22; R-TLS-5, R-TLS-6, R-TLS-9, D-TLS-1, D-TLS-9,
// D-TLS-13, I-8, I-14; QD-107, QD-188, QD-807), the owner hook §9.4 runs on each tls/<port>/<host> entry of a
// registration page once the entry has passed the kill set, its listen grant and its claim, on the page's view S
// (registrations.go). Each row of §13.9's refusal table, with the two QD-107 and QD-188 add, is one check, run
// cheapest first, and every refusal is the same refusal (ErrSocketListenRefused, which the page answers denied, or
// revoked for an entry that held a lease):
//
//	shape     a canonical tls/<port>/<host> entry, its app mode http or raw (§9.5)
//	client    URnetwork-run (D-TLS-1): no sidecar, which neither a platform client nor §18's hosted device holds
//	          (SOCK.md reading 7, D-SDK-12), or a sidecar bound to a hosted device (TlsListenFacts.HostedSidecarIds)
//	port      other than TlsNamespaceSettings.Ports, 443, 8443, 8883 and 5671 (R-TLS-9)
//	host      mta-sts but on §13.9's system publish, below; mcp but from the network's MCP enclave (DESIGN-MCP.md §51.9),
//	          validateMcpEnclavePublish; a scope host, <label>.<scope>, whose scope the
//	          projection does not hold or, in a member scope, whose sidecar is no consented device of the scope's
//	          member (TLS-M6-03; Q-TLS-3, owner decision 126), as SetScopeConsent's source answers, every scope host
//	          refused while the hooks hold none; a host §13.5 maps to no listener of the network's: one §12.7's
//	          owner table keeps for the platform (b, mx, mail, mta-sts), a word-number label or one of the
//	          network's scope labels, all of which ScreenHost denies whatever else the facts say, a scope host's
//	          label screened alone
//	grant     no active approved publish grant for the host bound to this name, the view's (§8.10, I-8); an app
//	          mode other than the grant's app_mode; raw under an audience other than public or link; a raw link
//	          whose grant holds no 32-byte link_spki_sha256 (§13.7, D-TLS-13). The gates report audience and pin and
//	          judge neither, so this is the one place a raw grant's shape is refused (§8.10)
//	network   no network_verified (§21.7, QD-107), or a suspended standing, which publishes nothing (§21.7)
//	time box  a grant with no expiry, or more remaining life than its cap: 24 h on probation or restricted, 7 d at
//	          Community unless its tier fell less than §20.7's 14 days ago; Pro and Team hold standing names
//	screen    ScreenHost denies the host, or sends it to review with no screen_allow (§21.6, QD-188, QD-807)
//	cert      the sidecar holds no unexpired certificate row naming the host (TlsListenFacts.Certified), a scope
//	          host its scope's pair and every other host the network's pair, except an acme-tls/1-only registration,
//	          a TLS-ALPN-01 responder, before its first order
//
// An entry that passes is then narrowed (DESIGN-DETAILS 17.2.10, TLS-M6-08): of its certified names the hook keeps only
// those its sidecar holds an unexpired custom_issued row for, mapped to the name's owner, or an unexpired certificate
// naming a certified alias's pair, which every owner of the zone reaches as <owner>.<alias>.<root> (TLS-M6-03), past
// now plus CertifiedMargin (TlsListenFacts.CustomCertified), and of its ACME names only those whose claim the account's lock
// holds for that sidecar at that sequence (AcmeClaims). A dropped name never refuses the entry, since a listener must
// not lose its network names over a custom one, but an acme-tls/1-only entry left with no ACME name is refused. The
// engine stores the entry as the hook left it. An ACME name whose claim is above the one the facts hold reads the
// facts again, synchronously and at most once a FactsRereadInterval a sidecar, so a new claim is not held up by the
// cache. A list past its count is the engine's malformed entry (registrations.go). Until TLS-M6-05's model reads the
// two maps every listed name is dropped: the closed direction.
//
// §13.9's system publish, tls/443/mta-sts (TLS-M8-02, §15.5, D-MAIL-4), keeps lines of its own and no other name takes
// them, tls/8443/mta-sts and the like refused: it admits only a receiver, whose approved smtp/25/mx listen grant the
// engine asked in the name's place (system_publish.go, the check's Listen), registering app mode http, whose sidecar
// holds an unexpired certificate row for the network's pair, in a network with network_verified and a mail_network
// row, and not suspended. It has no tls/ grant of its own, so no publish grant is read and no time box applies, and it
// takes no tls_endpoints unit; its host is the platform's, so no screen runs. Its grant's end ends the publish: the
// next heartbeat's listen verdict refuses before this hook is asked.
//
// The facts past the view come through TlsListenFactsSource, read off the registration path, since §9.5 runs this per
// heartbeat (plan-SOCK-gate-data): a network's facts are asked for at its first entry and again once they are
// FactsRefreshInterval old, read by FactsLoadWorkerCount workers of the hooks' own, and a failed read keeps the last
// facts serving. A network whose facts this process has never loaded answers ErrSocketListenUnavailable, so the
// client retries and keeps what it held, and an unknown fact refuses, never passes. A check answers from memory and
// waits on the source in two cases alone, each at most once a FactsRereadInterval a sidecar: a claim above the facts'
// (17.2.10), and a publish of a sidecar the facts show no certificate of, whose first may be younger than they are.
//
// On Community (D-TLS-16, D-SOCK-19; owner decision 816), whose page's view is the Community view (gate_community.go)
// and holds no grant, the grant row passes any sidecar client of the network, the view's MayListen and MayPublish
// having let the caller in as the network's own, and the rows that are no policy stand as above: client, port, host,
// network, screen, cert and 17.2.10's narrowing. The time box reads the registration's stated expiry
// (SocketRegistration.GrantExpireMillis; QD-1576), which must be ahead of now and within what caps the network
// elsewhere (publishLifetimeCap): CommunityPublishMaxLifetime on Free, ProbationPublishMaxLifetime on probation or
// restricted, and nothing for Pro and Team, whose networks have this view too while they keep their own log; none is
// refused, and a publish with no end states sidecar.SocketPublishNoEndMillis. Each call states it again and is
// judged again, so the heartbeat that reaches a stated expiry revokes the lease. The store keeps what the last call
// stated with the lease, and Find (find.go) carries it as the ticket's grant_expire_time_millis, so the listener and the
// edge end the ticket's streams there, and refuses a lease whose stated expiry has come, as it refuses a run-out grant
// elsewhere (QD-1576). Pro and Team, whose time box is the grant's, and the system publish, which has no expiry of its
// own, never read what an entry states.
// Last, tls_endpoints (SocketLiveNames, the engine's store): an entry whose name holds a live lease is a renewal and
// always passes (STORAGE-814's section 7 reading); a new (host, port) is refused once the network's other live tls/
// names in the listing, the system publish's never counted, are at or past the facts' TlsEndpoints. A page's entries
// are judged before any is written, so a new name this process passed holds its endpoint until its page is written
// (FirstListen) or its name's last lease goes (LastUnlisten), at most LiveNamesAdmitHold, and is counted beside the
// listing's: one page cannot bring two new names in on one endpoint's room. Past that the count is a reading and no
// fence: two first registrations at once, on one process or two, may both get in. A store that does not answer stops
// nobody within their plan (owner decision 1496): the entry passes, and only where the network's standing caps it, on
// probation or restricted, does it answer unavailable. With no store set every Community entry refuses, the closed
// direction. The system publish keeps its own lines and takes no unit.
//
// A network that keeps its own log has no scope labels at api, and its facts say so (TlsListenFacts.ScopeLabelsLocal;
// D-ACL-26): its own devices judge its scopes. On the Community view a one-label host is then screened without them and a
// scope host is refused as above, no state there holding a scope. On a projection, which may hold scopes the facts do not
// name, every host but @ stays undecided until facts that know the labels are read.
//
// FirstListen and LastUnlisten only let go of the hold a Community name's first pass left: §9.4's seams have no other
// tls/ consumer. Nothing here logs a name (I-13). Safe for concurrent use.

package socketsservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Identifiers the tls/ namespace reads: the ALPN id of a TLS-ALPN-01 responder (RFC 8737), the host only §13.9's
// system publish takes, and §20.5's tier names as QuotaLimits.Tier gives them.
const (
	tlsNamespaceAlpnAcme   = "acme-tls/1"
	tlsNamespaceSystemHost = "mta-sts"
	// The network's MCP enclave's own name and its one port (DESIGN-MCP.md §51.9): https://mcp.<label>.<root>/mcp.
	tlsNamespaceMcpHost       = "mcp"
	tlsNamespaceMcpPort       = "443"
	tlsNamespaceApexHost      = "@"
	tlsNamespaceTierCommunity = "free"
	tlsNamespaceTierPro       = "pro"
	tlsNamespaceTierTeam      = "team"
	tlsNamespaceNamePrefix    = "tls/"
)

// The tls/ namespace's tunables (§13.9, plan-SOCK-gate-data).
type TlsNamespaceSettings struct {
	// The ports a tls/ name may name: the lb's permanent ports to tlsedge (R-TLS-9; owner decisions 68, 121).
	Ports []string
	// The most a publish grant may have left in a network at Community: §13.9's 7 days.
	CommunityPublishMaxLifetime time.Duration
	// The most on probation or restricted: §21.7's 24 hours.
	ProbationPublishMaxLifetime time.Duration
	// How old a network's facts grow before a check asks for a fresh read: plan-SOCK-gate-data's 60 s. Positive.
	FactsRefreshInterval time.Duration
	// How long after a failed read the next may start, so a source that is down is not asked at every entry.
	// Positive.
	FactsRetryInterval time.Duration
	// The longest one read waits on the source. Positive.
	FactsReadTimeout time.Duration
	// Reads running at once, each on a worker of the hooks' own. Positive.
	FactsLoadWorkerCount int
	// Reads waiting for a worker; past it a check asks again at its next entry. Positive.
	FactsLoadQueueCount int
	// The most networks whose facts are held; past it the network read longest ago goes first. Positive.
	FactsMaxNetworkCount int
	// The most screen verdicts held per network between reads of its facts; past it a verdict is computed and not
	// held. Positive.
	ScreenVerdictMaxCount int
	// How long before a custom certificate's not_after the hook stops keeping its name certified (17.2.10): the
	// front's CertifiedMargin, so listener and hook share one default. Not negative.
	CertifiedMargin time.Duration
	// The least time between two of one sidecar's synchronous reads, for a claim above the facts' (17.2.10's "once a
	// page a sidecar") or a certificate they do not hold. Positive.
	FactsRereadInterval time.Duration
	// The longest Community's tls_endpoints row waits on the store for an entry's two reads; past it the page
	// answers unavailable. Positive.
	LiveNamesReadTimeout time.Duration
	// The longest a new tls/ name this process passed on Community holds its endpoint beside the listing's live names:
	// time for the page that carries it to be written, so the entries after it, on its page or another's, count it.
	// The hold ends sooner, when the page's write reports the name's first lease. Positive.
	LiveNamesAdmitHold time.Duration
	// The program pages' claims held as seen signed, so that a heartbeat or a visitor costs no signature check. At least 2.
	ShareClaimMemoCount int
}

// §13.9's numbers and plan-SOCK-gate-data's refresh.
func DefaultTlsNamespaceSettings() *TlsNamespaceSettings {
	return &TlsNamespaceSettings{
		Ports:                       []string{"443", "8443", "8883", "5671"},
		CommunityPublishMaxLifetime: 7 * 24 * time.Hour,
		ProbationPublishMaxLifetime: 24 * time.Hour,
		FactsRefreshInterval:        60 * time.Second,
		FactsRetryInterval:          5 * time.Second,
		FactsReadTimeout:            10 * time.Second,
		FactsLoadWorkerCount:        4,
		FactsLoadQueueCount:         1024,
		FactsMaxNetworkCount:        100_000,
		ScreenVerdictMaxCount:       1024,
		CertifiedMargin:             sidecar.DefaultTlsFrontSettings().CertifiedMargin,
		FactsRereadInterval:         1 * time.Second,
		LiveNamesReadTimeout:        5 * time.Second,
		LiveNamesAdmitHold:          5 * time.Second,
		ShareClaimMemoCount:         16 * 1024,
	}
}

// Whether the settings can serve. A refusal names the field.
func (self *TlsNamespaceSettings) Validate() error {
	switch {
	case self == nil:
		return fmt.Errorf("%w: no tls/ settings", ErrSocketsSettingsRefused)
	case len(self.Ports) == 0:
		return fmt.Errorf("%w: tls.ports", ErrSocketsSettingsRefused)
	case self.CommunityPublishMaxLifetime <= 0:
		return fmt.Errorf("%w: tls.community_publish_max_lifetime", ErrSocketsSettingsRefused)
	case self.ProbationPublishMaxLifetime <= 0:
		return fmt.Errorf("%w: tls.probation_publish_max_lifetime", ErrSocketsSettingsRefused)
	case self.FactsRefreshInterval <= 0:
		return fmt.Errorf("%w: tls.facts_refresh_interval", ErrSocketsSettingsRefused)
	case self.FactsRetryInterval <= 0:
		return fmt.Errorf("%w: tls.facts_retry_interval", ErrSocketsSettingsRefused)
	case self.FactsReadTimeout <= 0:
		return fmt.Errorf("%w: tls.facts_read_timeout", ErrSocketsSettingsRefused)
	case self.FactsLoadWorkerCount <= 0:
		return fmt.Errorf("%w: tls.facts_load_worker_count", ErrSocketsSettingsRefused)
	case self.FactsLoadQueueCount <= 0:
		return fmt.Errorf("%w: tls.facts_load_queue_count", ErrSocketsSettingsRefused)
	case self.FactsMaxNetworkCount <= 0:
		return fmt.Errorf("%w: tls.facts_max_network_count", ErrSocketsSettingsRefused)
	case self.ScreenVerdictMaxCount <= 0:
		return fmt.Errorf("%w: tls.screen_verdict_max_count", ErrSocketsSettingsRefused)
	case self.CertifiedMargin < 0:
		return fmt.Errorf("%w: tls.certified_margin", ErrSocketsSettingsRefused)
	case self.FactsRereadInterval <= 0:
		return fmt.Errorf("%w: tls.facts_reread_interval", ErrSocketsSettingsRefused)
	case self.LiveNamesReadTimeout <= 0:
		return fmt.Errorf("%w: tls.live_names_read_timeout", ErrSocketsSettingsRefused)
	case self.LiveNamesAdmitHold <= 0:
		return fmt.Errorf("%w: tls.live_names_admit_hold", ErrSocketsSettingsRefused)
	case self.ShareClaimMemoCount < 2:
		return fmt.Errorf("%w: tls.share_claim_memo_count", ErrSocketsSettingsRefused)
	}
	for _, port := range self.Ports {
		if name, namespace, err := sidecar.ParseSocketName(tlsNamespaceNamePrefix + port + "/www"); err != nil ||
			namespace != sidecar.SocketNamespaceTls || name != tlsNamespaceNamePrefix+port+"/www" {
			return fmt.Errorf("%w: tls.ports: a port no tls/ name takes", ErrSocketsSettingsRefused)
		}
	}
	return nil
}

// What ValidateListen reads of a network beyond its projection (§13.9; plan-SOCK-gate-data's listen facts; QD-107,
// QD-188): server state the hooks keep in memory, read off the registration path by TlsListenFactsSource. They only
// take away, since a server originates only denials (I-4): nothing here allows what the network's signed grants do
// not. Once a source hands facts to the hooks they are never changed, so a check reads them with no lock.
type TlsListenFacts struct {
	// network_verified (§21.7): a payment method, or the owner's verified phone or email.
	Verified bool `json:"verified"`
	// §21.7's standing. One this build does not know refuses every entry (sidecar.AbuseStanding.Known).
	Standing sidecar.AbuseStanding `json:"standing"`
	// §20.5's tier as QuotaLimits.Tier names it: "free" (Community), "pro" or "team". Any other refuses.
	Tier string `json:"tier"`
	// The end of §20.7's 14 days from the network's leaving Pro or Team, through which it keeps its standing grants
	// (QD-107); zero when its tier did not fall.
	StandingGrantsEndTime time.Time `json:"standing_grants_end_time,omitzero"`
	// §20.7's tls_endpoints for the network, its tier's and rows' after its standing, as the grant activation check
	// reads it (model.CheckGrantActivationLimits): what Community's live tls/ names are counted against (D-TLS-16).
	// Negative for no limit, which api answers while the limits ship dark and for Pro and Team, which count theirs at
	// grant activation and never read it here; 0, as facts from a source that does not read it hold, takes no new
	// endpoint. Of the network's own hosts, those that a standing's cap counts by themselves are taken off already.
	TlsEndpoints int64 `json:"tls_endpoints"`
	// Under a standing's cap alone, the names that the network's own hosts lead to, tls/443/<owner>, each once: a page
	// and its own host take one endpoint together, whether the page is live or not (owner decision 1544).
	TlsEndpointHostNames []string `json:"tls_endpoint_host_names,omitempty"`
	// What a new endpoint past TlsEndpoints is refused with: the limit as its person reads it, whose Used is what counts
	// toward it beside the live names and TlsEndpointHostNames, a further own host of one page in the network's first
	// days. nil from a source that does not say it, and then the refusal is the limit and those names alone.
	TlsEndpointsRefusal *sidecar.QuotaRefusal `json:"tls_endpoints_refusal,omitempty"`
	// Whether the network has a mail_network row (§15.15), which §13.9's system publish needs.
	MailNetwork bool `json:"mail_network"`
	// The network's live certificates: its issued network_tls_cert rows not past not_after (cert-1), by what they
	// name.
	Certs []*TlsListenCert `json:"certs,omitempty"`
	// The sidecars bound to a client URnetwork runs, §18's hosted devices and their children, which no tls/ listener
	// may be (D-TLS-1). Empty in every network but one a hosted device was admitted to by mistake.
	HostedSidecarIds []connect.Id `json:"hosted_sidecar_ids,omitempty"`
	// What ScreenHost reads of the network beside its standing (§21.6): its verified domains (§7.6), its Team scope
	// labels, and the hosts a reviewer allowed it (abuse_action screen_allow, ABUSE-M5-08's model).
	VerifiedDomains    []string `json:"verified_domains,omitempty"`
	ScopeLabels        []string `json:"scope_labels,omitempty"`
	ScreenAllowedHosts []string `json:"screen_allowed_hosts,omitempty"`
	// Whether the network keeps its own log, so api knows none of its scope labels and ScopeLabels, empty then, says
	// nothing of them (§8.10's Community rule, D-ACL-26). A source that cannot tell which labels stand for any other
	// reason answers an error, never this.
	ScopeLabelsLocal bool `json:"scope_labels_local,omitempty"`
	// 17.2.10's CustomCertified, for every sidecar and owner of the network: each custom_issued row whose custom host is
	// active and mapped to the owner, with its not_after, and TLS-M6-03's certified aliases. Empty until TLS-M6-05's
	// model reads them.
	CustomCertified []*TlsListenCustomName `json:"custom_certified,omitempty"`
	// 17.2.10's AcmeClaims, for every sidecar and owner: each account whose lock the sidecar holds, purpose order,
	// unlapsed, for a row of a custom host mapped to the owner, by its claim sequence. Empty until TLS-M6-05's model
	// reads them.
	AcmeClaims []*TlsListenAcmeClaim `json:"acme_claims,omitempty"`
	// The sidecars of the network's MCP enclave's incarnations (DESIGN-MCP.md §51.7, §51.9; Q-AG-18, D-AG-15), the
	// only ones that may register tls/443/mcp. Empty in a network with no MCP enclave, and until the facts source reads
	// them: the closed direction.
	McpEnclaveSidecarIds []connect.Id `json:"mcp_enclave_sidecar_ids,omitempty"`
	// The devices that may serve their person's program pages in a network whose log this service doesn't hold, each by
	// that person's own yes (DESIGN-COMPUTE §29.11, QD-1984). Empty in every other network, whose log says it.
	ProgramShareDevices []*TlsListenShareDevice `json:"program_share_devices,omitempty"`
}

// One of ProgramShareDevices: a device that a chain of its own person's devices let in, or an agents' enclave that one of
// them did.
type TlsListenShareDevice struct {
	SidecarId connect.Id `json:"sidecar_id"`
	MemberId  connect.Id `json:"member_id"`
	// The key that its registration's claim verifies under.
	IdentityPublicKey []byte `json:"identity_public_key"`
	// An enclave's end; zero for a device.
	NotAfter time.Time `json:"not_after,omitzero"`
}

// A custom host or alias a sidecar holds a certificate for, on the owner its host maps to (17.2.10).
type TlsListenCustomName struct {
	SidecarId connect.Id `json:"sidecar_id"`
	// The host segment of tls/<port>/<owner>, or TlsListenCustomNameAnyOwner for a certified alias.
	Owner string `json:"owner"`
	// A custom host, or a certified alias's zone, <alias>.<root>.
	Name     string    `json:"name"`
	NotAfter time.Time `json:"not_after"`
}

// The Owner of a certified alias (TLS-M6-03): its certificate names the alias's pair, {*.<alias>.<root>,
// <alias>.<root>}, so every one-label owner <host> of the network's zone is reached under it as <host>.<alias>.<root>,
// and @ as the zone itself; a scope host rides no alias's pair. An identifier, not a host.
const TlsListenCustomNameAnyOwner = "*"

// A custom host whose account lock a sidecar holds to order, on the owner the host maps to, with the claim's sequence
// (17.2.6, 17.2.10).
type TlsListenAcmeClaim struct {
	SidecarId connect.Id `json:"sidecar_id"`
	Owner     string     `json:"owner"`
	Name      string     `json:"name"`
	ClaimSeq  uint64     `json:"claim_seq"`
}

// CustomCertified for the entry's sidecar and owner: each name with its latest not_after, a certified alias's as the
// name owner takes under it.
func (self *TlsListenFacts) customCertified(sidecarId connect.Id, owner string) map[string]time.Time {
	nameNotAfters := map[string]time.Time{}
	for _, custom := range self.CustomCertified {
		if custom == nil || custom.SidecarId != sidecarId {
			continue
		}
		name := custom.Name
		switch custom.Owner {
		case owner:
		case TlsListenCustomNameAnyOwner:
			if strings.Contains(owner, ".") {
				continue
			}
			if owner != tlsNamespaceApexHost {
				name = owner + "." + custom.Name
			}
		default:
			continue
		}
		if notAfter, found := nameNotAfters[name]; !found || notAfter.Before(custom.NotAfter) {
			nameNotAfters[name] = custom.NotAfter
		}
	}
	return nameNotAfters
}

// AcmeClaims for the entry's sidecar and owner: each name with its claim's sequence, the highest where two are held.
func (self *TlsListenFacts) acmeClaims(sidecarId connect.Id, owner string) map[string]uint64 {
	nameClaimSeqs := map[string]uint64{}
	for _, claim := range self.AcmeClaims {
		if claim == nil || claim.SidecarId != sidecarId || claim.Owner != owner {
			continue
		}
		nameClaimSeqs[claim.Name] = max(nameClaimSeqs[claim.Name], claim.ClaimSeq)
	}
	return nameClaimSeqs
}

// One live certificate row as ValidateListen reads it: whose it is, until when, and what it names.
type TlsListenCert struct {
	SidecarId connect.Id `json:"sidecar_id"`
	NotAfter  time.Time  `json:"not_after"`
	// Whether it names the network's own pair, {*.<net>.<root>, <net>.<root>} (§13.8), which @ and every one-label
	// host ride.
	NetworkPair bool `json:"network_pair,omitempty"`
	// The Team scopes whose pair, {*.<scope>.<net>.<root>, <scope>.<net>.<root>}, it names.
	ScopePairs []string `json:"scope_pairs,omitempty"`
}

// Whether the sidecar holds a certificate row naming host that is unexpired at now: §13.9's cert line, as the one
// function it reads, which TLS-M6-03's scopes and TLS-M6-08's custom names extend. @ and a one-label host ride the
// network's pair, a scope host <label>.<scope> its scope's.
func (self *TlsListenFacts) Certified(sidecarId connect.Id, host string, now time.Time) bool {
	_, scope, scoped := strings.Cut(host, ".")
	for _, cert := range self.Certs {
		if cert == nil || cert.SidecarId != sidecarId || !now.Before(cert.NotAfter) {
			continue
		}
		if scoped {
			if slices.Contains(cert.ScopePairs, scope) {
				return true
			}
		} else if cert.NetworkPair {
			return true
		}
	}
	return false
}

// Whether the sidecar is bound to a client URnetwork runs (D-TLS-1).
func (self *TlsListenFacts) hosted(sidecarId connect.Id) bool {
	return slices.Contains(self.HostedSidecarIds, sidecarId)
}

// The device among those that may serve their person's program pages at now, or nil.
func (self *TlsListenFacts) shareDevice(sidecarId connect.Id, now time.Time) *TlsListenShareDevice {
	index := slices.IndexFunc(self.ProgramShareDevices, func(device *TlsListenShareDevice) bool {
		return device != nil && device.SidecarId == sidecarId && (device.NotAfter.IsZero() || now.Before(device.NotAfter))
	})
	if index < 0 {
		return nil
	}
	return self.ProgramShareDevices[index]
}

// Whether sidecarId is the network's MCP enclave's.
func (self *TlsListenFacts) mcpEnclave(sidecarId connect.Id) bool {
	return slices.Contains(self.McpEnclaveSidecarIds, sidecarId)
}

// Whether the network takes probation's limits: on probation, or restricted (§21.7).
func (self *TlsListenFacts) probation() bool {
	return self.Standing == sidecar.AbuseStandingProbation || self.Standing == sidecar.AbuseStandingRestricted
}

// ScreenHost's facts for host in this network.
func (self *TlsListenFacts) screenFacts(host string) *sidecar.ScreenFacts {
	return &sidecar.ScreenFacts{
		VerifiedDomains: self.VerifiedDomains,
		Probation:       self.probation(),
		ReviewAllowed:   slices.Contains(self.ScreenAllowedHosts, host),
		ScopeLabels:     self.ScopeLabels,
	}
}

// Where ValidateListen's facts come from, read off the registration path: model.GetTlsListenFacts in a process that
// holds Postgres, and api's GET /internal/gate/listen-facts/<network_id> in one that does not (plan-SOCK-gate-data).
// An error keeps the last facts serving, and a network the source cannot read stays undecided. Safe for concurrent
// use.
type TlsListenFactsSource interface {
	// The network's facts as they stand now. The hooks never change what it returns.
	ListenFacts(ctx context.Context, networkId connect.Id) (*TlsListenFacts, error)
}

// A function as a TlsListenFactsSource.
type TlsListenFactsFunc func(ctx context.Context, networkId connect.Id) (*TlsListenFacts, error)

// See TlsListenFactsSource.
func (self TlsListenFactsFunc) ListenFacts(ctx context.Context, networkId connect.Id) (*TlsListenFacts, error) {
	return self(ctx, networkId)
}

// One network's facts as the hooks hold them.
type tlsListenFactsEntry struct {
	// nil until a read succeeds.
	facts *TlsListenFacts
	// When the read that gave facts began.
	loadTime time.Time
	// A read is asked for or running.
	loading bool
	// When the last read failed, zero once one succeeds after it.
	failTime time.Time
	// When a check last read the entry, which eviction orders by.
	readTime time.Time
	// ScreenHost's verdict by host, under facts, dropped with each read.
	hostScreenVerdicts map[string]sidecar.ScreenVerdict
	// Community: when this process passed each tls/ name that was not live in the listing yet, kept until its page is
	// written and at most LiveNamesAdmitHold (countEndpoints, releaseName). At most the network's tls_endpoints
	// names, since a new name passes only below it.
	nameHoldTimes map[string]time.Time
}

// tls/'s hooks. NewTlsNamespaceHooks makes them; register them with SocketsService.RegisterNamespace under
// sidecar.SocketNamespaceTls.
type TlsNamespaceHooks struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *TlsNamespaceSettings
	source   TlsListenFactsSource
	clock    sidecar.Clock
	loads    chan connect.Id
	// Reads finished, failed ones included, so a test waits for one to land.
	loadCount *sidecar.MonitorValue[uint64]
	group     sync.WaitGroup

	stateLock      sync.Mutex
	networkEntries map[connect.Id]*tlsListenFactsEntry
	// When each (network, sidecar) last read its facts again for a claim above theirs or a certificate they lack.
	sidecarRereadTimes map[tlsListenRereadKey]time.Time
	// Where a scope host's scope and consent are read (SetScopeConsent); nil refuses every scope host.
	scopes SocketScopeConsent
	// Where Community's live tls/ names are read (SetLiveNames); nil refuses every Community entry.
	liveNames SocketLiveNames
	// The program pages' claims seen signed under a key that ProgramShareDevices names.
	shareClaims *socketClaimMemo
}

// What Community's tls_endpoints row reads (D-TLS-16, D-SOCK-19), which every SocketStore is: a name's live leases,
// which make its entry a renewal, and how many other live tls/ names the network's listing holds.
type SocketLiveNames interface {
	// See SocketStore.
	ListListeners(ctx context.Context, networkId connect.Id, nameKey []byte) ([]*SocketStoreListener, error)
	// See SocketStore.
	CountLiveNames(ctx context.Context, networkId connect.Id, prefix string, exclude []string) (int, error)
}

// Who a synchronous read is rationed to.
type tlsListenRereadKey struct {
	networkId connect.Id
	sidecarId connect.Id
}

var _ SocketNamespaceHooks = (*TlsNamespaceHooks)(nil)

// tls/'s hooks on source and clock, nil being real time, with settings, nil being the defaults, their workers running
// until ctx ends or Close. A source must be given: a host with none leaves tls/ unregistered, which refuses every
// entry.
func NewTlsNamespaceHooks(ctx context.Context, source TlsListenFactsSource, clock sidecar.Clock, settings *TlsNamespaceSettings) (*TlsNamespaceHooks, error) {
	if source == nil {
		return nil, errors.New("tls/ opens only with a listen facts source")
	}
	if settings == nil {
		settings = DefaultTlsNamespaceSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &TlsNamespaceHooks{
		ctx:                cancelCtx,
		cancel:             cancel,
		settings:           settings,
		source:             source,
		clock:              clock,
		loads:              make(chan connect.Id, settings.FactsLoadQueueCount),
		loadCount:          sidecar.NewMonitorValue[uint64](0),
		networkEntries:     map[connect.Id]*tlsListenFactsEntry{},
		sidecarRereadTimes: map[tlsListenRereadKey]time.Time{},
		shareClaims:        newSocketClaimMemo(settings.ShareClaimMemoCount),
	}
	self.group.Add(settings.FactsLoadWorkerCount)
	for range settings.FactsLoadWorkerCount {
		go self.run()
	}
	return self, nil
}

// Stops the workers and waits for them. A check after Close reads only what was loaded.
func (self *TlsNamespaceHooks) Close() {
	self.cancel()
	self.group.Wait()
}

// Reads finished, failed ones included, and a channel that closes at the next.
func (self *TlsNamespaceHooks) Loads() (count uint64, changed chan struct{}) {
	return self.loadCount.Get()
}

// Reads the network's facts now, on ctx and at most FactsReadTimeout, and holds them as a worker's read would: what a
// host warming a network, or a test, calls. A failed read keeps the last facts.
func (self *TlsNamespaceHooks) LoadFacts(ctx context.Context, networkId connect.Id) error {
	return self.load(ctx, networkId)
}

// One worker: reads the networks checks asked for, one at a time.
func (self *TlsNamespaceHooks) run() {
	defer self.group.Done()
	for {
		select {
		case <-self.ctx.Done():
			return
		case networkId := <-self.loads:
			self.load(self.ctx, networkId)
		}
	}
}

// Reads the network's facts on ctx and holds them, unless a read that began later already landed. A failure keeps the
// last facts and holds the next read off for FactsRetryInterval.
func (self *TlsNamespaceHooks) load(ctx context.Context, networkId connect.Id) error {
	readCtx, cancel := context.WithTimeout(ctx, self.settings.FactsReadTimeout)
	defer cancel()
	startTime := self.clock.Now()
	testHookBarrier("sockets.tls.facts.read.before", networkId.String())
	facts, err := self.source.ListenFacts(readCtx, networkId)
	testHookBarrier("sockets.tls.facts.read.after", networkId.String())
	if err == nil && facts == nil {
		err = errors.New("the listen facts source answered nothing")
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.networkEntries[networkId]
		if entry == nil {
			if err != nil {
				return
			}
			entry = &tlsListenFactsEntry{readTime: startTime}
			self.addEntryWithLock(networkId, entry)
		}
		entry.loading = false
		switch {
		case err != nil:
			entry.failTime = self.clock.Now()
		case entry.facts == nil || !startTime.Before(entry.loadTime):
			entry.facts = facts
			entry.loadTime = startTime
			entry.failTime = time.Time{}
			entry.hostScreenVerdicts = nil
		}
	}()
	self.loadCount.Update(func(count uint64) uint64 {
		return count + 1
	})
	return err
}

// Adds entry for the network, first evicting the entry read longest ago that no read is running for, while the hooks
// hold FactsMaxNetworkCount networks.
func (self *TlsNamespaceHooks) addEntryWithLock(networkId connect.Id, entry *tlsListenFactsEntry) {
	for self.settings.FactsMaxNetworkCount <= len(self.networkEntries) {
		var oldestNetworkId connect.Id
		var oldest *tlsListenFactsEntry
		for candidateNetworkId, candidate := range self.networkEntries {
			if candidate.loading {
				continue
			}
			if oldest == nil || candidate.readTime.Before(oldest.readTime) {
				oldestNetworkId, oldest = candidateNetworkId, candidate
			}
		}
		if oldest == nil {
			break
		}
		delete(self.networkEntries, oldestNetworkId)
	}
	self.networkEntries[networkId] = entry
}

// Reads the mail enablement row from the same cached facts as TLS. A cold network
// asks the worker for a read and keeps its registration pending until the row is known.
func (self *TlsNamespaceHooks) MailEnabled(ctx context.Context, networkId connect.Id) (bool, error) {
	facts, loaded := self.facts(networkId, self.clock.Now())
	if !loaded {
		return false, ErrSocketListenUnavailable
	}
	return facts.MailNetwork, nil
}

// The network's facts at now, false while none have loaded. Asks a worker for a read when the network has none or
// its facts are FactsRefreshInterval old, unless a read is asked for already or the last failed within
// FactsRetryInterval. Never waits on the source.
func (self *TlsNamespaceHooks) facts(networkId connect.Id, now time.Time) (*TlsListenFacts, bool) {
	var facts *TlsListenFacts
	ask := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.networkEntries[networkId]
		if entry == nil {
			entry = &tlsListenFactsEntry{}
			self.addEntryWithLock(networkId, entry)
		}
		entry.readTime = now
		facts = entry.facts
		due := facts == nil || self.settings.FactsRefreshInterval <= now.Sub(entry.loadTime)
		retry := entry.failTime.IsZero() || self.settings.FactsRetryInterval <= now.Sub(entry.failTime)
		if due && retry && !entry.loading {
			entry.loading = true
			ask = true
		}
	}()
	if ask {
		select {
		case self.loads <- networkId:
		default:
			// every worker is behind: the next check asks again
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				if entry := self.networkEntries[networkId]; entry != nil {
					entry.loading = false
				}
			}()
		}
	}
	return facts, facts != nil
}

// ScreenHost's verdict on host under the network's facts, held until the facts are read again.
func (self *TlsNamespaceHooks) screen(networkId connect.Id, facts *TlsListenFacts, host string) sidecar.ScreenVerdict {
	verdict, held := func() (sidecar.ScreenVerdict, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.networkEntries[networkId]
		if entry == nil || entry.facts != facts {
			return sidecar.ScreenVerdictDeny, false
		}
		verdict, held := entry.hostScreenVerdicts[host]
		return verdict, held
	}()
	if held {
		return verdict
	}
	verdict = sidecar.ScreenHost(host, facts.screenFacts(host))
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		entry := self.networkEntries[networkId]
		if entry == nil || entry.facts != facts {
			return
		}
		if entry.hostScreenVerdicts == nil {
			entry.hostScreenVerdicts = map[string]sidecar.ScreenVerdict{}
		}
		if len(entry.hostScreenVerdicts) < self.settings.ScreenVerdictMaxCount {
			entry.hostScreenVerdicts[host] = verdict
		}
	}()
	return verdict
}

// A refusal of the entry. Its reason names no host or network (I-13).
func tlsListenRefused(reason string) error {
	return fmt.Errorf("%w: %s", ErrSocketListenRefused, reason)
}

// The port and host of a canonical tls/<port>/<host> name, false for any other.
func tlsListenNameParts(name string) (port string, host string, ok bool) {
	canonical, namespace, err := sidecar.ParseSocketName(name)
	if err != nil || namespace != sidecar.SocketNamespaceTls || canonical != name {
		return "", "", false
	}
	segments := strings.Split(name, "/")
	if len(segments) != 3 {
		return "", "", false
	}
	return segments[1], segments[2], true
}

// Whether the registration answers only TLS-ALPN-01 (RFC 8737): its one ALPN id is acme-tls/1.
func tlsAcmeOnlyRegistration(registration *sidecar.SocketRegistration) bool {
	return len(registration.Alpn) == 1 && registration.Alpn[0] == tlsNamespaceAlpnAcme
}

// Whether grant's shape lets a registration in appMode take it (§13.7, §13.9, D-TLS-13): the registration's mode is
// the grant's app_mode, and raw only under public or link, a raw link only with its 32-byte pin. Unspecified reads as
// §8.4's defaults, members and http.
func tlsPublishGrantShapeAllows(grant *sidecar.AclPublishGrant, appMode string) bool {
	audience := grant.Audience
	if audience == protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED {
		audience = protocol.AclAudience_ACL_AUDIENCE_MEMBERS
	}
	mode := grant.AppMode
	if mode == protocol.AclAppMode_ACL_APP_MODE_UNSPECIFIED {
		mode = protocol.AclAppMode_ACL_APP_MODE_HTTP
	}
	switch appMode {
	case socketDefaultTlsAppMode:
		return mode == protocol.AclAppMode_ACL_APP_MODE_HTTP
	case socketRawTlsAppMode:
		if mode != protocol.AclAppMode_ACL_APP_MODE_RAW {
			return false
		}
		switch audience {
		case protocol.AclAudience_ACL_AUDIENCE_PUBLIC:
			return true
		case protocol.AclAudience_ACL_AUDIENCE_LINK:
			return len(grant.LinkSpkiSha256) == sha256.Size
		}
	}
	return false
}

// The most a publish grant may have left at now in a network of facts, and whether anything caps it (§13.9, QD-107):
// ProbationPublishMaxLifetime on probation or restricted, CommunityPublishMaxLifetime at Community once §20.7's 14
// days from a fall from Pro or Team have run, nothing for Pro and Team. ok is false for a suspended network, which
// publishes nothing, and for a standing or tier this build does not read.
func (self *TlsNamespaceHooks) publishLifetimeCap(facts *TlsListenFacts, now time.Time) (lifetimeCap time.Duration, capped bool, ok bool) {
	switch facts.Standing {
	case sidecar.AbuseStandingProbation, sidecar.AbuseStandingRestricted:
		return self.settings.ProbationPublishMaxLifetime, true, true
	case sidecar.AbuseStandingStandard, sidecar.AbuseStandingTrusted:
	default:
		return 0, false, false
	}
	switch facts.Tier {
	case tlsNamespaceTierPro, tlsNamespaceTierTeam:
		return 0, false, true
	case tlsNamespaceTierCommunity:
		if now.Before(facts.StandingGrantsEndTime) {
			return 0, false, true
		}
		return self.settings.CommunityPublishMaxLifetime, true, true
	}
	return 0, false, false
}

// See SocketNamespaceHooks: §13.9's table, as the file's header lists it.
func (self *TlsNamespaceHooks) ValidateListen(ctx context.Context, check *SocketListenCheck) error {
	if check == nil || check.Namespace != sidecar.SocketNamespaceTls || check.Registration == nil {
		return tlsListenRefused("not a tls/ entry")
	}
	port, host, ok := tlsListenNameParts(check.Name)
	if !ok {
		return tlsListenRefused("not a tls/<port>/<host> name")
	}
	appMode := check.Registration.AppMode
	if appMode != socketDefaultTlsAppMode && appMode != socketRawTlsAppMode {
		return tlsListenRefused("no tls/ app mode")
	}
	// client: a URnetwork-run client holds no sidecar (D-TLS-1)
	if check.SidecarId == nil || *check.SidecarId == (connect.Id{}) {
		return tlsListenRefused("a URnetwork-run client")
	}
	sidecarId := *check.SidecarId
	// port
	if !slices.Contains(self.settings.Ports, port) {
		return tlsListenRefused("a port tlsedge does not serve")
	}
	// host
	if sidecar.ProgramShareLabelReserved(host) {
		return self.validateProgramShare(ctx, check, sidecarId, host)
	}
	if sidecar.AssistantLabelReserved(host) {
		return self.validateAssistant(check, sidecarId, host)
	}
	if host == tlsNamespaceSystemHost {
		// §13.9's system publish keeps lines of its own, and no other port takes the host
		if check.Name != sidecar.SocketSystemPublishName {
			return tlsListenRefused("the system host on another port")
		}
		return self.validateSystemPublish(check, sidecarId)
	}
	if host == tlsNamespaceMcpHost {
		// the network's MCP enclave's own name, which no member, device or daemon publishes
		return self.validateMcpEnclavePublish(check, sidecarId, port)
	}
	screenHost, scope, scoped := strings.Cut(host, ".")
	if !scoped {
		screenHost = host
	} else if err := self.consentScope(check.NetworkId, scope, sidecarId); err != nil {
		return err
	}
	// grant, on the page's view
	if check.View == nil {
		return tlsListenRefused("no view")
	}
	if socketCommunityViewOf(check.View) {
		return self.validateCommunityListen(ctx, check, sidecarId, host, screenHost)
	}
	now := self.clock.Now()
	request := &SocketGateRequest{
		NetworkId:       check.NetworkId,
		CallerClientId:  check.ListenerClientId,
		CallerNetworkId: check.NetworkId,
		SubjectClientId: check.ListenerClientId,
		SidecarId:       &sidecarId,
		Name:            check.Name,
	}
	grant := check.View.PublishGrant(request, appMode, now)
	if grant == nil {
		return tlsListenRefused("no publish grant")
	}
	if !tlsPublishGrantShapeAllows(grant, appMode) {
		return tlsListenRefused("a publish grant of another shape")
	}
	// what the projection does not hold
	facts, loaded := self.facts(check.NetworkId, now)
	if !loaded {
		return fmt.Errorf("%w: no listen facts yet", ErrSocketListenUnavailable)
	}
	acmeOnly := tlsAcmeOnlyRegistration(check.Registration)
	if !acmeOnly {
		facts = self.certifiedFacts(ctx, check.NetworkId, sidecarId, host, facts, now)
	}
	if facts.hosted(sidecarId) {
		return tlsListenRefused("a URnetwork-run client")
	}
	if !facts.Verified {
		return tlsListenRefused("an unverified network")
	}
	// time box
	lifetimeCap, capped, known := self.publishLifetimeCap(facts, now)
	if !known {
		return tlsListenRefused("no publishing in the network's standing or tier")
	}
	if capped && (grant.ExpiresMs <= 0 || lifetimeCap < time.UnixMilli(grant.ExpiresMs).Sub(now)) {
		return tlsListenRefused("a publish grant past its time box")
	}
	// screen: the apex is the network's label or alias, screened when it was drawn or claimed
	if host != tlsNamespaceApexHost {
		if facts.ScopeLabelsLocal {
			// read while the network kept its own log: the projection's scopes are not in them
			return fmt.Errorf("%w: no scope labels in the listen facts yet", ErrSocketListenUnavailable)
		}
		if self.screen(check.NetworkId, facts, screenHost) != sidecar.ScreenVerdictAllow {
			return tlsListenRefused("a host the screen does not allow")
		}
	}
	// cert
	if !acmeOnly && !facts.Certified(sidecarId, host, now) {
		return tlsListenRefused("no unexpired certificate")
	}
	// 17.2.10's narrowing, which refuses only an acme-only entry left with no claim
	certifiedNames, acmeNames := self.narrow(ctx, check, sidecarId, host, facts, now)
	if acmeOnly && len(acmeNames) == 0 {
		return tlsListenRefused("an acme-tls/1-only registration holding no claim")
	}
	check.Registration.CertifiedNames, check.Registration.AcmeNames = certifiedNames, acmeNames
	return nil
}

// D-TLS-16's rows for a Community entry, past the client, port and host rows ValidateListen ran: the grant row passes
// the network's own sidecar client, which the Community view's MayListen let in and MayPublish allows; then network,
// the time box on the registration's stated expiry, screen, cert, 17.2.10's narrowing, and last tls_endpoints, the
// one row that reads the store.
func (self *TlsNamespaceHooks) validateCommunityListen(ctx context.Context, check *SocketListenCheck, sidecarId connect.Id, host string, screenHost string) error {
	now := self.clock.Now()
	request := &SocketGateRequest{
		NetworkId:       check.NetworkId,
		CallerClientId:  check.ListenerClientId,
		CallerNetworkId: check.NetworkId,
		SubjectClientId: check.ListenerClientId,
		SidecarId:       &sidecarId,
		Name:            check.Name,
	}
	if check.Listen == nil || !check.Listen.Allowed {
		return tlsListenRefused("no listen")
	}
	if publish := check.View.MayPublish(request, now); publish == nil || !publish.Allowed {
		return tlsListenRefused("no publish")
	}
	facts, loaded := self.facts(check.NetworkId, now)
	if !loaded {
		return fmt.Errorf("%w: no listen facts yet", ErrSocketListenUnavailable)
	}
	acmeOnly := tlsAcmeOnlyRegistration(check.Registration)
	if !acmeOnly {
		facts = self.certifiedFacts(ctx, check.NetworkId, sidecarId, host, facts, now)
	}
	if facts.hosted(sidecarId) {
		return tlsListenRefused("a URnetwork-run client")
	}
	if !facts.Verified {
		return tlsListenRefused("an unverified network")
	}
	// time box: the registration's stated expiry, never none, and the cap of the network's plan as on a projection: a
	// Pro network that keeps its own log has this view too, and nothing caps it
	lifetimeCap, capped, known := self.publishLifetimeCap(facts, now)
	if !known {
		return tlsListenRefused("no publishing in the network's standing or tier")
	}
	statedMillis := check.Registration.GrantExpireMillis
	if statedMillis <= now.UnixMilli() || capped && lifetimeCap < time.UnixMilli(statedMillis).Sub(now) {
		return tlsListenRefused("a registration past its time box")
	}
	if host != tlsNamespaceApexHost && self.screen(check.NetworkId, facts, screenHost) != sidecar.ScreenVerdictAllow {
		return tlsListenRefused("a host the screen does not allow")
	}
	if !acmeOnly && !facts.Certified(sidecarId, host, now) {
		return tlsListenRefused("no unexpired certificate")
	}
	certifiedNames, acmeNames := self.narrow(ctx, check, sidecarId, host, facts, now)
	if acmeOnly && len(acmeNames) == 0 {
		return tlsListenRefused("an acme-tls/1-only registration holding no claim")
	}
	if err := self.countEndpoints(ctx, check.NetworkId, check.Name, facts, now); err != nil {
		return err
	}
	check.Registration.CertifiedNames, check.Registration.AcmeNames = certifiedNames, acmeNames
	return nil
}

// Whether a Community tls/ lease's registration stated an expiry still ahead of now, the time box ValidateListen held
// it to at its last call (D-TLS-16): Find's step 7 refuses one whose expiry has come, as it refuses a run-out grant on
// Pro and Team, so no ticket is signed for a publish its listener said has ended. A lease that states none, which no
// Community registration passes with, is refused too.
func tlsCommunityStatedLive(listener *SocketStoreListener, now time.Time) bool {
	return listener.Registration != nil && now.UnixMilli() < listener.Registration.GrantExpireMillis
}

// The grant a Community tls/ ticket rests on (D-TLS-16; QD-1576, storage-plan-tls-grant-expiry's answer): no grant id,
// none reaching the service, and as its grant_expire_time_millis the expiry the listener's registration stated at its
// last call, which the store keeps with the lease, so the listener and the edge end the ticket's streams there and an
// edge's {svc_} pair lives no longer.
func tlsCommunityTicketGrant(listener *SocketStoreListener) *socketTicketGrant {
	grant := &socketTicketGrant{}
	if listener.Registration != nil && 0 < listener.Registration.GrantExpireMillis {
		grant.grantExpireMillis = uint64(listener.Registration.GrantExpireMillis)
	}
	return grant
}

// §20.7's tls_endpoints on Community (D-TLS-16, D-SOCK-19) for the entry name at now, against facts.TlsEndpoints,
// negative for none. A name that holds a live lease is a renewal and passes whatever the limit became. A new name is refused once
// the network's other endpoints are at or past limit: its other live tls/ names in the listing, the system publish's
// never counted, and the names this process passed as new within LiveNamesAdmitHold, whose page may not be written
// yet; one that passes is held in turn. A name that an own host of the network leads to (facts.TlsEndpointHostNames)
// takes its endpoint live or not, so it is counted as the held ones are. A count that does not read is a plan's, so it lets the name in, held as any
// other; for a standing's cap, which guards against abuse, it answers unavailable.
func (self *TlsNamespaceHooks) countEndpoints(ctx context.Context, networkId connect.Id, name string, facts *TlsListenFacts, now time.Time) error {
	limit := facts.TlsEndpoints
	unread := func(err error) error {
		switch facts.Standing {
		case sidecar.AbuseStandingStandard, sidecar.AbuseStandingTrusted:
			self.holdName(networkId, name, now)
			return nil
		}
		return err
	}
	if limit < 0 {
		return nil
	}
	liveNames := func() SocketLiveNames {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.liveNames
	}()
	if liveNames == nil {
		return tlsListenRefused("no endpoint count")
	}
	heldNames, held := self.heldNames(networkId, name, now)
	if held {
		// passed as new moments ago: it keeps the endpoint it holds while its page is written
		return nil
	}
	readCtx, cancel := context.WithTimeout(ctx, self.settings.LiveNamesReadTimeout)
	defer cancel()
	listeners, err := liveNames.ListListeners(readCtx, networkId, []byte(name))
	if err != nil {
		return unread(fmt.Errorf("%w: the endpoint's leases: %w", ErrSocketListenUnavailable, err))
	}
	if 0 < len(listeners) {
		return nil
	}
	for _, hostName := range facts.TlsEndpointHostNames {
		if hostName != name && !slices.Contains(heldNames, hostName) {
			heldNames = append(heldNames, hostName)
		}
	}
	// the held names are counted from memory, whether the listing holds them yet or not
	exclude := slices.Concat([]string{name, sidecar.SocketSystemPublishName}, heldNames)
	others, err := liveNames.CountLiveNames(readCtx, networkId, tlsNamespaceNamePrefix, exclude)
	if err != nil {
		return unread(fmt.Errorf("%w: the endpoint count: %w", ErrSocketListenUnavailable, err))
	}
	if limit <= int64(others)+int64(len(heldNames)) {
		refusal := sidecar.QuotaRefusal{LimitKey: sidecar.AclTlsEndpointsLimitKey, Limit: limit}
		if facts.TlsEndpointsRefusal != nil {
			refusal = *facts.TlsEndpointsRefusal
		}
		refusal.Used += int64(others) + int64(len(heldNames))
		return &SocketListenLimitError{Refusal: &refusal}
	}
	self.holdName(networkId, name, now)
	return nil
}

// The network's tls/ names this process holds at now other than name, sorted, and whether it holds name: each was
// passed as new within LiveNamesAdmitHold and its page's write has not been reported. Holds that ran out are
// dropped.
func (self *TlsNamespaceHooks) heldNames(networkId connect.Id, name string, now time.Time) (heldNames []string, held bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.networkEntries[networkId]
	if entry == nil {
		return nil, false
	}
	for heldName, holdTime := range entry.nameHoldTimes {
		switch {
		case self.settings.LiveNamesAdmitHold <= now.Sub(holdTime):
			delete(entry.nameHoldTimes, heldName)
		case heldName == name:
			held = true
		default:
			heldNames = append(heldNames, heldName)
		}
	}
	slices.Sort(heldNames)
	return heldNames, held
}

// Holds name's endpoint in the network from now, for LiveNamesAdmitHold. A network whose entry was let go of holds
// nothing: its next check reads its facts again first.
func (self *TlsNamespaceHooks) holdName(networkId connect.Id, name string, now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.networkEntries[networkId]
	if entry == nil {
		return
	}
	if entry.nameHoldTimes == nil {
		entry.nameHoldTimes = map[string]time.Time{}
	}
	entry.nameHoldTimes[name] = now
}

// Lets go of the hold on name's endpoint in the network, if this process holds one: its page was written, so the
// listing counts it from here, or its last lease went.
func (self *TlsNamespaceHooks) releaseName(networkId connect.Id, name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.networkEntries[networkId]; entry != nil {
		delete(entry.nameHoldTimes, name)
	}
}

// Gives the hooks the store Community's live tls/ names are read from, the engine's own SocketStore. nil, or never
// set, refuses every Community entry.
func (self *TlsNamespaceHooks) SetLiveNames(liveNames SocketLiveNames) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.liveNames = liveNames
}

// Gives the hooks the source a scope host's scope and consent are read from (TLS-M6-03): the sockets gate, which reads
// the network's Team scopes from its verified projection (SocketProjectionGate, SOCK-M6-01). nil, or never set,
// refuses every scope host.
func (self *TlsNamespaceHooks) SetScopeConsent(scopes SocketScopeConsent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.scopes = scopes
}

// Whether a scope host's scope stands in the network and, in a member scope, sidecarId is one of the member's
// consented devices (Q-TLS-3, owner decision 126): nil, a refusal, or ErrSocketListenUnavailable while the source
// cannot decide yet.
func (self *TlsNamespaceHooks) consentScope(networkId connect.Id, scope string, sidecarId connect.Id) error {
	scopes := func() SocketScopeConsent {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.scopes
	}()
	if scopes == nil {
		return tlsListenRefused("a scope host with no scope source")
	}
	err := scopes.ConsentListen(networkId, scope, &sidecarId)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrSocketListenUnavailable):
		return err
	}
	return tlsListenRefused("a scope the projection does not hold, or a device its member did not consent")
}

// 17.2.10's narrowing of the entry's two lists for sidecarId on owner: the certified names facts certify past now plus
// CertifiedMargin, and the ACME names whose claim facts hold at that very sequence. A claim above the one facts hold
// reads the facts again first, at most once a FactsRereadInterval a sidecar; a failed read narrows on what is held.
// Names keep the entry's order, and an empty list is nil.
func (self *TlsNamespaceHooks) narrow(ctx context.Context, check *SocketListenCheck, sidecarId connect.Id, owner string, facts *TlsListenFacts, now time.Time) ([]string, []*sidecar.SocketAcmeName) {
	registration := check.Registration
	if len(registration.CertifiedNames) == 0 && len(registration.AcmeNames) == 0 {
		return nil, nil
	}
	acmeClaims := facts.acmeClaims(sidecarId, owner)
	ahead := slices.ContainsFunc(registration.AcmeNames, func(acmeName *sidecar.SocketAcmeName) bool {
		return acmeName != nil && acmeClaims[acmeName.Name] < acmeName.ClaimSeq
	})
	if ahead && self.takeReread(check.NetworkId, sidecarId, now) {
		if err := self.load(ctx, check.NetworkId); err == nil {
			if fresh, loaded := self.loadedFacts(check.NetworkId); loaded {
				facts = fresh
				acmeClaims = facts.acmeClaims(sidecarId, owner)
			}
		}
	}
	customCertified := facts.customCertified(sidecarId, owner)
	var certifiedNames []string
	for _, name := range registration.CertifiedNames {
		if notAfter, found := customCertified[name]; found && now.Add(self.settings.CertifiedMargin).Before(notAfter) {
			certifiedNames = append(certifiedNames, name)
		}
	}
	var acmeNames []*sidecar.SocketAcmeName
	for _, acmeName := range registration.AcmeNames {
		if claimSeq, found := acmeClaims[acmeName.Name]; found && claimSeq == acmeName.ClaimSeq {
			acmeNames = append(acmeNames, &sidecar.SocketAcmeName{Name: acmeName.Name, ClaimSeq: acmeName.ClaimSeq})
		}
	}
	return certifiedNames, acmeNames
}

// facts, read again first where they show sidecarId no certificate for host. A device registers as soon as certs has
// issued its first, while its network's facts may be from before that, another listener's heartbeats keeping them, and
// a refusal ends the publish its person has just approved. Read on the registration path and rationed as narrow's read
// for a newer claim is; a read that fails, or one within the interval, answers facts.
func (self *TlsNamespaceHooks) certifiedFacts(ctx context.Context, networkId connect.Id, sidecarId connect.Id, host string, facts *TlsListenFacts, now time.Time) *TlsListenFacts {
	if facts.Certified(sidecarId, host, now) || !self.takeReread(networkId, sidecarId, now) {
		return facts
	}
	if err := self.load(ctx, networkId); err != nil {
		return facts
	}
	if fresh, loaded := self.loadedFacts(networkId); loaded {
		return fresh
	}
	return facts
}

// Whether the sidecar may read its network's facts again now, noting it if so: once a FactsRereadInterval.
func (self *TlsNamespaceHooks) takeReread(networkId connect.Id, sidecarId connect.Id, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	key := tlsListenRereadKey{networkId: networkId, sidecarId: sidecarId}
	if lastTime, found := self.sidecarRereadTimes[key]; found && now.Sub(lastTime) < self.settings.FactsRereadInterval {
		return false
	}
	// the rationing is soft state: past the networks' bound it starts again, which lets each sidecar one read more
	if self.settings.FactsMaxNetworkCount <= len(self.sidecarRereadTimes) {
		self.sidecarRereadTimes = map[tlsListenRereadKey]time.Time{}
	}
	self.sidecarRereadTimes[key] = now
	return true
}

// The network's facts as held now, asking nothing.
func (self *TlsNamespaceHooks) loadedFacts(networkId connect.Id) (*TlsListenFacts, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.networkEntries[networkId]
	if entry == nil || entry.facts == nil {
		return nil, false
	}
	return entry.facts, true
}

// §13.9's system publish lines, as the file's header lists them, for a sidecar's tls/443/mta-sts entry.
func (self *TlsNamespaceHooks) validateSystemPublish(check *SocketListenCheck, sidecarId connect.Id) error {
	if check.Listen == nil || !check.Listen.Allowed {
		return tlsListenRefused("no receiver's listen grant")
	}
	if check.Registration.AppMode != socketDefaultTlsAppMode {
		return tlsListenRefused("the system publish serves http")
	}
	now := self.clock.Now()
	facts, loaded := self.facts(check.NetworkId, now)
	if !loaded {
		return fmt.Errorf("%w: no listen facts yet", ErrSocketListenUnavailable)
	}
	switch {
	case facts.hosted(sidecarId):
		return tlsListenRefused("a URnetwork-run client")
	case !facts.Standing.Known() || facts.Standing == sidecar.AbuseStandingSuspended:
		return tlsListenRefused("no publishing in the network's standing")
	case !facts.Verified:
		return tlsListenRefused("an unverified network")
	case !facts.MailNetwork:
		return tlsListenRefused("a network with no mail")
	case !facts.Certified(sidecarId, tlsNamespaceApexHost, now):
		// @ rides the network's pair, which mta-sts.<net>.<root> does too
		return tlsListenRefused("no unexpired certificate for the network's pair")
	}
	// QD-2239 permits an exact policy certificate on this receiver only. Another publisher's leaf or a
	// TLS-ALPN claim can never turn into a system host. The issuer shortens this deadline at departure.
	// The receiver already subtracts CertifiedMargin from the physical leaf. The network's own alias has
	// one system host, mta-sts.<alias>.<root>, once this receiver's certificate names the alias's pair:
	// its policy is served there as the label's is (§15.5), and tlsedge's Find asks for it by that name.
	names := map[string]bool{}
	for _, row := range facts.CustomCertified {
		if row == nil || row.SidecarId != sidecarId || !now.Before(row.NotAfter) {
			continue
		}
		if row.Owner == TlsListenCustomNameAnyOwner {
			names[tlsNamespaceSystemHost+"."+row.Name] = true
			continue
		}
		if row.Owner != tlsNamespaceSystemHost {
			continue
		}
		domain, ok := strings.CutPrefix(row.Name, tlsNamespaceSystemHost+".")
		if _, err := sidecar.TlsCustomIdentifierSet(row.Name, nil); err == nil && ok && strings.Contains(domain, ".") {
			names[row.Name] = true
		}
	}
	var certified []string
	for _, name := range check.Registration.CertifiedNames {
		if names[name] {
			certified = append(certified, name)
			delete(names, name)
		}
	}
	check.Registration.CertifiedNames, check.Registration.AcmeNames = certified, nil
	return nil
}

// The network's MCP enclave's own name, tls/443/mcp (DESIGN-MCP.md §51.9; Q-AG-18, D-AG-15; AGENT-27): the one
// exception to §13.7's refusal of a daemon's MCP port and R-TLS-5's "no agent control panels", so it admits only a
// sidecar of the network's MCP enclave (TlsListenFacts.McpEnclaveSidecarIds), on 443, serving http through its own TLS
// front, in a network that publishes, holding an unexpired certificate whose key it made. Like the system publish it
// takes no publish grant, time box or screen, since the name is the system's, and no custom name or claim rides it.
// Every other sidecar's tls/<port>/mcp, a device's daemon's above all, is refused.
func (self *TlsNamespaceHooks) validateMcpEnclavePublish(check *SocketListenCheck, sidecarId connect.Id, port string) error {
	if port != tlsNamespaceMcpPort {
		return tlsListenRefused("the MCP enclave's name on another port")
	}
	if check.Registration.AppMode != socketDefaultTlsAppMode {
		return tlsListenRefused("the MCP enclave's name serves http")
	}
	now := self.clock.Now()
	facts, loaded := self.facts(check.NetworkId, now)
	if !loaded {
		return fmt.Errorf("%w: no listen facts yet", ErrSocketListenUnavailable)
	}
	switch {
	case !facts.mcpEnclave(sidecarId):
		return tlsListenRefused("the MCP enclave's name from a sidecar that is not the network's MCP enclave")
	case facts.hosted(sidecarId):
		return tlsListenRefused("a URnetwork-run client")
	case !facts.Standing.Known() || facts.Standing == sidecar.AbuseStandingSuspended:
		return tlsListenRefused("no publishing in the network's standing")
	case !facts.Certified(sidecarId, tlsNamespaceMcpHost, now):
		return tlsListenRefused("no unexpired certificate")
	}
	check.Registration.CertifiedNames, check.Registration.AcmeNames = nil, nil
	return nil
}

// See SocketNamespaceHooks: the name's page was written, so the listing holds its endpoint and the hold its first
// pass left on Community ends (countEndpoints). Nothing else follows a tls/ name's first listener.
func (self *TlsNamespaceHooks) FirstListen(networkId connect.Id, name string) {
	self.releaseName(networkId, name)
}

// See SocketNamespaceHooks: the name's endpoint is free, so any hold on it ends. Nothing else follows a tls/ name's
// last listener.
func (self *TlsNamespaceHooks) LastUnlisten(networkId connect.Id, name string) {
	self.releaseName(networkId, name)
}
