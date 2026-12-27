// config/<env>/dns.yml (§12.6): what the dns engine serves and how it answers. Roots are config, so
// changing the root needs no code (D-DNS-1): no code here names one, and recurd.dev is not one
// (X17). The API blocks, the edge role and each edge host's signer read this one file.
//
// §12.6 leaves three numbers open until real hosts give them (HANDOFF 9.10): signatures_per_second,
// tcp.connections_per_source and RRL's rate. Each is zero in DefaultDnsSettings, and Validate refuses
// a zero, because a silent default on a public NS is worse than refusing to start.

package dnsservice

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"

	"github.com/urnetwork/sidecar/pageorigin"
)

// R-DNS-7's bound on a negative TTL, in seconds: a requirement, so not a setting.
const dnsNegativeTtlMaxSeconds = 60

// The least a DNS message may be held to, by RFC 1035 and RFC 6891 §6.2.3.
const dnsMinimumMessageByteCount = 512

// The longest DNS label, by RFC 1035 §2.3.4.
const dnsLabelMaxByteCount = 63

// The value `any` holds: RFC 8482's minimal answer, the only mode §12.6 names.
const DnsAnyMinimal = "minimal"

// The value `client_subnet` holds: RFC 7871's option is never echoed or stored (dns-2).
const DnsClientSubnetIgnore = "ignore"

// The classes RRL counts apart (§12.6), which metrics.go's labels share.
const (
	DnsRrlClassAnswer = "answer"
	DnsRrlClassDenial = "denial"
	DnsRrlClassError  = "error"
)

// A dns.yml that cannot be served from. The wrapping error names the field.
var ErrDnsSettingsRefused = errors.New("dns.yml refused")

// §12.6's sketch, field for field. Safe to read concurrently once loaded, and never changed after.
type DnsSettings struct {
	// The site's and the outside monitor's validating resolvers on the
	// private network. Leave empty until both are provisioned.
	MailValidators []string `yaml:"mail_validators"`
	// Every root served, canonical once loaded: lowercase, fully qualified. A list, so changing the
	// root needs no code (D-DNS-1). None may sit inside another, since each is one zone with no cut.
	Roots []string `yaml:"roots"`
	// The reverse zones HE delegates for the sending addresses (M9, R-DNS-9, owner decision 124),
	// answered unsigned with each covered address's PTR from SendingAddresses (reverse.go). None by
	// default, so no PTR is served until HE's delegation and its zone names arrive.
	Reverse DnsReverseSettings `yaml:"reverse"`
	// Team customers' delegated _domainkey.<domain> zones (v1, §14.6; plan reading 17), answered
	// unsigned from the delegations the zone's rows carry (delegated.go). Off by default.
	Delegated DnsDelegatedSettings `yaml:"delegated"`
	// smtpedge.yml's sending addresses with their HELO names (§14.6, owner decision 124), which the
	// host sets beside dns.yml through SetSendingAddresses: _spf.<root> lists them and each reverse
	// zone answers the PTRs of those it covers. Never read from dns.yml. None: _spf sends from nowhere
	// and no PTR answers.
	SendingAddresses []DnsSendingAddress `yaml:"-"`
	// The most bytes one TXT character-string holds: RFC 1035 §3.3's 255, what its one length octet
	// counts. A format limit, so no dns.yml key: _spf.<root>'s text splits at it (DnsSpfRdata).
	TxtStringMaxByteCount int `yaml:"-"`
	// The NS host labels under each root, one for each dns edge host.
	Ns []string `yaml:"ns"`
	// §12.6's TTLs (D-DNS-4).
	Ttl DnsTtlSettings `yaml:"ttl"`
	// Response-rate limiting, as DNS-M5-05 keys it.
	Rrl DnsRrlSettings `yaml:"rrl"`
	// The fresh signatures a host's signer makes for answers in a second, cached answers aside (§12.6's
	// "<cap per host>"; owner decision 809): the signer's bucket shared by every connect block on the
	// host, or, with signer.socket empty, the bucket of the one edge that signs in its own process.
	// Left unset by §12.6. A file that does not set it above zero is refused.
	SignaturesPerSecond int `yaml:"signatures_per_second"`
	// The host's signer, dnssigner, which alone holds the current ZSK and signs for its host's connect
	// blocks over a local socket (owner decision 809, §19.5's W12). Not in the sketch.
	Signer DnsSignerSettings `yaml:"signer"`
	// The largest UDP answer in bytes, and what the OPT record offers: 1232 fits a 1280-byte IPv6 MTU
	// with no fragment. At least 512.
	EdnsUdpSize int `yaml:"edns_udp_size"`
	// How ANY is answered: DnsAnyMinimal, the only value.
	Any string `yaml:"any"`
	// What becomes of a client subnet option: DnsClientSubnetIgnore, the only value.
	ClientSubnet string `yaml:"client_subnet"`
	// TCP 53, as DNS-M5-05 bounds it.
	Tcp DnsTcpSettings `yaml:"tcp"`
	// The most CNAME records one answer follows inside the root before it stops and leaves the rest
	// to the resolver, which bounds a loop and the answer's size. Not in the sketch, which names no
	// bound. At least 1.
	CnameChainMaxCount int `yaml:"cname_chain_max_count"`
	// How online signatures are timed and cached (DNS-M5-04). Not in the sketch, which says only that
	// RRSIG lifetimes are settings.
	Signing DnsSigningSettings `yaml:"signing"`
	// How dnsedge reads its sockets and drains (DNS-M5-05). Not in the sketch.
	Edge DnsEdgeSettings `yaml:"edge"`
	// How dnsedge probes the lb interfaces (DNS-M5-07). Not in the sketch, whose prose gives the
	// interval, the ports and the failures these default to.
	Probe DnsProbeSettings `yaml:"probe"`
	// How dnsedge follows the feed and keeps its local snapshot (DNS-M5-06). Not in the sketch.
	Feed DnsFeedSettings `yaml:"feed"`
	// How the API block holds, reads and bounds its routes (DNS-M5-08). Not in the sketch.
	Api DnsApiSettings `yaml:"api"`
	// How a ceremony lays out the DNSKEY windows and the API block releases them (DNS-M5-19). Not in
	// the sketch, whose prose gives the 14 days and the 7 d the monitor holds.
	Keys DnsKeySettings `yaml:"keys"`
	// How §12.6's restore step waits for the NS and their diffs (DNS-M5-15). Not in the sketch.
	Restore DnsRestoreSettings `yaml:"restore"`
	// Each root's own records (§12.7's <root> set, plan reading 19), by root, which the API block
	// reconciles through §12.6's write path at start (DNS-M5-11). Not in the sketch, which gives
	// <root>'s records no route. A root with none keeps no records of its own, so its edges serve
	// nothing until it has an SOA.
	RootRecords map[string]*DnsRootRecordSettings `yaml:"root_records"`
	// Each root's KSK DNSKEYs, one presentation-form RDATA each: the trust anchors an edge's SelfCheck
	// holds a released window to (§12.6's Keys), which the monitor validates against too. Public keys,
	// so config and not secret_files. An edge whose root has none serves nothing.
	TrustAnchors map[string][]string `yaml:"trust_anchors"`
	// §12.7's caps on a user RRset (D-DNS-7), which the record API holds every write to. Not in the
	// sketch, whose table gives the values these default to.
	UserRecords DnsUserRecordSettings `yaml:"user_records"`
	// How POST caa-canary bounds a strong-mode probe's canary (§12.8; DNS-M6-05). Not in the sketch.
	CaaCanary DnsCaaCanarySettings `yaml:"caa_canary"`
	// How the block judges the custom-host map's reports and route probes (§13.4; DNS-M6-03). Not in the
	// sketch, whose prose gives the windows these default to.
	Map DnsMapSettings `yaml:"map"`
	// The roots whose DS the registrar publishes (D-DNS-5; DNS-M7-04), canonical once loaded. The DS
	// itself is external: a person publishes it once the monitor reports the root's 30 clean canary days,
	// then lists the root here, and from then on the monitor's public resolvers must validate its canary
	// rather than only hold it. Each must be a root with trust_anchors, since a DS names a KSK. Empty, the
	// default, is none: validators treat every root as insecure, so a signing fault harms no one.
	DsPublished []string `yaml:"ds_published"`
	// The SOA timers every zone here publishes, roots and the unsigned reverse and delegated zones
	// alike. Not in the sketch.
	Soa DnsSoaSettings `yaml:"soa"`
	// Every network zone's mcp.<label>.<root>, the MCP enclave's name (DESIGN-MCP.md §51.10, §51.22; R-AG-19,
	// D-AG-25): its HTTPS record, part of the zone's system set from the zone's creation, before any enclave. Not in
	// §12's sketch, which publishes no HTTPS record (§12.7 as DESIGN-MCP.md's change item 34 amends it).
	McpEnclave DnsMcpEnclaveSettings `yaml:"mcp_enclave"`
}

// What mcp.<label>.<root>'s HTTPS record carries. With no config list, the default, no zone publishes the record:
// G-ECH-enclave is closed until the owner makes and checks the enclave key set and lists it here.
type DnsMcpEnclaveSettings struct {
	// The enclave key set's ECH config list (connect/ECH.md's echctl, public name mcp.bringyour.com), standard
	// base64, "" for none.
	EchConfigList string `yaml:"ech_config_list"`
	// The record's alpn, h2 then http/1.1.
	Alpn []string `yaml:"alpn"`
}

// The record's SVCB presentation, priority 1 and target ., or "" when the settings publish none.
func (self *DnsMcpEnclaveSettings) HttpsRdata() string {
	if self.EchConfigList == "" {
		return ""
	}
	return fmt.Sprintf(`1 . alpn="%s" ech="%s"`, strings.Join(self.Alpn, ","), self.EchConfigList)
}

// The settings' own rules: a config list in standard base64 that parses as a record, with an alpn.
func (self *DnsMcpEnclaveSettings) Validate() error {
	if self.EchConfigList == "" {
		return nil
	}
	if _, err := base64.StdEncoding.DecodeString(self.EchConfigList); err != nil {
		return fmt.Errorf("mcp_enclave.ech_config_list is not base64: %w", err)
	}
	if len(self.Alpn) == 0 {
		return errors.New("mcp_enclave.alpn is empty")
	}
	if _, err := dns.NewRR("mcp.example. 60 IN HTTPS " + self.HttpsRdata()); err != nil {
		return fmt.Errorf("mcp_enclave's record does not parse: %w", err)
	}
	return nil
}

// An SOA's REFRESH, RETRY and EXPIRE, in seconds. No zone here is transferred (§12.6), so no secondary
// reads them; the defaults are RFC 1912 §2.2's, so a checker that reads them finds sane values. Each must
// be positive, with RETRY below REFRESH and EXPIRE above both.
type DnsSoaSettings struct {
	RefreshSeconds uint32 `yaml:"refresh_s"`
	RetrySeconds   uint32 `yaml:"retry_s"`
	ExpireSeconds  uint32 `yaml:"expire_s"`
}

// Whether the timers are in range and in order.
func (self *DnsSoaSettings) validate() error {
	switch {
	case self.RetrySeconds == 0 || self.RefreshSeconds <= self.RetrySeconds:
		return errors.New("retry_s is not positive and below refresh_s")
	case self.ExpireSeconds <= self.RefreshSeconds || dnsTtlMaxSeconds < self.ExpireSeconds:
		return errors.New("expire_s is not above refresh_s and a TTL")
	}
	return nil
}

// Whether the registrar publishes root's DS, root canonical.
func (self *DnsSettings) DsPublishedFor(root string) bool {
	return slices.Contains(self.DsPublished, root)
}

// One root's own records (§12.4, §12.7, §13.8, §14.6): what DnsReconcileRootRecords writes at <root>,
// its NS and glue, _dmarc, _psl and _spf. Every value is config, so no code names a platform host.
type DnsRootRecordSettings struct {
	// The SOA's RNAME, a mailbox as a name. Empty takes hostmaster.<root>.
	SoaRname string `yaml:"soa_rname"`
	// §13.8's CAA set at <root>, each a CAA RDATA such as 0 issue "ca.example; accounturi=...":
	// TlsRootCaaRecords' output (TLS-M5-16). Empty publishes 0 issue ";" and 0 issuewild ";", so no CA
	// issues under the root until the set is configured: the closed direction.
	Caa []string `yaml:"caa"`
	// The CAA iodef URL, mailto: or https:. Empty adds none.
	Iodef string `yaml:"iodef"`
	// @ MX 10's target, the report and role-mail host (D-SMTP-19, owner decision 124). Empty publishes
	// a null MX (RFC 7505), so mail to <root> is refused rather than sent anywhere unset.
	ReportMx string `yaml:"report_mx"`
	// @ A and AAAA, answered from the healthy lb interfaces, where a platform certificate redirects to
	// ur.io (§13.4).
	ApexEdge bool `yaml:"apex_edge"`
	// _dmarc gains psd=y once company mail has left the root (§12.4 step 4).
	CompanyMailLeft bool `yaml:"company_mail_left"`
	// _psl's TXT value, the Public Suffix List's proof (§12.4). Empty publishes no _psl.
	Psl string `yaml:"psl"`
	// Each NS label's glue addresses, which arrive with the dns edge hosts. An NS with none has no glue.
	Glue map[string][]string `yaml:"glue"`
}

// §12.7's user-record table, as caps (D-DNS-7): what a user is told at the write. Format limits of the
// table, so each default is the table's value and a deployment changes none on one block alone.
type DnsUserRecordSettings struct {
	// The most A or AAAA records one RRset holds: §12.7's 8. Also a direct MX's addresses of a family.
	// Must be positive.
	AddressMaxCount int `yaml:"address_max_count"`
	// The most exchanges one MX RRset holds: §12.7's 4. Must be positive.
	MxMaxCount int `yaml:"mx_max_count"`
	// The most bytes of text one TXT RRset holds, every string together: §12.7's 1024. Must be positive.
	TxtMaxByteCount int `yaml:"txt_max_bytes"`
	// The most bytes of text the whole TXT RRset at a zone's apex holds, the system's records with a network's own:
	// §12.7's 1,000, so the set with its signature stays under the edge's 1,232 (§15.9.1). Must be positive.
	ApexTxtMaxByteCount int `yaml:"apex_txt_max_bytes"`
}

// §12.7's table's values.
func DefaultDnsUserRecordSettings() *DnsUserRecordSettings {
	return &DnsUserRecordSettings{
		AddressMaxCount:     8,
		MxMaxCount:          4,
		TxtMaxByteCount:     1024,
		ApexTxtMaxByteCount: 1000,
	}
}

// Whether every cap is positive.
func (self *DnsUserRecordSettings) validate() error {
	switch {
	case self.AddressMaxCount <= 0:
		return errors.New("address_max_count is not positive")
	case self.MxMaxCount <= 0:
		return errors.New("mx_max_count is not positive")
	case self.TxtMaxByteCount <= 0:
		return errors.New("txt_max_bytes is not positive")
	case self.ApexTxtMaxByteCount <= 0:
		return errors.New("apex_txt_max_bytes is not positive")
	}
	return nil
}

// How POST caa-canary bounds a canary (§12.8's CAA probe; DNS-M6-05).
type DnsCaaCanarySettings struct {
	// The most records of the walk's effective set a canary copies: far above any customer's pin, so a
	// bound on work and never one a probe meets. Must be positive.
	RecordMaxCount int `yaml:"record_max_count"`
	// The most bytes a request body may hold. Must be positive.
	RequestMaxByteCount int `yaml:"request_max_bytes"`
}

// How the block holds the map's long-poll and judges currency, readiness and map-stale (§13.4; DNS-M6-03), in
// seconds but for the bounds. The model reads the same values from the same dns.yml for GET /network/dns.
type DnsMapSettings struct {
	// How long GET custom-host-map holds a poll whose applied version is the newest: §12.8's 25. Must be
	// positive and below the lb's api.lb_proxy_read_timeout_s.
	HoldSeconds int `yaml:"hold_s"`
	// How often a held poll reads the map again, since a change to the active rows raises no wake. Must be
	// positive.
	HoldPollSeconds int `yaml:"hold_poll_s"`
	// An interface whose lbmap has neither polled nor reported this long has loaded no version: §13.4's 2 min.
	// Must be positive.
	PollSilenceSeconds int `yaml:"poll_silence_s"`
	// How long an edge's passing probe of the reported version's probe name counts: §13.4's 2 min. Must be
	// positive.
	ProbeFreshSeconds int `yaml:"probe_fresh_s"`
	// A version this old must be current on an interface, else it is map-stale: §13.4's 20 min. Must be
	// positive.
	StaleAfterSeconds int `yaml:"stale_after_s"`
	// The most bytes a POST custom-host-map/applied body may hold. Must be positive.
	ReportMaxByteCount int `yaml:"report_max_bytes"`
	// The most hosts a report's added or dropped list may name, and the most dropped hosts kept for a
	// restore's list. Must be positive.
	ReportHostMaxCount int `yaml:"report_hosts"`
	// The most bytes a POST route-probes body may hold. Must be positive.
	ProbesMaxByteCount int `yaml:"probes_max_bytes"`
}

// Whether every window and bound is positive and the hold stays under the lb's read timeout.
func (self *DnsMapSettings) validate(lbProxyReadTimeoutSeconds int) error {
	switch {
	case self.HoldSeconds <= 0 || lbProxyReadTimeoutSeconds <= self.HoldSeconds:
		return fmt.Errorf("hold_s is not positive and under the lb's %d s", lbProxyReadTimeoutSeconds)
	case self.HoldPollSeconds <= 0:
		return errors.New("hold_poll_s is not positive")
	case self.PollSilenceSeconds <= 0:
		return errors.New("poll_silence_s is not positive")
	case self.ProbeFreshSeconds <= 0:
		return errors.New("probe_fresh_s is not positive")
	case self.StaleAfterSeconds <= 0:
		return errors.New("stale_after_s is not positive")
	case self.ReportMaxByteCount <= 0:
		return errors.New("report_max_bytes is not positive")
	case self.ReportHostMaxCount <= 0:
		return errors.New("report_hosts is not positive")
	case self.ProbesMaxByteCount <= 0:
		return errors.New("probes_max_bytes is not positive")
	}
	return nil
}

// How the API block holds, reads and bounds its routes (DNS-M5-08, §12.8).
type DnsApiSettings struct {
	// Seconds GET journal holds a poll with nothing new: §12.6's 25. Must be positive and below the
	// lb's 30 s proxy_read_timeout.
	JournalHoldSeconds int `yaml:"journal_hold_s"`
	// Seconds GET ready holds while a running NS is behind: §12.8's 25, under the same bound.
	ReadyHoldSeconds int `yaml:"ready_hold_s"`
	// The most journal rows one answer carries; an edge asks again for the rest. Must be positive.
	RowLimit int `yaml:"row_limit"`
	// Seconds at least between two rounds of SOA reads of one root's NS, however many requests wait.
	// Must be positive.
	SoaReadIntervalSeconds int `yaml:"soa_read_interval_s"`
	// Seconds one SOA read may take before its NS reads as not answering. Must be positive.
	SoaReadTimeoutSeconds int `yaml:"soa_read_timeout_s"`
	// Seconds a canary verdict counts: plan-DNS-canary-route-state's 180. Must be positive.
	CanaryFreshSeconds int `yaml:"canary_fresh_s"`
	// The most bytes a POST reload-diff body may hold: an (owner, type) a changed RRset, for a whole
	// zone after a restore. Must be positive.
	DiffMaxByteCount int `yaml:"diff_max_bytes"`
	// The most bytes an edge reads of one journal answer. Must hold row_limit rows of the largest
	// RRset: at least 64 KiB, and the default is far above.
	AnswerMaxByteCount int `yaml:"answer_max_bytes"`
	// Seconds between the block's reads of every root's dns_root row, which Ready reports. Must be
	// positive.
	StoreProbeSeconds int `yaml:"store_probe_s"`
	// Seconds one probe read may take. Must be positive.
	StoreTimeoutSeconds int `yaml:"store_timeout_s"`
	// Seconds Drain waits for holds it ended to answer. Zero waits for none.
	DrainSeconds int `yaml:"drain_s"`
	// The lb's proxy_read_timeout on the block (warp's config), in seconds, which every long-poll's hold
	// stays under. Must be positive.
	LbProxyReadTimeoutSeconds int `yaml:"lb_proxy_read_timeout_s"`
	// The most bytes a POST /dns/records body may hold (DNS-M5-12): far above any write §12.7's caps let
	// a zone hold. Must be positive.
	RecordsRequestMaxByteCount int `yaml:"records_request_max_bytes"`
	// The page origins whose browsers may read the answers of GET /dns/zone and POST /dns/key-record, which a page's
	// mail needs (package pageorigin; §18.8): ur.io's key origin, https://sidecar.ur.io, exactly. None unless an
	// environment names one.
	BrowserOrigins []string `yaml:"browser_origins"`
	// The most bytes a POST acme-challenge body may hold: a name and two digests, many times over. Must
	// be positive.
	ChallengeRequestMaxByteCount int `yaml:"challenge_request_max_bytes"`
	// Seconds a block's posted report counts toward readiness, the restore step and the edge listing
	// (QD-1458's sixth answer; owner decision 808): an older report names no served serial, so the NS
	// behind it reads as not answering. Three of the blocks' 10 s rounds. Must be positive.
	EdgeReportFreshSeconds int `yaml:"edge_report_fresh_s"`
	// Seconds the API keeps a block's last report after it came (api_edges.go): while kept and not fresh
	// the block reads as silent, so an NS behind it does not answer and the monitor warns of it after its
	// 10 minutes; past this the block is forgotten, as one retired for good is, and counts nowhere. An
	// hour, so a block silent that long has warned for most of it. Above edge_report_fresh_s.
	EdgeReportKeepSeconds int `yaml:"edge_report_keep_s"`
}

// The DNSKEY windows (§12.6's Keys, D-DNS-5; DNS-M5-19), in seconds but for the TTL. A window serves from
// its inception plus release_delay_s until the next window's release, so the served one always has at
// least window_s - step_s - release_delay_s left, which must exceed min_left_s: the monitor pages at 7 d
// (DNS-M5-17), and release reports a gap before it would.
type DnsKeySettings struct {
	// How long a window's signatures are valid: D-DNS-5's 14 days, so a leaked ZSK's forgeries end at
	// most this long after the last window naming it was released. Must be positive.
	WindowSeconds int `yaml:"window_s"`
	// How far apart two windows start. Six days leaves the served window 8 d less release_delay_s at
	// the switch. Must be positive.
	StepSeconds int `yaml:"step_s"`
	// How long after its inception a window is released, so a validator whose clock runs this far slow
	// still accepts its signatures. Zero releases it at its inception.
	ReleaseDelaySeconds int `yaml:"release_delay_s"`
	// The least the served window may have left: §12.6's 7 d, which the monitor checks. Must be
	// positive.
	MinLeftSeconds int `yaml:"min_left_s"`
	// The DNSKEY RRset's TTL, which the KSK signs into each window. Must be positive.
	DnskeyTtl uint32 `yaml:"dnskey_ttl"`
}

// How the restore step waits (DNS-M5-15, §12.6), in seconds. SOA reads take api.soa_read_timeout_s.
type DnsRestoreSettings struct {
	// Between two rounds of SOA reads, or reads of the posted diffs, while the step waits for the
	// running NS to serve restore_serial and post their diffs. Must be positive.
	PollSeconds int `yaml:"poll_s"`
	// How long the step waits, once every running NS serves restore_serial, for a diff from each before
	// it lists what came; a rerun lists what comes later. An edge posts its diff as it reloads, retrying
	// from feed.retry_min_s. Zero lists at once.
	DiffWaitSeconds int `yaml:"diff_wait_s"`
	// How long the step waits, once restoring is clear, for every lb interface to report the custom-host map's
	// restored version before it lists the hosts their reports add or drop (DNS-M6-07); a rerun lists what comes
	// later. lbmap loads a new version within §13.4's 15 min, so 20 min by default. Zero lists at once.
	MapWaitSeconds int `yaml:"map_wait_s"`
}

// How dnsedge follows the feed and keeps its local snapshot (DNS-M5-06).
type DnsFeedSettings struct {
	// Seconds the first wait after a failed poll, reload or apply takes, doubling to retry_max_s. Must
	// be positive.
	RetryMinSeconds int `yaml:"retry_min_s"`
	// The longest that wait grows to. At least retry_min_s.
	RetryMaxSeconds int `yaml:"retry_max_s"`
	// Seconds at least between the starts of two polls that both came back with nothing, so a block
	// that answers at once cannot make the loop spin. A block holds each poll up to 25 s first. Must
	// be positive.
	EmptyPollSeconds int `yaml:"empty_poll_s"`
	// Seconds the local snapshot's writer waits after a change before it writes, so a burst of rows
	// costs one write of the zone; a restart within it serves a view that much older until the feed
	// catches it up. A reload's view is written at once. Must be positive.
	SnapshotWriteSeconds int `yaml:"snapshot_write_s"`
	// Seconds a replaced snapshot older than restore_serial is kept for its diff: dns-1's 24 h. Must be
	// positive.
	ReplacedKeepSeconds int `yaml:"replaced_keep_s"`
}

// When an RRSIG made online is valid, and how long one is cached (§12.6's Signing). Seconds. A cached
// signature serves while it has refresh_s left, and none outlives the released DNSKEY window, so a
// leaked ZSK's forgeries end with its windows (§12.6's runbook).
type DnsSigningSettings struct {
	// How long a fresh RRSIG stays valid, before jitter and the window's end cut it. Four days keeps
	// a signature valid past ns's one-day TTL, the longest here, with a day to spare. Must exceed
	// refresh_s plus jitter_s, so a fresh signature never needs refreshing at once.
	LifetimeSeconds int `yaml:"lifetime_s"`
	// How far before now an inception sits, so a validator whose clock runs slow still accepts a
	// fresh signature. Zero puts the inception at now.
	InceptionOffsetSeconds int `yaml:"inception_offset_s"`
	// The most a lifetime is cut at random, so signatures cached together expire apart and their
	// refreshes do not land in one second of the cap. Zero cuts none.
	JitterSeconds int `yaml:"jitter_s"`
	// A cached signature with less than this left is made again. Above the longest TTL, so a
	// resolver can keep an answer and its signature for the whole TTL. Must be positive.
	RefreshSeconds int `yaml:"refresh_s"`
	// The most signatures the cache holds, the least recently used going first. About 400 bytes an
	// entry. Must be positive.
	CacheEntryCount int `yaml:"cache_entries"`
	// The most signatures over compact NXDOMAIN-style denials' NSECs the cache keeps, apart from
	// cache_entries and the least recently used going first (QD-1458's third answer): each denies a name
	// that does not exist, so a flood of random names fills only these and never evicts a real name's
	// signature. Must be positive.
	DenialCacheEntryCount int `yaml:"denial_cache_entries"`
}

// The host's signer and an edge's client of it (owner decision 809; QD-1458's second and fourteenth
// answers). The service reads the socket, the timeout, the bounds and check_per_second; an edge reads
// the socket, the timeout, the pool and the backoff.
type DnsSignerSettings struct {
	// The signer's unix socket, in warp's run mount (§19.5's W12): /srv/warp/run/dnssigner.sock on an
	// edge host. Empty signs in each edge's own process with the ZSK it was given, as harnesses and local
	// runs do. Set, an absolute path.
	Socket string `yaml:"socket"`
	// Milliseconds one call may take, a dial and the answer included, before the edge reads the signer
	// as down, and the most the signer spends reading one request or writing its answer. A local socket
	// answers in well under one; a signer this slow is no better than a dead one. Must be positive.
	TimeoutMilliseconds int `yaml:"timeout_ms"`
	// Connections an edge's client holds to the signer at most, each carrying one call at a time, a call
	// past them waiting for one under timeout_ms. Must be positive.
	ConnectionCount int `yaml:"connections"`
	// Fresh signatures the signer makes for self-checks in a second, apart from signatures_per_second's
	// answers, so a flood of queries never stalls a zone build and builds never starve answers. One
	// self-check signs about 35 RRsets. Must be positive.
	CheckPerSecond int `yaml:"check_per_second"`
	// Milliseconds an edge's client waits before it tries a signer that failed again, doubling with
	// each failure to retry_max_ms. Calls meanwhile fail at once, as the signer being down. Must be
	// positive.
	RetryMinMilliseconds int `yaml:"retry_min_ms"`
	// The longest that wait grows to. At least retry_min_ms.
	RetryMaxMilliseconds int `yaml:"retry_max_ms"`
	// Seconds between an edge's reads of the signer's key while it answers, so a new key, or a signer
	// gone silent, shows within this long though nothing asks for a signature. Must be positive.
	KeyPollSeconds int `yaml:"key_poll_s"`
	// The most bytes one request or answer body may hold: a sign request carries at most one answer's
	// RRsets, a DNS message's worth, in base64. Must hold two DNS messages, 131070 bytes.
	MessageMaxByteCount int `yaml:"message_max_bytes"`
	// Seconds the signer keeps an idle connection of an edge's open. Must be positive.
	IdleTimeoutSeconds int `yaml:"idle_timeout_s"`
}

// Whether every bound is positive and the backoff grows.
func (self *DnsSignerSettings) validate() error {
	switch {
	case self.Socket != "" && !filepath.IsAbs(self.Socket):
		return fmt.Errorf("socket %q is not an absolute path", self.Socket)
	case self.TimeoutMilliseconds <= 0:
		return errors.New("timeout_ms is not positive")
	case self.ConnectionCount <= 0:
		return errors.New("connections is not positive")
	case self.CheckPerSecond <= 0:
		return errors.New("check_per_second is not positive")
	case self.RetryMinMilliseconds <= 0:
		return errors.New("retry_min_ms is not positive")
	case self.RetryMaxMilliseconds < self.RetryMinMilliseconds:
		return errors.New("retry_max_ms is below retry_min_ms")
	case self.KeyPollSeconds <= 0:
		return errors.New("key_poll_s is not positive")
	case self.MessageMaxByteCount < 2*dns.MaxMsgSize:
		return fmt.Errorf("message_max_bytes is below %d", 2*dns.MaxMsgSize)
	case self.IdleTimeoutSeconds <= 0:
		return errors.New("idle_timeout_s is not positive")
	}
	return nil
}

// Seconds, each as §12.6 gives it: short enough for ACME, failover and takedown (D-DNS-4). None may
// be zero.
type DnsTtlSettings struct {
	// _acme-challenge TXT, inside R-DNS-7's 60 s.
	Challenge uint32 `yaml:"challenge"`
	// canary.<root> TXT, plan-DNS-canary-route-state's 60, so a resolver never holds one past a minute.
	Canary uint32 `yaml:"canary"`
	// A and AAAA at *, @ and each copy: the longest a health drop stays cached.
	Edge uint32 `yaml:"edge"`
	// MX at @, *, b and each copy.
	Mx uint32 `yaml:"mx"`
	// A and AAAA at mx.
	MxHost uint32 `yaml:"mx_host"`
	// TLSA at _25._tcp.mx.
	Tlsa uint32 `yaml:"tlsa"`
	// _mta-sts, _smtp._tls and _dmarc TXT.
	MailPolicy uint32 `yaml:"mail_policy"`
	// CAA at <root>.
	Caa uint32 `yaml:"caa"`
	// A user record that names no TTL of its own.
	User uint32 `yaml:"user"`
	// The least and most a user record may name, in that order.
	UserRange [2]uint32 `yaml:"user_range"`
	// The SOA's MINIMUM, which bounds a denial's TTL. R-DNS-7 holds it to at most 60.
	SoaMinimum uint32 `yaml:"soa_minimum"`
	// NS at <root>.
	Ns uint32 `yaml:"ns"`
	// ns1's and ns2's A and AAAA (owner decision 810): an hour, so a resolver that took a replaced NS's
	// address from the zone moves within an hour of the change, while the NS set keeps ns.
	NsHost uint32 `yaml:"ns_host"`
	// PTR in the reverse zones.
	Ptr uint32 `yaml:"ptr"`
}

// §12.6's rrl block. RRL buckets resolvers, so these key by prefix and never by address.
type DnsRrlSettings struct {
	// IPv4 addresses sharing a bucket, as a prefix length from 1 to 32.
	Ipv4Prefix int `yaml:"ipv4_prefix"`
	// IPv6 addresses sharing a bucket, as a prefix length from 1 to 128.
	Ipv6Prefix int `yaml:"ipv6_prefix"`
	// Every Nth dropped answer goes out as TC=1, so a real resolver retries on TCP. 2 by §12.6. Zero
	// sends none.
	Slip int `yaml:"slip"`
	// What is limited, of DnsRrlClassAnswer, DnsRrlClassDenial and DnsRrlClassError.
	Classes []string `yaml:"classes"`
	// Responses a bucket sends per second in one class. Left unset by §12.6, whose sketch names no
	// rate. A file that does not set it above zero is refused.
	ResponsesPerSecond int `yaml:"responses_per_second"`
	// Seconds' worth of responses a bucket may owe, so a prefix that floods stays limited this long
	// after it stops, and how long an idle bucket is kept. BIND's default. Not in the sketch. Zero owes
	// nothing, so a flood is limited only while it lasts.
	WindowSeconds int `yaml:"window_s"`
	// The most buckets held, the least recently used dropped first, so a spoofed spread of prefixes
	// costs bounded memory: about 150 bytes a bucket. Not in the sketch. Must be positive.
	BucketCount int `yaml:"buckets"`
}

// §12.6's tcp block.
type DnsTcpSettings struct {
	// Open connections one source may hold. Left unset by §12.6. A file that does not set it above
	// zero is refused.
	ConnectionsPerSource int `yaml:"connections_per_source"`
	// Seconds a connection may sit silent before the edge closes it. Must be above zero.
	IdleTimeoutSeconds int `yaml:"idle_timeout_s"`
	// The most connections an edge holds at once from every source together, so many sources cannot
	// hold every descriptor. Not in the sketch. Must be positive.
	ConnectionCount int `yaml:"connections"`
}

// How dnsedge probes the lb interfaces (DNS-M5-07, DNS-M7-01, §12.6, §13.4).
type DnsProbeSettings struct {
	// Seconds between rounds: owner decision 34's 10. Must be positive.
	IntervalSeconds int `yaml:"interval_s"`
	// Seconds one probe may take, dial to tlsedge's alert or to a router's greeting's last line,
	// before it fails. Must be positive and below interval_s, so a round ends before the next is due.
	TimeoutSeconds int `yaml:"timeout_s"`
	// Consecutive failures on any one port that drop an address: reading 7's 3. At least 1.
	FailureCount int `yaml:"failures"`
	// The ports tlsedge answers on: 443, and 8443, 8883 and 5671 unsplit (§13.4; owner decision 121).
	// Each once, from 1 to 65535.
	Ports []int `yaml:"ports"`
	// Probes in flight at once in a round, across interfaces, families, ports, banners and route
	// probes. Must be positive.
	ConcurrencyCount int `yaml:"concurrency"`
	// The port route probes reach the split on: 443, where §13.4's map runs. From 1 to 65535.
	RoutePort int `yaml:"route_port"`
	// The most added hosts of one reported map version an edge route-probes: §13.4's 16. At least 1.
	RouteHostCount int `yaml:"route_hosts"`
	// Seconds the post of a round's route-probe report may take before the round gives it up, its
	// passes to be probed again. Must be positive and below interval_s.
	ReportTimeoutSeconds int `yaml:"report_timeout_s"`
	// The port the 25 banner probe reaches router interfaces on (DNS-M7-01): 25, which W4 sends to
	// mxedge's router (§19.5), and so the port whose service marks a router in the lb inventory. From
	// 1 to 65535, and none of ports, since tlsedge does not answer there.
	SmtpPort int `yaml:"smtp_port"`
	// The most a router's greeting may hold, every line with its CRLF, before the banner probe fails
	// it: 4 KiB, eight of RFC 5321's longest reply lines, where mxedge's greeting is one. At least
	// RFC 5321's 512, so one longest line fits.
	SmtpBannerMaxByteCount int `yaml:"smtp_banner_bytes"`
	// Seconds an edge's posted probe verdicts count (owner decision 810): the feed names an interface
	// failed by an edge on another host only from verdicts this fresh, so a block that stops posting
	// stops failing interfaces. Three rounds. At least interval_s, so one round's verdicts count until
	// the next round posts.
	VerdictFreshSeconds int `yaml:"verdict_fresh_s"`
	// The longest name a route probe asks for and a report carries, a host's and a block's included:
	// RFC 1035 §2.3.4's 253 bytes in presentation form without the final dot. A format limit both the
	// edges and the API blocks hold reports to, so no dns.yml key. At least 1.
	NameMaxByteCount int `yaml:"-"`
}

// How dnsedge reads its sockets and drains (DNS-M5-05).
type DnsEdgeSettings struct {
	// Goroutines reading each UDP socket, each answering what it reads. Zero or less takes one for each
	// processor Go schedules on.
	UdpReaderCount int `yaml:"udp_readers"`
	// Milliseconds an accept or a read waits after a fault other than its socket closing, so a fault
	// that persists cannot spin. Must be positive.
	RetryMilliseconds int `yaml:"retry_ms"`
	// Seconds Drain waits for TCP connections to finish their queries before Close cuts them. Zero
	// waits for none.
	DrainSeconds int `yaml:"drain_s"`
	// Workers answering the queries dnsedge admits from connect's WhoDis decoder on UDP 53 (§12.6's
	// DnsOtherHandler; owner decision 808), each answering one query at a time, a signer's round trip
	// included. Must be positive.
	WorkerCount int `yaml:"workers"`
	// Queries admitted and waiting for a worker at most: one past it is dropped and counted, so the
	// decoder never blocks (§12.6). Must be positive.
	QueueCount int `yaml:"queue"`
	// Bytes the queries waiting for a worker hold at most, together: one that would pass it is dropped and
	// counted as one past edge.queue is, so the queue's memory has a bound of its own whatever size the
	// decoder hands a query at (connect/CODESTYLE.md's bounded adapters). The default holds edge.queue
	// queries of the 2048 bytes WhoDis's decoder reads a datagram into. Must be positive.
	QueueByteCount int `yaml:"queue_bytes"`
}

// §12.6's values. Roots has no default, since that is a deployment's to say, and the three numbers
// §12.6 leaves open stay zero, so this alone does not pass Validate.
func DefaultDnsSettings() *DnsSettings {
	return &DnsSettings{
		Ns: []string{"ns1", "ns2"},
		Ttl: DnsTtlSettings{
			Challenge:  60,
			Canary:     60,
			Edge:       60,
			Mx:         300,
			MxHost:     300,
			Tlsa:       300,
			MailPolicy: 3600,
			Caa:        3600,
			User:       300,
			UserRange:  [2]uint32{60, 3600},
			SoaMinimum: 60,
			Ns:         86400,
			NsHost:     3600,
			Ptr:        3600,
		},
		Rrl: DnsRrlSettings{
			Ipv4Prefix:    24,
			Ipv6Prefix:    56,
			Slip:          2,
			Classes:       []string{DnsRrlClassAnswer, DnsRrlClassDenial, DnsRrlClassError},
			WindowSeconds: 15,
			BucketCount:   256 * 1024,
		},
		EdnsUdpSize:  1232,
		Any:          DnsAnyMinimal,
		ClientSubnet: DnsClientSubnetIgnore,
		Tcp: DnsTcpSettings{
			IdleTimeoutSeconds: 10,
			ConnectionCount:    16 * 1024,
		},
		CnameChainMaxCount:    8,
		TxtStringMaxByteCount: 255,
		Soa: DnsSoaSettings{
			RefreshSeconds: 7200,
			RetrySeconds:   3600,
			ExpireSeconds:  14 * 24 * 3600,
		},
		Signing: DnsSigningSettings{
			LifetimeSeconds:        4 * 24 * 3600,
			InceptionOffsetSeconds: 3600,
			JitterSeconds:          6 * 3600,
			RefreshSeconds:         2 * 24 * 3600,
			CacheEntryCount:        128 * 1024,
			DenialCacheEntryCount:  4 * 1024,
		},
		Signer: DnsSignerSettings{
			TimeoutMilliseconds:  250,
			ConnectionCount:      8,
			CheckPerSecond:       1000,
			RetryMinMilliseconds: 100,
			RetryMaxMilliseconds: 5000,
			KeyPollSeconds:       10,
			MessageMaxByteCount:  256 * 1024,
			IdleTimeoutSeconds:   300,
		},
		Edge: DnsEdgeSettings{
			UdpReaderCount:    0,
			RetryMilliseconds: 100,
			DrainSeconds:      5,
			WorkerCount:       64,
			QueueCount:        1024,
			QueueByteCount:    2 * 1024 * 1024,
		},
		Probe: DnsProbeSettings{
			IntervalSeconds:        10,
			TimeoutSeconds:         3,
			FailureCount:           3,
			Ports:                  []int{443, 8443, 8883, 5671},
			ConcurrencyCount:       64,
			RoutePort:              443,
			RouteHostCount:         16,
			ReportTimeoutSeconds:   3,
			SmtpPort:               25,
			SmtpBannerMaxByteCount: 4 * 1024,
			VerdictFreshSeconds:    30,
			NameMaxByteCount:       253,
		},
		Feed: DnsFeedSettings{
			RetryMinSeconds:      1,
			RetryMaxSeconds:      30,
			EmptyPollSeconds:     1,
			SnapshotWriteSeconds: 5,
			ReplacedKeepSeconds:  24 * 3600,
		},
		Api: DnsApiSettings{
			JournalHoldSeconds:     25,
			ReadyHoldSeconds:       25,
			RowLimit:               1024,
			SoaReadIntervalSeconds: 1,
			SoaReadTimeoutSeconds:  2,
			CanaryFreshSeconds:     180,
			DiffMaxByteCount:       64 * 1024 * 1024,
			AnswerMaxByteCount:     256 * 1024 * 1024,
			StoreProbeSeconds:      10,
			StoreTimeoutSeconds:    5,
			DrainSeconds:           5,
			// warp's lb template
			LbProxyReadTimeoutSeconds:    30,
			RecordsRequestMaxByteCount:   1024 * 1024,
			ChallengeRequestMaxByteCount: 16 * 1024,
			EdgeReportFreshSeconds:       30,
			EdgeReportKeepSeconds:        3600,
		},
		Keys: DnsKeySettings{
			WindowSeconds:       14 * 24 * 3600,
			StepSeconds:         6 * 24 * 3600,
			ReleaseDelaySeconds: 3600,
			MinLeftSeconds:      7 * 24 * 3600,
			DnskeyTtl:           3600,
		},
		Restore: DnsRestoreSettings{
			PollSeconds:     1,
			DiffWaitSeconds: 60,
			MapWaitSeconds:  20 * 60,
		},
		UserRecords: *DefaultDnsUserRecordSettings(),
		McpEnclave: DnsMcpEnclaveSettings{
			Alpn: []string{"h2", "http/1.1"},
		},
		CaaCanary: DnsCaaCanarySettings{
			RecordMaxCount:      16,
			RequestMaxByteCount: 16 * 1024,
		},
		Map: DnsMapSettings{
			HoldSeconds:        25,
			HoldPollSeconds:    1,
			PollSilenceSeconds: 120,
			ProbeFreshSeconds:  120,
			StaleAfterSeconds:  20 * 60,
			ReportMaxByteCount: 4 * 1024 * 1024,
			ReportHostMaxCount: 16 * 1024,
			ProbesMaxByteCount: 1024 * 1024,
		},
	}
}

// Reads one dns.yml over DefaultDnsSettings, so a key the file leaves out keeps its default. A key
// this release does not know is refused rather than ignored, since it is a typo more often than not,
// and a mistyped limit that took its default would be silent on a public NS.
func LoadDnsSettings(data []byte) (*DnsSettings, error) {
	settings := DefaultDnsSettings()
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(settings); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDnsSettingsRefused, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: more than one document", ErrDnsSettingsRefused)
	}
	for index, root := range settings.Roots {
		settings.Roots[index] = dns.CanonicalName(root)
	}
	if settings.RootRecords != nil {
		canonical := map[string]*DnsRootRecordSettings{}
		for root, records := range settings.RootRecords {
			canonical[dns.CanonicalName(root)] = records
		}
		settings.RootRecords = canonical
	}
	if settings.TrustAnchors != nil {
		canonical := map[string][]string{}
		for root, anchors := range settings.TrustAnchors {
			canonical[dns.CanonicalName(root)] = anchors
		}
		settings.TrustAnchors = canonical
	}
	for index, root := range settings.DsPublished {
		settings.DsPublished[index] = dns.CanonicalName(root)
	}
	for index := range settings.Reverse.Zones {
		zone := &settings.Reverse.Zones[index]
		zone.Zone = dns.CanonicalName(zone.Zone)
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	return settings, nil
}

// Whether these settings can be served from, and what is wrong when not.
func (self *DnsSettings) Validate() error {
	refuse := func(format string, arguments ...any) error {
		return fmt.Errorf("%w: %s", ErrDnsSettingsRefused, fmt.Sprintf(format, arguments...))
	}
	if self.SignaturesPerSecond <= 0 {
		return refuse("signatures_per_second is unset")
	}
	if err := self.McpEnclave.Validate(); err != nil {
		return refuse("%v", err)
	}
	if self.Tcp.ConnectionsPerSource <= 0 {
		return refuse("tcp.connections_per_source is unset")
	}
	if self.Rrl.ResponsesPerSecond <= 0 {
		return refuse("rrl.responses_per_second is unset")
	}
	if len(self.Roots) == 0 {
		return refuse("roots is empty")
	}
	for index, root := range self.Roots {
		if err := validateDnsRoot(root); err != nil {
			return refuse("roots: %v", err)
		}
		for _, other := range self.Roots[:index] {
			if dns.IsSubDomain(root, other) || dns.IsSubDomain(other, root) {
				return refuse("roots: %s and %s overlap", other, root)
			}
		}
	}
	if len(self.Ns) == 0 {
		return refuse("ns is empty")
	}
	for index, label := range self.Ns {
		if !isDnsHostLabel(label) {
			return refuse("ns: %q is not one host label", label)
		}
		if slices.Contains(self.Ns[:index], label) {
			return refuse("ns: %s is listed twice", label)
		}
	}
	if err := self.Ttl.validate(); err != nil {
		return refuse("ttl: %v", err)
	}
	if self.Rrl.Ipv4Prefix < 1 || 32 < self.Rrl.Ipv4Prefix {
		return refuse("rrl.ipv4_prefix %d is not a prefix length", self.Rrl.Ipv4Prefix)
	}
	if self.Rrl.Ipv6Prefix < 1 || 128 < self.Rrl.Ipv6Prefix {
		return refuse("rrl.ipv6_prefix %d is not a prefix length", self.Rrl.Ipv6Prefix)
	}
	if self.Rrl.Slip < 0 {
		return refuse("rrl.slip is negative")
	}
	if len(self.Rrl.Classes) == 0 {
		return refuse("rrl.classes is empty")
	}
	for _, class := range self.Rrl.Classes {
		if !slices.Contains([]string{DnsRrlClassAnswer, DnsRrlClassDenial, DnsRrlClassError}, class) {
			return refuse("rrl.classes: %q is not a class", class)
		}
	}
	if self.EdnsUdpSize < dnsMinimumMessageByteCount || dns.MaxMsgSize < self.EdnsUdpSize {
		return refuse("edns_udp_size %d is out of range", self.EdnsUdpSize)
	}
	if self.Any != DnsAnyMinimal {
		return refuse("any %q: only %s is served", self.Any, DnsAnyMinimal)
	}
	if self.ClientSubnet != DnsClientSubnetIgnore {
		return refuse("client_subnet %q: only %s is served", self.ClientSubnet, DnsClientSubnetIgnore)
	}
	if self.Tcp.IdleTimeoutSeconds <= 0 {
		return refuse("tcp.idle_timeout_s is not positive")
	}
	if self.Tcp.ConnectionCount <= 0 {
		return refuse("tcp.connections is not positive")
	}
	if self.Rrl.WindowSeconds < 0 {
		return refuse("rrl.window_s is negative")
	}
	if self.Rrl.BucketCount <= 0 {
		return refuse("rrl.buckets is not positive")
	}
	if self.Edge.RetryMilliseconds <= 0 {
		return refuse("edge.retry_ms is not positive")
	}
	if self.Edge.DrainSeconds < 0 {
		return refuse("edge.drain_s is negative")
	}
	if self.Edge.WorkerCount <= 0 {
		return refuse("edge.workers is not positive")
	}
	if self.Edge.QueueCount <= 0 {
		return refuse("edge.queue is not positive")
	}
	if self.Edge.QueueByteCount <= 0 {
		return refuse("edge.queue_bytes is not positive")
	}
	if err := self.Signer.validate(); err != nil {
		return refuse("signer: %v", err)
	}
	if err := self.Probe.validate(); err != nil {
		return refuse("probe: %v", err)
	}
	if err := self.Feed.validate(); err != nil {
		return refuse("feed: %v", err)
	}
	if err := self.Api.validate(); err != nil {
		return refuse("api: %v", err)
	}
	if err := self.Keys.validate(); err != nil {
		return refuse("keys: %v", err)
	}
	if self.Restore.PollSeconds <= 0 {
		return refuse("restore.poll_s is not positive")
	}
	if self.Restore.DiffWaitSeconds < 0 {
		return refuse("restore.diff_wait_s is negative")
	}
	if self.Restore.MapWaitSeconds < 0 {
		return refuse("restore.map_wait_s is negative")
	}
	if self.CnameChainMaxCount < 1 {
		return refuse("cname_chain_max_count is below 1")
	}
	if err := self.UserRecords.validate(); err != nil {
		return refuse("user_records: %v", err)
	}
	if self.CaaCanary.RecordMaxCount <= 0 {
		return refuse("caa_canary.record_max_count is not positive")
	}
	if self.CaaCanary.RequestMaxByteCount <= 0 {
		return refuse("caa_canary.request_max_bytes is not positive")
	}
	if err := self.Map.validate(self.Api.LbProxyReadTimeoutSeconds); err != nil {
		return refuse("map: %v", err)
	}
	if err := self.Signing.validate(); err != nil {
		return refuse("signing: %v", err)
	}
	for root, anchors := range self.TrustAnchors {
		if !slices.Contains(self.Roots, root) {
			return refuse("trust_anchors: %s is no root", root)
		}
		if _, err := ParseDnsTrustAnchors(root, anchors); err != nil {
			return refuse("trust_anchors: %s: %v", root, err)
		}
	}
	for index, root := range self.DsPublished {
		if !slices.Contains(self.Roots, root) {
			return refuse("ds_published: %s is no root", root)
		}
		if slices.Contains(self.DsPublished[:index], root) {
			return refuse("ds_published: %s is listed twice", root)
		}
		if len(self.TrustAnchors[root]) == 0 {
			return refuse("ds_published: %s has no trust_anchors, and a DS names a KSK", root)
		}
	}
	if self.TxtStringMaxByteCount < 1 || 255 < self.TxtStringMaxByteCount {
		return refuse("the TXT string bound %d is not RFC 1035's 1 to 255", self.TxtStringMaxByteCount)
	}
	if err := self.Soa.validate(); err != nil {
		return refuse("soa: %v", err)
	}
	if err := self.Reverse.validate(self.Roots); err != nil {
		return refuse("reverse: %v", err)
	}
	if err := validateDnsSendingAddresses(self.SendingAddresses); err != nil {
		return refuse("sending addresses: %v", err)
	}
	for root, records := range self.RootRecords {
		if !slices.Contains(self.Roots, root) {
			return refuse("root_records: %s is no root", root)
		}
		if records == nil {
			return refuse("root_records: %s is empty", root)
		}
		for ns, addresses := range records.Glue {
			if !slices.Contains(self.Ns, ns) {
				return refuse("root_records: %s glue for %s, which ns does not list", root, ns)
			}
			for _, address := range addresses {
				if _, err := netip.ParseAddr(address); err != nil {
					return refuse("root_records: %s glue %q is no address", root, address)
				}
			}
		}
	}
	return nil
}

// Whether a fresh signature outlives its own refresh, and every value is in range.
func (self *DnsSigningSettings) validate() error {
	switch {
	case self.RefreshSeconds <= 0:
		return errors.New("refresh_s is not positive")
	case self.InceptionOffsetSeconds < 0:
		return errors.New("inception_offset_s is negative")
	case self.JitterSeconds < 0:
		return errors.New("jitter_s is negative")
	case self.LifetimeSeconds <= self.RefreshSeconds+self.JitterSeconds:
		return errors.New("lifetime_s does not exceed refresh_s plus jitter_s")
	case self.CacheEntryCount <= 0:
		return errors.New("cache_entries is not positive")
	case self.DenialCacheEntryCount <= 0:
		return errors.New("denial_cache_entries is not positive")
	}
	return nil
}

// Whether a round can finish before the next, and every port is one.
func (self *DnsProbeSettings) validate() error {
	switch {
	case self.IntervalSeconds <= 0:
		return errors.New("interval_s is not positive")
	case self.TimeoutSeconds <= 0 || self.IntervalSeconds <= self.TimeoutSeconds:
		return errors.New("timeout_s is not positive and below interval_s")
	case self.FailureCount < 1:
		return errors.New("failures is below 1")
	case len(self.Ports) == 0:
		return errors.New("ports is empty")
	case self.ConcurrencyCount <= 0:
		return errors.New("concurrency is not positive")
	case self.RoutePort < 1 || 65535 < self.RoutePort:
		return fmt.Errorf("route_port %d is no port", self.RoutePort)
	case self.RouteHostCount < 1:
		return errors.New("route_hosts is below 1")
	case self.ReportTimeoutSeconds <= 0 || self.IntervalSeconds <= self.ReportTimeoutSeconds:
		return errors.New("report_timeout_s is not positive and below interval_s")
	case self.SmtpPort < 1 || 65535 < self.SmtpPort:
		return fmt.Errorf("smtp_port %d is no port", self.SmtpPort)
	case slices.Contains(self.Ports, self.SmtpPort):
		return fmt.Errorf("smtp_port %d is one of ports", self.SmtpPort)
	case self.SmtpBannerMaxByteCount < dnsSmtpReplyLineMaxByteCount:
		return fmt.Errorf("smtp_banner_bytes is below %d", dnsSmtpReplyLineMaxByteCount)
	case self.VerdictFreshSeconds < self.IntervalSeconds:
		return errors.New("verdict_fresh_s is below interval_s")
	case self.NameMaxByteCount < 1:
		return errors.New("the name bound is below 1")
	}
	for index, port := range self.Ports {
		if port < 1 || 65535 < port {
			return fmt.Errorf("port %d is no port", port)
		}
		if slices.Contains(self.Ports[:index], port) {
			return fmt.Errorf("port %d is listed twice", port)
		}
	}
	return nil
}

// Whether every value is in range and the served window always has over min_left_s left.
func (self *DnsKeySettings) validate() error {
	switch {
	case self.WindowSeconds <= 0:
		return errors.New("window_s is not positive")
	case self.StepSeconds <= 0:
		return errors.New("step_s is not positive")
	case self.ReleaseDelaySeconds < 0:
		return errors.New("release_delay_s is negative")
	case self.MinLeftSeconds <= 0:
		return errors.New("min_left_s is not positive")
	case self.WindowSeconds-self.StepSeconds-self.ReleaseDelaySeconds <= self.MinLeftSeconds:
		return errors.New("window_s less step_s and release_delay_s does not exceed min_left_s")
	case self.DnskeyTtl == 0 || dnsTtlMaxSeconds < self.DnskeyTtl:
		return fmt.Errorf("dnskey_ttl %d is out of range", self.DnskeyTtl)
	}
	return nil
}

// Whether every wait is positive and the backoff grows.
func (self *DnsFeedSettings) validate() error {
	switch {
	case self.RetryMinSeconds <= 0:
		return errors.New("retry_min_s is not positive")
	case self.RetryMaxSeconds < self.RetryMinSeconds:
		return errors.New("retry_max_s is below retry_min_s")
	case self.EmptyPollSeconds <= 0:
		return errors.New("empty_poll_s is not positive")
	case self.SnapshotWriteSeconds <= 0:
		return errors.New("snapshot_write_s is not positive")
	case self.ReplacedKeepSeconds <= 0:
		return errors.New("replaced_keep_s is not positive")
	}
	return nil
}

// Whether every hold stays under the lb's read timeout and every bound is positive.
func (self *DnsApiSettings) validate() error {
	switch {
	case self.LbProxyReadTimeoutSeconds <= 0:
		return errors.New("lb_proxy_read_timeout_s is not positive")
	case self.JournalHoldSeconds <= 0 || self.LbProxyReadTimeoutSeconds <= self.JournalHoldSeconds:
		return fmt.Errorf("journal_hold_s is not positive and under the lb's %d s", self.LbProxyReadTimeoutSeconds)
	case self.ReadyHoldSeconds <= 0 || self.LbProxyReadTimeoutSeconds <= self.ReadyHoldSeconds:
		return fmt.Errorf("ready_hold_s is not positive and under the lb's %d s", self.LbProxyReadTimeoutSeconds)
	case self.RecordsRequestMaxByteCount <= 0:
		return errors.New("records_request_max_bytes is not positive")
	case self.ChallengeRequestMaxByteCount <= 0:
		return errors.New("challenge_request_max_bytes is not positive")
	case self.RowLimit <= 0:
		return errors.New("row_limit is not positive")
	case self.SoaReadIntervalSeconds <= 0:
		return errors.New("soa_read_interval_s is not positive")
	case self.SoaReadTimeoutSeconds <= 0:
		return errors.New("soa_read_timeout_s is not positive")
	case self.CanaryFreshSeconds <= 0:
		return errors.New("canary_fresh_s is not positive")
	case self.DiffMaxByteCount <= 0:
		return errors.New("diff_max_bytes is not positive")
	case self.AnswerMaxByteCount < 64*1024:
		return errors.New("answer_max_bytes is below 64 KiB")
	case self.StoreProbeSeconds <= 0:
		return errors.New("store_probe_s is not positive")
	case self.StoreTimeoutSeconds <= 0:
		return errors.New("store_timeout_s is not positive")
	case self.DrainSeconds < 0:
		return errors.New("drain_s is negative")
	case self.EdgeReportFreshSeconds <= 0:
		return errors.New("edge_report_fresh_s is not positive")
	case self.EdgeReportKeepSeconds <= self.EdgeReportFreshSeconds:
		return errors.New("edge_report_keep_s is not above edge_report_fresh_s")
	}
	for _, origin := range self.BrowserOrigins {
		if err := pageorigin.Check(origin); err != nil {
			return fmt.Errorf("api.browser_origins: %w", err)
		}
	}
	return nil
}

// A setting's seconds as a duration.
func dnsSeconds(seconds int) time.Duration {
	return time.Duration(seconds) * time.Second
}

// Whether every TTL is set and §12.6's relations hold.
func (self *DnsTtlSettings) validate() error {
	namedTtls := []struct {
		name string
		ttl  uint32
	}{
		{name: "challenge", ttl: self.Challenge},
		{name: "canary", ttl: self.Canary},
		{name: "edge", ttl: self.Edge},
		{name: "mx", ttl: self.Mx},
		{name: "mx_host", ttl: self.MxHost},
		{name: "tlsa", ttl: self.Tlsa},
		{name: "mail_policy", ttl: self.MailPolicy},
		{name: "caa", ttl: self.Caa},
		{name: "user", ttl: self.User},
		{name: "soa_minimum", ttl: self.SoaMinimum},
		{name: "ns", ttl: self.Ns},
		{name: "ns_host", ttl: self.NsHost},
		{name: "ptr", ttl: self.Ptr},
	}
	for _, namedTtl := range namedTtls {
		if namedTtl.ttl == 0 || dnsTtlMaxSeconds < namedTtl.ttl {
			return fmt.Errorf("%s %d is out of range", namedTtl.name, namedTtl.ttl)
		}
	}
	if dnsNegativeTtlMaxSeconds < self.SoaMinimum {
		return fmt.Errorf("soa_minimum %d is above R-DNS-7's %d", self.SoaMinimum, dnsNegativeTtlMaxSeconds)
	}
	if self.UserRange[0] == 0 || self.UserRange[1] < self.UserRange[0] || dnsTtlMaxSeconds < self.UserRange[1] {
		return fmt.Errorf("user_range %v is not a range", self.UserRange)
	}
	if self.User < self.UserRange[0] || self.UserRange[1] < self.User {
		return fmt.Errorf("user %d is outside user_range %v", self.User, self.UserRange)
	}
	return nil
}

// Whether root names a zone this engine can serve: canonical, LDH and below a TLD.
func validateDnsRoot(root string) error {
	labelCount, ok := dns.IsDomainName(root)
	if !ok || !dns.IsFqdn(root) || root != strings.ToLower(root) {
		return fmt.Errorf("%q is not a canonical name", root)
	}
	if labelCount < 2 {
		return fmt.Errorf("%q is not below a top-level domain", root)
	}
	for _, label := range dns.SplitDomainName(root) {
		if !isDnsHostLabel(label) {
			return fmt.Errorf("%q has a label that is not a host label", root)
		}
	}
	return nil
}

// Letters, digits and inner hyphens: RFC 1123's host label, in either case.
func isDnsHostLabel(label string) bool {
	if label == "" || dnsLabelMaxByteCount < len(label) || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for index := range len(label) {
		character := label[index]
		isLetter := 'a' <= character && character <= 'z' || 'A' <= character && character <= 'Z'
		isDigit := '0' <= character && character <= '9'
		if !isLetter && !isDigit && character != '-' {
			return false
		}
	}
	return true
}
