//go:build !ios_extension

// The bodies of §12.8's record routes (DNS-M5-12; R-DNS-2, D-DNS-7, plan-DNS-sidecar-zone-read), on every leg but the
// ios_extension legs, with no connect import: POST /dns/records and GET /dns/zone on the dns block, which DnsClient
// calls with a service token of aud dns, and POST /network/dns/records and GET /network/dns on api, which the console
// calls with the network credential. api and the block write through one model function, so the two write routes take
// one body and give one answer.
//
// A name is an owner in its canonical form: lowercase, fully qualified with its final dot and with no escape, at or
// below the zone's apex <label>.<root>. A type is its mnemonic (A, AAAA, CNAME, TXT, MX, SRV), and a value one record's
// RDATA in presentation form. A write under a decision (§16.6) names exactly one RRset with one value, or one delete,
// which must equal its CanonicalAction's dns_name, dns_type, dns_value and dns_ttl (plan reading 12), and carries the
// decision in Approval and the use's effect key in Idempotency-Key, base64url with no padding.
//
// A refusal is a DnsApiError: its status, a stable code, and for a limit the QuotaRefusal that is its whole body
// (§20.7's Refusals paragraph).

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// §12.8's routes and the ones plan-DNS-sidecar-zone-read adds, as their paths read. The /dns/ routes are the dns
// block's, under §7.4's /dns/* for sidecars; the /network/dns routes are api's, for the console and network
// credentials.
const (
	DnsRecordsPath        = "/dns/records"
	DnsZonePath           = "/dns/zone"
	NetworkDnsPath        = "/network/dns"
	NetworkDnsRecordsPath = "/network/dns/records"
	// The alias routes (DNS-M6-01) and the custom-host routes (DNS-M6-02), api's, Network class.
	NetworkDnsAliasClaimPath       = "/network/dns/alias-claim"
	NetworkDnsAliasReleasePath     = "/network/dns/alias-release"
	NetworkDnsCustomHostAddPath    = "/network/dns/custom-host-add"
	NetworkDnsCustomHostRemovePath = "/network/dns/custom-host-remove"
)

// What GET /dns/zone takes to answer one RRset by name as well (DnsZone.Named): its owner and its type.
const (
	DnsZoneNameQuery = "name"
	DnsZoneTypeQuery = "type"
)

// The header a write under a decision names its use's effect key in (§16.6), as base64url with no padding.
const DnsIdempotencyKeyHeader = "Idempotency-Key"

// The codes of DnsApiError.
const (
	// A body, name, type or value the route does not take, or a record §12.7 refuses: 400.
	DnsApiCodeInvalid = "invalid"
	// No grant or decision covers the write, or the network's standing refuses it: 403.
	DnsApiCodeRefused = "refused"
	// The zone or a host it names is suspended (§12.9): 403.
	DnsApiCodeSuspended = "suspended"
	// expect_version is not the zone's version, and nothing was written: 409.
	DnsApiCodeVersionConflict = "version_conflict"
	// Every use of the decision is taken or cancelled (§16.6's 409 SPENT).
	DnsApiCodeSpent = "spent"
	// A use that may have been written before (DnsRecordsApproval.Again), on a network that keeps its own storage, of
	// whose uses the server keeps none: nothing was written, 409.
	DnsApiCodeUseNotKept = "use_not_kept"
	// A limit of §20 or §21.7: the body is the QuotaRefusal, 402 or 429.
	DnsApiCodeQuota = "quota"
	// The service cannot answer now, a restore or a state it has not loaded: 503, with Retry-After.
	DnsApiCodeUnavailable = "unavailable"
)

// One RRset a write replaces with Values. Ttl zero takes dns.yml's ttl.user.
type DnsRecordUpsert struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Ttl    uint32   `json:"ttl,omitempty"`
	Values []string `json:"values"`
}

// One RRset a write removes whole.
type DnsRecordDelete struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// The decision a write spends a use of (§16.6, D-MCP-11): what the gate's spend check reads, as stored.
type DnsRecordsApproval struct {
	// Each Signed ApprovalDecision the use spends on: one, or a rule's k.
	Decisions [][]byte `json:"decisions"`
	// This use's CanonicalAction.
	Action []byte `json:"action"`
	// A multi-use decision's template, which the decisions hash and the action falls inside; omitted when they
	// hash the action itself.
	Template []byte `json:"template,omitempty"`
	// The use may have been written before: a retry, or a use that a restart cut off. A server that keeps the network's
	// uses answers it from the use's row; one that keeps none writes nothing and answers DnsApiCodeUseNotKept.
	Again bool `json:"again,omitempty"`
}

// The body of POST /dns/records and POST /network/dns/records: §12.8's {expect_version, upserts, deletes}.
type DnsRecordsRequest struct {
	// When set, the write goes ahead only while the zone's version is this, its last write's serial (plan reading 3).
	ExpectVersion *uint64           `json:"expect_version,omitempty"`
	Upserts       []DnsRecordUpsert `json:"upserts,omitempty"`
	Deletes       []DnsRecordDelete `json:"deletes,omitempty"`
	// POST /dns/records under a decision rather than a standing grant.
	Approval *DnsRecordsApproval `json:"approval,omitempty"`
}

// The answer of a write: the zone's version after it, the serial it took, or the version it found when nothing
// needed writing. Under a decision a retry answers these same bytes from the use's row.
type DnsRecordsAnswer struct {
	Version uint64 `json:"version"`
}

// One RRset of a zone as GET /dns/zone and GET /network/dns show it. Kind is the row's (user, system, edge, router,
// copy, challenge, canary, key, withheld or direct); an edge or router row answers the healthy lb interfaces and holds
// no values, a copy row answers the wildcard's, and a direct row names a direct MX's mail indexers. The alias row is
// shown as the zone's Alias and AliasCertified, never here.
type DnsZoneRecordSet struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Ttl    uint32   `json:"ttl"`
	Kind   string   `json:"kind"`
	Values []string `json:"values,omitempty"`
}

// The user's RRset of one owner and type as the zone holds it, for a caller that named both. It is told whatever the
// caller may see of the zone, since anybody who knows a name may ask DNS for it: a sidecar whose write a person approved
// may hold no grant on the host, and still has to learn whether what it wrote stands.
type DnsZoneNamed struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Empty where the zone holds no RRset of a user there.
	Values []string `json:"values,omitempty"`
}

// A network's zone as GET /dns/zone answers a sidecar (plan-DNS-sidecar-zone-read): its label, allocated on first
// need, its alias and its version, and the RRsets of the owners on which the caller holds publish or admin on
// dns:<host>, by §8's gate. GET /network/dns answers the same with every RRset and the quota.
type DnsZone struct {
	NetworkId Id `json:"network_id"`
	// The root, canonical.
	Root  string `json:"root"`
	Label string `json:"label"`
	// The live alias, empty while the network has none.
	Alias string `json:"alias,omitempty"`
	// A certificate names the live alias, so it answers the label's records (reading 11).
	AliasCertified bool `json:"alias_certified,omitempty"`
	// Another network received mail at the alias first, so it is this network's for the web alone (DESIGN-NAMES.md S6).
	AliasNoMail bool `json:"alias_no_mail,omitempty"`
	// The aliases the network changed or released, in their 90 days of retiring (§12.5), each with when it
	// tombstones, as GET /sidecar/label names them: absent while there is none.
	RetiringAliases []NetworkLabelRetiringAlias `json:"retiring_aliases,omitempty"`
	// The serial of the zone's last write, zero before any.
	Version    uint64             `json:"version"`
	RecordSets []DnsZoneRecordSet `json:"record_sets"`
	// The caller's ordinary mappings and, for the verified receiver only, its reserved policy mappings.
	CustomHosts []DnsCustomHost `json:"custom_hosts,omitempty"`
	// The one RRset a request to GET /dns/zone named, nil for a request that named none.
	Named *DnsZoneNamed `json:"named,omitempty"`
}

// The zone's apex, <label>.<root>, canonical; empty while it has no label.
func (self *DnsZone) Apex() string {
	if self.Label == "" || self.Root == "" {
		return ""
	}
	return self.Label + "." + self.Root
}

// What GET /network/dns answers the console: the zone and dns_entries' count against its limit (§20.4), -1 for
// none.
type NetworkDns struct {
	DnsZone
	EntryCount int64 `json:"entry_count"`
	EntryLimit int64 `json:"entry_limit"`
	// The network's custom hosts, by host (DNS-M6-02).
	CustomHosts []DnsCustomHost `json:"custom_hosts,omitempty"`
	// The network's verified domains with the challenge target each one's _acme-challenge CNAME names
	// (QD-175), and the DKIM CNAMEs each one owes (QD-1130).
	CustomDomains []DnsCustomDomain `json:"custom_domains,omitempty"`
}

// What an alias is, said in every answer of the alias routes (§12.5): the claim is the opt-in.
const DnsAliasDisclosure = "An alias is public forever: every certificate naming it is logged in Certificate " +
	"Transparency, and once released it retires for 90 days and is never anyone's again."

// The body of POST /network/dns/alias-claim (§12.5, DNS-M6-01): the alias claimed, which must be the
// network's network_name as it stands, so a concurrent rename claims nothing. A network holding another
// live alias changes it: the old one retires.
type DnsAliasClaimRequest struct {
	Name string `json:"name"`
}

// The body of POST /network/dns/alias-release: the live alias released, which retires for 90 days.
type DnsAliasReleaseRequest struct {
	Name string `json:"name"`
}

// The states of an alias as the routes answer them (D-DNS-10).
const (
	DnsAliasStateLive     = "live"
	DnsAliasStateRetiring = "retiring"
)

// The answer of the alias routes.
type DnsAliasAnswer struct {
	// <alias>.<root>, lowercase with no final dot.
	Name string `json:"name"`
	// live or retiring.
	State string `json:"state"`
	// A certificate names the alias, so it answers the label's records.
	Certified bool `json:"certified"`
	// When a retiring alias tombstones, for good.
	TombstoneTime *time.Time `json:"tombstone_time,omitempty"`
	// DnsAliasDisclosure.
	Disclosure string `json:"disclosure"`
}

// A custom host's CAA modes (§12.8, D-DNS-9).
const (
	// The customer's own A and AAAA, or an ALIAS that synthesizes only them, so its CAA stays the
	// customer's. The default, and every apex's.
	DnsCustomHostModeStrong = "strong"
	// A CNAME into the root, which lets URnetwork publish the CAA that governs the host (§2.8 EX1).
	DnsCustomHostModeWeak = "weak"
)

// A custom host's states (§12.14).
const (
	DnsCustomHostStatePending = "pending"
	DnsCustomHostStateActive  = "active"
)

// What weak mode costs, which a weak request accepts by name (§2.8 EX1).
const DnsCustomHostWeakDisclosure = "Weak mode points this host into URnetwork's zone by CNAME. CAA discovery " +
	"follows the CNAME, so URnetwork could publish a CAA record there admitting its own certificate authority " +
	"account and obtain certificates for this host."

// The body of POST /network/dns/custom-host-add (§12.8, DNS-M6-02): host, <host>.<domain> or an apex
// <domain> of a verified domain, maps to owner, a host owner <host>.<label>.<root> of the network's
// zone, never an apex. QD-2241 permits only the exact approved weak mail-policy pair under a system owner.
type DnsCustomHostAddRequest struct {
	Host  string `json:"host"`
	Owner string `json:"owner"`
	// strong, the default, or weak, which no apex takes.
	Mode string `json:"mode,omitempty"`
	// Weak mode only: the caller accepts DnsCustomHostWeakDisclosure.
	WeakDisclosureAccepted bool `json:"weak_disclosure_accepted,omitempty"`
}

// The body of POST /network/dns/custom-host-remove.
type DnsCustomHostRemoveRequest struct {
	Host string `json:"host"`
}

// One custom host as GET /network/dns and the custom-host routes show it.
type DnsCustomHost struct {
	// lowercase, no final dot
	Host string `json:"host"`
	// the host owner, canonical
	Owner string `json:"owner"`
	// pending or active
	State string `json:"state"`
	// strong or weak
	CaaMode string `json:"caa_mode"`
	// certs' last walk and probe passed (§12.8 step 3)
	EffectiveCaaChainOk bool `json:"effective_caa_chain_ok"`
	// every lb interface that passes the probe is current for the host (§13.4; DNS-M6-03)
	Ready bool `json:"ready"`
	// the interfaces not yet current for a pending host (DNS-M6-03)
	PendingInterfaces []string `json:"pending_interfaces,omitempty"`
	// Only a receiver's authenticated zone read supplies the system mapping's policy (§15.9.1).
	MailPolicy *DnsMailPolicy `json:"mail_policy,omitempty"`
}

// The receiver's exact custom MTA-STS publication. The mapping supplies the host and its network owner.
type DnsMailPolicy struct {
	// The UTC change id in the network's shared _mta-sts TXT.
	Id string `json:"id"`
	// The enforced MX hosts without preference or final dot. A departing domain names none.
	Mx []string `json:"mx,omitempty"`
	// UTC milliseconds of removal or verification loss. A receiver cannot restart the grace period.
	Departed int64 `json:"departed,omitempty"`
}

// The answer of the custom-host routes.
type DnsCustomHostAnswer struct {
	// add: the host as it stands
	CustomHost *DnsCustomHost `json:"custom_host,omitempty"`
	// remove: whether a row went
	Removed bool `json:"removed,omitempty"`
	// add in weak mode: what the caller accepted
	Disclosure string `json:"disclosure,omitempty"`
}

// A verified domain as GET /network/dns shows it (QD-175).
type DnsCustomDomain struct {
	Domain string `json:"domain"`
	// <acme_token>.acme.<root>, with no final dot: what _acme-challenge.<domain> is CNAMEd to once.
	AcmeChallengeTarget string `json:"acme_challenge_target"`
	// The per-selector CNAMEs the domain owes, by name (§14.6, QD-1130): each published DKIM selector of a sending
	// sidecar under the domain that the domain does not answer at this read, by a delegated _domainkey.<domain> or by
	// its CNAME. A device signs under none of them until it answers, and each leaves the list once it does.
	DkimCnames []DnsDkimCname `json:"dkim_cnames,omitempty"`
	// The zone by which the domain hands every selector over at once, in place of those CNAMEs. Absent where the
	// network's dns doesn't answer it, so that nobody hands a zone to servers that refuse it.
	MailZone *DnsMailZone `json:"mail_zone,omitempty"`
}

// The zone of a custom domain's selectors (§14.6, D-SMTP-15), which the customer hands to the network's dns by NS
// records in its own zone, once.
type DnsMailZone struct {
	// ur._domainkey.<domain>, or _domainkey.<domain> for a network that delegated it so, with no final dot.
	Name string `json:"name"`
	// The value of each NS record, with no final dot.
	NameServers []string `json:"name_servers"`
	// The last check found the zone here (§15.9.1).
	Set bool `json:"set,omitempty"`
}

// A CNAME a custom domain owes for a sending sidecar's DKIM selector (§14.6, QD-1130), which the customer adds in its
// own zone unless _domainkey.<domain> is delegated to the network's dns, which answers every selector at once.
type DnsDkimCname struct {
	// <sel>._domainkey.<domain>, with no final dot: the CNAME's owner in the customer's zone.
	Name string `json:"name"`
	// <sel>._domainkey.<label>.<root>, with no final dot: where the selector's key record is.
	Target string `json:"target"`
}

// A refusal of a record route. Error starts with the status and a space, the convention api's router answers by.
type DnsApiError struct {
	Status int
	// One of the DnsApiCode constants.
	Code string
	// What the caller may be told, never a token or a name it did not send.
	Message string
	// DnsApiCodeQuota: the refusal, which is the whole body.
	Refusal *QuotaRefusal
	// A 503's or 429's wait; zero for none.
	RetryAfter time.Duration
}

// The status, the code and the message.
func (self *DnsApiError) Error() string {
	if self.Message == "" {
		return fmt.Sprintf("%d %s", self.Status, self.Code)
	}
	return fmt.Sprintf("%d %s: %s", self.Status, self.Code, self.Message)
}

// Whole seconds of RetryAfter, rounded up; zero for none. api's router sets Retry-After from it.
func (self *DnsApiError) RetryAfterSeconds() int {
	if self.RetryAfter <= 0 {
		return 0
	}
	return int((self.RetryAfter + time.Second - 1) / time.Second)
}

// The body a refusal answers with: the QuotaRefusal for a limit, else the code and message.
func (self *DnsApiError) HttpErrorResultBody() any {
	if self.Refusal != nil {
		refusal := *self.Refusal
		return &refusal
	}
	return &dnsApiErrorBody{Code: self.Code, Message: self.Message}
}

// What a refusal's body holds when it is no QuotaRefusal.
type dnsApiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"error,omitempty"`
}

// A refusal of a limit: 429 with Retry-After when a window resets, 402 when a purchase or a higher tier lifts it,
// else 429, as api's QuotaRefusalError answers.
func NewDnsQuotaError(refusal *QuotaRefusal) *DnsApiError {
	status := http.StatusTooManyRequests
	if refusal.RetryAfterMs == 0 && refusal.Upgrade {
		status = http.StatusPaymentRequired
	}
	copied := *refusal
	return &DnsApiError{
		Status:     status,
		Code:       DnsApiCodeQuota,
		Message:    LimitSentence(refusal),
		Refusal:    &copied,
		RetryAfter: time.Duration(refusal.RetryAfterMs) * time.Millisecond,
	}
}

// The refusal a route's answer of status and body says, its Retry-After seconds given as read: a QuotaRefusal for a
// 402 or a 429 whose body has a limit_key, else the body's code, and invalid's when it has none. Never fails: a body
// it cannot read gives the status's own code.
func ParseDnsApiError(status int, body []byte, retryAfter time.Duration) *DnsApiError {
	apiError := &DnsApiError{Status: status, RetryAfter: retryAfter}
	if status == http.StatusPaymentRequired || status == http.StatusTooManyRequests {
		refusal := &QuotaRefusal{}
		if json.Unmarshal(body, refusal) == nil && refusal.LimitKey != "" {
			apiError.Code = DnsApiCodeQuota
			apiError.Refusal = refusal
			apiError.Message = LimitSentence(refusal)
			if apiError.RetryAfter <= 0 && 0 < refusal.RetryAfterMs {
				apiError.RetryAfter = time.Duration(refusal.RetryAfterMs) * time.Millisecond
			}
			return apiError
		}
	}
	errorBody := &dnsApiErrorBody{}
	if json.Unmarshal(body, errorBody) == nil && isSidecarApiCode(errorBody.Code) {
		apiError.Code = errorBody.Code
		apiError.Message = errorBody.Message
		return apiError
	}
	switch {
	case status == http.StatusServiceUnavailable:
		apiError.Code = DnsApiCodeUnavailable
	case status == http.StatusForbidden:
		apiError.Code = DnsApiCodeRefused
	case status == http.StatusConflict:
		apiError.Code = DnsApiCodeVersionConflict
	default:
		apiError.Code = DnsApiCodeInvalid
	}
	return apiError
}

// owner's canonical form, the one every record route takes: lowercase, with its final dot.
func CanonicalDnsRecordName(owner string) string {
	owner = dnsAsciiLower(strings.TrimSpace(owner))
	if !strings.HasSuffix(owner, ".") {
		owner += "."
	}
	return owner
}

// Whether two spellings of one value of recordType say the same. The block keeps a value in a form of its own: an address
// is compared as one, a TXT by the bytes of its strings, and the rest field by field: the numbers of an MX or SRV by
// their value, which 010 and 10 share, and the host name, the last field, by its canonical form.
func dnsRecordValuesEqual(recordType string, first string, second string) bool {
	switch recordType {
	case "A", "AAAA":
		firstAddress, firstErr := netip.ParseAddr(strings.TrimSpace(first))
		secondAddress, secondErr := netip.ParseAddr(strings.TrimSpace(second))
		return firstErr == nil && secondErr == nil && firstAddress == secondAddress
	case "TXT":
		return dnsTextValue(first) == dnsTextValue(second)
	}
	fields := func(value string) []string {
		fields := strings.Fields(value)
		for index, field := range fields {
			if number, err := strconv.ParseUint(field, 10, 16); err == nil && index < len(fields)-1 {
				fields[index] = strconv.FormatUint(number, 10)
			} else {
				fields[index] = CanonicalDnsRecordName(field)
			}
		}
		return fields
	}
	return slices.Equal(fields(first), fields(second))
}

// A value the zone would hold less of than it says.
var ErrDnsRecordValueCut = errors.New("a value holds a line break, or ; ( or ) outside quotes, where a zone reads them as its own syntax: put the text between quotes on one line")

// ErrDnsRecordValueCut for a value whose presentation form (RFC 1035 §5.1) is not all data: outside quotes and with no
// escape a ; begins a comment, which drops the rest of the value, and ( and ) go unread. A DKIM key or a DMARC policy
// copied with no quotes is such a value: a zone would hold v=DKIM1 alone, and a person would have approved the whole. A
// line break ends a record wherever it stands, so no zone takes a value with one (dnsservice/wire.go).
func CheckDnsRecordValue(value string) error {
	if strings.ContainsAny(value, "\n\r\x00") {
		return ErrDnsRecordValueCut
	}
	quoted := false
	for index := 0; index < len(value); index += 1 {
		switch character := value[index]; {
		case character == '\\':
			index += 1
		case character == '"':
			quoted = !quoted
		case !quoted && (character == ';' || character == '(' || character == ')'):
			return ErrDnsRecordValueCut
		}
	}
	return nil
}

// A TXT value whose spaces no reader would see.
var ErrDnsTextValueCut = errors.New("a TXT holds spaces outside quotes, where each word is a string of its own and readers join them with nothing between: put the text between quotes")

// ErrDnsTextValueCut for a TXT value of several strings (RFC 1035 §5.1) of which one has no quotes: v=spf1 -all is the
// two strings v=spf1 and -all, which every reader joins to v=spf1-all, no SPF record at all. Strings that are each
// between quotes are written so on purpose, as a key longer than one string holds.
func CheckDnsTextValue(value string) error {
	stringCount := 0
	quoted, inString, bare := false, false, false
	for index := 0; index < len(value); index += 1 {
		character := value[index]
		if !quoted && (character == ' ' || character == '\t') {
			inString = false
			continue
		}
		if !inString {
			inString = true
			stringCount += 1
		}
		switch {
		case character == '"':
			quoted = !quoted
		case !quoted:
			bare = true
		}
		if character == '\\' {
			index += 1
		}
	}
	if bare && 1 < stringCount {
		return ErrDnsTextValueCut
	}
	return nil
}

// The bytes of a TXT value in presentation form (RFC 1035 §5.1): its strings, quoted or not, joined, as every reader of
// a TXT joins them, with \DDD and \X undone as the block undoes them: \DDD past 255 wraps, and a \ with nothing after
// it says nothing.
func dnsTextValue(value string) string {
	text := strings.Builder{}
	quoted := false
	for index := 0; index < len(value); index += 1 {
		character := value[index]
		switch {
		case character == '"':
			quoted = !quoted
		case character == '\\' && index+3 < len(value) && dnsTextDigits(value[index+1:index+4]):
			code, _ := strconv.Atoi(value[index+1 : index+4])
			text.WriteByte(byte(code % 256))
			index += 3
		case character == '\\':
			if index += 1; index < len(value) {
				text.WriteByte(value[index])
			}
		case !quoted && (character == ' ' || character == '\t'):
		default:
			text.WriteByte(character)
		}
	}
	return text.String()
}

// Whether text is decimal digits and nothing else.
func dnsTextDigits(text string) bool {
	return strings.Trim(text, "0123456789") == ""
}

// The body of POST /dns/key-record (§12.8, DNS-M7-02): a receiver's key for host, its DER SubjectPublicKeyInfo, and
// the TlsKeyAttestation its identity key signed for that key and the host's identifier set (§13.8), so the TLSA the
// write publishes names only a key the caller holds. Once a rotation's new key serves, the receiver posts that key
// again with the rotated-out keys' hashes in RetireSpkiSha256s, which the same write retires (§15.5; owner decision
// 443).
type DnsKeyRecordRequest struct {
	// mx, or mx.<scope> for a Team scope's receiver.
	Host        string `json:"host"`
	Spki        []byte `json:"spki"`
	Attestation []byte `json:"attestation"`
	// The SHA-256 of each DER SubjectPublicKeyInfo, as TLSA 3 1 1 carries it, of the caller's own published keys of
	// host to retire in the same write. A hash naming no published key of the caller's at host is ignored, so another
	// receiver's key is never retired; one that is not 32 bytes, or names the key the body publishes, is refused.
	RetireSpkiSha256s [][]byte `json:"retire_spki_sha256,omitempty"`
}

// The answer of POST /dns/key-record: the zone's version once the host's TLSA holds the key.
type DnsKeyRecordAnswer struct {
	Version uint64 `json:"version"`
}

// §12.8's key route on the dns block.
const DnsKeyRecordPath = "/dns/key-record"
