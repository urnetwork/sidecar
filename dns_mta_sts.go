//go:build !ios_extension

// MTA-STS's policy for a zone's mail host (§12.7, §15.5, RFC 8461; DNS-M8-01): the text a mail-enabled
// network's receivers serve at https://mta-sts.<zone>/.well-known/mta-sts.txt as a system publish (MAIL-M8-08),
// and the id §12.7's _mta-sts TXT carries, "v=STSv1; id=<id>", which changes exactly when the text does, so a
// sender refetches the policy on a change (RFC 8461 §3.1). A label and its alias keep the same policy text.
// When a verified mail domain shares the TXT, §15.9.1's UTC id also covers the custom policies below.
//
// Burner domains publish no policy, and senders never take a parent zone's (RFC 8461 §3.4), so a <blabel> gets
// none. A Team scope's apex gets none either until a scope
// publish exists, since no receiver serves a scope's policy (§13.9 names no scope publish; QD-1206).

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The policy mode §15.5 serves: senders that cannot validate the mail host's certificate do not deliver.
const MtaStsModeEnforce = "enforce"

// The policy's parameters. One object both the dns writer and the receivers read, so its defaults stay in one
// place: a change here changes the policy and its id together.
type MtaStsSettings struct {
	// §15.5's enforce.
	Mode string
	// Seconds a sender caches the policy (RFC 8461 §3.2 max_age): two weeks, which RFC 8461 §3.2 suggests as weeks or
	// more, and well under its 31557600 bound. Must be positive.
	MaxAgeSeconds int
	// The lifetime for a custom domain and the same interval of mode none after departure (§15.9.1).
	CustomMaxAge time.Duration
	// How many hex digits of the policy's SHA-256 its id takes: 32, RFC 8461 §3.1's longest id.
	IdDigitCount int
}

// §15.5's policy: enforce, cached two weeks, its id 32 hex digits.
func DefaultMtaStsSettings() *MtaStsSettings {
	return &MtaStsSettings{
		Mode:          MtaStsModeEnforce,
		MaxAgeSeconds: 14 * 24 * 3600,
		CustomMaxAge:  24 * time.Hour,
		IdDigitCount:  32,
	}
}

// The shared UTC change id is a single system TXT. A second answer, even an identical one, is ambiguous.
func (self *DnsZone) mailPolicyId() string {
	id := ""
	for _, row := range self.RecordSets {
		if row.Name != "_mta-sts."+self.Apex() || row.Type != "TXT" {
			continue
		}
		if id != "" || row.Kind != "system" || len(row.Values) != 1 {
			return ""
		}
		text := row.Values[0]
		id = strings.TrimSuffix(strings.TrimPrefix(text, `"v=STSv1; id=`), `"`)
		if stamp, err := time.Parse("20060102150405", id); err != nil || stamp.Year() == 0 ||
			stamp.Format("20060102150405") != id || text != `"v=STSv1; id=`+id+`"` {
			return ""
		}
	}
	return id
}

// The permitted custom policy set for this exact authenticated zone snapshot (MAILDNS-16, QD-2239).
// No fallback to a generic custom host, a parent zone or an observed DNS answer can supply a missing binding.
func (self *DnsZone) MailPolicies(now time.Time, settings *MtaStsSettings) map[string]DnsMailPolicy {
	if settings == nil {
		settings = DefaultMtaStsSettings()
	}
	if self == nil || self.NetworkId == (Id{}) || self.Version == 0 || !tlsDnsLabelCanonical(self.Label) ||
		!strings.HasSuffix(self.Root, ".") || settings.CustomMaxAge != DefaultMtaStsSettings().CustomMaxAge {
		return nil
	}
	id := self.mailPolicyId()
	if id == "" {
		return nil
	}
	seen := map[string]bool{}
	result := map[string]DnsMailPolicy{}
	for _, mapping := range self.CustomHosts {
		key := strings.TrimSuffix(dnsAsciiLower(mapping.Host), ".")
		if seen[key] {
			delete(result, key)
			continue
		}
		seen[key] = true
		policy := mapping.MailPolicy
		if policy == nil || policy.Id != id || mapping.Owner != "mta-sts."+self.Apex() ||
			mapping.State != DnsCustomHostStateActive || !mapping.Ready ||
			(mapping.CaaMode == DnsCustomHostModeStrong && !mapping.EffectiveCaaChainOk) ||
			(mapping.CaaMode != DnsCustomHostModeStrong && mapping.CaaMode != DnsCustomHostModeWeak) {
			continue
		}
		domain, found := strings.CutPrefix(mapping.Host, "mta-sts.")
		if !found || !strings.Contains(domain, ".") {
			continue
		}
		if _, err := TlsCustomIdentifierSet(mapping.Host, []string{strings.TrimSuffix(self.Root, ".")}); err != nil {
			continue
		}
		if policy.Departed != 0 {
			left := time.UnixMilli(policy.Departed)
			if policy.Departed < 0 || policy.Mx != nil || now.Before(left) || !now.Before(left.Add(settings.CustomMaxAge)) {
				continue
			}
		} else if !policy.matchesMx(domain, strings.TrimSuffix(self.Apex(), "."), mapping.CaaMode) {
			continue
		}
		result[key] = DnsMailPolicy{Id: id, Mx: slices.Clone(policy.Mx), Departed: policy.Departed}
	}
	return result
}

// A known change of text must advance the shared id as well as the version. Other domains may also
// have advanced the shared id. They cannot move an existing withdrawal's clock.
func (self *DnsZone) mailPolicyFollows(previous *DnsZone, now time.Time) bool {
	id := previous.mailPolicyId()
	if id == "" {
		return true
	}
	old := map[string]*DnsMailPolicy{}
	for _, mapping := range previous.CustomHosts {
		if mapping.MailPolicy != nil && mapping.MailPolicy.Id == id {
			old[mapping.Host] = mapping.MailPolicy
		}
	}
	for name, policy := range self.MailPolicies(now, nil) {
		if policy.Id < id || policy.Id != id && previous.Version == self.Version {
			return false
		}
		prior, found := old[name]
		if !found {
			continue
		}
		if prior.Departed != 0 && policy.Departed != 0 && prior.Departed != policy.Departed {
			return false
		}
		if (prior.Departed != policy.Departed || !slices.Equal(prior.Mx, policy.Mx)) &&
			(prior.Id == policy.Id || previous.Version == self.Version) {
			return false
		}
	}
	return true
}

// Normal delegation names just this network's MX. Strong mode carries the customer's own exact host list.
func (self *DnsMailPolicy) matchesMx(domain string, apex string, mode string) bool {
	if mode == DnsCustomHostModeWeak {
		return len(self.Mx) == 1 && self.Mx[0] == "mx."+apex
	}
	seen := map[string]bool{}
	for _, host := range self.Mx {
		if seen[host] || !tlsDnsNameCanonical(host) || !strings.HasSuffix(host, "."+domain) || host == "mta-sts."+domain {
			return false
		}
		seen[host] = true
	}
	return len(seen) != 0
}

// The policy for the mail host mxHost, a name with or without its final dot (RFC 8461 §3.2), its lines ending in
// CRLF. settings nil takes DefaultMtaStsSettings.
func MtaStsPolicy(mxHost string, settings *MtaStsSettings) string {
	if settings == nil {
		settings = DefaultMtaStsSettings()
	}
	mxHost = strings.TrimSuffix(strings.ToLower(mxHost), ".")
	return fmt.Sprintf("version: STSv1\r\nmode: %s\r\nmx: %s\r\nmax_age: %d\r\n", settings.Mode, mxHost, settings.MaxAgeSeconds)
}

// The id of policy as _mta-sts carries it: the first IdDigitCount lowercase hex digits of its SHA-256, so it
// changes exactly when the policy does and stays within RFC 8461 §3.1's 1 to 32 alphanumerics. settings nil takes
// DefaultMtaStsSettings.
func MtaStsPolicyId(policy string, settings *MtaStsSettings) string {
	if settings == nil {
		settings = DefaultMtaStsSettings()
	}
	digest := sha256.Sum256([]byte(policy))
	text := hex.EncodeToString(digest[:])
	return text[:min(max(settings.IdDigitCount, 1), len(text))]
}
