// §14.6's custom domains at the send gate (D-SMTP-15, R-SMTP-12, D-SMTP-5; SMTP-M9-34): a network's
// verified network_domain (§7.6) may be the header From domain, its _domainkey delegated to §12's dns or
// CNAMEd per selector to <net>.<root>, and the customer's _dmarc at adkim=s, so only a signature under the
// network's own selectors aligns (§2.8 EX2 names what delegating it into URnetwork's zone costs). The From
// row reaches this for a From in none of the network's zones and with no BURNER flag:
//
//	verified   the domain is one of SmtpGateFacts.VerifiedDomains, which the feed loads from network_domain
//	           while its verify_time stands, so a domain added and not yet proven, and one the daily recheck
//	           dropped, send nothing: DENIED from_domain. A verified name at or below <root> is no custom
//	           domain: the zone row answers the network's own names, and nothing else under <root> is the
//	           network's to send From
//	plan       every plan sends from a verified domain, under its own caps and the account verification gate.
//	           The old Team downgrade clock no longer limits mail (D-TIER-26).
//	envelope   b.<net>.<root>, as for the network's own mail; b.<domain> for a domain in strict mode
//	           (StrictDomains; §15.4), with the customer's MX and SPF include. Z4 proves MAIL FROM is at it,
//	           and the edge derives it from the network alone, never from the sidecar (SPEC.md section 3).
//	           The domain is picked by sidecar.SmtpStrictCustomDomain, the rule MAIL's bounce address picks by
//	           over the same set as GET /mail/status names it (QD-1129)
//
// The signature's d= is header_from_domain (Z5's literal), so a custom-domain send signs under that domain or
// fails: its selectors go through POST /smtp/dkim-keys with d=<domain>, which takes them only while this row
// would pass the domain (SmtpCustomDomainSendable), and the server writes them at <sel>._domainkey.<net>.<root>,
// which a delegated _domainkey.<domain> answers (dnsservice.DelegatedZones) and a per-selector CNAME names.
//
// Nothing here is Postgres's: the facts are memory a feed fills off the path (I-12).

package smtpedgeservice

import (
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The row's own refusal.
const smtpGateReasonCustomDomainWithheld = "custom_domain_withheld"

// All known plans permit custom domains. The old withholding time in a cached feed has no effect (D-TIER-26).
func SmtpCustomDomainSendable(tier string, _ time.Time, _ time.Time) bool {
	return tier == smtpTierCommunity || tier == smtpTierPro || tier == smtpTierTeam
}

// Whether domain, lowercase with no final dot, is one of facts' verified domains outside root.
func smtpGateVerifiedDomain(facts *SmtpGateFacts, domain string, root string) bool {
	if domain == root || strings.HasSuffix(domain, "."+root) {
		return false
	}
	return slices.ContainsFunc(facts.VerifiedDomains, func(verifiedDomain string) bool {
		return strings.TrimSuffix(strings.ToLower(verifiedDomain), ".") == domain
	})
}

// The row for a From domain in none of the network's zones (see the file header), networkZone its
// <net>.<root>: the envelope its mail takes, or a refusal's reason. facts.Limits is loaded.
func checkSmtpCustomDomain(facts *SmtpGateFacts, fromDomain string, networkZone string, now time.Time, settings *SmtpEdgeSettings) (envelopeDomain string, reason string) {
	if !smtpGateVerifiedDomain(facts, fromDomain, strings.ToLower(settings.Root)) {
		return "", smtpGateReasonFrom
	}
	if !SmtpCustomDomainSendable(facts.Limits.Tier, facts.CustomDomainWithholdTime, now) {
		return "", smtpGateReasonCustomDomainWithheld
	}
	// the sender's bounce address picks by the same rule over the same set (GET /mail/status), so the two agree
	strictDomain := sidecar.SmtpStrictCustomDomain(fromDomain, facts.StrictDomains, settings.Root)
	return sidecar.SmtpEnvelopeDomain(networkZone, strictDomain), ""
}
