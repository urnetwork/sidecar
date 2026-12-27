// An alias without mail (DESIGN-NAMES.md S6). A name that moved to another network may be that network's alias once the
// earlier one's ended. Where an earlier network received mail at it, the alias answers its label's web records and says, at
// every name, that no mail is taken: people, banks and websites still have addresses under the name, and what they send
// must never reach whoever has the name now. Nor can anybody send as it: no DKIM key answers, and SPF allows no sender.
//
// The alias row says so as its second rdata, which the server writes from the network that first received mail there.

package dnsservice

import (
	"strings"

	"github.com/miekg/dns"
)

// The second rdata of an alias row whose names take no mail.
const DnsAliasNoMail = "no-mail"

// The label's names directly below its apex that serve mail alone, with everything below them: its mx host and that
// host's TLSA, the burners' zone, and what announces its mail's TLS.
var dnsAliasMailLabels = map[string]bool{"mx": true, "b": true, "mta-sts": true, "_mta-sts": true, "_tls": true}

// Whether name, at or below the alias's apex and canonical, is one that serves mail alone, which an alias without mail
// answers as a name that isn't there. DKIM keys are below _domainkey at the apex and at each replying burner's owner.
func (self *zoneAlias) hidesMailName(name string) bool {
	if !self.noMail || name == self.apex {
		return false
	}
	labels := dns.SplitDomainName(strings.TrimSuffix(name, "."+self.apex))
	if len(labels) == 0 {
		return false
	}
	if dnsAliasMailLabels[labels[len(labels)-1]] {
		return true
	}
	for _, label := range labels {
		if label == dnsDomainKeyLabel {
			return true
		}
	}
	return false
}

// An SPF record of the label's, as an alias without mail answers it: nobody sends as this name.
func (self *zoneAlias) refuseSending(record *dns.TXT) {
	if self.noMail && strings.HasPrefix(strings.ToLower(strings.Join(record.Txt, "")), "v=spf1") {
		record.Txt = []string{"v=spf1 -all"}
	}
}

// Whether the name exists under an alias without mail. Each such name answers a null MX, one with a CNAME too: with no MX
// at all a sender would try the name's address, and through a CNAME it would try the target's.
func (self *zoneLookup) noMail() bool {
	return self.alias != nil && self.alias.noMail && self.exists()
}

// RFC 7505's null MX: this name takes no mail.
func (self *ZoneView) nullMx(owner string) dns.RR {
	return &dns.MX{
		Hdr:        dns.RR_Header{Name: owner, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: self.denialSoa().Hdr.Ttl},
		Preference: 0,
		Mx:         ".",
	}
}
