//go:build !sidecar_http

// One authoritative zone of a FakeDnsHost: its records in versions, each edit a new serial, so a server
// can lag; delegations with their glue; wildcards; and DNSSEC with NSEC proofs, signed as each answer
// leaves so a test's clock can run for days without a re-signing schedule. An edit may appear later than
// it was made, as a DNS host's own pipeline has it. Its keys sign with P-256 (algorithm 13), one of the
// three the product's validator takes; DNSSEC has no post-quantum algorithm yet.
//
// Guarded by its host's lock: nothing here locks.

package sidecartest

import (
	"bytes"
	"crypto"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// A zone's signing key: the DNSKEY it publishes and the key that signs.
type FakeDnsZoneKey struct {
	Dnskey *dns.DNSKEY
	Signer crypto.Signer
}

// A new P-256 key for origin, both its key-signing and its zone-signing key.
func NewFakeDnsZoneKey(origin string, ttl time.Duration) (*FakeDnsZoneKey, error) {
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.CanonicalName(origin), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: uint32(ttl / time.Second)},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	private, err := key.Generate(256)
	if err != nil {
		return nil, err
	}
	signer, ok := private.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("sidecartest: a %T cannot sign a zone", private)
	}
	return &FakeDnsZoneKey{Dnskey: key, Signer: signer}, nil
}

// One version of a zone: never changed once a server may serve it.
type fakeDnsVersion struct {
	serial      uint32
	at          time.Time
	nameRecords map[string][]dns.RR
}

// An edit made and not yet served.
type fakeDnsPendingEdit struct {
	at   time.Time
	edit func(nameRecords map[string][]dns.RR)
}

type fakeDnsZone struct {
	origin            string
	key               *FakeDnsZoneKey
	negativeTtl       uint32
	signatureLifetime time.Duration
	signatureBackdate time.Duration
	versionCount      int
	mailbox           string
	primary           string

	// oldest first, never empty
	versions []*fakeDnsVersion
	pending  []fakeDnsPendingEdit
}

// Copies the newest version, edits the copy and publishes it at the time now.
func (self *fakeDnsZone) publish(now time.Time, edit func(nameRecords map[string][]dns.RR)) {
	last := self.versions[len(self.versions)-1]
	nameRecords := maps.Clone(last.nameRecords)
	edit(nameRecords)
	maps.DeleteFunc(nameRecords, func(name string, records []dns.RR) bool { return len(records) == 0 })
	self.versions = append(self.versions, &fakeDnsVersion{serial: last.serial + 1, at: now, nameRecords: nameRecords})
	if self.versionCount < len(self.versions) {
		self.versions = slices.Delete(self.versions, 0, len(self.versions)-self.versionCount)
	}
}

// Publishes every pending edit whose time has come, each as its own version.
func (self *fakeDnsZone) settle(now time.Time) {
	slices.SortStableFunc(self.pending, func(a fakeDnsPendingEdit, b fakeDnsPendingEdit) int { return a.at.Compare(b.at) })
	for 0 < len(self.pending) && !self.pending[0].at.After(now) {
		pending := self.pending[0]
		self.pending = self.pending[1:]
		self.publish(pending.at, pending.edit)
	}
}

// The version a server behind serials behind serves.
func (self *fakeDnsZone) version(behind int) *fakeDnsVersion {
	return self.versions[max(0, len(self.versions)-1-behind)]
}

// The records at name of one type, or of every type for 0.
func (self *fakeDnsVersion) records(name string, rrtype uint16) []dns.RR {
	records := []dns.RR{}
	for _, rr := range self.nameRecords[name] {
		if rrtype == 0 || rr.Header().Rrtype == rrtype {
			records = append(records, rr)
		}
	}
	return records
}

// Whether name holds records or stands above a name that does.
func (self *fakeDnsVersion) exists(name string) bool {
	for owner := range self.nameRecords {
		if dns.IsSubDomain(name, owner) {
			return true
		}
	}
	return false
}

// The delegation at or above name and below origin, the highest one, or empty.
func (self *fakeDnsVersion) cutAbove(origin string, name string) string {
	labels := dns.SplitDomainName(name)
	for i := len(labels) - dns.CountLabel(origin) - 1; 0 <= i; i -= 1 {
		owner := dns.Fqdn(strings.Join(labels[i:], "."))
		if 0 < len(self.records(owner, dns.TypeNS)) {
			return owner
		}
	}
	return ""
}

func (self *fakeDnsZone) soa(version *fakeDnsVersion) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: self.origin, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: self.negativeTtl},
		Ns:      self.primary,
		Mbox:    self.mailbox,
		Serial:  version.serial,
		Refresh: 3600, Retry: 600, Expire: 604800, Minttl: self.negativeTtl,
	}
}

// Fills reply for a question the zone holds. dnssec adds signatures and proofs.
func (self *fakeDnsZone) answer(reply *dns.Msg, version *fakeDnsVersion, now time.Time, dnssec bool) error {
	question := reply.Question[0]
	dnssec = dnssec && self.key != nil
	section := &fakeDnsSection{zone: self, version: version, now: now, dnssec: dnssec}
	name := dns.CanonicalName(question.Name)
	reply.Authoritative = true
	// a CNAME is followed while its target stays in the zone; the asker follows the rest
	for range fakeDnsAliasMaxCount {
		cut := version.cutAbove(self.origin, name)
		if cut != "" && !(name == cut && question.Qtype == dns.TypeDS) {
			if 0 < len(reply.Answer) {
				return section.err
			}
			self.refer(reply, section, cut)
			return section.err
		}
		owner := name
		if !version.exists(name) && name != self.origin {
			owner = "*." + section.closestEncloser(name)
			if !version.exists(owner) {
				if len(reply.Answer) == 0 {
					reply.Rcode = dns.RcodeNameError
				}
				section.add(&reply.Ns, []dns.RR{self.soa(version)}, "")
				section.prove(&reply.Ns, name)
				section.prove(&reply.Ns, owner)
				return section.err
			}
		}
		synthesized := ""
		if owner != name {
			synthesized = name
			// the name itself does not exist: the proof that the wildcard may answer
			defer section.prove(&reply.Ns, name)
		}
		if records := self.recordsAt(version, owner, question.Qtype); 0 < len(records) {
			section.add(&reply.Answer, records, synthesized)
			return section.err
		}
		aliases := version.records(owner, dns.TypeCNAME)
		if len(aliases) == 0 {
			section.add(&reply.Ns, []dns.RR{self.soa(version)}, "")
			section.prove(&reply.Ns, owner)
			return section.err
		}
		section.add(&reply.Answer, aliases, synthesized)
		name = dns.CanonicalName(aliases[0].(*dns.CNAME).Target)
		if !dns.IsSubDomain(self.origin, name) {
			return section.err
		}
	}
	return section.err
}

// How far an answer follows aliases inside one zone, as name servers bound it.
const fakeDnsAliasMaxCount = 8

// The records at owner, the apex's own SOA and DNSKEY included.
func (self *fakeDnsZone) recordsAt(version *fakeDnsVersion, owner string, rrtype uint16) []dns.RR {
	if owner == self.origin {
		switch {
		case rrtype == dns.TypeSOA:
			return []dns.RR{self.soa(version)}
		case rrtype == dns.TypeDNSKEY && self.key != nil:
			return []dns.RR{self.key.Dnskey}
		}
	}
	return version.records(owner, rrtype)
}

// A referral to the servers below cut: its NS, its DS or the proof there is none, and glue.
func (self *fakeDnsZone) refer(reply *dns.Msg, section *fakeDnsSection, cut string) {
	reply.Authoritative = false
	servers := section.version.records(cut, dns.TypeNS)
	for _, rr := range servers {
		// a delegation's NS is the child's data: never signed here
		reply.Ns = append(reply.Ns, dns.Copy(rr))
		host := dns.CanonicalName(rr.(*dns.NS).Ns)
		for _, rrtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			for _, glue := range section.version.records(host, rrtype) {
				reply.Extra = append(reply.Extra, dns.Copy(glue))
			}
		}
	}
	if section.dnssec {
		if signers := section.version.records(cut, dns.TypeDS); 0 < len(signers) {
			section.add(&reply.Ns, signers, "")
		} else {
			section.prove(&reply.Ns, cut)
		}
	}
}

// One answer being built.
type fakeDnsSection struct {
	zone    *fakeDnsZone
	version *fakeDnsVersion
	now     time.Time
	dnssec  bool
	err     error
	// the NSEC owners already in the answer
	provedOwners []string
}

// Appends rrset with its signature, renamed to synthesized where a wildcard answers.
func (self *fakeDnsSection) add(section *[]dns.RR, rrset []dns.RR, synthesized string) {
	records := make([]dns.RR, 0, len(rrset)+1)
	for _, rr := range rrset {
		records = append(records, dns.Copy(rr))
	}
	if self.dnssec {
		signature := &dns.RRSIG{
			Algorithm:  self.zone.key.Dnskey.Algorithm,
			KeyTag:     self.zone.key.Dnskey.KeyTag(),
			SignerName: self.zone.origin,
			Inception:  uint32(self.now.Add(-self.zone.signatureBackdate).Unix()),
			Expiration: uint32(self.now.Add(self.zone.signatureLifetime).Unix()),
			Hdr:        dns.RR_Header{Ttl: rrset[0].Header().Ttl},
		}
		if err := signature.Sign(self.zone.key.Signer, records); err != nil && self.err == nil {
			self.err = fmt.Errorf("sidecartest: signing %s %s: %w", rrset[0].Header().Name, dns.TypeToString[rrset[0].Header().Rrtype], err)
		}
		records = append(records, signature)
	}
	if synthesized != "" {
		for _, rr := range records {
			rr.Header().Name = synthesized
		}
	}
	*section = append(*section, records...)
}

// The longest ancestor of name that exists.
func (self *fakeDnsSection) closestEncloser(name string) string {
	labels := dns.SplitDomainName(name)
	for i := 1; i < len(labels); i += 1 {
		ancestor := dns.Fqdn(strings.Join(labels[i:], "."))
		if ancestor == self.zone.origin || self.version.exists(ancestor) {
			return ancestor
		}
	}
	return self.zone.origin
}

// Appends the NSEC at name, or the one covering it, once.
func (self *fakeDnsSection) prove(section *[]dns.RR, name string) {
	if !self.dnssec {
		return
	}
	owners := []string{self.zone.origin}
	for owner := range self.version.nameRecords {
		if owner == self.zone.origin {
			continue
		}
		// a name under a delegation is glue, never the zone's own
		if cut := self.version.cutAbove(self.zone.origin, owner); cut == "" || cut == owner {
			owners = append(owners, owner)
		}
	}
	slices.SortFunc(owners, fakeDnsCompareNames)
	i, found := slices.BinarySearchFunc(owners, name, fakeDnsCompareNames)
	if !found {
		i = (i - 1 + len(owners)) % len(owners)
	}
	owner := owners[i]
	if slices.Contains(self.provedOwners, owner) {
		return
	}
	self.provedOwners = append(self.provedOwners, owner)
	types := []uint16{dns.TypeRRSIG, dns.TypeNSEC}
	if owner == self.zone.origin {
		types = append(types, dns.TypeSOA, dns.TypeDNSKEY)
	}
	for _, rr := range self.version.nameRecords[owner] {
		types = append(types, rr.Header().Rrtype)
	}
	slices.Sort(types)
	self.add(section, []dns.RR{&dns.NSEC{
		Hdr:        dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: self.zone.negativeTtl},
		NextDomain: owners[(i+1)%len(owners)],
		TypeBitMap: slices.Compact(types),
	}}, "")
}

// Canonical name order (RFC 4034 section 6.1): by label from the right, as lowercase octets.
func fakeDnsCompareNames(a string, b string) int {
	aLabels, bLabels := fakeDnsLabels(a), fakeDnsLabels(b)
	return slices.CompareFunc(aLabels, bLabels, func(x []byte, y []byte) int { return bytes.Compare(x, y) })
}

// name's labels from the right, their escapes undone.
func fakeDnsLabels(name string) [][]byte {
	labels := [][]byte{}
	for _, text := range slices.Backward(dns.SplitDomainName(dns.CanonicalName(name))) {
		label := []byte{}
		for i := 0; i < len(text); i += 1 {
			if text[i] != '\\' || i+1 == len(text) {
				label = append(label, text[i])
				continue
			}
			if i+3 < len(text) && '0' <= text[i+1] && text[i+1] <= '9' {
				label = append(label, (text[i+1]-'0')*100+(text[i+2]-'0')*10+text[i+3]-'0')
				i += 3
				continue
			}
			i += 1
			label = append(label, text[i])
		}
		labels = append(labels, label)
	}
	return labels
}
