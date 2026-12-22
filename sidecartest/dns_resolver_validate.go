//go:build !sidecar_http

// FakeValidatingResolver's DNSSEC validation (RFC 4035, RFC 5155, RFC 9824), written apart from the
// product's validator so a slip in either shows as a disagreement. It walks from the anchors a label at
// a time: a DS below a secure zone leads to the child's keys, a proof that a delegation has none makes
// everything below insecure, and anything else that does not verify is bogus with its reason.

package sidecartest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// What validation found: secure, insecure, or bogus with a reason.
type fakeResolverVerdict struct {
	secure bool
	// why the answer is bogus, or empty
	reason string
}

// A zone on the way down, with the keys its parent vouches for.
type fakeResolverZone struct {
	apex string
	keys []*dns.DNSKEY
	// no chain reaches here: nothing below can be checked
	insecure bool
}

// The entry's verdict, worked out once. An error is a DS or a DNSKEY no server gave, which settles nothing: the
// next question looks again.
func (self *FakeValidatingResolver) validate(ctx context.Context, entry *fakeResolverEntry) (*fakeResolverVerdict, error) {
	verdict := func() *fakeResolverVerdict {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return entry.verdict
	}()
	if verdict != nil {
		return verdict, nil
	}
	verdict = &fakeResolverVerdict{}
	zone, err := self.zoneOf(ctx, entry.question)
	if errors.Is(err, ErrFakeResolverUnreachable) {
		return nil, err
	}
	if err == nil && !zone.insecure {
		err = self.verifyEntry(entry, zone)
		verdict.secure = err == nil
	}
	if err != nil {
		verdict.reason = fmt.Sprintf("%s %s: %s", entry.question.name, dns.TypeToString[entry.question.rrtype], err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry.verdict == nil {
		entry.verdict = verdict
		if verdict.reason != "" {
			self.validationReasons = append(self.validationReasons, verdict.reason)
		}
	}
	return entry.verdict, nil
}

// The zone that holds question, from the anchors down.
func (self *FakeValidatingResolver) zoneOf(ctx context.Context, question fakeResolverQuestion) (*fakeResolverZone, error) {
	anchors := self.currentSettings().Anchors
	if len(anchors) == 0 {
		return &fakeResolverZone{insecure: true}, nil
	}
	zone, err := self.zoneKeys(ctx, ".", func(key *dns.DNSKEY) bool {
		return slices.ContainsFunc(anchors, func(anchor *dns.DNSKEY) bool {
			return anchor.KeyTag() == key.KeyTag() && anchor.PublicKey == key.PublicKey
		})
	})
	if err != nil {
		return nil, err
	}
	labels := dns.SplitDomainName(question.name)
	for i := len(labels) - 1; 0 <= i; i -= 1 {
		name := dns.Fqdn(strings.Join(labels[i:], "."))
		if name == question.name && question.rrtype == dns.TypeDS {
			// a DS is its parent's
			return zone, nil
		}
		entry, err := self.fetch(ctx, fakeResolverQuestion{name: name, rrtype: dns.TypeDS}, 0)
		if err != nil {
			return nil, err
		}
		signers := []*dns.DS{}
		for _, rr := range entry.records {
			if signer, ok := rr.(*dns.DS); ok {
				signers = append(signers, signer)
			}
		}
		if err := self.verifyEntry(entry, zone); err != nil {
			return nil, fmt.Errorf("the DS of %s: %w", name, err)
		}
		if len(signers) == 0 {
			if entry.nameError {
				return zone, nil
			}
			if fakeResolverDelegates(entry, name) {
				return &fakeResolverZone{insecure: true}, nil
			}
			continue
		}
		if zone, err = self.zoneKeys(ctx, name, func(key *dns.DNSKEY) bool {
			return slices.ContainsFunc(signers, func(signer *dns.DS) bool {
				digest := key.ToDS(signer.DigestType)
				return digest != nil && signer.KeyTag == digest.KeyTag && signer.Algorithm == digest.Algorithm && strings.EqualFold(signer.Digest, digest.Digest)
			})
		}); err != nil {
			return nil, err
		}
	}
	return zone, nil
}

// The keys of the zone at apex, its key set signed by one that trusted accepts.
func (self *FakeValidatingResolver) zoneKeys(ctx context.Context, apex string, trusted func(key *dns.DNSKEY) bool) (*fakeResolverZone, error) {
	entry, err := self.fetch(ctx, fakeResolverQuestion{name: apex, rrtype: dns.TypeDNSKEY}, 0)
	if err != nil {
		return nil, err
	}
	zone := &fakeResolverZone{apex: apex}
	entryKeys := []*dns.DNSKEY{}
	for _, rr := range entry.records {
		if key, ok := rr.(*dns.DNSKEY); ok {
			entryKeys = append(entryKeys, key)
			if trusted(key) {
				zone.keys = append(zone.keys, key)
			}
		}
	}
	if len(zone.keys) == 0 {
		return nil, fmt.Errorf("no key of %s is the one its parent names", apex)
	}
	if _, err := self.verifyRrset(entry.records, zone); err != nil {
		return nil, fmt.Errorf("the keys of %s: %w", apex, err)
	}
	zone.keys = entryKeys
	return zone, nil
}

// Whether entry's denial of a DS at name shows a delegation there: NS in the bitmap of the record that
// names it, or an opt-out span over it.
func fakeResolverDelegates(entry *fakeResolverEntry, name string) bool {
	for _, rr := range entry.authority {
		switch proof := rr.(type) {
		case *dns.NSEC:
			if dns.CanonicalName(proof.Hdr.Name) == name {
				return slices.Contains(proof.TypeBitMap, dns.TypeNS) && !slices.Contains(proof.TypeBitMap, dns.TypeSOA)
			}
		case *dns.NSEC3:
			if proof.Match(name) {
				return slices.Contains(proof.TypeBitMap, dns.TypeNS) && !slices.Contains(proof.TypeBitMap, dns.TypeSOA)
			}
			if proof.Flags&1 == 1 && proof.Cover(name) {
				return true
			}
		}
	}
	return false
}

// Checks an answer or a denial against its zone's keys.
func (self *FakeValidatingResolver) verifyEntry(entry *fakeResolverEntry, zone *fakeResolverZone) error {
	proofs, err := self.verifiedProofs(entry, zone)
	if err != nil {
		return err
	}
	name := entry.question.name
	if 0 < len(entry.records) {
		signature, err := self.verifyRrset(entry.records, zone)
		if err != nil {
			return err
		}
		// a signature does not count a wildcard's own label (RFC 4034 section 3.1.3), so one that leaves out only the
		// asterisk of the name asked for is that name's and expanded nothing
		if int(signature.Labels) < dns.CountLabel(strings.TrimPrefix(name, "*.")) {
			// a wildcard answered: nothing closer may exist
			labels := dns.SplitDomainName(name)
			closer := dns.Fqdn(strings.Join(labels[len(labels)-int(signature.Labels)-1:], "."))
			if !proofs.covers(closer) {
				return fmt.Errorf("a wildcard's answer without the proof that %s does not exist", closer)
			}
		}
		return nil
	}
	return proofs.deny(name, entry.question.rrtype, entry.nameError)
}

// Finds a signature over records that one of zone's keys made and the clock allows.
func (self *FakeValidatingResolver) verifyRrset(records []dns.RR, zone *fakeResolverZone) (*dns.RRSIG, error) {
	now := self.clock.Now()
	rrset := []dns.RR{}
	signatures := []*dns.RRSIG{}
	for _, rr := range records {
		if signature, ok := rr.(*dns.RRSIG); ok {
			signatures = append(signatures, signature)
		} else {
			rrset = append(rrset, rr)
		}
	}
	reason := "no signature"
	for _, signature := range signatures {
		if dns.CanonicalName(signature.SignerName) != zone.apex {
			reason = "signed by " + signature.SignerName + ", not " + zone.apex
			continue
		}
		if !signature.ValidityPeriod(now) {
			reason = "a signature outside its time"
			continue
		}
		for _, key := range zone.keys {
			if key.KeyTag() != signature.KeyTag {
				continue
			}
			if err := signature.Verify(key, rrset); err != nil {
				reason = "a signature that does not verify"
				continue
			}
			return signature, nil
		}
	}
	return nil, fmt.Errorf("%s", reason)
}

// The denial records of one answer whose signatures verified.
type fakeResolverProofs struct {
	nsecs  []*dns.NSEC
	nsec3s []*dns.NSEC3
}

// Checks every signed set in the entry's authority section and keeps its denial records.
func (self *FakeValidatingResolver) verifiedProofs(entry *fakeResolverEntry, zone *fakeResolverZone) (*fakeResolverProofs, error) {
	type ownerType struct {
		owner  string
		rrtype uint16
	}
	keyRecords := map[ownerType][]dns.RR{}
	order := []ownerType{}
	for _, rr := range entry.authority {
		key := ownerType{owner: dns.CanonicalName(rr.Header().Name), rrtype: rr.Header().Rrtype}
		if signature, ok := rr.(*dns.RRSIG); ok {
			key.rrtype = signature.TypeCovered
		}
		if keyRecords[key] == nil {
			order = append(order, key)
		}
		keyRecords[key] = append(keyRecords[key], rr)
	}
	proofs := &fakeResolverProofs{}
	for _, key := range order {
		if _, err := self.verifyRrset(keyRecords[key], zone); err != nil {
			return nil, fmt.Errorf("%s %s: %w", key.owner, dns.TypeToString[key.rrtype], err)
		}
		for _, rr := range keyRecords[key] {
			switch proof := rr.(type) {
			case *dns.NSEC:
				proofs.nsecs = append(proofs.nsecs, proof)
			case *dns.NSEC3:
				proofs.nsec3s = append(proofs.nsec3s, proof)
			}
		}
	}
	return proofs, nil
}

// Whether name lies between the NSEC's owner and the next name, round the zone's end included.
func fakeResolverNsecCovers(proof *dns.NSEC, name string) bool {
	owner, next := dns.CanonicalName(proof.Hdr.Name), dns.CanonicalName(proof.NextDomain)
	afterOwner := 0 < fakeDnsCompareNames(name, owner)
	beforeNext := fakeDnsCompareNames(name, next) < 0
	if fakeDnsCompareNames(owner, next) < 0 {
		return afterOwner && beforeNext
	}
	return afterOwner || beforeNext
}

// Whether a proof shows name does not exist, a wildcard aside.
func (self *fakeResolverProofs) covers(name string) bool {
	for _, proof := range self.nsecs {
		if fakeResolverNsecCovers(proof, name) && !dns.IsSubDomain(name, dns.CanonicalName(proof.NextDomain)) {
			return true
		}
	}
	return slices.ContainsFunc(self.nsec3s, func(proof *dns.NSEC3) bool { return proof.Cover(name) })
}

// The types a proof shows at name, and whether one names it.
func (self *fakeResolverProofs) typesAt(name string) ([]uint16, bool) {
	for _, proof := range self.nsecs {
		if dns.CanonicalName(proof.Hdr.Name) == name {
			return proof.TypeBitMap, true
		}
		// a name with nothing of its own above one that has
		if fakeResolverNsecCovers(proof, name) && dns.IsSubDomain(name, dns.CanonicalName(proof.NextDomain)) {
			return nil, true
		}
	}
	for _, proof := range self.nsec3s {
		if proof.Match(name) {
			return proof.TypeBitMap, true
		}
	}
	return nil, false
}

// The closest ancestor of name the proofs show to exist.
func (self *fakeResolverProofs) closestEncloser(name string) string {
	labels := dns.SplitDomainName(name)
	for i := 1; i < len(labels); i += 1 {
		ancestor := dns.Fqdn(strings.Join(labels[i:], "."))
		if _, ok := self.typesAt(ancestor); ok {
			return ancestor
		}
		for _, proof := range self.nsecs {
			// both names an NSEC joins exist, and so does everything above them
			if dns.IsSubDomain(ancestor, dns.CanonicalName(proof.Hdr.Name)) || dns.IsSubDomain(ancestor, dns.CanonicalName(proof.NextDomain)) {
				return ancestor
			}
		}
	}
	return "."
}

// Checks that the proofs deny rrtype at name, or the name itself where nameError.
func (self *fakeResolverProofs) deny(name string, rrtype uint16, nameError bool) error {
	if types, ok := self.typesAt(name); ok {
		// compact denial (RFC 9824) names the missing name itself, with or without NXNAME
		if nameError && !slices.Contains(types, dns.TypeNXNAME) {
			return fmt.Errorf("NXDOMAIN for a name its own proof shows")
		}
		if slices.Contains(types, rrtype) || slices.Contains(types, dns.TypeCNAME) {
			return fmt.Errorf("no answer for a type its own proof shows")
		}
		return nil
	}
	encloser := self.closestEncloser(name)
	labels := dns.SplitDomainName(name)
	closer := dns.Fqdn(strings.Join(labels[len(labels)-dns.CountLabel(encloser)-1:], "."))
	if !self.covers(closer) {
		if rrtype == dns.TypeDS && slices.ContainsFunc(self.nsec3s, func(proof *dns.NSEC3) bool { return proof.Flags&1 == 1 && proof.Cover(name) }) {
			return nil
		}
		return fmt.Errorf("a denial without proof that %s does not exist", closer)
	}
	wildcard := fakeDnsUnder("*", encloser)
	types, ok := self.typesAt(wildcard)
	if nameError {
		if ok || !self.covers(wildcard) {
			return fmt.Errorf("NXDOMAIN without proof that %s does not exist", wildcard)
		}
		return nil
	}
	if !ok {
		return fmt.Errorf("no data and no proof of what %s holds", wildcard)
	}
	if slices.Contains(types, rrtype) || slices.Contains(types, dns.TypeCNAME) {
		return fmt.Errorf("no data for a type %s holds", wildcard)
	}
	return nil
}
