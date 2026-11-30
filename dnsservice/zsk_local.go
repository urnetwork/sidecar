// The ZSK signer (§12.6's Keys; owner decision 809): what makes an edge's fresh signatures. On an edge
// host it is the host's signer, dnssigner, reached over a local socket (DnsSignerClient), which alone
// holds the current ZSK, so a flaw in connect's process, which parses untrusted transport traffic, yields
// signatures while it lasts but never the key. DnsZskLocal is the ZSK in this process: the signer's core,
// which DnsSignerService serves, and what harnesses and tests sign with.
//
// A signer owns each signature's timing (QD-1458's second answer): its inception the setting's offset
// before the signer's own now, its expiration a jittered signing.lifetime_s after, cut to the window end
// the caller names while that end is ahead. It signs RRsets, never digests, and refuses what an edge never
// asks: a root it does not serve, an owner outside that root, the DNSKEY RRset, which only the KSK signs
// (its signatures come pre-signed in the window), a type no RRSIG covers, and records that are not one
// RRset. A caller names the ZSK by the DNSKEY its window publishes, so a signer holding another key
// refuses rather than sign under the caller's key tag; the key tag is the signer's own reading of that
// DNSKEY. Each call is all or nothing, under a bucket for its purpose: answers at signatures_per_second,
// self-checks at signer.check_per_second (QD-1458's fourteenth answer), so a flood of queries never
// stalls a zone build.

package dnsservice

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/miekg/dns"
	"github.com/urnetwork/sidecar"
)

var (
	// The signer's bucket for the call's purpose had too little left: an answer goes out with TC over
	// UDP and SERVFAIL over TCP, as at signatures_per_second today.
	ErrDnsSignerCapped = errors.New("dns signer at its cap")
	// The signer cannot sign with the key asked now: it is down, has no key, or holds another. An edge
	// answers from signatures it has cached, each valid for at least its RRset's TTL, and SERVFAIL past
	// them (QD-1458's third answer).
	ErrDnsSignerUnavailable = errors.New("dns signer unavailable")
	// The signer will never sign what was asked: a root it does not serve, an owner outside it, the
	// DNSKEY RRset, or records that are not one RRset (QD-1458's second answer: 403).
	ErrDnsSignerRefused = errors.New("dns signer refused")
)

// The signer holds a key other than the one the caller's window publishes. Unavailable, since the
// caller's keys cannot sign until it checks the signer's key; the service answers it 409.
var errDnsSignerOtherKey = fmt.Errorf("%w: the signer holds another key", ErrDnsSignerUnavailable)

// What a signature is for, which picks the signer's bucket.
type DnsSignPurpose string

const (
	// An answer to a query, under signatures_per_second.
	DnsSignPurposeAnswer DnsSignPurpose = "answer"
	// SelfCheck's probes, under signer.check_per_second (QD-1458's fourteenth answer).
	DnsSignPurposeCheck DnsSignPurpose = "check"
)

// What signs with the current ZSK for an edge: the host's signer over its socket (DnsSignerClient), or
// the ZSK in this process (DnsZskLocal). Safe for concurrent use.
type DnsZskSigner interface {
	// The ZSK's public key, nil while it is unknown, as for a client that has not read its signer's key.
	Public() crypto.PublicKey
	// Signs each RRset of rrsets, in order, under root with the ZSK that zsk, the DNSKEY the caller's
	// window publishes, names: inception and expiration from the signer's clock, valid at most
	// signing.lifetime_s and never past notAfter while notAfter is ahead. All or nothing:
	// ErrDnsSignerCapped at its bucket for purpose, ErrDnsSignerUnavailable when it cannot sign with
	// zsk now, ErrDnsSignerRefused for what it never signs.
	SignRrsets(ctx context.Context, purpose DnsSignPurpose, root string, zsk *dns.DNSKEY, notAfter time.Time, rrsets [][]dns.RR) ([]*dns.RRSIG, error)
	// A channel that closes at the next change of Public's key, its first reading included, and, for a
	// signer that can go down, when it answers again, so a caller whose check failed meanwhile tries
	// again. Take it immediately before reading Public, as a monitor's subscribe goes.
	Changed() <-chan struct{}
}

var _ DnsZskSigner = (*DnsZskLocal)(nil)

// The ZSK in this process, with each purpose's bucket on its clock. Its key never changes. Safe for
// concurrent use: the buckets lock briefly and the rest never changes.
type DnsZskLocal struct {
	settings *DnsSettings
	clock    sidecar.Clock
	zsk      crypto.Signer
	// The public key's DNSKEY field, X and Y (RFC 6605 §4).
	publicKey    []byte
	answerBudget *dnsSignatureBudget
	checkBudget  *dnsSignatureBudget
	// Never closes: a local key never changes.
	unchanged chan struct{}
}

// A signer over zsk, a P-256 key from LoadZsk, under settings, which must be valid, on clock, nil for
// real time. Both buckets start full.
func NewDnsZskLocal(zsk crypto.Signer, settings *DnsSettings, clock sidecar.Clock) (*DnsZskLocal, error) {
	if zsk == nil {
		return nil, fmt.Errorf("%w: no zsk", ErrDnsKeyRefused)
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	publicText, ok := dnsP256PublicKeyText(zsk.Public())
	if !ok {
		return nil, fmt.Errorf("%w: the zsk is not a P-256 key", ErrDnsKeyRefused)
	}
	publicKey, err := base64.StdEncoding.DecodeString(publicText)
	if err != nil {
		return nil, fmt.Errorf("%w: the zsk's public key", ErrDnsKeyRefused)
	}
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	now := clock.Now()
	answerMaxCount := dnsAnswerRrsetMaxCount(settings)
	return &DnsZskLocal{
		settings:     settings,
		clock:        clock,
		zsk:          zsk,
		publicKey:    publicKey,
		answerBudget: newDnsSignatureBudget(settings.SignaturesPerSecond, answerMaxCount, now),
		checkBudget:  newDnsSignatureBudget(settings.Signer.CheckPerSecond, answerMaxCount, now),
		unchanged:    make(chan struct{}),
	}, nil
}

// The most RRsets one signed answer holds: a CNAME chain to its bound and its target, then the SOA and
// NSEC of a denial. A sign request holds at most this many.
func dnsAnswerRrsetMaxCount(settings *DnsSettings) int {
	return settings.CnameChainMaxCount + 3
}

func (self *DnsZskLocal) Public() crypto.PublicKey {
	return self.zsk.Public()
}

func (self *DnsZskLocal) Changed() <-chan struct{} {
	return self.unchanged
}

func (self *DnsZskLocal) SignRrsets(ctx context.Context, purpose DnsSignPurpose, root string, zsk *dns.DNSKEY, notAfter time.Time, rrsets [][]dns.RR) ([]*dns.RRSIG, error) {
	// a call whose caller, or whose signer's process, has ended signs nothing
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDnsSignerUnavailable, err)
	}
	keyTag, err := self.admit(purpose, root, zsk, rrsets)
	if err != nil {
		return nil, err
	}
	budget := self.answerBudget
	if purpose == DnsSignPurposeCheck {
		budget = self.checkBudget
	}
	now := self.clock.Now()
	if !budget.take(len(rrsets), now) {
		return nil, ErrDnsSignerCapped
	}
	return dnsSignRrsets(self.zsk, &self.settings.Signing, root, keyTag, notAfter, now, rrsets)
}

// Whether a call may be signed, before anything is taken from a bucket, and the key tag its
// signatures carry: zsk's, read by this signer once zsk is its own key as a zone signing key.
func (self *DnsZskLocal) admit(purpose DnsSignPurpose, root string, zsk *dns.DNSKEY, rrsets [][]dns.RR) (uint16, error) {
	refuse := func(format string, arguments ...any) error {
		return fmt.Errorf("%w: %s", ErrDnsSignerRefused, fmt.Sprintf(format, arguments...))
	}
	if purpose != DnsSignPurposeAnswer && purpose != DnsSignPurposeCheck {
		return 0, refuse("a purpose it does not know")
	}
	if !slices.Contains(self.settings.Roots, root) {
		return 0, refuse("a root it does not serve")
	}
	if zsk == nil || zsk.Protocol != dnsKeyProtocol || zsk.Algorithm != dnsSigningAlgorithm ||
		zsk.Flags&dns.ZONE == 0 || zsk.Flags&(dns.SEP|dns.REVOKE) != 0 {
		return 0, refuse("a key that is no zone signing key of its algorithm")
	}
	publicKey, err := base64.StdEncoding.DecodeString(zsk.PublicKey)
	if err != nil || !bytes.Equal(publicKey, self.publicKey) {
		return 0, errDnsSignerOtherKey
	}
	if len(rrsets) == 0 || dnsAnswerRrsetMaxCount(self.settings) < len(rrsets) {
		return 0, refuse("%d RRsets, where one answer holds 1 to %d", len(rrsets), dnsAnswerRrsetMaxCount(self.settings))
	}
	for _, rrset := range rrsets {
		if err := dnsSignableRrset(root, rrset); err != nil {
			return 0, refuse("%v", err)
		}
	}
	// miekg signs under no key whose tag is 0, which flags the window would never publish give
	keyTag := zsk.KeyTag()
	if keyTag == 0 {
		return 0, refuse("a key whose tag is 0")
	}
	return keyTag, nil
}

// Whether rrset is one RRset this signer signs under root: records alike in owner as written, type,
// class and TTL (RFC 2181 §5), as an answer writes each RRset, the owner at or below root, class IN, and
// a type a ZSK's RRSIG covers. Never the DNSKEY RRset, which the KSK signs, nor RRSIG, OPT, TSIG or a
// meta type.
func dnsSignableRrset(root string, rrset []dns.RR) error {
	if len(rrset) == 0 {
		return errors.New("an empty RRset")
	}
	header := rrset[0].Header()
	owner := dns.CanonicalName(header.Name)
	if !dns.IsSubDomain(root, owner) {
		return errors.New("an owner outside its root")
	}
	switch header.Rrtype {
	case dns.TypeDNSKEY:
		return errors.New("the DNSKEY RRset, which only the KSK signs")
	case dns.TypeNone, dns.TypeRRSIG, dns.TypeSIG, dns.TypeOPT, dns.TypeTSIG, dns.TypeTKEY, dns.TypeIXFR, dns.TypeAXFR,
		dns.TypeMAILB, dns.TypeMAILA, dns.TypeANY:
		return fmt.Errorf("a %s, which no RRSIG covers", dnsTypeText(header.Rrtype))
	}
	if header.Class != dns.ClassINET {
		return errors.New("a class other than IN")
	}
	for _, record := range rrset[1:] {
		other := record.Header()
		if other.Name != header.Name || other.Rrtype != header.Rrtype || other.Class != header.Class || other.Ttl != header.Ttl {
			return errors.New("records of more than one RRset")
		}
	}
	return nil
}
