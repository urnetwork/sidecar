//go:build !sidecar_http && !js

// A mail receiver's authentication, in both generations (INTEGRATION.md 10.8 item 13): one that follows
// RFC 7489 and finds the organizational domain in the Public Suffix List, and one that follows RFC 9989
// and walks up the DNS tree to a psd tag. Both verify SPF and DKIM with mox's verifiers, not the
// product's, then apply the policy they each find.
//
// A verdict shows the work: every name walked, every record discarded and why, the organizational
// domains, the record applied, what aligned, and where the policy sends its aggregate reports with the
// check that the destination accepts them (RFC 7489 section 7.1, RFC 9990 section 4). Aggregates tallies
// what was judged, for a test's report feed to send. Safe for concurrent use.

package sidecartest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/mail"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/mjl-/adns"
	"github.com/mjl-/mox/dkim"
	moxdns "github.com/mjl-/mox/dns"
	"github.com/mjl-/mox/smtp"
	"github.com/mjl-/mox/spf"

	"github.com/urnetwork/sidecar"
)

// A message with no single author domain, which no policy can be found for.
var ErrDmarcReceiverAuthor = errors.New("sidecartest: the message has no one author domain")

// The document a receiver follows.
type DmarcStandard string

// The standards a receiver may follow: the Public Suffix List and pct of the older, the tree walk of the newer.
const (
	DmarcRfc7489 DmarcStandard = "rfc 7489"
	DmarcRfc9989 DmarcStandard = "rfc 9989"
)

// Which standard the receiver follows and how it resolves names. Start from DefaultDmarcReceiverSettings.
type DmarcReceiverSettings struct {
	Standard DmarcStandard
	// The receiver's resolver, such as FakeValidatingResolver.Resolve.
	Resolve func(ctx context.Context, name string, rrtype uint16) (*dns.Msg, error)
	// nil is real time
	Clock Clock
	// the receiver's own host name and address, for SPF macros
	Hostname string
	Address  netip.Addr
	// RFC 7489's Public Suffix List: the suffixes a test's tree has. A name under none has its last label as one.
	PublicSuffixes []string
	// Where the message falls in RFC 7489's pct sampling: selected when below the policy's pct.
	SamplePercent int
	// RFC 9989 section 4.10: the most names walked, and the labels kept when a longer name is cut
	WalkMaxCount   int
	WalkLabelCount int
	// Verify every signature that signs From, as RFC 6376 asks and the large providers do. Without it the receiver has a
	// policy of its own, which a signature must meet to be verified: Subject signed, and no l=.
	AnySignedFields bool
}

// A receiver with no resolver yet, every message in the sample.
func DefaultDmarcReceiverSettings(standard DmarcStandard) *DmarcReceiverSettings {
	return &DmarcReceiverSettings{
		Standard:       standard,
		Hostname:       "mx.receiver.example",
		Address:        netip.MustParseAddr("198.51.100.25"),
		PublicSuffixes: []string{"example"},
		WalkMaxCount:   8,
		WalkLabelCount: 7,
	}
}

// One message as it came.
type DmarcMail struct {
	Source netip.Addr
	Helo   string
	// the envelope sender, empty for a null one
	MailFrom string
	Message  []byte
}

// A message as an MX took it, for its owner's receiver to judge.
func DmarcMailOf(transaction *MxTransaction) *DmarcMail {
	return &DmarcMail{
		Source: transaction.Source, Helo: transaction.Helo,
		MailFrom: strings.Trim(transaction.Sender, "<>"), Message: slices.Clone(transaction.Message),
	}
}

// A record found where a policy was looked for and not used.
type DmarcDiscard struct {
	Name   string
	Text   string
	Reason string
}

// A destination of a policy's aggregate reports.
type DmarcDestination struct {
	Address string
	// the name asked whether the destination takes this domain's reports, empty where it needs no asking
	CheckedName string
	Authorized  bool
}

// The policy that applies to an author domain, and how it was found.
type DmarcDiscovery struct {
	AuthorDomain string
	// every _dmarc name asked, in order
	WalkedNames []string
	Discards    []DmarcDiscard
	// the domain whose record applies, and the record; empty where there is none
	PolicyDomain         string
	Record               string
	OrganizationalDomain string
	// "none", "quarantine" or "reject" for this author domain: p, sp or np, before t or pct lowers it
	Policy string
	// the tag the policy came from
	PolicyTag  string
	StrictSpf  bool
	StrictDkim bool
	// t=y, or a message outside pct's sample: enforced a step lower
	Lowered      bool
	Destinations []DmarcDestination
}

// One signature as the receiver found it: a DKIM status such as "pass", and what signed.
type DmarcSignature struct {
	Result   string
	Domain   string
	Selector string
	// it passed, for a domain that aligns with the author's
	Aligned bool
}

// What the receiver decided about one message.
type DmarcVerdict struct {
	Standard  DmarcStandard
	Discovery *DmarcDiscovery
	// An SPF status such as "pass", its domain, and whether it aligns with the author domain. A null sender's
	// is the EHLO name's, which never aligns under RFC 9989.
	SpfResult  string
	SpfDomain  string
	SpfAligned bool
	// each signature, and whether one that passed aligns
	DkimResults []DmarcSignature
	DkimAligned bool
	// a lookup failed for now: the receiver asks the sender to try again
	Temporary bool
	Pass      bool
	// "none", "quarantine" or "reject"
	Disposition string
}

// Whether the message is taken, to the inbox or to spam.
func (self *DmarcVerdict) Accepted() bool {
	return !self.Temporary && self.Disposition != "reject"
}

// One line of an aggregate report: what a policy domain's mail from one address came to.
type DmarcAggregate struct {
	PolicyDomain string
	AuthorDomain string
	Record       string
	Destinations []DmarcDestination
	Source       netip.Addr
	Disposition  string
	DkimAligned  bool
	SpfAligned   bool
	SpfDomain    string
	SpfResult    string
	DkimResults  []DmarcSignature
	Count        int
	FirstTime    time.Time
	LastTime     time.Time
}

// A receiver of one generation.
type DmarcReceiver struct {
	settings *DmarcReceiverSettings
	clock    Clock

	stateLock  sync.Mutex
	verdicts   []*DmarcVerdict
	aggregates []*DmarcAggregate
}

// A receiver that has judged nothing yet.
func NewDmarcReceiver(settings *DmarcReceiverSettings) *DmarcReceiver {
	self := &DmarcReceiver{settings: settings, clock: settings.Clock}
	if self.clock == nil {
		self.clock = sidecar.RealClock{}
	}
	return self
}

// Every verdict, in order.
func (self *DmarcReceiver) Verdicts() []*DmarcVerdict {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.verdicts)
}

// What the receiver would report, one row for each policy domain, source and outcome. Mail under no policy
// has no row.
func (self *DmarcReceiver) Aggregates() []DmarcAggregate {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	aggregates := []DmarcAggregate{}
	for _, aggregate := range self.aggregates {
		aggregates = append(aggregates, *aggregate)
	}
	return aggregates
}

// The rows the receiver would send to address, a policy's rua that takes the domain's reports, as
// MailReportsFeed.Dmarc carries them. A row has one signature: the one that aligned, else the first.
func (self *DmarcReceiver) ReportRecords(address string) []*SmtpFixtureDmarcRecord {
	records := []*SmtpFixtureDmarcRecord{}
	results := map[bool]string{true: "pass", false: "fail"}
	for _, aggregate := range self.Aggregates() {
		if !slices.ContainsFunc(aggregate.Destinations, func(destination DmarcDestination) bool {
			return destination.Authorized && strings.EqualFold(destination.Address, address)
		}) {
			continue
		}
		record := &SmtpFixtureDmarcRecord{
			SourceIp: aggregate.Source.String(), Count: aggregate.Count, HeaderFrom: aggregate.AuthorDomain, Disposition: aggregate.Disposition,
			DkimAligned: results[aggregate.DkimAligned], SpfAligned: results[aggregate.SpfAligned],
		}
		for i, signature := range aggregate.DkimResults {
			if i == 0 || aggregate.DkimAligned && signature.Aligned {
				record.DkimDomain, record.DkimSelector, record.DkimResult = signature.Domain, signature.Selector, signature.Result
			}
		}
		records = append(records, record)
	}
	return records
}

// The TXT strings at name. A name with none is no error.
func (self *DmarcReceiver) texts(ctx context.Context, name string) ([]string, error) {
	records, err := self.records(ctx, name, dns.TypeTXT)
	texts := []string{}
	for _, rr := range records {
		texts = append(texts, strings.Join(rr.(*dns.TXT).Txt, ""))
	}
	return texts, err
}

// The resolver's answer or denial; any other code is an error.
func (self *DmarcReceiver) reply(ctx context.Context, name string, rrtype uint16) (*dns.Msg, error) {
	reply, err := self.settings.Resolve(ctx, dns.Fqdn(name), rrtype)
	if err != nil {
		return nil, err
	}
	if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("%s %s: %s", name, dns.TypeToString[rrtype], dns.RcodeToString[reply.Rcode])
	}
	return reply, nil
}

// The answer's records of one type, without the signatures or aliases beside them.
func (self *DmarcReceiver) records(ctx context.Context, name string, rrtype uint16) ([]dns.RR, error) {
	reply, err := self.reply(ctx, name, rrtype)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(reply.Answer, func(rr dns.RR) bool { return rr.Header().Rrtype != rrtype }), nil
}

// A policy record's tags, or nil where the text is none: its first tag must be v=DMARC1.
func dmarcTags(text string) map[string]string {
	tagValues := map[string]string{}
	for i, field := range strings.Split(text, ";") {
		tag, value, found := strings.Cut(field, "=")
		tag, value = strings.ToLower(strings.TrimSpace(tag)), strings.TrimSpace(value)
		if i == 0 && (tag != "v" || value != "DMARC1") {
			return nil
		}
		if !found {
			continue
		}
		if _, ok := tagValues[tag]; !ok {
			tagValues[tag] = value
		}
	}
	return tagValues
}

// The one policy record at _dmarc.<domain>, or an empty text; what else is there is noted in discovery.
func (self *DmarcReceiver) recordAt(ctx context.Context, domain string, discovery *DmarcDiscovery) (string, map[string]string, error) {
	name := "_dmarc." + domain
	discovery.WalkedNames = append(discovery.WalkedNames, name)
	texts, err := self.texts(ctx, name)
	if err != nil {
		return "", nil, err
	}
	policies := []string{}
	for _, text := range texts {
		if dmarcTags(text) == nil {
			discovery.Discards = append(discovery.Discards, DmarcDiscard{Name: name, Text: text, Reason: "not a DMARC record"})
			continue
		}
		policies = append(policies, text)
	}
	if 1 < len(policies) {
		for _, text := range policies {
			discovery.Discards = append(discovery.Discards, DmarcDiscard{Name: name, Text: text, Reason: "one of several"})
		}
		policies = nil
	}
	if len(policies) == 0 {
		return "", nil, nil
	}
	return policies[0], dmarcTags(policies[0]), nil
}

// RFC 9989 section 4.10: the records from domain up the tree, to a psd tag or the last label.
type dmarcWalk struct {
	start   string
	domains []string
	texts   []string
	tags    []map[string]string
}

// RFC 9989's tree walk from domain upward, in at most WalkMaxCount questions.
func (self *DmarcReceiver) walk(ctx context.Context, domain string, discovery *DmarcDiscovery) (*dmarcWalk, error) {
	walk := &dmarcWalk{start: domain}
	labels := strings.Split(domain, ".")
	for range self.settings.WalkMaxCount {
		target := strings.Join(labels, ".")
		text, tags, err := self.recordAt(ctx, target, discovery)
		if err != nil {
			return nil, err
		}
		if text != "" {
			walk.domains = append(walk.domains, target)
			walk.texts = append(walk.texts, text)
			walk.tags = append(walk.tags, tags)
			if psd := tags["psd"]; psd == "y" || psd == "n" {
				break
			}
		}
		if len(labels) == 1 {
			break
		}
		if self.settings.WalkLabelCount < len(labels)-1 {
			labels = labels[len(labels)-self.settings.WalkLabelCount:]
		} else {
			labels = labels[1:]
		}
	}
	return walk, nil
}

// The organizational domain a walk shows (RFC 9989 section 4.10.2).
func (self *dmarcWalk) organizationalDomain() string {
	for i, domain := range self.domains {
		switch self.tags[i]["psd"] {
		case "n":
			return domain
		case "y":
			if domain != self.start {
				below := strings.TrimSuffix(self.start, "."+domain)
				return below[strings.LastIndex(below, ".")+1:] + "." + domain
			}
		}
	}
	if 0 < len(self.domains) {
		return self.domains[len(self.domains)-1]
	}
	return self.start
}

// The organizational domain by the receiver's generation. For RFC 7489 it asks nothing.
func (self *DmarcReceiver) organizationalDomain(ctx context.Context, domain string) (string, error) {
	if self.settings.Standard == DmarcRfc7489 {
		return self.suffixDomain(domain), nil
	}
	walk, err := self.walk(ctx, domain, &DmarcDiscovery{})
	if err != nil {
		return "", err
	}
	return walk.organizationalDomain(), nil
}

// One label more than the longest public suffix domain ends in.
func (self *DmarcReceiver) suffixDomain(domain string) string {
	labels := strings.Split(domain, ".")
	suffixCount := 1
	for _, suffix := range self.settings.PublicSuffixes {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			suffixCount = max(suffixCount, strings.Count(suffix, ".")+1)
		}
	}
	return strings.Join(labels[max(0, len(labels)-suffixCount-1):], ".")
}

// Finds the policy for an author domain. An error is a lookup that failed for now.
func (self *DmarcReceiver) Discover(ctx context.Context, authorDomain string) (*DmarcDiscovery, error) {
	authorDomain = strings.ToLower(strings.TrimSuffix(authorDomain, "."))
	discovery := &DmarcDiscovery{AuthorDomain: authorDomain, OrganizationalDomain: authorDomain}
	policyDomain, text := "", ""
	var tags map[string]string
	if self.settings.Standard == DmarcRfc7489 {
		discovery.OrganizationalDomain = self.suffixDomain(authorDomain)
		for _, domain := range slices.Compact([]string{authorDomain, discovery.OrganizationalDomain}) {
			discardCount := len(discovery.Discards)
			var err error
			if text, tags, err = self.recordAt(ctx, domain, discovery); err != nil {
				return nil, err
			}
			policyDomain = domain
			// several records end the search; a record of something else does not
			several := slices.ContainsFunc(discovery.Discards[discardCount:], func(discard DmarcDiscard) bool { return discard.Reason == "one of several" })
			if text != "" || several {
				break
			}
		}
	} else {
		walk, err := self.walk(ctx, authorDomain, discovery)
		if err != nil {
			return nil, err
		}
		discovery.OrganizationalDomain = walk.organizationalDomain()
		// the author domain's own record, then the organizational domain's, then the public suffix's
		for _, wanted := range []func(i int) bool{
			func(i int) bool { return walk.domains[i] == authorDomain },
			func(i int) bool { return walk.domains[i] == discovery.OrganizationalDomain },
			func(i int) bool { return walk.tags[i]["psd"] == "y" },
		} {
			for i := range walk.domains {
				if text == "" && wanted(i) {
					policyDomain, text, tags = walk.domains[i], walk.texts[i], walk.tags[i]
				}
			}
		}
	}
	if text == "" {
		return discovery, nil
	}
	valid := func(policy string) bool { return policy == "none" || policy == "quarantine" || policy == "reject" }
	given := func(tag string) bool {
		_, ok := tags[tag]
		return ok
	}
	discovery.PolicyTag, discovery.Policy = "p", strings.ToLower(tags["p"])
	if !given("p") && self.settings.Standard == DmarcRfc9989 {
		// a record with no p at all reads as p=none in RFC 9989 (section 4.7); RFC 7489 requires one
		discovery.Policy = "none"
	}
	// A broken p or sp, and in RFC 9989 np, spoils the whole policy: with a report address the record reads as
	// p=none for every name, and without one there is no DMARC (RFC 7489 section 6.6.3, RFC 9989 section 4.10.1).
	broken := !valid(discovery.Policy) || given("sp") && !valid(strings.ToLower(tags["sp"])) ||
		self.settings.Standard == DmarcRfc9989 && given("np") && !valid(strings.ToLower(tags["np"]))
	if broken {
		if !slices.ContainsFunc(strings.Split(tags["rua"], ","), func(uri string) bool { return strings.HasPrefix(strings.TrimSpace(uri), "mailto:") }) {
			discovery.Discards = append(discovery.Discards, DmarcDiscard{Name: "_dmarc." + policyDomain, Text: text, Reason: "no valid policy"})
			return discovery, nil
		}
		discovery.Policy = "none"
	}
	if policyDomain != authorDomain && !broken {
		if subdomainPolicy := strings.ToLower(tags["sp"]); valid(subdomainPolicy) {
			discovery.PolicyTag, discovery.Policy = "sp", subdomainPolicy
		}
		if missingPolicy := strings.ToLower(tags["np"]); self.settings.Standard == DmarcRfc9989 && valid(missingPolicy) {
			exists, err := self.exists(ctx, authorDomain)
			if err != nil {
				return nil, err
			}
			if !exists {
				discovery.PolicyTag, discovery.Policy = "np", missingPolicy
			}
		}
	}
	discovery.PolicyDomain, discovery.Record = policyDomain, text
	discovery.StrictDkim, discovery.StrictSpf = strings.ToLower(tags["adkim"]) == "s", strings.ToLower(tags["aspf"]) == "s"
	if self.settings.Standard == DmarcRfc9989 {
		discovery.Lowered = strings.ToLower(tags["t"]) == "y"
	} else if percent, err := strconv.Atoi(tags["pct"]); err == nil && 0 <= percent && percent <= 100 {
		discovery.Lowered = percent <= self.settings.SamplePercent
	}
	destinations, err := self.destinations(ctx, policyDomain, tags["rua"])
	if err != nil {
		return nil, err
	}
	discovery.Destinations = destinations
	return discovery, nil
}

// Whether domain exists: only NXDOMAIN says it does not (RFC 9989 section 3.2.13), so a name that holds
// nothing but a TXT record exists, and so does every name a wildcard answers.
func (self *DmarcReceiver) exists(ctx context.Context, domain string) (bool, error) {
	reply, err := self.reply(ctx, domain, dns.TypeA)
	if err != nil {
		return false, err
	}
	return reply.Rcode != dns.RcodeNameError, nil
}

// The rua addresses, each outside the policy domain's own organization checked to accept its reports.
func (self *DmarcReceiver) destinations(ctx context.Context, policyDomain string, rua string) ([]DmarcDestination, error) {
	destinations := []DmarcDestination{}
	for uri := range strings.SplitSeq(rua, ",") {
		address, ok := strings.CutPrefix(strings.TrimSpace(uri), "mailto:")
		if !ok {
			continue
		}
		// RFC 7489's size limit after the address
		address, _, _ = strings.Cut(address, "!")
		destination := DmarcDestination{Address: address, Authorized: true}
		host := strings.ToLower(address[strings.LastIndex(address, "@")+1:])
		policyOrganization, err := self.organizationalDomain(ctx, policyDomain)
		if err != nil {
			return nil, err
		}
		hostOrganization, err := self.organizationalDomain(ctx, host)
		if err != nil {
			return nil, err
		}
		if hostOrganization != policyOrganization {
			destination.CheckedName = policyDomain + "._report._dmarc." + host
			texts, err := self.texts(ctx, destination.CheckedName)
			if err != nil {
				return nil, err
			}
			destination.Authorized = slices.ContainsFunc(texts, func(text string) bool { return dmarcTags(text) != nil })
		}
		destinations = append(destinations, destination)
	}
	return destinations, nil
}

// Whether an authenticated domain aligns with the author's.
func (self *DmarcReceiver) aligns(ctx context.Context, domain string, discovery *DmarcDiscovery, strict bool) (bool, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if domain == discovery.AuthorDomain {
		return true, nil
	}
	if strict || domain == "" {
		return false, nil
	}
	organization, err := self.organizationalDomain(ctx, domain)
	return organization == discovery.OrganizationalDomain, err
}

// Judges one message, and counts it in the aggregates.
func (self *DmarcReceiver) Judge(ctx context.Context, received *DmarcMail) (*DmarcVerdict, error) {
	authorDomain, err := dmarcAuthorDomain(received.Message)
	if err != nil {
		return nil, err
	}
	verdict := &DmarcVerdict{Standard: self.settings.Standard, Disposition: "none"}
	resolver := &dmarcMoxResolver{receiver: self}
	log := slog.New(slog.DiscardHandler)
	if err := func() error {
		if err := self.judgeSpf(ctx, received, verdict, resolver, log); err != nil {
			return err
		}
		discovery, err := self.Discover(ctx, authorDomain)
		if err != nil {
			verdict.Discovery = &DmarcDiscovery{AuthorDomain: authorDomain}
			verdict.Temporary = true
			return nil
		}
		verdict.Discovery = discovery
		policy := dkim.DefaultPolicy
		if self.settings.AnySignedFields {
			policy = func(*dkim.Sig) error { return nil }
		}
		signatures, err := dkim.Verify(ctx, log, resolver, false, policy, bytes.NewReader(received.Message), false)
		if err != nil {
			return fmt.Errorf("sidecartest: reading the message's signatures: %w", err)
		}
		// RFC 9989 section 4.4.2 takes the MAIL FROM identity alone. RFC 7489 lets the EHLO name stand in for a
		// null sender, which is what SPF then checked.
		usableSpf := received.MailFrom != "" || self.settings.Standard == DmarcRfc7489
		temporary := usableSpf && verdict.SpfResult == string(spf.StatusTemperror)
		if usableSpf && verdict.SpfResult == string(spf.StatusPass) {
			if verdict.SpfAligned, err = self.aligns(ctx, verdict.SpfDomain, discovery, discovery.StrictSpf); err != nil {
				temporary = true
			}
		}
		for _, signature := range signatures {
			domain, selector := "", ""
			if signature.Sig != nil {
				domain, selector = signature.Sig.Domain.ASCII, signature.Sig.Selector.ASCII
			}
			temporary = temporary || signature.Status == dkim.StatusTemperror
			aligned := false
			if signature.Status == dkim.StatusPass {
				if aligned, err = self.aligns(ctx, domain, discovery, discovery.StrictDkim); err != nil {
					temporary = true
				}
			}
			verdict.DkimAligned = verdict.DkimAligned || aligned
			verdict.DkimResults = append(verdict.DkimResults, DmarcSignature{Result: string(signature.Status), Domain: domain, Selector: selector, Aligned: aligned})
		}
		verdict.Pass = discovery.Record != "" && (verdict.SpfAligned || verdict.DkimAligned)
		if discovery.Record == "" || verdict.Pass {
			return nil
		}
		// a pass may still hide behind the failed lookup
		if temporary {
			verdict.Temporary = true
			return nil
		}
		verdict.Disposition = discovery.Policy
		if discovery.Lowered {
			verdict.Disposition = map[string]string{"none": "none", "quarantine": "none", "reject": "quarantine"}[discovery.Policy]
		}
		return nil
	}(); err != nil {
		return nil, err
	}
	self.tally(received, verdict)
	return verdict, nil
}

// Runs SPF for the envelope sender, or the EHLO name of a null one. Whether its domain aligns is the caller's to judge.
func (self *DmarcReceiver) judgeSpf(ctx context.Context, received *DmarcMail, verdict *DmarcVerdict, resolver moxdns.Resolver, log *slog.Logger) error {
	args := spf.Args{
		RemoteIP: received.Source.Unmap().AsSlice(),
		LocalIP:  self.settings.Address.Unmap().AsSlice(),
	}
	var err error
	if args.LocalHostname, err = moxdns.ParseDomain(self.settings.Hostname); err != nil {
		return err
	}
	if args.HelloDomain.Domain, err = moxdns.ParseDomain(received.Helo); err != nil {
		return fmt.Errorf("sidecartest: EHLO %q: %w", received.Helo, err)
	}
	if received.MailFrom != "" {
		address, err := smtp.ParseAddress(received.MailFrom)
		if err != nil {
			return fmt.Errorf("sidecartest: MAIL FROM %q: %w", received.MailFrom, err)
		}
		args.MailFromLocalpart, args.MailFromDomain = address.Localpart, address.Domain
	}
	// the status carries what the error says
	result, domain, _, _, _ := spf.Verify(ctx, log, resolver, args)
	verdict.SpfResult, verdict.SpfDomain = string(result.Result), domain.ASCII
	return nil
}

// Counts a verdict in its row.
func (self *DmarcReceiver) tally(received *DmarcMail, verdict *DmarcVerdict) {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.verdicts = append(self.verdicts, verdict)
	if verdict.Temporary || verdict.Discovery.Record == "" {
		return
	}
	for _, aggregate := range self.aggregates {
		if aggregate.PolicyDomain == verdict.Discovery.PolicyDomain && aggregate.AuthorDomain == verdict.Discovery.AuthorDomain &&
			aggregate.Record == verdict.Discovery.Record && aggregate.Source == received.Source && aggregate.Disposition == verdict.Disposition &&
			aggregate.SpfDomain == verdict.SpfDomain && aggregate.SpfResult == verdict.SpfResult && aggregate.SpfAligned == verdict.SpfAligned &&
			aggregate.DkimAligned == verdict.DkimAligned && slices.Equal(aggregate.DkimResults, verdict.DkimResults) {
			aggregate.Count += 1
			aggregate.LastTime = now
			return
		}
	}
	self.aggregates = append(self.aggregates, &DmarcAggregate{
		PolicyDomain: verdict.Discovery.PolicyDomain, AuthorDomain: verdict.Discovery.AuthorDomain, Record: verdict.Discovery.Record,
		Destinations: verdict.Discovery.Destinations, Source: received.Source, Disposition: verdict.Disposition,
		DkimAligned: verdict.DkimAligned, SpfAligned: verdict.SpfAligned, SpfDomain: verdict.SpfDomain, SpfResult: verdict.SpfResult,
		DkimResults: verdict.DkimResults, Count: 1, FirstTime: now, LastTime: now,
	})
}

// The one domain of the message's From.
func dmarcAuthorDomain(message []byte) (string, error) {
	parsed, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("%w: %w", ErrDmarcReceiverAuthor, err)
	}
	if parsed == nil || len(parsed.Header["From"]) != 1 {
		return "", fmt.Errorf("%w: not one From", ErrDmarcReceiverAuthor)
	}
	addresses, err := parsed.Header.AddressList("From")
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrDmarcReceiverAuthor, err)
	}
	domains := []string{}
	for _, address := range addresses {
		domains = append(domains, strings.ToLower(address.Address[strings.LastIndex(address.Address, "@")+1:]))
	}
	slices.Sort(domains)
	if domains = slices.Compact(domains); len(domains) != 1 {
		return "", fmt.Errorf("%w: %v", ErrDmarcReceiverAuthor, domains)
	}
	return domains[0], nil
}

// The receiver's resolver as mox's SPF and DKIM ask it. The rest of the interface finds nothing.
type dmarcMoxResolver struct {
	moxdns.MockResolver
	receiver *DmarcReceiver
}

// One lookup with the errors mox's SPF and DKIM tell apart: temporary, or not found.
func (self *dmarcMoxResolver) lookup(ctx context.Context, name string, rrtype uint16) ([]dns.RR, adns.Result, error) {
	records, err := self.receiver.records(ctx, name, rrtype)
	if err != nil {
		return nil, adns.Result{}, &adns.DNSError{Err: err.Error(), Name: name, IsTemporary: true}
	}
	if len(records) == 0 {
		return nil, adns.Result{}, &adns.DNSError{Err: "no such record", Name: name, IsNotFound: true}
	}
	return records, adns.Result{}, nil
}

// Each record's strings joined.
func (self *dmarcMoxResolver) LookupTXT(ctx context.Context, name string) ([]string, adns.Result, error) {
	records, result, err := self.lookup(ctx, name, dns.TypeTXT)
	texts := []string{}
	for _, rr := range records {
		texts = append(texts, strings.Join(rr.(*dns.TXT).Txt, ""))
	}
	return texts, result, err
}

// Both families for the network "ip", else the one asked for.
func (self *dmarcMoxResolver) LookupIP(ctx context.Context, network string, host string) ([]net.IP, adns.Result, error) {
	addresses := []net.IP{}
	var notFound error
	for _, family := range []struct {
		network string
		rrtype  uint16
	}{{network: "ip4", rrtype: dns.TypeA}, {network: "ip6", rrtype: dns.TypeAAAA}} {
		if network != "ip" && network != family.network {
			continue
		}
		records, result, err := self.lookup(ctx, host, family.rrtype)
		if err != nil {
			if !moxdns.IsNotFound(err) {
				return nil, result, err
			}
			notFound = err
		}
		for _, rr := range records {
			switch address := rr.(type) {
			case *dns.A:
				addresses = append(addresses, address.A)
			case *dns.AAAA:
				addresses = append(addresses, address.AAAA)
			}
		}
	}
	if len(addresses) == 0 {
		return nil, adns.Result{}, notFound
	}
	return addresses, adns.Result{}, nil
}

// The hosts in the order of the answer.
func (self *dmarcMoxResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, adns.Result, error) {
	records, result, err := self.lookup(ctx, name, dns.TypeMX)
	hosts := []*net.MX{}
	for _, rr := range records {
		mx := rr.(*dns.MX)
		hosts = append(hosts, &net.MX{Host: mx.Mx, Pref: mx.Preference})
	}
	return hosts, result, err
}

// The names an address points back to.
func (self *dmarcMoxResolver) LookupAddr(ctx context.Context, address string) ([]string, adns.Result, error) {
	name, err := dns.ReverseAddr(address)
	if err != nil {
		return nil, adns.Result{}, err
	}
	records, result, err := self.lookup(ctx, name, dns.TypePTR)
	names := []string{}
	for _, rr := range records {
		names = append(names, rr.(*dns.PTR).Ptr)
	}
	return names, result, err
}
