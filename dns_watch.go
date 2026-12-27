//go:build !ios_extension

// D-TRUST-9's zone watch (DNS-M5-22; owner decision 98, §2.8 EX2 and ext-3): a sidecar with a published name, and from
// M7 a mail host, watches its own zone's records through two public resolvers and alarms on changes it did not
// request. It is the only outside view of EX2, so it trusts no server: what it expects is what this device asked for
// and what its local state says, kept in its own store (<state>/net/<id>/dns/), never the API's word.
//
// Each pass, about every Interval with Jitter, asks every resolver, D-TRUST-9's two by default, for every watched name
// and type: the published hosts and the apex @, A, AAAA and CAA at each, and from M7 the mail hosts and DKIM selectors
// the mail components add (dns_watch_mail.go: mx's MX, addresses and TLSA). For each:
//
//   - every resolver's answer must say what the others' do, however many the watch asks; a split is asked once more,
//     and a split that stays alarms (split);
//   - the agreed answer must hold exactly what the device expects where it expects anything, or, for a mail host's
//     TLSA, hold the device's own record among others; CAA none unless it asked for one (unrequested);
//   - and it must hold what GET /dns/zone shows the device where the zone holds values, and at an owner the edge or
//     the router interfaces answer, addresses and no CNAME (zone_mismatch).
//
// StrictChain answers §15.5's strict_chain through the DnsWatchStrictValidator the args attach, which
// dns_watch_mail.go builds on the legs that validate DNSSEC; with none it answers false.
//
// A resolver that fails, at the first asking or the once more, marks the watch degraded, "zone watch degraded" in
// SidecarStatus, as the CT watch does, and that pass judges what the others agree on, a lone answer with no split to
// see; all failing judge nothing. A GET /dns/zone that does not answer marks it degraded too, and that pass holds the
// resolvers to what this device asked for alone, which needs no zone, so a server that refuses the zone neither ends the
// watch unseen nor hides a change at such a record. A sidecar with no published name, mail host or watched name watches
// nothing.
// Lookups go only through DoH (§2.8 ext-3), never a URnetwork proxy: the resolver is DnsWatchResolver, whose
// connect-leg implementation is dns_watch_doh.go, and a host that stays up runs the watch (dns_watch_component.go).
//
// The file keeps when the last pass that was not degraded ran, so a host that restarts more often than Interval, as a
// desktop app opened for an hour a day, still passes once Interval has gone by: its first wait counts from that pass
// (firstWait).
//
// Values compare in one canonical form a type (canonicalDnsWatchValue), which the resolver's parser and the zone's
// presentation text both reach. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The types the watch asks for (RFC 1035, 3596, 8659, 6698).
const (
	DnsWatchTypeA     uint16 = 1
	DnsWatchTypeCname uint16 = 5
	DnsWatchTypeMx    uint16 = 15
	DnsWatchTypeTxt   uint16 = 16
	DnsWatchTypeAaaa  uint16 = 28
	DnsWatchTypeTlsa  uint16 = 52
	DnsWatchTypeCaa   uint16 = 257
)

// Tunables of the watch. Every number must be positive, Jitter and StartMinWait aside, which may be zero for none.
type DnsWatchSettings struct {
	// About how often a pass runs: D-TRUST-9's 6 hours, like the CT watch.
	Interval time.Duration
	// The most a pass is moved from Interval either way, so devices do not ask in step.
	Jitter time.Duration
	// The least the watch waits before a pass, whatever Interval and Jitter give: 1 s, so no pair of them makes the
	// passes spin.
	PassMinWait time.Duration
	// The least the watch waits for its first pass after it starts, a pass long overdue included: 5 minutes, so the host's
	// network is up by then and restarts in a row do not each ask. Zero for none.
	StartMinWait time.Duration
	// One lookup's deadline.
	LookupTimeout time.Duration
	// The most names one pass watches, a bound on its work.
	NameMaxCount int
	// URnetwork's zones beside the zone's root, whose records an operator controls, so StrictChain counts nothing
	// under them as customer-signed (QD-145's "outside <root> and bringyour.com"). Canonical names.
	UrnetworkZones []string
}

// D-TRUST-9's 6 hours, jittered by half an hour either way. UrnetworkZones is the zone of each service host in the
// embedded host list (QD-119's one copy of the platform's names), so no code here names one.
func DefaultDnsWatchSettings() *DnsWatchSettings {
	return &DnsWatchSettings{
		Interval:       6 * time.Hour,
		Jitter:         30 * time.Minute,
		PassMinWait:    time.Second,
		StartMinWait:   5 * time.Minute,
		LookupTimeout:  10 * time.Second,
		NameMaxCount:   256,
		UrnetworkZones: dnsWatchPlatformZones(),
	}
}

// Whether every number is in range.
func (self *DnsWatchSettings) valid() bool {
	return 0 < self.Interval && 0 <= self.Jitter && 0 < self.PassMinWait && 0 <= self.StartMinWait &&
		0 < self.LookupTimeout && 0 < self.NameMaxCount
}

// The zones directly holding the host list's service hosts, canonical, each once: the platform's zone. None when the
// list does not read, which leaves StrictChain only the zone's root. A service host is one a SidecarSettings url
// names: the key sets' host (SidecarHostServiceSmtpProofKeys) serves static files and is no part of the platform.
func dnsWatchPlatformZones() []string {
	zones := []string{}
	list, err := SidecarHostListV1()
	if err != nil {
		return zones
	}
	for _, entry := range list.Hosts {
		if !slices.Contains(sidecarHostServices, entry.Service) {
			continue
		}
		if _, zone, ok := strings.Cut(entry.Host, "."); ok && strings.Contains(zone, ".") {
			zone = CanonicalDnsRecordName(zone)
			if !slices.Contains(zones, zone) {
				zones = append(zones, zone)
			}
		}
	}
	return zones
}

// What one resolver answered for one name and type.
type DnsWatchAnswer struct {
	// The name does not exist (NXDOMAIN).
	NameError bool
	// A CNAME the name answered with, canonical, "" for none.
	Cname string
	// The type's records at the name, each in canonicalDnsWatchValue's form, sorted. Empty for NODATA.
	Values []string
}

// Whether two answers say the same.
func (self *DnsWatchAnswer) equal(other *DnsWatchAnswer) bool {
	return self.NameError == other.NameError && self.Cname == other.Cname && slices.Equal(self.Values, other.Values)
}

// The public resolvers the watch asks (§2.8 ext-3), each a different operator's. Safe for concurrent use.
type DnsWatchResolver interface {
	// How many resolvers there are: D-TRUST-9's two by default, and never fewer, since a split is answers that differ.
	// Pass compares every one's answer, so a third adds a view.
	ResolverCount() int
	// resolver's answer for name, canonical with its final dot, and qType. An error is the resolver failing, never
	// an answer.
	Lookup(ctx context.Context, resolver int, name string, qType uint16) (*DnsWatchAnswer, error)
}

// One RRset the device expects: the values it asked for, none for a delete.
type DnsWatchExpected struct {
	Name   string   `json:"name"`
	Type   uint16   `json:"type"`
	Values []string `json:"values,omitempty"`
	// Values must be among the RRset's rather than be all of it, the rest held to GET /dns/zone where it shows the
	// RRset: a mail host's TLSA, which holds every receiver's key (dns_watch_mail.go).
	Includes bool `json:"includes,omitempty"`
}

// The watch's file in its store.
const dnsWatchFileName = "watch.json"

// The format of the watch's file.
const dnsWatchFileFormat = 1

// The watch's file: the RRsets this device asked for and the names components added.
type dnsWatchFile struct {
	Format   int                 `json:"format"`
	Expected []*DnsWatchExpected `json:"expected"`
	// Names a component asked the watch to watch beyond the published hosts and @.
	Names []string `json:"names,omitempty"`
	// The mail hosts this receiver serves (WatchMailHost).
	MailHosts []*dnsWatchMailHost `json:"mail_hosts,omitempty"`
	// When the last pass that was not degraded ran, in Unix milliseconds, or before any when the watch first started
	// here.
	PassTimeMillis int64 `json:"pass_time_ms,omitempty"`
}

// A mail host this receiver serves, as POST /dns/key-record names it (mx, or mx.<scope>), under the zone's apex.
type dnsWatchMailHost struct {
	Host string `json:"host"`
	// This receiver's own record at _25._tcp.<host>, in canonicalDnsWatchValue's form.
	Tlsa string `json:"tlsa"`
}

// StrictChain's DNSSEC validation (QD-145): NewDnsWatchStrictValidator's, on the legs that validate DNSSEC. Safe for
// concurrent use.
type DnsWatchStrictValidator interface {
	// Whether request's chain holds (DnsWatch.StrictChain).
	strictChainHolds(ctx context.Context, request *dnsWatchStrictRequest) bool
}

// One StrictChain question.
type dnsWatchStrictRequest struct {
	sniHost          string
	recipientDomains []string
	// this receiver's key: its SubjectPublicKeyInfo's SHA-256
	spkiSha256 []byte
	// URnetwork's zones: the settings' and the zone's root
	urnetworkZones []string
	// what the chain's signatures are valid at, and the clock lookups time out on
	now   time.Time
	clock Clock
}

// What the watch says of itself, for SidecarStatus.
type DnsWatchStatus struct {
	// A resolver failed at the last pass, or GET /dns/zone did not answer it: "zone watch degraded".
	Degraded bool
	// When the last pass ended. Zero before any.
	PassTime time.Time
	// The names the last pass watched.
	NameCount int
}

// What NewDnsWatch takes.
type DnsWatchArgs struct {
	Resolver DnsWatchResolver
	// The network's dns/ directory in the sidecar's store.
	Store SidecarStore
	// GET /dns/zone: DnsClient.Zone.
	Zone func(ctx context.Context) (*DnsZone, error)
	// The hosts this sidecar publishes, canonical names (TLS's published-host list).
	PublishedHosts func() []string
	// dns_alarm's events. nil drops them.
	Event SidecarEventFunction
	// nil takes the defaults.
	Settings *DnsWatchSettings
	// nil is real time.
	Clock Clock
	// StrictChain's validation: NewDnsWatchStrictValidator over C20's forwarder. nil answers every StrictChain false,
	// as on a leg that validates no DNSSEC. The daemon's watch takes none (dns_watch_component.go): a receiver's own
	// lookups hold mail.strict's chain where the watch holds none (mail_component_receive.go).
	Strict DnsWatchStrictValidator
}

// The watch. See the file header.
type DnsWatch struct {
	resolver       DnsWatchResolver
	store          SidecarStore
	zone           func(ctx context.Context) (*DnsZone, error)
	publishedHosts func() []string
	event          SidecarEventFunction
	settings       *DnsWatchSettings
	clock          Clock
	strict         DnsWatchStrictValidator

	cancel context.CancelFunc
	done   chan struct{}

	// one pass at a time
	passLock sync.Mutex

	stateLock sync.Mutex
	file      *dnsWatchFile
	status    DnsWatchStatus
	// the zone's root, canonical, as the last zone read gave it
	root string
}

// A watch over args, its expectations read from its store, its passes running under ctx until Close. Settings out of
// range are refused, as is a resolver of fewer than two, whose answers no pass could compare (D-TRUST-9).
func NewDnsWatch(ctx context.Context, args *DnsWatchArgs) (*DnsWatch, error) {
	if args == nil || args.Resolver == nil || args.Store == nil || args.Zone == nil || args.PublishedHosts == nil {
		return nil, fmt.Errorf("%w: a dns watch needs its resolver, store, zone and published hosts", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultDnsWatchSettings()
	}
	if !settings.valid() {
		return nil, fmt.Errorf("%w: the dns watch's settings", errInvalidSettings)
	}
	if args.Resolver.ResolverCount() < 2 {
		return nil, fmt.Errorf("%w: a dns watch compares at least two resolvers' answers", errInvalidSettings)
	}
	file, err := readDnsWatchFile(args.Store)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	self := &DnsWatch{
		resolver:       args.Resolver,
		store:          args.Store,
		zone:           args.Zone,
		publishedHosts: args.PublishedHosts,
		event:          args.Event,
		settings:       settings,
		clock:          clockOrReal(args.Clock),
		strict:         args.Strict,
		cancel:         cancel,
		done:           make(chan struct{}),
		file:           file,
	}
	go self.run(runCtx, self.firstWait())
	return self, nil
}

// The watch's file in store, empty when there is none, refused when it is not this release's.
func readDnsWatchFile(store SidecarStore) (*dnsWatchFile, error) {
	file := &dnsWatchFile{Format: dnsWatchFileFormat}
	reader, err := store.Open(dnsWatchFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return file, nil
	}
	if err != nil {
		return nil, fmt.Errorf("dns watch: %w", err)
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("dns watch: %w", err)
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(file); err != nil || file.Format != dnsWatchFileFormat {
		return nil, fmt.Errorf("dns watch: %s is not this release's", dnsWatchFileName)
	}
	return file, nil
}

// Writes the file changed by change, before anything reads the change.
func (self *DnsWatch) updateFile(change func(file *dnsWatchFile)) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := &dnsWatchFile{
		Format:         dnsWatchFileFormat,
		Names:          slices.Clone(self.file.Names),
		PassTimeMillis: self.file.PassTimeMillis,
	}
	for _, expected := range self.file.Expected {
		entry := *expected
		entry.Values = slices.Clone(expected.Values)
		copied.Expected = append(copied.Expected, &entry)
	}
	for _, mailHost := range self.file.MailHosts {
		entry := *mailHost
		copied.MailHosts = append(copied.MailHosts, &entry)
	}
	change(copied)
	data, err := json.Marshal(copied)
	if err != nil {
		return err
	}
	writer, err := self.store.Create(dnsWatchFileName)
	if err != nil {
		return fmt.Errorf("dns watch: %w", err)
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return fmt.Errorf("dns watch: %w", err)
	}
	if err := writer.Commit(); err != nil {
		return fmt.Errorf("dns watch: %w", err)
	}
	self.file = copied
	return nil
}

// Records that this device asked for name's qType RRset to hold values, each one record's presentation RDATA, or for
// none, so that any other answer there alarms: what the mail components call for a selector of this device's alone
// (dns_watch_mail.go). A record that any device of the network may change next, as a dns_set's, is held to GET
// /dns/zone instead, since this device hears of no other's write.
func (self *DnsWatch) Expect(name string, qType uint16, values []string) error {
	name = CanonicalDnsRecordName(name)
	canonical := []string{}
	for _, value := range values {
		canonical = append(canonical, canonicalDnsWatchValue(qType, value))
	}
	slices.Sort(canonical)
	return self.updateFile(func(file *dnsWatchFile) {
		file.Expected = slices.DeleteFunc(file.Expected, func(expected *DnsWatchExpected) bool {
			return expected.Name == name && expected.Type == qType
		})
		file.Expected = append(file.Expected, &DnsWatchExpected{Name: name, Type: qType, Values: canonical})
	})
}

// Adds name to every pass, beside the published hosts and @, asking its A, AAAA and CAA. A mail host has its own
// watch (WatchMailHost), as a DKIM selector does (WatchDkimSelector).
func (self *DnsWatch) Watch(name string) error {
	name = CanonicalDnsRecordName(name)
	return self.updateFile(func(file *dnsWatchFile) {
		if !slices.Contains(file.Names, name) {
			file.Names = append(file.Names, name)
		}
	})
}

// Drops what this device asked for at name's qType RRset, so passes judge it as one it never asked for, and a name
// nothing else watches is asked no more: a retired DKIM selector once its deletion is old.
func (self *DnsWatch) Forget(name string, qType uint16) error {
	name = CanonicalDnsRecordName(name)
	return self.updateFile(func(file *dnsWatchFile) {
		file.Expected = slices.DeleteFunc(file.Expected, func(expected *DnsWatchExpected) bool {
			return expected.Name == name && expected.Type == qType
		})
	})
}

// §15.5's strict_chain for one message (D-TRUST-9, QD-145): whether the SNI host is a custom MX host, and every
// recipient domain's MX hosts and their TLSA validate to the release's root anchors, customer-signed and none in a
// URnetwork zone (DnsWatchSettings.UrnetworkZones and the zone's root), the SNI host among each domain's hosts with
// its TLSA holding spkiSha256, this receiver's key's SPKI SHA-256. The caller asks only under mail.strict. False for
// anything else, and always without a validator (DnsWatchArgs.Strict), so a failure only withholds the claim.
func (self *DnsWatch) StrictChain(ctx context.Context, sniHost string, recipientDomains []string, spkiSha256 []byte) bool {
	if self.strict == nil {
		return false
	}
	root, ok := self.zoneRoot(ctx)
	if !ok {
		return false
	}
	return dnsWatchStrictChain(ctx, self.strict, self.settings.UrnetworkZones, root, self.clock, sniHost, recipientDomains, spkiSha256)
}

// The watch and a stock mail receiver use the same customer-chain check and platform zone exclusions.
func dnsWatchStrictChain(ctx context.Context, validator DnsWatchStrictValidator, platformZones []string, root string, clock Clock, sniHost string, recipientDomains []string, spkiSha256 []byte) bool {
	if validator == nil || root == "" {
		return false
	}
	return validator.strictChainHolds(ctx, &dnsWatchStrictRequest{
		sniHost:          sniHost,
		recipientDomains: slices.Clone(recipientDomains),
		spkiSha256:       slices.Clone(spkiSha256),
		urnetworkZones:   append(slices.Clone(platformZones), CanonicalDnsRecordName(root)),
		now:              clock.Now(),
		clock:            clock,
	})
}

// The zone's root, canonical, from the last zone read, or GET /dns/zone when there was none.
func (self *DnsWatch) zoneRoot(ctx context.Context) (string, bool) {
	root := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.root
	}()
	if root != "" {
		return root, true
	}
	zone, err := self.zone(ctx)
	if err != nil || zone == nil || zone.Root == "" {
		return "", false
	}
	return self.noteRoot(zone.Root), true
}

// Keeps root, the zone read's, for StrictChain, and answers it canonical.
func (self *DnsWatch) noteRoot(root string) string {
	root = CanonicalDnsRecordName(root)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.root = root
	return root
}

// The watch's own view, for SidecarStatus.
func (self *DnsWatch) Status() DnsWatchStatus {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.status
}

// Whether the last pass was degraded (DnsWatchStatus): SidecarStatus's "zone watch degraded".
func (self *DnsWatch) Degraded() bool {
	return self.Status().Degraded
}

// Ends the passes and waits for the one running.
func (self *DnsWatch) Close() {
	self.cancel()
	<-self.done
}

// Runs a pass after wait and then about every Interval, jittered, until ctx ends. No pass starts once ctx has ended, a
// wait whose timer fired with the end included, so the end leaves no pass to fail its lookups and mark the watch
// degraded; an ended ctx asks the clock for nothing.
func (self *DnsWatch) run(ctx context.Context, wait time.Duration) {
	defer close(self.done)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-self.clock.After(max(wait, self.settings.PassMinWait)):
		}
		// select takes either of two ready cases at random: a timer that fired as ctx ended reads as the end
		if ctx.Err() != nil {
			return
		}
		self.Pass(ctx)
		wait = self.nextWait()
	}
}

// How long from one pass to the next: Interval, moved by up to Jitter either way.
func (self *DnsWatch) nextWait() time.Duration {
	wait := self.settings.Interval
	if 0 < self.settings.Jitter {
		wait += time.Duration(rand.Int64N(int64(2*self.settings.Jitter))) - self.settings.Jitter
	}
	return wait
}

// How long until the first pass (watchFirstWait), counting from the last one the file holds. A file that holds none,
// or one from after now, a clock set back, begins the count now.
func (self *DnsWatch) firstWait() time.Duration {
	now := self.clock.Now()
	last := func() int64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.file.PassTimeMillis
	}()
	if last <= 0 || now.UnixMilli() < last {
		self.notePassTime(now)
		return self.nextWait()
	}
	return watchFirstWait(self.nextWait(), now.Sub(time.UnixMilli(last)), self.settings.StartMinWait)
}

// The wait of a watch that starts where its last pass was age ago and its passes come every interval: what is left of
// interval, startMinWait at the least, and never longer than interval.
func watchFirstWait(interval time.Duration, age time.Duration, startMinWait time.Duration) time.Duration {
	return min(interval, max(interval-age, startMinWait))
}

// Keeps at as the time of the last pass. A store that does not take it leaves the older time, so a restart passes
// sooner.
func (self *DnsWatch) notePassTime(at time.Time) {
	self.updateFile(func(file *dnsWatchFile) {
		file.PassTimeMillis = at.UnixMilli()
	})
}

// One name and type a pass asks about, and what it expects there.
type dnsWatchItem struct {
	name  string
	qType uint16
	// the device's own expectation, nil for none
	expected *DnsWatchExpected
	// the zone's RRset there, nil for none
	zone *DnsZoneRecordSet
	// A or AAAA at a host this sidecar publishes and the zone holds no row at, which the edge answers through *
	// (§12.7), or at a mail host, which the router interfaces or a direct MX's addresses answer
	edge bool
	// an address of a mail host, whose two families are judged together (silentFamily)
	mailAddress bool
}

// Whether answer says that a mail host has no address in this family, which is no fault while it has one in the other:
// its zone holds a row for the families its direct MX's or its router's addresses are of alone (§12.7, §12.8;
// DNS-M7-03), and most home connections are of IPv4 alone.
func (self *dnsWatchItem) silentFamily(answer *DnsWatchAnswer) bool {
	return self.mailAddress && self.expected == nil && (self.zone == nil || len(self.zone.Values) == 0) &&
		answer.Cname == "" && !answer.NameError && len(answer.Values) == 0
}

// §12.7's preference of the MX at a mail domain: @ and * MX 10 mx.<net>.<root>.
const dnsWatchMailMxPreference = 10

// The TXT every network's zone holds at its wildcard (§12.7), so the answer for a selector the zone does not hold: no key
// of another device's, and nothing a person approves the replacing of. A burner's first selector always meets it.
const mailZoneWildcardTxt = "v=spf1 -all"

// Runs one pass now and answers whether it alarmed. A pass with nothing to watch asks nothing.
//
// Every answer a lookup gathered is compared, however many resolvers the watch asks: answers that do not all say the
// same are a split, asked once more before it alarms, so a health drop between them does not. Whatever the once more
// gathers stands in the first asking's place: a split again alarms; answers that agree are judged; none judge nothing,
// since the split the first asking saw could not be told from a change in between.
//
// A zone that does not read degrades the pass, which then judges what this device asked for alone (items).
//
// A ctx that has ended, before the pass, while it waited for the one running or while the zone was read, runs none,
// alarms nothing and leaves the status as it stood.
func (self *DnsWatch) Pass(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	self.passLock.Lock()
	defer self.passLock.Unlock()
	if ctx.Err() != nil {
		return false
	}
	items, err := self.items(ctx)
	if ctx.Err() != nil {
		return false
	}
	resolverCount := self.resolver.ResolverCount()
	// whether every answer says what the first does, as none and one do
	agree := func(answers []*DnsWatchAnswer) bool {
		for _, answer := range answers {
			if !answers[0].equal(answer) {
				return false
			}
		}
		return true
	}
	degraded := err != nil
	alarmed := false
	// the mail hosts with no address in a family, and those the other family's lookup says something of, or nothing
	silentHosts := []string{}
	heardHosts := map[string]bool{}
	for _, item := range items {
		answers := self.lookup(ctx, item)
		degraded = degraded || len(answers) < resolverCount
		if !agree(answers) {
			answers = self.lookup(ctx, item)
			degraded = degraded || len(answers) < resolverCount
			if !agree(answers) {
				self.alarm(SidecarDnsAlarmSplit)
				alarmed = true
				heardHosts[item.name] = true
				continue
			}
		}
		if len(answers) == 0 {
			heardHosts[item.name] = heardHosts[item.name] || item.mailAddress
			continue
		}
		if item.silentFamily(answers[0]) {
			silentHosts = append(silentHosts, item.name)
			continue
		}
		heardHosts[item.name] = heardHosts[item.name] || item.mailAddress
		if alarm, ok := judgeDnsWatchAnswer(item, answers[0]); !ok {
			self.alarm(alarm)
			alarmed = true
		}
	}
	// a mail host with no address at all takes no mail
	for _, host := range slices.Compact(silentHosts) {
		if !heardHosts[host] {
			self.alarm(SidecarDnsAlarmZoneMismatch)
			alarmed = true
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.status = DnsWatchStatus{Degraded: degraded, PassTime: self.clock.Now(), NameCount: len(items)}
	}()
	// a pass that did not hear every resolver is run again soon after a restart, one the host's end cut short included
	if !degraded && ctx.Err() == nil {
		self.notePassTime(self.clock.Now())
	}
	return alarmed
}

// Every resolver's answer for item that came, in resolver order.
func (self *DnsWatch) lookup(ctx context.Context, item *dnsWatchItem) []*DnsWatchAnswer {
	answers := []*DnsWatchAnswer{}
	for resolver := range self.resolver.ResolverCount() {
		answer, err := func() (*DnsWatchAnswer, error) {
			lookupCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			stop := self.clock.AfterFunc(self.settings.LookupTimeout, cancel)
			defer stop()
			return self.resolver.Lookup(lookupCtx, resolver, item.name, item.qType)
		}()
		if err == nil && answer != nil {
			slices.Sort(answer.Values)
			answers = append(answers, answer)
		}
	}
	return answers
}

// Raises one dns_alarm.
func (self *DnsWatch) alarm(alarm SidecarDnsAlarm) {
	if self.event != nil {
		self.event(SidecarEvent{Kind: SidecarEventDnsAlarm, DnsAlarm: alarm})
	}
}

// The names and types a pass asks about: each mail host's MX, addresses, CAA and TLSA (dns_watch_mail.go), A, AAAA
// and CAA at each published host and at @, and each type the device expects at a name. Nothing when no host is
// published, served for mail or watched. A zone that does not read answers its error with the types the device expects
// alone, the only ones whose judging needs no zone.
func (self *DnsWatch) items(ctx context.Context) ([]*dnsWatchItem, error) {
	file := func() *dnsWatchFile {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.file
	}()
	hosts := []string{}
	for _, host := range self.publishedHosts() {
		hosts = append(hosts, CanonicalDnsRecordName(host))
	}
	if len(hosts) == 0 && len(file.Names) == 0 && len(file.Expected) == 0 && len(file.MailHosts) == 0 {
		return nil, nil
	}
	zone, err := self.zone(ctx)
	if err != nil {
		items := []*dnsWatchItem{}
		for _, expected := range file.Expected[:min(len(file.Expected), self.settings.NameMaxCount)] {
			items = append(items, &dnsWatchItem{name: expected.Name, qType: expected.Type, expected: expected})
		}
		return items, err
	}
	if zone.Root != "" {
		self.noteRoot(zone.Root)
	}
	apex := zone.Apex()
	if apex != "" {
		apex = CanonicalDnsRecordName(apex)
	}
	names := slices.Clone(hosts)
	if apex != "" && 0 < len(hosts) && !slices.Contains(names, apex) {
		names = append(names, apex)
	}
	for _, name := range file.Names {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	// owners the zone holds rows at, which * does not cover (RFC 4592)
	ownersWithRows := map[string]bool{}
	for _, recordSet := range zone.RecordSets {
		ownersWithRows[CanonicalDnsRecordName(recordSet.Name)] = true
	}
	keys := map[string]bool{}
	items := []*dnsWatchItem{}
	// implied is what a mail host makes the device expect, which its own request at the name overrides; router marks
	// a mail host's addresses
	add := func(name string, qType uint16, implied *DnsWatchExpected, router bool) {
		key := name + " " + strconv.Itoa(int(qType))
		if keys[key] || self.settings.NameMaxCount <= len(items) {
			return
		}
		keys[key] = true
		item := &dnsWatchItem{name: name, qType: qType, expected: implied, mailAddress: router}
		item.edge = router || (slices.Contains(hosts, name) && !ownersWithRows[name] && (qType == DnsWatchTypeA || qType == DnsWatchTypeAaaa))
		for _, expected := range file.Expected {
			if expected.Name == name && expected.Type == qType {
				item.expected = expected
			}
		}
		for index := range zone.RecordSets {
			recordSet := &zone.RecordSets[index]
			if CanonicalDnsRecordName(recordSet.Name) == name && dnsWatchTypeOf(recordSet.Type) == qType {
				item.zone = recordSet
			}
		}
		items = append(items, item)
	}
	// mail hosts first, so their addresses are judged as the router's wherever another list names them too
	for _, mailHost := range file.MailHosts {
		if apex == "" {
			break
		}
		host := mailHost.Host + "." + apex
		domain := apex
		if scope, ok := strings.CutPrefix(mailHost.Host, "mx."); ok {
			domain = scope + "." + apex
		}
		mx := []string{canonicalDnsWatchValue(DnsWatchTypeMx, strconv.Itoa(dnsWatchMailMxPreference)+" "+host)}
		for _, owner := range []string{domain, "*." + domain} {
			add(owner, DnsWatchTypeMx, &DnsWatchExpected{Name: owner, Type: DnsWatchTypeMx, Values: mx}, false)
		}
		add(host, DnsWatchTypeA, nil, true)
		add(host, DnsWatchTypeAaaa, nil, true)
		add(host, DnsWatchTypeCaa, nil, false)
		tlsaOwner := "_25._tcp." + host
		add(tlsaOwner, DnsWatchTypeTlsa, &DnsWatchExpected{Name: tlsaOwner, Type: DnsWatchTypeTlsa, Values: []string{mailHost.Tlsa}, Includes: true}, false)
	}
	for _, name := range names {
		for _, qType := range []uint16{DnsWatchTypeA, DnsWatchTypeAaaa, DnsWatchTypeCaa} {
			add(name, qType, nil, false)
		}
	}
	for _, expected := range file.Expected {
		add(expected.Name, expected.Type, nil, false)
	}
	return items, nil
}

// The type a mnemonic names, zero for one the watch does not ask about.
func dnsWatchTypeOf(mnemonic string) uint16 {
	switch mnemonic {
	case "A":
		return DnsWatchTypeA
	case "AAAA":
		return DnsWatchTypeAaaa
	case "CNAME":
		return DnsWatchTypeCname
	case "MX":
		return DnsWatchTypeMx
	case "TXT":
		return DnsWatchTypeTxt
	case "TLSA":
		return DnsWatchTypeTlsa
	case "CAA":
		return DnsWatchTypeCaa
	}
	return 0
}

// Whether answer is what item expects, and the alarm when it is not: the device's own expectation first, which an
// including one (a mail host's TLSA) meets by holding its values, the rest then held to the zone; then the zone's
// values, then the edge's shape, and a CAA the device did not ask for is unrequested.
func judgeDnsWatchAnswer(item *dnsWatchItem, answer *DnsWatchAnswer) (SidecarDnsAlarm, bool) {
	zoneHolds := func() bool {
		zoneValues := []string{}
		for _, value := range item.zone.Values {
			zoneValues = append(zoneValues, canonicalDnsWatchValue(item.qType, value))
		}
		slices.Sort(zoneValues)
		return answer.Cname == "" && slices.Equal(answer.Values, zoneValues)
	}
	if item.expected != nil && item.expected.Includes {
		if answer.Cname != "" {
			return SidecarDnsAlarmUnrequested, false
		}
		for _, value := range item.expected.Values {
			if !slices.Contains(answer.Values, value) {
				return SidecarDnsAlarmUnrequested, false
			}
		}
		if item.zone != nil && 0 < len(item.zone.Values) && !zoneHolds() {
			return SidecarDnsAlarmZoneMismatch, false
		}
		return "", true
	}
	if item.expected != nil {
		// a TXT this device removed: the zone's wildcard answers for the name unless a sibling still stands there
		removed := item.qType == DnsWatchTypeTxt && len(item.expected.Values) == 0
		if answer.Cname == "" && removed && slices.Equal(answer.Values, []string{mailZoneWildcardTxt}) {
			return "", true
		}
		if answer.Cname != "" || !slices.Equal(answer.Values, item.expected.Values) {
			return SidecarDnsAlarmUnrequested, false
		}
		return "", true
	}
	if item.zone != nil && 0 < len(item.zone.Values) {
		if !zoneHolds() {
			return SidecarDnsAlarmZoneMismatch, false
		}
		return "", true
	}
	if item.qType == DnsWatchTypeCaa {
		if answer.Cname != "" || 0 < len(answer.Values) {
			return SidecarDnsAlarmUnrequested, false
		}
		return "", true
	}
	if item.zone != nil || item.edge {
		// an edge or router row, or a published host the edge answers through * or @: the healthy interfaces'
		// addresses, never a CNAME, and which of them the device cannot know apart
		if answer.Cname != "" || answer.NameError || len(answer.Values) == 0 {
			return SidecarDnsAlarmZoneMismatch, false
		}
		return "", true
	}
	// nothing expected and nothing in the zone: records here are no one's the device knows
	if answer.Cname != "" || 0 < len(answer.Values) {
		return SidecarDnsAlarmUnrequested, false
	}
	return "", true
}

// value, one record's RDATA in presentation form, in the one form the watch compares: an address as netip writes it;
// a TXT's strings unquoted and joined; names lowercase with their final dot; a TLSA's hex uppercase; a CAA's value
// unquoted; anything else its fields joined by one space.
func canonicalDnsWatchValue(qType uint16, value string) string {
	fields := strings.Fields(value)
	switch qType {
	case DnsWatchTypeA, DnsWatchTypeAaaa:
		if address, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
			return address.Unmap().String()
		}
	case DnsWatchTypeTxt:
		return dnsWatchTxtText(value)
	case DnsWatchTypeMx:
		if len(fields) == 2 {
			return fields[0] + " " + CanonicalDnsRecordName(fields[1])
		}
	case DnsWatchTypeCname:
		return CanonicalDnsRecordName(value)
	case DnsWatchTypeTlsa:
		if len(fields) == 4 {
			return fields[0] + " " + fields[1] + " " + fields[2] + " " + strings.ToUpper(fields[3])
		}
	case DnsWatchTypeCaa:
		if len(fields) >= 3 {
			return fields[0] + " " + strings.ToLower(fields[1]) + " " + strings.Trim(strings.Join(fields[2:], " "), `"`)
		}
	}
	return strings.Join(fields, " ")
}

// A TXT record's presentation text as its strings joined, each unquoted with its \X escapes undone.
func dnsWatchTxtText(value string) string {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, `"`) {
		return value
	}
	var text strings.Builder
	inQuote := false
	for index := 0; index < len(value); index += 1 {
		character := value[index]
		switch {
		case character == '"':
			inQuote = !inQuote
		case character == '\\' && index+1 < len(value):
			index += 1
			text.WriteByte(value[index])
		case inQuote:
			text.WriteByte(character)
		}
	}
	return text.String()
}
