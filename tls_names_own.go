//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The own address of a public name (DESIGN.md, 13.10): a host on a domain that the network has proved, which opens a name
// that a person gave to a port of this computer (tls_names.go) as well. The name of ours is made from it, and the
// approval says both. What is left once the name is open takes a person at two places and this computer at two:
//
//	zone         a person who may change the network's zone adds the host there, from any app or with ur. This computer
//	             can't, and says when it is time
//	records      a person sets them where the domain's DNS is. One CNAME in the weak mode, which is added first. In the
//	             strong mode a CAA record, without which the server takes the host out again, and the addresses
//	account      this computer makes the domain's account at the certificate authority, whose terms the person agreed to,
//	             and tells the server once the host is active, before which it takes none
//	certificate  this device asks for it by itself (tls_cert_manager.go) and the orderer gets it, once the records are seen
//	             from outside: an order before that fails, and waits for half an hour up to a day after it
//
// This computer looks again by itself, so the person may close the app in between. Nothing here opens more than the
// person said yes to: both addresses lead to the same listener under the same grant.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	// How long after a look the next one is, twice as long each time while nothing changes.
	tlsNameOwnWait    = 20 * time.Second
	tlsNameOwnMaxWait = 5 * time.Minute
	// The same once the address is open.
	tlsNameOwnOpenWait = 10 * time.Minute
	tlsNameOwnTimeout  = time.Minute
)

// What an own address stands on beside the names' own backend. Safe for concurrent use.
type tlsNameOwnBackend interface {
	TlsOwnCertificates
	// The network's zone now.
	zone(ctx context.Context) (*DnsZone, error)
	// Raised when the zone changes.
	zoneChanged() <-chan struct{}
	// Whether host has a certificate here.
	hostCertified(host string) bool
	// Asks for the certificates that are missing, now.
	certify()
}

// Whether host can be an address of the network's own at or under domain, below none of roots.
func tlsNameOwnHost(host string, domain string, root string) bool {
	if !tlsDnsNameCanonical(domain) || !strings.Contains(domain, ".") || host != domain && !strings.HasSuffix(host, "."+domain) {
		return false
	}
	_, err := TlsCustomIdentifierSet(host, []string{root})
	return err == nil
}

// Whether the own address of name, which has ended, leads to a page all the same: the zone knows only the name of ours,
// which another name here or another device may have now.
func (self *tlsNames) ownElsewhere(name *TlsName) bool {
	row := self.row(name.Key)
	if row == nil || self.hasOwn(name.Own.Host) || self.asks(row.NameHost) {
		return true
	}
	plan, now := &tlsPublishPlan{name: tlsNameOf(row.NameHost), host: row.NameHost}, self.clock.Now()
	return self.publisher.holds(plan.name) || self.backend.heldElsewhere(plan, now) || self.backend.grantedElsewhere(plan, now)
}

// Whether a name that waits or is open has host as its own address.
func (self *tlsNames) hasOwn(host string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.hasOwnWithLock(host)
}

// hasOwn, for a caller that holds stateLock.
func (self *tlsNames) hasOwnWithLock(host string) bool {
	return slices.ContainsFunc(self.rows, func(row *tlsNameRow) bool {
		return row.State != TlsNameEnded && row.Own != nil && row.Own.Host == host
	})
}

// Why host can't be a port's own address, by its id, empty where it can.
func (self *tlsNames) ownProblem(host string, domain string, names *TlsCertNames) string {
	switch {
	case self.own == nil || names.Scope != "":
		// a name of a Team scope can be the owner of none in the zone
		return TlsNameProblemOwnNone
	case !tlsNameOwnHost(host, domain, names.Root):
		return TlsNameProblemOwnHost
	case self.hasOwn(host):
		return TlsNameProblemOwnTaken
	}
	return ""
}

// The label of ours that the zone leads host to already, if it is one that this computer would give it. Without the zone
// there is none, and the person is told when the host is added.
func (self *tlsNames) ownMapped(ctx context.Context, host string) string {
	zone, err := self.own.zone(ctx)
	if err != nil {
		return ""
	}
	for _, mapping := range zone.CustomHosts {
		if label, _, _ := strings.Cut(mapping.Owner, "."); mapping.Host == host && tlsNameOwnLabelOf(host, label) {
			return label
		}
	}
	return ""
}

// The terms a person has to agree to for a certificate under domain, empty where this device knows its account.
func (self *tlsNames) ownTerms(ctx context.Context, domain string) (string, error) {
	if account, err := self.own.Account(ctx, domain); err == nil && account != nil && account.Uri != "" {
		return "", nil
	}
	terms, err := self.own.Terms(ctx)
	if err != nil {
		return "", fmt.Errorf("%w: the certificate authority's terms cannot be read", ErrTlsPublishUnavailable)
	}
	return terms, nil
}

// What a publish with an own address keeps of it, or by its id why there can be none.
func (self *tlsNames) ownOf(ctx context.Context, params *TlsNamePublishParams, names *TlsCertNames) (*TlsNameOwn, string, error) {
	if params.OwnHost == "" {
		if params.OwnDomain != "" || params.OwnMode != "" || params.Terms != "" {
			return nil, "", fmt.Errorf("%w: an own address without its host", ErrTlsPublishInvalid)
		}
		return nil, "", nil
	}
	if problem := self.ownProblem(params.OwnHost, params.OwnDomain, names); problem != "" {
		return nil, problem, nil
	}
	// a CNAME can't stand at the domain itself, and the name of ours is the one the person saw under the address
	if params.OwnMode != DnsCustomHostModeStrong && (params.OwnMode != DnsCustomHostModeWeak || params.OwnHost == params.OwnDomain) ||
		!tlsNameOwnLabelOf(params.OwnHost, params.Name) || strings.Contains(params.Name, ".") {
		return nil, "", fmt.Errorf("%w: an own address", ErrTlsPublishInvalid)
	}
	terms, err := self.ownTerms(ctx, params.OwnDomain)
	if err != nil {
		return nil, "", err
	}
	if terms != "" && terms != params.Terms {
		return nil, TlsNameProblemTerms, nil
	}
	return &TlsNameOwn{Host: params.OwnHost, Domain: params.OwnDomain, Mode: params.OwnMode, State: TlsNameOwnWaiting}, "", nil
}

// Follows an open name's own address until ctx ends.
func (self *tlsNames) runOwn(ctx context.Context, held *tlsNameHeld) {
	wait := tlsNameOwnWait
	for before := ""; ; {
		own, err := self.lookOwn(ctx, held)
		if ctx.Err() != nil {
			return
		}
		now := before
		if err != nil {
			self.logf("[tls]an own address was not looked at: %s", err)
		} else {
			now = own.State + " " + own.Problem
		}
		switch {
		case now != before:
			wait = tlsNameOwnWait
		case err == nil && own.State == TlsNameOwnOpen:
			wait = tlsNameOwnOpenWait
		default:
			wait = min(2*wait, tlsNameOwnMaxWait)
		}
		before = now
		select {
		case <-ctx.Done():
			return
		case <-self.own.zoneChanged():
			// one change is several words of it
			select {
			case <-ctx.Done():
				return
			case <-self.clock.After(time.Second):
			}
		case <-self.clock.After(wait):
		}
	}
}

// Looks where an open name's own address stands, does what is this computer's to do, and keeps the answer.
func (self *tlsNames) lookOwn(ctx context.Context, held *tlsNameHeld) (*TlsNameOwn, error) {
	held.ownLock.Lock()
	defer held.ownLock.Unlock()
	ctx, cancel := context.WithTimeout(ctx, tlsNameOwnTimeout)
	defer cancel()
	row := self.row(held.key)
	if row == nil || row.Own == nil || row.State != TlsNameOpen {
		return nil, ErrTlsPublishAbsent
	}
	look := &tlsNameOwnLook{names: self, row: row, own: &TlsNameOwn{Host: row.Own.Host, Domain: row.Own.Domain, Mode: row.Own.Mode}}
	if err := look.read(ctx); err != nil {
		return nil, err
	}
	look.own.CheckedMs = self.clock.Now().UnixMilli()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, kept := range self.rows {
		if kept.Key != held.key || kept.State != TlsNameOpen {
			continue
		}
		same := kept.OwnSeen == look.seen && kept.OwnAccount == look.accountUri && kept.Own.says(look.own)
		kept.Own, kept.OwnSeen, kept.OwnAccount = look.own, look.seen, look.accountUri
		if !same {
			if err := self.writeWithLock(); err != nil {
				self.logf("[tls]a public name is not kept: %s", err)
			}
		}
	}
	return look.own, nil
}

// Whether both say the same but for when.
func (self *TlsNameOwn) says(other *TlsNameOwn) bool {
	return self.State == other.State && self.Problem == other.Problem && slices.EqualFunc(self.Records, other.Records, func(a *TlsNameRecord, b *TlsNameRecord) bool { return *a == *b })
}

// One look.
type tlsNameOwnLook struct {
	names *tlsNames
	row   *tlsNameRow
	own   *TlsNameOwn
	// The zone has or had the host.
	seen bool
	// The domain's account, empty while it isn't known.
	accountUri string
	account    *TlsOwnAccount
}

// Looks at where a person's own address for a public name stands: its DNS record, its proof and what still has to be done.
func (self *tlsNameOwnLook) read(ctx context.Context) error {
	backend := self.names.own
	self.seen, self.accountUri = self.row.OwnSeen, self.row.OwnAccount
	zone, err := backend.zone(ctx)
	if err != nil {
		return err
	}
	mapping := (*DnsCustomHost)(nil)
	for index := range zone.CustomHosts {
		if kept := &zone.CustomHosts[index]; kept.Host == self.own.Host && kept.Owner == self.row.NameHost+"."+zone.Apex() {
			mapping = kept
		}
	}
	self.seen = self.seen || mapping != nil
	active := mapping != nil && mapping.State == DnsCustomHostStateActive
	if err := self.readAccount(ctx, active); err != nil {
		return err
	}
	ready, err := self.readRecords(ctx)
	if err != nil {
		return err
	}
	switch {
	case mapping == nil && self.seen:
		self.own.State = TlsNameOwnRefused
	case mapping == nil && self.own.Mode == DnsCustomHostModeStrong && !self.found(TlsNameRecordCaa, TlsNameRecordCaaDomain):
		self.own.State = TlsNameOwnRecords
	case mapping == nil:
		self.own.State = TlsNameOwnUnallowed
	case !active:
		self.own.State = TlsNameOwnChecking
	case backend.hostCertified(self.own.Host):
		self.own.State = TlsNameOwnOpen
	case !ready:
		self.own.State = TlsNameOwnRecords
	default:
		self.own.State = TlsNameOwnCertificate
		if self.own.Problem == "" {
			backend.certify()
			backend.Wake()
		}
	}
	return nil
}

// The domain's account, made where this computer is to make it: at the certificate authority before the strong mode's
// CAA record, which says its URI, and at the server once the host is active.
func (self *tlsNameOwnLook) readAccount(ctx context.Context, active bool) error {
	backend := self.names.own
	account, err := backend.Account(ctx, self.own.Domain)
	if err != nil {
		return err
	}
	self.account = account
	if account.Uri != "" {
		self.accountUri = account.Uri
	}
	if account.Told {
		if !account.Usable && !backend.hostCertified(self.own.Host) {
			self.own.Problem = TlsNameOwnProblemAccount
		}
		return nil
	}
	if !active && (self.own.Mode != DnsCustomHostModeStrong || self.accountUri != "") {
		return nil
	}
	if account.Uri == "" {
		// the terms that count are those the person saw
		terms, err := backend.Terms(ctx)
		if err != nil {
			return err
		}
		if terms != self.row.OwnTerms {
			self.own.Problem = TlsNameOwnProblemTerms
			return nil
		}
	}
	if active {
		err = backend.Create(ctx, self.own.Domain)
	} else {
		self.accountUri, err = backend.Prepare(ctx, self.own.Domain)
	}
	if errors.Is(err, ErrTlsOwnAdmin) {
		self.own.Problem = TlsNameOwnProblemAdmin
		return nil
	}
	return err
}

// The records to set, each with whether it is there, and whether a certificate can be ordered with what is there.
func (self *tlsNameOwnLook) readRecords(ctx context.Context) (bool, error) {
	lookup := tlsOwnLookup(self.names.own.Lookup)
	ours, err := lookup.addresses(ctx, self.row.Host)
	if err != nil {
		return false, err
	}
	theirs, err := lookup.addresses(ctx, self.own.Host)
	if err != nil {
		return false, err
	}
	caaName, caa, err := lookup.caa(ctx, self.own.Host)
	if err != nil {
		return false, err
	}
	leads := tlsOwnLeads(theirs, ours)
	allowed, named := tlsOwnCaaAllows(caa, self.accountUri)
	addCaa := func(name string, found bool) {
		use := TlsNameRecordCaa
		if name != self.own.Host || name == self.own.Domain {
			use = TlsNameRecordCaaDomain
		}
		self.own.Records = append(self.own.Records, &TlsNameRecord{Use: use, Type: "CAA", Name: name, Value: tlsOwnCaaRecord(self.accountUri).String(), Found: found})
	}
	if self.own.Mode == DnsCustomHostModeWeak {
		answer, err := lookup(ctx, CanonicalDnsRecordName(self.own.Host), DnsWatchTypeCname)
		if err != nil {
			return false, err
		}
		self.own.Records = append(self.own.Records, &TlsNameRecord{Use: TlsNameRecordAddress, Type: "CNAME", Name: self.own.Host, Value: self.row.Host,
			Found: leads || answer.Cname == CanonicalDnsRecordName(self.row.Host)})
		if !allowed && self.accountUri != "" {
			if self.own.Problem == "" {
				self.own.Problem = TlsNameOwnProblemCaa
			}
			addCaa(caaName, false)
		}
		return leads && allowed, nil
	}
	if self.accountUri != "" {
		addCaa(self.own.Host, named)
	}
	for _, address := range ours {
		record := &TlsNameRecord{Use: TlsNameRecordAddress, Type: "A", Name: self.own.Host, Value: address.String(), Found: slices.Contains(theirs, address)}
		if address.Is6() {
			record.Type = "AAAA"
		}
		self.own.Records = append(self.own.Records, record)
	}
	return leads && named, nil
}

// Whether a record for one of uses is there.
func (self *tlsNameOwnLook) found(uses ...string) bool {
	return slices.ContainsFunc(self.own.Records, func(record *TlsNameRecord) bool { return record.Found && slices.Contains(uses, record.Use) })
}

// Looks at a name's own address now, as a person asks.
func (self *tlsNames) check(ctx context.Context, key string) (*TlsNamePublished, error) {
	held := func() *tlsNameHeld {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.held[key]
	}()
	if held == nil {
		return nil, ErrTlsPublishAbsent
	}
	if _, err := self.lookOwn(ctx, held); errors.Is(err, ErrTlsPublishAbsent) {
		return nil, err
	} else if err != nil {
		return nil, fmt.Errorf("%w: the records cannot be read", ErrTlsPublishUnavailable)
	}
	name := self.shown(key)
	if name == nil {
		return nil, ErrTlsPublishAbsent
	}
	return &TlsNamePublished{Name: name}, nil
}

// The own address as an answer shows it, never the row's: its address and link while it is open.
func (self *TlsNameOwn) shown(name *TlsName, address string) *TlsNameOwn {
	shown := *self
	if name.State != TlsNameOpen {
		shown.State, shown.Problem = TlsNameOwnWaiting, ""
		return &shown
	}
	if shown.State == TlsNameOwnOpen {
		shown.Url = "https://" + shown.Host
		if rest, found := strings.CutPrefix(name.Link, address); found && name.Link != "" {
			shown.Link = shown.Url + rest
		}
	}
	return &shown
}

// The Sidecar's parts as own addresses stand on them.
type sidecarTlsNameOwnBackend struct {
	TlsOwnCertificates
	sidecar *Sidecar
	manager *TlsCertManager
}

// See tlsNameOwnBackend.
func (self *sidecarTlsNameOwnBackend) zone(ctx context.Context) (*DnsZone, error) {
	client, err := self.sidecar.Dns()
	if err != nil {
		return nil, err
	}
	return client.fetchZone(ctx)
}

// See tlsNameOwnBackend: nil, which never comes, without a zone.
func (self *sidecarTlsNameOwnBackend) zoneChanged() <-chan struct{} {
	client, err := self.sidecar.Dns()
	if err != nil {
		return nil
	}
	_, changed := client.WatchVersion()
	return changed
}

// See tlsNameOwnBackend.
func (self *sidecarTlsNameOwnBackend) hostCertified(host string) bool {
	return slices.ContainsFunc(self.manager.CustomCertificates(), func(certificate *TlsCustomCertificate) bool { return certificate.Host == host })
}

// See tlsNameOwnBackend.
func (self *sidecarTlsNameOwnBackend) certify() {
	self.manager.requestPass()
}
