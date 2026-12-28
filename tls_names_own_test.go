//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	tlsNameOwnTestHost    = "www.example.com"
	tlsNameOwnTestDomain  = "example.com"
	tlsNameOwnTestTerms   = "https://ca.example/terms/1"
	tlsNameOwnTestAccount = "https://ca.example/acct/7"
	tlsNameOwnTestAddress = "192.0.2.10"
)

// The zone, public DNS and the certificate authority, scripted: no name is asked of anybody.
type tlsNameOwnTestBackend struct {
	stateLock sync.Mutex
	zoneNow   DnsZone
	zoneErr   error
	// by type and name, without the final dot
	records map[uint16]map[string]*DnsWatchAnswer
	terms   string
	account TlsOwnAccount
	admin   bool
	hosts   []string

	prepareCount int
	createCount  int
	certifyCount int
	wakeCount    int
}

var _ tlsNameOwnBackend = (*tlsNameOwnTestBackend)(nil)

func newTlsNameOwnTestBackend(world *tlsNamesTestWorld) *tlsNameOwnTestBackend {
	backend := &tlsNameOwnTestBackend{zoneNow: DnsZone{Root: tlsCertTestRoot, Label: tlsCertTestLabel}, records: map[uint16]map[string]*DnsWatchAnswer{},
		terms: tlsNameOwnTestTerms, admin: true}
	backend.set(DnsWatchTypeA, tlsNameOwnTestOurs(), tlsNameOwnTestAddress)
	world.names.own = backend
	return backend
}

// The name of ours that the own address is given with.
func tlsNameOwnTestOurs() string {
	return tlsNameOwnLabel(tlsNameOwnTestHost) + "." + tlsCertTestLabel + "." + tlsCertTestRoot
}

func (self *tlsNameOwnTestBackend) edit(change func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change()
}

func (self *tlsNameOwnTestBackend) set(qType uint16, name string, values ...string) {
	self.edit(func() {
		if self.records[qType] == nil {
			self.records[qType] = map[string]*DnsWatchAnswer{}
		}
		self.records[qType][name] = &DnsWatchAnswer{Values: values}
	})
}

// Puts the host in the network's zone, state empty for taking it out.
func (self *tlsNameOwnTestBackend) mapped(state string, mode string) {
	self.edit(func() {
		self.zoneNow.CustomHosts = nil
		if state != "" {
			self.zoneNow.CustomHosts = []DnsCustomHost{{Host: tlsNameOwnTestHost, Owner: tlsNameOwnTestOurs(), State: state, CaaMode: mode}}
		}
	})
}

// How often an account was made, told to the server, and a certificate asked for.
func (self *tlsNameOwnTestBackend) counts() (prepared int, created int, certified int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.prepareCount, self.createCount, min(self.certifyCount, self.wakeCount)
}

func (self *tlsNameOwnTestBackend) Terms(ctx context.Context) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.terms, nil
}

func (self *tlsNameOwnTestBackend) Account(ctx context.Context, domain string) (*TlsOwnAccount, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	account := self.account
	return &account, nil
}

func (self *tlsNameOwnTestBackend) Prepare(ctx context.Context, domain string) (string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.admin {
		return "", ErrTlsOwnAdmin
	}
	self.prepareCount += 1
	self.account = TlsOwnAccount{Uri: tlsNameOwnTestAccount, Usable: true}
	return tlsNameOwnTestAccount, nil
}

func (self *tlsNameOwnTestBackend) Create(ctx context.Context, domain string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.admin {
		return ErrTlsOwnAdmin
	}
	if len(self.zoneNow.CustomHosts) == 0 || self.zoneNow.CustomHosts[0].State != DnsCustomHostStateActive {
		return errors.New("the server takes no account before the host is active")
	}
	self.createCount += 1
	self.account = TlsOwnAccount{Uri: tlsNameOwnTestAccount, Told: true, Usable: true}
	return nil
}

func (self *tlsNameOwnTestBackend) Wake() {
	self.edit(func() { self.wakeCount += 1 })
}

func (self *tlsNameOwnTestBackend) Lookup(ctx context.Context, name string, qType uint16) (*DnsWatchAnswer, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if answer := self.records[qType][strings.TrimSuffix(name, ".")]; answer != nil {
		return answer, nil
	}
	return &DnsWatchAnswer{NameError: true}, nil
}

func (self *tlsNameOwnTestBackend) zone(ctx context.Context) (*DnsZone, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.zoneErr != nil {
		return nil, self.zoneErr
	}
	zone := self.zoneNow
	zone.CustomHosts = slices.Clone(zone.CustomHosts)
	return &zone, nil
}

func (self *tlsNameOwnTestBackend) zoneChanged() <-chan struct{} { return nil }

func (self *tlsNameOwnTestBackend) hostCertified(host string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Contains(self.hosts, host)
}

func (self *tlsNameOwnTestBackend) certify() {
	self.edit(func() { self.certifyCount += 1 })
}

func (self *tlsNamesTestWorld) askOwn(mode string) *TlsNamePublishParams {
	params := self.ask()
	params.Name, params.OwnHost, params.OwnDomain, params.OwnMode, params.Terms = tlsNameOwnLabel(tlsNameOwnTestHost), tlsNameOwnTestHost, tlsNameOwnTestDomain, mode, tlsNameOwnTestTerms
	return params
}

// Publishes with an own address and answers the name once it is open.
func (self *tlsNamesTestWorld) openOwn(t *testing.T, mode string) *TlsName {
	t.Helper()
	published, err := self.names.publish(t.Context(), self.askOwn(mode))
	if err != nil || published.Problem != "" || published.Name == nil || published.Name.Own == nil || published.Name.Own.State != TlsNameOwnWaiting {
		t.Fatalf("%+v, %v", published, err)
	}
	self.backend.approve()
	return self.until(t, TlsNameOpen)
}

// A look that a person asks for, and what it says.
func (self *tlsNamesTestWorld) lookOwn(t *testing.T, key string, state string, problem string) *TlsNameOwn {
	t.Helper()
	looked, err := self.names.check(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if own := looked.Name.Own; own.State != state || own.Problem != problem {
		t.Fatalf("%+v, not %s %s", own, state, problem)
	}
	return looked.Name.Own
}

func tlsNameOwnTestRecord(own *TlsNameOwn, use string, recordType string) *TlsNameRecord {
	for _, record := range own.Records {
		if record.Use == use && record.Type == recordType {
			return record
		}
	}
	return nil
}

// By addresses: the domain's account and its CAA record come before the host is added, the server hears of the account
// once the host is active, and nothing is ordered before every record is there.
func TestTlsNamesOwnAddressByAddresses(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	own := newTlsNameOwnTestBackend(world)
	choices, err := world.names.choices(t.Context(), &TlsNameChoicesParams{Port: world.port, OwnHost: tlsNameOwnTestHost, OwnDomain: tlsNameOwnTestDomain})
	if err != nil || choices.Problem != "" || choices.Name != "www-example-com" || choices.Name+choices.HostSuffix != tlsNameOwnTestOurs() || choices.Terms != tlsNameOwnTestTerms {
		t.Fatalf("%+v, %v", choices, err)
	}
	name := world.openOwn(t, DnsCustomHostModeStrong)
	if said := parseApprovalName(world.gate.authorized[0].Summary); said == nil || said.own != tlsNameOwnTestHost || said.host != tlsNameOwnTestOurs() {
		t.Fatalf("the request says %q", world.gate.authorized[0].Summary)
	}

	state := world.lookOwn(t, name.Key, TlsNameOwnRecords, "")
	caa, address := tlsNameOwnTestRecord(state, TlsNameRecordCaa, "CAA"), tlsNameOwnTestRecord(state, TlsNameRecordAddress, "A")
	if caa == nil || caa.Found || caa.Name != tlsNameOwnTestHost || !strings.Contains(caa.Value, "accounturi="+tlsNameOwnTestAccount) ||
		address == nil || address.Found || address.Value != tlsNameOwnTestAddress || address.Name != tlsNameOwnTestHost {
		t.Fatalf("%+v", state.Records)
	}
	// a record that lets every account in isn't it
	own.set(DnsWatchTypeCaa, tlsNameOwnTestHost, "0 issue letsencrypt.org")
	world.lookOwn(t, name.Key, TlsNameOwnRecords, "")
	own.set(DnsWatchTypeCaa, tlsNameOwnTestHost, "0 issue letsencrypt.org; accounturi="+tlsNameOwnTestAccount)
	world.lookOwn(t, name.Key, TlsNameOwnUnallowed, "")
	own.mapped(DnsCustomHostStatePending, DnsCustomHostModeStrong)
	world.lookOwn(t, name.Key, TlsNameOwnChecking, "")
	if prepared, created, certified := own.counts(); prepared != 1 || created != 0 || certified != 0 {
		t.Fatalf("%d made, %d told, %d ordered", prepared, created, certified)
	}
	own.mapped(DnsCustomHostStateActive, DnsCustomHostModeStrong)
	world.lookOwn(t, name.Key, TlsNameOwnRecords, "")
	// an address beside ours may be the one that is asked
	own.set(DnsWatchTypeA, tlsNameOwnTestHost, tlsNameOwnTestAddress, "192.0.2.99")
	world.lookOwn(t, name.Key, TlsNameOwnRecords, "")
	if prepared, created, certified := own.counts(); prepared != 1 || created != 1 || certified != 0 {
		t.Fatalf("%d made, %d told, %d ordered", prepared, created, certified)
	}
	own.set(DnsWatchTypeA, tlsNameOwnTestHost, tlsNameOwnTestAddress)
	world.lookOwn(t, name.Key, TlsNameOwnCertificate, "")
	if _, _, certified := own.counts(); certified == 0 {
		t.Fatal("no certificate was asked for")
	}
	own.edit(func() { own.hosts = []string{tlsNameOwnTestHost} })
	if state := world.lookOwn(t, name.Key, TlsNameOwnOpen, ""); state.Url != "https://"+tlsNameOwnTestHost {
		t.Fatalf("%+v", state)
	}

	// a stop ends both addresses at once
	stopped, err := world.names.stop(t.Context(), name.Key)
	if err != nil || stopped.Name.State != TlsNameEnded || stopped.Name.Own == nil || stopped.Name.Own.Host != tlsNameOwnTestHost || stopped.Name.Own.State == TlsNameOwnOpen ||
		stopped.Name.Own.Url != "" || !world.gate.endpoints[0].closed {
		t.Fatalf("%+v, %v", stopped, err)
	}
	if _, err := world.names.check(t.Context(), name.Key); !errors.Is(err, ErrTlsPublishAbsent) {
		t.Fatalf("an ended name's address was looked at: %v", err)
	}
	// whoever forgets it may take the host out of the zone, unless it leads to another device's page by now
	elsewhere := func() bool { return world.names.list().Names[0].Own.LeadsElsewhere }
	if elsewhere() {
		t.Fatal("the host of the ended name leads nowhere else")
	}
	world.backend.edit(func() { world.backend.elsewhere = true })
	if !elsewhere() {
		t.Fatal("another device has the name")
	}
	world.backend.edit(func() { world.backend.elsewhere = false })
	world.gate.approved, world.backend.state = false, ApprovalStatusPending
	if published, err := world.names.publish(t.Context(), world.askOwn(DnsCustomHostModeStrong)); err != nil || published.Name == nil {
		t.Fatalf("%+v, %v", published, err)
	}
	if names := world.names.list().Names; len(names) != 2 || names[1].Key != name.Key || !names[1].Own.LeadsElsewhere {
		t.Fatalf("%+v", names)
	}
}

// By a name: the host is added first, one CNAME is all, and the domain's CAA records say if they keep us out.
func TestTlsNamesOwnAddressByAName(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	own := newTlsNameOwnTestBackend(world)
	name := world.openOwn(t, DnsCustomHostModeWeak)
	state := world.lookOwn(t, name.Key, TlsNameOwnUnallowed, "")
	if len(state.Records) != 1 || state.Records[0].Type != "CNAME" || state.Records[0].Value != tlsNameOwnTestOurs() {
		t.Fatalf("%+v", state.Records)
	}
	own.mapped(DnsCustomHostStateActive, DnsCustomHostModeWeak)
	world.lookOwn(t, name.Key, TlsNameOwnRecords, "")
	own.set(DnsWatchTypeCaa, tlsNameOwnTestDomain, "0 issue ca.example")
	state = world.lookOwn(t, name.Key, TlsNameOwnRecords, TlsNameOwnProblemCaa)
	if caa := tlsNameOwnTestRecord(state, TlsNameRecordCaaDomain, "CAA"); caa == nil || caa.Name != tlsNameOwnTestDomain || caa.Found {
		t.Fatalf("%+v", state.Records)
	}
	own.set(DnsWatchTypeA, tlsNameOwnTestHost, tlsNameOwnTestAddress)
	world.lookOwn(t, name.Key, TlsNameOwnRecords, TlsNameOwnProblemCaa)
	if _, _, certified := own.counts(); certified != 0 {
		t.Fatal("a certificate was asked for that the domain refuses")
	}
	own.set(DnsWatchTypeCaa, tlsNameOwnTestDomain, "0 issue ca.example", "0 issue letsencrypt.org; accounturi="+tlsNameOwnTestAccount)
	world.lookOwn(t, name.Key, TlsNameOwnCertificate, "")
}

// A host that the server took out is refused, and stands again once it is added anew.
func TestTlsNamesOwnAddressTakenOut(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	own := newTlsNameOwnTestBackend(world)
	name := world.openOwn(t, DnsCustomHostModeWeak)
	own.mapped(DnsCustomHostStateActive, DnsCustomHostModeWeak)
	world.lookOwn(t, name.Key, TlsNameOwnRecords, "")
	own.mapped("", "")
	world.lookOwn(t, name.Key, TlsNameOwnRefused, "")
	// one that leads to another name is none of this one's
	own.mapped(DnsCustomHostStateActive, DnsCustomHostModeWeak)
	own.edit(func() { own.zoneNow.CustomHosts[0].Owner = "else." + own.zoneNow.Apex() })
	world.lookOwn(t, name.Key, TlsNameOwnRefused, "")
	own.mapped(DnsCustomHostStateActive, DnsCustomHostModeWeak)
	world.lookOwn(t, name.Key, TlsNameOwnRecords, "")
	own.edit(func() { own.zoneErr = errors.New("no zone") })
	if _, err := world.names.check(t.Context(), name.Key); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Fatalf("a zone that can't be read: %v", err)
	}
}

// No account is made on terms that nobody agreed to, nor by a member's computer.
func TestTlsNamesOwnAddressAccount(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	own := newTlsNameOwnTestBackend(world)
	for _, terms := range []string{"", tlsNameOwnTestTerms + "0"} {
		params := world.askOwn(DnsCustomHostModeStrong)
		params.Terms = terms
		if published, err := world.names.publish(t.Context(), params); err != nil || published.Problem != TlsNameProblemTerms || len(world.gate.authorized) != 0 {
			t.Fatalf("%+v, %v", published, err)
		}
	}
	name := func() *TlsName {
		published, err := world.names.publish(t.Context(), world.askOwn(DnsCustomHostModeStrong))
		if err != nil || published.Name == nil {
			t.Fatalf("%+v, %v", published, err)
		}
		// they change before the person's yes
		own.edit(func() { own.terms = tlsNameOwnTestTerms + "0" })
		world.backend.approve()
		return world.until(t, TlsNameOpen)
	}()
	world.lookOwn(t, name.Key, TlsNameOwnRecords, TlsNameOwnProblemTerms)
	own.edit(func() { own.terms, own.admin = tlsNameOwnTestTerms, false })
	world.lookOwn(t, name.Key, TlsNameOwnRecords, TlsNameOwnProblemAdmin)
	if prepared, created, _ := own.counts(); prepared != 0 || created != 0 {
		t.Fatalf("%d made, %d told", prepared, created)
	}
	// another computer's account counts where this one can read its key, and not where it can't
	own.edit(func() { own.account = TlsOwnAccount{Uri: tlsNameOwnTestAccount, Told: true} })
	world.lookOwn(t, name.Key, TlsNameOwnRecords, TlsNameOwnProblemAccount)
	own.edit(func() { own.account.Usable = true })
	world.lookOwn(t, name.Key, TlsNameOwnRecords, "")
}

// Which hosts a port can't have, each before anything is asked of a person.
func TestTlsNamesOwnAddressProblems(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	choose := func(host string, domain string) string {
		t.Helper()
		choices, err := world.names.choices(t.Context(), &TlsNameChoicesParams{Port: world.port, OwnHost: host, OwnDomain: domain})
		if err != nil {
			t.Fatal(err)
		}
		return choices.Problem
	}
	if problem := choose(tlsNameOwnTestHost, tlsNameOwnTestDomain); problem != TlsNameProblemOwnNone {
		t.Errorf("without a certificate client: %q", problem)
	}
	newTlsNameOwnTestBackend(world)
	for _, c := range [][2]string{{"www.example.com", "example.org"}, {"wwwexample.com", "example.com"}, {"*.example.com", "example.com"}, {"WWW.example.com", "example.com"},
		{"a." + tlsCertTestRoot, tlsCertTestRoot}, {"www.example.com.", "example.com"}, {"example.com", "com"}} {
		if problem := choose(c[0], c[1]); problem != TlsNameProblemOwnHost {
			t.Errorf("%s under %s: %q", c[0], c[1], problem)
		}
	}
	for _, change := range []func(params *TlsNamePublishParams){
		func(params *TlsNamePublishParams) { params.OwnHost = "" },
		func(params *TlsNamePublishParams) { params.OwnMode = "" },
		func(params *TlsNamePublishParams) { params.Name = "demo" },
		func(params *TlsNamePublishParams) {
			params.OwnHost, params.Name, params.OwnMode = tlsNameOwnTestDomain, tlsNameOwnLabel(tlsNameOwnTestDomain), DnsCustomHostModeWeak
		},
	} {
		params := world.askOwn(DnsCustomHostModeStrong)
		change(params)
		if published, err := world.names.publish(t.Context(), params); !errors.Is(err, ErrTlsPublishInvalid) {
			t.Errorf("%+v: %+v, %v", params, published, err)
		}
	}
	if len(world.gate.authorized) != 0 {
		t.Fatalf("%d asked", len(world.gate.authorized))
	}
	world.openOwn(t, DnsCustomHostModeWeak)
	if problem := choose(tlsNameOwnTestHost, tlsNameOwnTestDomain); problem != TlsNameProblemOwnTaken {
		t.Errorf("a host that is given: %q", problem)
	}
}

// The computer looks again by itself, so nobody has to keep the app open.
func TestTlsNamesOwnAddressIsLookedAtByItself(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	own := newTlsNameOwnTestBackend(world)
	name := world.openOwn(t, DnsCustomHostModeWeak)
	// the publish waited for its request until the same moment (tlsNamesFileTimeout), and its timer still stands beside the look's
	if tlsNamesFileTimeout != tlsNameOwnWait {
		t.Fatalf("a publish waits %s and a look %s: only one timer stands at the look's", tlsNamesFileTimeout, tlsNameOwnWait)
	}
	if err := world.clock.AwaitTimersAt(t.Context(), world.clock.Now().Add(tlsNameOwnWait), 2); err != nil {
		t.Fatal(err)
	}
	own.mapped(DnsCustomHostStateActive, DnsCustomHostModeWeak)
	own.set(DnsWatchTypeA, tlsNameOwnTestHost, tlsNameOwnTestAddress)
	world.clock.Advance(tlsNameOwnWait)
	testAwaitDone(t, "the address to be looked at", func() bool {
		row := world.names.row(name.Key)
		return row != nil && row.Own != nil && row.Own.State == TlsNameOwnCertificate
	})
	// after a start it waits with its name, which comes back by itself (tls_names_back.go)
	world.names.close()
	world.publisher.close()
	world.clock.Advance(time.Hour)
	world.publisher = newTlsPublisher(world.gate, nil)
	world.open(t)
	world.names.own = own
	if waiting := world.until(t, TlsNameWaiting); waiting.Own == nil || waiting.Own.Host != tlsNameOwnTestHost || waiting.Own.State != TlsNameOwnWaiting || waiting.Own.Url != "" {
		t.Fatalf("%+v", waiting.Own)
	}
	// and is looked at again as soon as the name is open
	world.names.bringBack()
	world.until(t, TlsNameOpen)
	testAwaitDone(t, "the address to be looked at after the start", func() bool {
		row := world.names.row(name.Key)
		return row != nil && row.Own != nil && row.Own.State == TlsNameOwnCertificate && row.Own.CheckedMs == world.clock.Now().UnixMilli()
	})
}

// The secret link opens the own address too, once that is open.
// The orders for own addresses run while the names are held, and the names' end waits for theirs.
func TestTlsNamesRunTheOrdersOfOwnAddresses(t *testing.T) {
	world := newTlsNamesTestWorld(t)
	started, ended := make(chan struct{}), false
	world.names.runOrders(func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		ended = true
	})
	<-started
	world.names.close()
	if !ended {
		t.Fatal("the names ended and the orders run on")
	}
}

func TestTlsNameOwnShowsItsLink(t *testing.T) {
	ours := "https://" + tlsNameOwnTestOurs()
	name := &TlsName{State: TlsNameOpen, Url: ours, Link: ours + "/.well-known/ur/link?t=x"}
	own := &TlsNameOwn{Host: tlsNameOwnTestHost, State: TlsNameOwnOpen}
	if shown := own.shown(name, ours); shown.Url != "https://"+tlsNameOwnTestHost || shown.Link != "https://"+tlsNameOwnTestHost+"/.well-known/ur/link?t=x" || own.Url != "" {
		t.Fatalf("%+v", shown)
	}
	own.State = TlsNameOwnCertificate
	if shown := own.shown(name, ours); shown.Url != "" || shown.Link != "" {
		t.Fatalf("%+v", shown)
	}
}

// What CAA records say of Let's Encrypt and of one account there.
func TestTlsOwnCaaAllows(t *testing.T) {
	account := tlsNameOwnTestAccount
	for _, c := range []struct {
		records []*TlsCaaRecord
		allowed bool
		named   bool
	}{
		{allowed: true},
		{records: []*TlsCaaRecord{{Tag: "iodef", Value: "mailto:a@example.com"}}, allowed: true},
		{records: []*TlsCaaRecord{{Tag: "issue", Value: "ca.example"}}},
		{records: []*TlsCaaRecord{{Tag: "issue", Value: ";"}}},
		{records: []*TlsCaaRecord{{Tag: "issue", Value: "letsencrypt.org"}}, allowed: true},
		{records: []*TlsCaaRecord{{Tag: "issue", Value: "letsencrypt.org; accounturi=https://ca.example/acct/8"}}},
		{records: []*TlsCaaRecord{tlsOwnCaaRecord(account)}, allowed: true, named: true},
		{records: []*TlsCaaRecord{{Tag: "issue", Value: "ca.example"}, tlsOwnCaaRecord(account)}, allowed: true, named: true},
		{records: []*TlsCaaRecord{{Tag: "issuewild", Value: "letsencrypt.org; accounturi=" + account}}, allowed: true},
	} {
		if allowed, named := tlsOwnCaaAllows(c.records, account); allowed != c.allowed || named != c.named {
			t.Errorf("%v: %v %v", c.records, allowed, named)
		}
	}
	if _, named := tlsOwnCaaAllows([]*TlsCaaRecord{{Tag: "issue", Value: "letsencrypt.org; accounturi="}}, ""); named {
		t.Error("no account is named")
	}
}

// The method that looks is the person's alone, as every other of a name.
func TestTlsNameCheckIsThePersonsAlone(t *testing.T) {
	if rule, ruled := DaemonMethodRuleOf(TlsMethodNameCheck); !ruled || rule&methodPersonOnly == 0 {
		t.Errorf("%v %v", rule, ruled)
	}
}
