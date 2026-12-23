//go:build !sidecar_http

// A sender that retries for days (INTEGRATION.md 10.8 item 5): the queue of an ordinary internet MTA on
// the test's clock. It finds a domain's MX in DNS, reads and caches its MTA-STS policy (RFC 8461) by
// id and max_age, with a reader of its own and not the product's, checks DANE where asked, delivers over STARTTLS, tries again on a schedule after any
// temporary failure, and gives a message back once it is too old or refused for good.
//
// RunDue attempts what is due at the clock's time and returns, so a test moves the clock and sees each
// attempt; Run does the same as a goroutine that waits on the clock. A message goes once for each
// recipient. The attempt log says which MX was tried, under which policy, and why it failed. Safe for
// concurrent use.

package sidecartest

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/urnetwork/sidecar"
)

// How an attempt ended, short of delivery.
var (
	// Tried again later: a lookup, a connection, a 4xx or a policy no MX meets.
	ErrRetryingMtaDeferred = errors.New("sidecartest: the sender will try again")
	// Given back: a 5xx, a domain that takes no mail, or a message too old.
	ErrRetryingMtaBounced = errors.New("sidecartest: the sender gave the message back")
	// A policy or TLSA record forbids delivering to this MX.
	ErrRetryingMtaTls = errors.New("sidecartest: the sender may not deliver to this MX")
	// A policy file that breaks RFC 8461 section 3.2: the domain then has none.
	ErrRetryingMtaPolicy = errors.New("sidecartest: not an MTA-STS policy")
	// A call the MTA was given nothing to answer with.
	ErrRetryingMtaUnscripted = errors.New("sidecartest: the retrying MTA has no way there")
)

// The sender's name, its way out, what it checks and its schedule. Start from DefaultRetryingMtaSettings.
type RetryingMtaSettings struct {
	// its EHLO name
	Name string
	// nil is real time
	Clock Clock
	// its resolver, such as FakeValidatingResolver.Resolve
	Resolve func(ctx context.Context, name string, rrtype uint16) (*dns.Msg, error)
	// The address records it asks an MX host for, in the order it tries them: one type for a server with an address of
	// one family, which cannot reach the other.
	AddressTypes []uint16
	// Opens a connection to an MX at port 25, with whatever goes ahead of the sender's bytes already sent.
	Dial func(ctx context.Context, mxHost string, address netip.AddrPort) (net.Conn, error)
	// Fetches policies at https://mta-sts.<domain>, checking the certificate. nil reads none.
	PolicyTransport http.RoundTripper
	// The authorities an enforced policy's MX certificate must chain to.
	Roots *x509.CertPool
	// Whether it checks TLSA records in secure zones (RFC 7672).
	Dane bool

	// the wait after each failed attempt; the last repeats
	RetryDelays []time.Duration
	// how old a message may grow before it is given back
	ExpireAfter time.Duration
	// how long one MX session and one policy fetch may run, in real time
	SessionTimeout time.Duration
	PolicyTimeout  time.Duration
	// the most of a policy read (RFC 8461 section 3.3 suggests 64 KB)
	PolicyByteCount int64
	// the longest a policy is kept, whatever its max_age
	PolicyMaxAge time.Duration
}

// Retries after 15 minutes, then up to every 4 hours, for 5 days, as RFC 5321 section 4.5.4.1 advises.
// Its Resolve and Dial lead nowhere until set.
func DefaultRetryingMtaSettings() *RetryingMtaSettings {
	return &RetryingMtaSettings{
		Name: "out.sender.example",
		Resolve: func(ctx context.Context, name string, rrtype uint16) (*dns.Msg, error) {
			return nil, fmt.Errorf("%w: resolving %s", ErrRetryingMtaUnscripted, name)
		},
		AddressTypes: []uint16{dns.TypeA, dns.TypeAAAA},
		Dial: func(ctx context.Context, mxHost string, address netip.AddrPort) (net.Conn, error) {
			return nil, fmt.Errorf("%w: dialing %s at %s", ErrRetryingMtaUnscripted, mxHost, address)
		},
		RetryDelays:     []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour},
		ExpireAfter:     5 * 24 * time.Hour,
		SessionTimeout:  time.Minute,
		PolicyTimeout:   time.Minute,
		PolicyByteCount: 64 * 1024,
		PolicyMaxAge:    31557600 * time.Second,
	}
}

// Where a message stands.
type RetryingMtaState string

// Where a message stands. The last two are final.
const (
	RetryingMtaQueued    RetryingMtaState = "queued"
	RetryingMtaDelivered RetryingMtaState = "delivered"
	RetryingMtaBounced   RetryingMtaState = "bounced"
)

// One MX tried, or one attempt that reached none.
type RetryingMtaAttempt struct {
	At time.Time
	// empty where no MX was reached
	MxHost  string
	Address netip.Addr
	// the MTA-STS policy it applied: its id, and "enforce", "testing", "none" or empty for no policy
	PolicyId   string
	PolicyMode string
	// the session was in TLS, and the certificate was checked against the policy or a TLSA record
	Tls         bool
	TlsVerified bool
	// the reply that settled it
	Reply string
	// nil where delivered, else an ErrRetryingMta…
	Err error
}

// One message to one recipient.
type RetryingMtaMail struct {
	Id         int
	From       string
	To         string
	Message    []byte
	State      RetryingMtaState
	SubmitTime time.Time
	// when it is tried next, while queued
	NextTime time.Time
	Attempts []RetryingMtaAttempt
	// how many times it was tried, several MX in one time or none
	TryCount int
}

// An MTA-STS policy as this sender read it.
type RetryingMtaPolicy struct {
	// the id of the TXT record that announced it
	Id string
	// "enforce", "testing" or "none"
	Mode string
	// each a host's name, or "*." and the name above one label
	MxPatterns []string
	MaxAge     time.Duration
	FetchTime  time.Time
}

// Whether the policy names mxHost. A wildcard stands for one label (RFC 8461 section 4.1).
func (self *RetryingMtaPolicy) MatchesMx(mxHost string) bool {
	mxHost = strings.ToLower(strings.TrimSuffix(mxHost, "."))
	_, above, _ := strings.Cut(mxHost, ".")
	return slices.ContainsFunc(self.MxPatterns, func(pattern string) bool {
		if parent, ok := strings.CutPrefix(pattern, "*."); ok {
			return above != "" && above == parent
		}
		return mxHost == pattern
	})
}

// One fetch of a policy.
type RetryingMtaPolicyFetch struct {
	At     time.Time
	Domain string
	Id     string
	Policy *RetryingMtaPolicy
	Err    error
}

// The sender.
type RetryingMta struct {
	settings *RetryingMtaSettings
	clock    Clock
	client   *http.Client

	// one pass at a time, so a message is never in two sessions
	runLock sync.Mutex

	stateLock      sync.Mutex
	mails          []*RetryingMtaMail
	domainPolicies map[string]*RetryingMtaPolicy
	policyFetches  []RetryingMtaPolicyFetch
	// closed and replaced when a message arrives or was tried
	changed chan struct{}
}

// A sender with an empty queue. Nothing runs until RunDue or a clock calls it.
func NewRetryingMta(settings *RetryingMtaSettings) *RetryingMta {
	self := &RetryingMta{
		settings:       settings,
		clock:          settings.Clock,
		domainPolicies: map[string]*RetryingMtaPolicy{},
		changed:        make(chan struct{}),
	}
	if self.clock == nil {
		self.clock = sidecar.RealClock{}
	}
	if settings.PolicyTransport != nil {
		self.client = &http.Client{
			Transport: settings.PolicyTransport,
			// a policy host may not redirect (RFC 8461 section 3.3)
			CheckRedirect: func(request *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return self
}

// Queues a message, due now, once for each recipient, and returns their ids.
func (self *RetryingMta) Submit(from string, recipients []string, message []byte) []int {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := []int{}
	for _, recipient := range recipients {
		mail := &RetryingMtaMail{Id: len(self.mails) + 1, From: from, To: recipient, Message: slices.Clone(message), State: RetryingMtaQueued, SubmitTime: now, NextTime: now}
		self.mails = append(self.mails, mail)
		ids = append(ids, mail.Id)
	}
	self.changedWithLock()
	return ids
}

// Wakes whoever waits for the queue to change.
func (self *RetryingMta) changedWithLock() {
	close(self.changed)
	self.changed = make(chan struct{})
}

// A copy of one message and its attempts, nil for an id never given.
func (self *RetryingMta) Mail(id int) *RetryingMtaMail {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if id < 1 || len(self.mails) < id {
		return nil
	}
	mail := *self.mails[id-1]
	mail.Attempts = slices.Clone(mail.Attempts)
	return &mail
}

// Returns the message once it is delivered or given back, or as it stands when ctx ends, for a test whose MTA
// is in Run.
func (self *RetryingMta) AwaitMail(ctx context.Context, id int) (*RetryingMtaMail, error) {
	for {
		_, changed := self.next()
		mail := self.Mail(id)
		if mail == nil {
			return nil, fmt.Errorf("%w: no message %d", ErrRetryingMtaUnscripted, id)
		}
		if mail.State != RetryingMtaQueued {
			return mail, nil
		}
		select {
		case <-ctx.Done():
			return mail, ctx.Err()
		case <-changed:
		}
	}
}

// Every policy fetched or tried, in order.
func (self *RetryingMta) PolicyFetches() []RetryingMtaPolicyFetch {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.policyFetches)
}

// When the next attempt is due, and false for an empty queue.
func (self *RetryingMta) NextTime() (time.Time, bool) {
	next, _ := self.next()
	return next, !next.IsZero()
}

// The next attempt's time, zero for none, and what closes at the queue's next change, read as one.
func (self *RetryingMta) next() (time.Time, chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	next := time.Time{}
	for _, mail := range self.mails {
		if mail.State == RetryingMtaQueued && (next.IsZero() || mail.NextTime.Before(next)) {
			next = mail.NextTime
		}
	}
	return next, self.changed
}

// Tries every message due by the clock's time once, in the order they came, and returns how many it tried.
func (self *RetryingMta) RunDue(ctx context.Context) int {
	self.runLock.Lock()
	defer self.runLock.Unlock()
	now := self.clock.Now()
	due := func() []*RetryingMtaMail {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		due := []*RetryingMtaMail{}
		for _, mail := range self.mails {
			if mail.State == RetryingMtaQueued && !mail.NextTime.After(now) {
				due = append(due, mail)
			}
		}
		return due
	}()
	for _, mail := range due {
		// From, To, Message and SubmitTime never change once queued
		attempts, err := self.deliver(ctx, mail)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			defer self.changedWithLock()
			mail.TryCount += 1
			mail.Attempts = append(mail.Attempts, attempts...)
			expireTime := mail.SubmitTime.Add(self.settings.ExpireAfter)
			switch {
			case err == nil:
				mail.State = RetryingMtaDelivered
			case errors.Is(err, ErrRetryingMtaBounced):
				mail.State = RetryingMtaBounced
			case !now.Before(expireTime):
				mail.State = RetryingMtaBounced
				mail.Attempts = append(mail.Attempts, RetryingMtaAttempt{At: now, Err: fmt.Errorf("%w: undelivered for %s", ErrRetryingMtaBounced, self.settings.ExpireAfter)})
			default:
				delay := self.settings.ExpireAfter
				if 0 < len(self.settings.RetryDelays) {
					delay = self.settings.RetryDelays[min(mail.TryCount, len(self.settings.RetryDelays))-1]
				}
				mail.NextTime = minTime(now.Add(delay), expireTime)
			}
		}()
	}
	return len(due)
}

// Tries messages as the clock reaches each one's time, until ctx ends.
func (self *RetryingMta) Run(ctx context.Context) error {
	for {
		next, changed := self.next()
		var due <-chan time.Time
		if !next.IsZero() {
			due = sidecar.ClockAfterAt(self.clock, next)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-due:
			self.RunDue(ctx)
		}
	}
}

// Records of one type at name, whether they validated, and whether the name exists.
func (self *RetryingMta) lookup(ctx context.Context, name string, rrtype uint16) (records []dns.RR, secure bool, exists bool, err error) {
	reply, err := self.settings.Resolve(ctx, dns.Fqdn(name), rrtype)
	if err != nil {
		return nil, false, false, fmt.Errorf("%w: %w", ErrRetryingMtaDeferred, err)
	}
	if reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError {
		return nil, false, false, fmt.Errorf("%w: %s %s: %s", ErrRetryingMtaDeferred, name, dns.TypeToString[rrtype], dns.RcodeToString[reply.Rcode])
	}
	for _, rr := range reply.Answer {
		if rr.Header().Rrtype == rrtype {
			records = append(records, rr)
		}
	}
	return records, reply.AuthenticatedData, reply.Rcode == dns.RcodeSuccess, nil
}

// One try at a message: the MX tried and how each went. The error is the last word on it.
func (self *RetryingMta) deliver(ctx context.Context, mail *RetryingMtaMail) ([]RetryingMtaAttempt, error) {
	now := self.clock.Now()
	settle := func(err error) ([]RetryingMtaAttempt, error) {
		return []RetryingMtaAttempt{{At: now, Err: err}}, err
	}
	domain := strings.ToLower(mail.To[strings.LastIndex(mail.To, "@")+1:])
	records, secure, exists, err := self.lookup(ctx, domain, dns.TypeMX)
	if err != nil {
		return settle(err)
	}
	if !exists {
		return settle(fmt.Errorf("%w: no domain %s", ErrRetryingMtaBounced, domain))
	}
	hosts := []*dns.MX{}
	for _, rr := range records {
		hosts = append(hosts, rr.(*dns.MX))
	}
	if len(hosts) == 0 {
		// the implicit MX (RFC 5321 section 5.1)
		hosts = append(hosts, &dns.MX{Mx: dns.Fqdn(domain)})
	}
	if hosts[0].Mx == "." {
		return settle(fmt.Errorf("%w: %s takes no mail", ErrRetryingMtaBounced, domain))
	}
	slices.SortStableFunc(hosts, func(a *dns.MX, b *dns.MX) int { return int(a.Preference) - int(b.Preference) })
	policy := self.policy(ctx, domain)
	attempts := []RetryingMtaAttempt{}
	for _, host := range hosts {
		mxHost := strings.TrimSuffix(strings.ToLower(host.Mx), ".")
		attempt := RetryingMtaAttempt{At: now, MxHost: mxHost}
		if policy != nil {
			attempt.PolicyId, attempt.PolicyMode = policy.Id, policy.Mode
			if policy.Mode == "enforce" && !policy.MatchesMx(mxHost) {
				attempt.Err = fmt.Errorf("%w: %w: the policy names no %s", ErrRetryingMtaDeferred, ErrRetryingMtaTls, mxHost)
				attempts = append(attempts, attempt)
				continue
			}
		}
		addresses, tlsas, err := self.mxAddresses(ctx, mxHost, secure)
		if err != nil {
			attempt.Err = err
			attempts = append(attempts, attempt)
			continue
		}
		for _, address := range addresses {
			attempt.Address = address
			attempt.Tls, attempt.TlsVerified, attempt.Reply = false, false, ""
			attempt.Err = self.session(ctx, mail, &attempt, policy != nil && policy.Mode == "enforce", tlsas)
			attempts = append(attempts, attempt)
			if attempt.Err == nil || errors.Is(attempt.Err, ErrRetryingMtaBounced) {
				return attempts, attempt.Err
			}
		}
	}
	return attempts, attempts[len(attempts)-1].Err
}

// An MX's addresses, and its TLSA records where DANE applies.
func (self *RetryingMta) mxAddresses(ctx context.Context, mxHost string, mxSecure bool) ([]netip.Addr, []*dns.TLSA, error) {
	addresses := []netip.Addr{}
	addressesSecure := true
	for _, rrtype := range self.settings.AddressTypes {
		records, secure, _, err := self.lookup(ctx, mxHost, rrtype)
		if err != nil {
			return nil, nil, err
		}
		addressesSecure = addressesSecure && secure
		for _, rr := range records {
			var ip net.IP
			switch address := rr.(type) {
			case *dns.A:
				ip = address.A
			case *dns.AAAA:
				ip = address.AAAA
			}
			if address, ok := netip.AddrFromSlice(ip); ok {
				addresses = append(addresses, address.Unmap())
			}
		}
	}
	if len(addresses) == 0 {
		return nil, nil, fmt.Errorf("%w: %s has no address", ErrRetryingMtaDeferred, mxHost)
	}
	if !self.settings.Dane || !mxSecure || !addressesSecure {
		return addresses, nil, nil
	}
	records, secure, _, err := self.lookup(ctx, "_25._tcp."+mxHost, dns.TypeTLSA)
	if err != nil {
		return nil, nil, err
	}
	tlsas := []*dns.TLSA{}
	for _, rr := range records {
		// DANE-EE is what a mail server publishes; the rest are unusable here
		if tlsa := rr.(*dns.TLSA); secure && tlsa.Usage == 3 {
			tlsas = append(tlsas, tlsa)
		}
	}
	return addresses, tlsas, nil
}

// One SMTP session. attempt gets its TLS and its last reply.
func (self *RetryingMta) session(ctx context.Context, mail *RetryingMtaMail, attempt *RetryingMtaAttempt, enforced bool, tlsas []*dns.TLSA) error {
	ctx, cancel := context.WithTimeout(ctx, self.settings.SessionTimeout)
	defer cancel()
	conn, err := self.settings.Dial(ctx, attempt.MxHost, netip.AddrPortFrom(attempt.Address, 25))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRetryingMtaDeferred, err)
	}
	defer conn.Close()
	// whatever the connection is, a session past its time ends with it
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	mta := NewScriptedMta(conn)
	expect := func(reply *MailReply, err error, codes ...int) error {
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRetryingMtaDeferred, errors.Join(err, ctx.Err()))
		}
		attempt.Reply = reply.String()
		switch {
		case slices.Contains(codes, reply.Code):
			return nil
		case 500 <= reply.Code:
			return fmt.Errorf("%w: %s", ErrRetryingMtaBounced, reply)
		}
		return fmt.Errorf("%w: %s", ErrRetryingMtaDeferred, reply)
	}
	banner, err := mta.Banner()
	if err := expect(banner, err, 220); err != nil {
		return err
	}
	hello, err := mta.Ehlo(self.settings.Name)
	if err := expect(hello, err, 250); err != nil {
		return err
	}
	offered := slices.ContainsFunc(hello.Lines, func(line string) bool { return strings.EqualFold(strings.TrimSpace(line), "STARTTLS") })
	if !offered && (enforced || 0 < len(tlsas)) {
		return fmt.Errorf("%w: %w: %s offers no STARTTLS", ErrRetryingMtaDeferred, ErrRetryingMtaTls, attempt.MxHost)
	}
	if offered {
		config := &tls.Config{
			ServerName: attempt.MxHost,
			MinVersion: tls.VersionTLS12,
			// a sender with no policy accepts any certificate; VerifyConnection checks where one applies
			InsecureSkipVerify: true,
			VerifyConnection: func(state tls.ConnectionState) error {
				return self.verifyMx(state, attempt.MxHost, enforced, tlsas)
			},
		}
		if _, err := mta.StartTls(config); err != nil {
			return fmt.Errorf("%w: %w", ErrRetryingMtaDeferred, err)
		}
		attempt.Tls = true
		attempt.TlsVerified = enforced || 0 < len(tlsas)
		hello, err = mta.Ehlo(self.settings.Name)
		if err := expect(hello, err, 250); err != nil {
			return err
		}
	}
	reply, err := mta.MailFrom(mail.From)
	if err := expect(reply, err, 250); err != nil {
		return err
	}
	reply, err = mta.RcptTo(mail.To)
	if err := expect(reply, err, 250, 251); err != nil {
		return err
	}
	reply, err = mta.Data(mail.Message)
	if err := expect(reply, err, 250); err != nil {
		return err
	}
	// taken: what comes of QUIT changes nothing
	_, _ = mta.Quit()
	return nil
}

// Checks an MX's certificate: against the TLSA records where there are any (RFC 7672 section 3.1.1), else,
// under an enforced policy, against the roots by the MX's name.
func (self *RetryingMta) verifyMx(state tls.ConnectionState, mxHost string, enforced bool, tlsas []*dns.TLSA) error {
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("%w: %s shows no certificate", ErrRetryingMtaTls, mxHost)
	}
	leaf := state.PeerCertificates[0]
	if 0 < len(tlsas) {
		for _, tlsa := range tlsas {
			data := leaf.Raw
			if tlsa.Selector == 1 {
				data = leaf.RawSubjectPublicKeyInfo
			}
			switch tlsa.MatchingType {
			case 1:
				digest := sha256.Sum256(data)
				data = digest[:]
			case 2:
				digest := sha512.Sum512(data)
				data = digest[:]
			}
			if strings.EqualFold(tlsa.Certificate, hex.EncodeToString(data)) {
				return nil
			}
		}
		return fmt.Errorf("%w: no TLSA record matches %s's certificate", ErrRetryingMtaTls, mxHost)
	}
	if !enforced {
		return nil
	}
	options := x509.VerifyOptions{Roots: self.settings.Roots, DNSName: mxHost, CurrentTime: self.clock.Now(), Intermediates: x509.NewCertPool()}
	if options.Roots == nil {
		// never the machine's own authorities
		options.Roots = x509.NewCertPool()
	}
	for _, intermediate := range state.PeerCertificates[1:] {
		options.Intermediates.AddCert(intermediate)
	}
	if _, err := leaf.Verify(options); err != nil {
		return fmt.Errorf("%w: %w", ErrRetryingMtaTls, err)
	}
	return nil
}

// The MTA-STS policy that applies to domain now, or nil (RFC 8461 section 5.1): the cached one while its id
// stands, a new one when the id changed, and the cached one again where the record or the host is gone but
// max_age has not passed.
func (self *RetryingMta) policy(ctx context.Context, domain string) *RetryingMtaPolicy {
	if self.client == nil {
		return nil
	}
	now := self.clock.Now()
	cached := func() *RetryingMtaPolicy {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		policy := self.domainPolicies[domain]
		if policy == nil || !now.Before(policy.FetchTime.Add(policy.MaxAge)) {
			delete(self.domainPolicies, domain)
			return nil
		}
		return policy
	}()
	records, _, _, err := self.lookup(ctx, "_mta-sts."+domain, dns.TypeTXT)
	if err != nil {
		return cached
	}
	ids := []string{}
	for _, rr := range records {
		tagValues := map[string]string{}
		for field := range strings.SplitSeq(strings.Join(rr.(*dns.TXT).Txt, ""), ";") {
			tag, value, _ := strings.Cut(strings.TrimSpace(field), "=")
			tagValues[tag] = value
		}
		if tagValues["v"] == "STSv1" {
			ids = append(ids, tagValues["id"])
		}
	}
	if len(ids) != 1 || ids[0] == "" || cached != nil && cached.Id == ids[0] {
		return cached
	}
	policy, err := self.fetchPolicy(ctx, domain)
	if err == nil {
		policy.Id, policy.FetchTime, policy.MaxAge = ids[0], now, min(policy.MaxAge, self.settings.PolicyMaxAge)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.policyFetches = append(self.policyFetches, RetryingMtaPolicyFetch{At: now, Domain: domain, Id: ids[0], Policy: policy, Err: err})
	if err != nil {
		return cached
	}
	self.domainPolicies[domain] = policy
	return policy
}

// Fetches a domain's policy file over HTTPS, following no redirect and reading a bounded body (RFC 8461 section 3.3).
func (self *RetryingMta) fetchPolicy(ctx context.Context, domain string) (*RetryingMtaPolicy, error) {
	ctx, cancel := context.WithTimeout(ctx, self.settings.PolicyTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		return nil, err
	}
	response, err := self.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: the policy host answered %s", ErrRetryingMtaDeferred, response.Status)
	}
	if mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || mediaType != "text/plain" {
		return nil, fmt.Errorf("%w: the policy came as %q", ErrRetryingMtaDeferred, response.Header.Get("Content-Type"))
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, self.settings.PolicyByteCount))
	if err != nil {
		return nil, err
	}
	return parseRetryingMtaPolicy(string(body))
}

// A policy file (RFC 8461 section 3.2): a field a line, the first of each kept, and every mx.
func parseRetryingMtaPolicy(body string) (*RetryingMtaPolicy, error) {
	fields := map[string]string{}
	policy := &RetryingMtaPolicy{}
	for line := range strings.Lines(body) {
		if line = strings.TrimRight(line, "\r\n\t "); line == "" {
			continue
		}
		name, value, found := strings.Cut(line, ":")
		if !found {
			return nil, fmt.Errorf("%w: %q", ErrRetryingMtaPolicy, line)
		}
		value = strings.TrimSpace(value)
		if name == "mx" {
			policy.MxPatterns = append(policy.MxPatterns, strings.ToLower(value))
		} else if _, ok := fields[name]; !ok {
			fields[name] = value
		}
	}
	seconds, err := strconv.ParseUint(fields["max_age"], 10, 31)
	policy.Mode, policy.MaxAge = fields["mode"], time.Duration(seconds)*time.Second
	switch {
	case fields["version"] != "STSv1":
		return nil, fmt.Errorf("%w: version %q", ErrRetryingMtaPolicy, fields["version"])
	case !slices.Contains([]string{"enforce", "testing", "none"}, policy.Mode):
		return nil, fmt.Errorf("%w: mode %q", ErrRetryingMtaPolicy, policy.Mode)
	case err != nil:
		return nil, fmt.Errorf("%w: max_age %q", ErrRetryingMtaPolicy, fields["max_age"])
	case policy.Mode != "none" && len(policy.MxPatterns) == 0:
		return nil, fmt.Errorf("%w: it names no mx", ErrRetryingMtaPolicy)
	}
	return policy, nil
}
