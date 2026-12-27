//go:build !sidecar_http

// FakeDnsHost's Domain Connect (draft-ietf-dconn-domainconnect-04), the synchronous flow alone: the
// settings and template calls, and an apply request that passes four gates before anyone sees a consent
// screen. The template must be onboarded; the signature must verify against the key the template's
// provider publishes in DNS, over the whole query string but its sig and key parameters; the domain must
// be the host's; and every variable of the chosen groups must have a value. Then the customer signs in
// here, at the host, and the consent screen names every record: added, taken away, kept because the
// template writes only where there is none, and refused because the host takes no NS at underscore names.
//
// The consent a customer approves is computed again at approval, so a zone edited meanwhile is refused
// rather than overwritten unseen. No answer carries the customer's credentials: Secrets lists them and
// every session token, for a test to search URnetwork's side for.

package sidecartest

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Why an apply request or the customer's answer to it was refused.
var (
	// No onboarded template of this provider and service, or a request no template takes.
	ErrFakeDnsHostTemplate = errors.New("sidecartest: the fake DNS host has no such template")
	// The signature is missing, or does not verify against the published key.
	ErrFakeDnsHostSignature = errors.New("sidecartest: the apply request's signature does not verify")
	// A variable of the chosen groups has no value, or a group is unknown.
	ErrFakeDnsHostVariables = errors.New("sidecartest: the apply request lacks what its groups need")
	// The customer's sign-in failed, or the session is another customer's.
	ErrFakeDnsHostSignIn = errors.New("sidecartest: the fake DNS host does not know this customer")
	// The zone changed between the consent screen and the approval.
	ErrFakeDnsHostStale = errors.New("sidecartest: the zone changed since the consent screen was shown")
)

// The codes a refusal travels under, so the browser's side gives the same error back.
var fakeDnsHostCodeErrs = map[string]error{
	"template":   ErrFakeDnsHostTemplate,
	"signature":  ErrFakeDnsHostSignature,
	"unknown":    ErrFakeDnsHostUnscripted,
	"variables":  ErrFakeDnsHostVariables,
	"sign_in":    ErrFakeDnsHostSignIn,
	"stale":      ErrFakeDnsHostStale,
	"ns_refused": ErrFakeDnsHostNsRefused,
	"conflict":   ErrFakeDnsHostConflict,
}

// What the host offers over Domain Connect. Start from DefaultFakeDnsHostConnectSettings.
type FakeDnsHostConnectSettings struct {
	// the templates onboarded, which nothing else applies
	Templates []*FakeConnectTemplate
	// Reads the TXT strings at a name, for a template's public key: the host's own resolver.
	LookupKey func(ctx context.Context, name string) ([]string, error)
	// the smallest RSA key accepted
	KeyMinBitCount int
	// the longest a request may run, and the most of a body read
	RequestTimeout time.Duration
	BodyByteCount  int64
}

// No template and no key: a host that offers Domain Connect but knows no provider yet.
func DefaultFakeDnsHostConnectSettings() *FakeDnsHostConnectSettings {
	return &FakeDnsHostConnectSettings{
		LookupKey: func(ctx context.Context, name string) ([]string, error) {
			return nil, fmt.Errorf("%w: no key at %s", ErrFakeDnsHostSignature, name)
		},
		KeyMinBitCount: 2048,
		RequestTimeout: 30 * time.Second,
		BodyByteCount:  64 * 1024,
	}
}

// One record of a template. Host and Value may hold %variables%; "@" is the domain itself.
type FakeConnectRecord struct {
	GroupId  string
	Type     string
	Host     string
	Value    string
	Priority int
	// written only where the name has no record of this kind, an alias included; one there is kept
	OnlyIfAbsent bool
}

// A template as a DNS host onboards it.
type FakeConnectTemplate struct {
	ProviderId   string
	ProviderName string
	ServiceId    string
	ServiceName  string
	Version      int
	// the domain whose <key>.<domain> TXT records hold the public key
	KeyDomain string
	Records   []FakeConnectRecord
}

// URnetwork's own template as DESIGN.md section 15.9.1 (D-MAILDNS-13) lists it: root is the network
// zones' root and reportHost takes DMARC reports.
func UrnetworkMailTemplate(root string, reportHost string) *FakeConnectTemplate {
	root = strings.TrimSuffix(dns.CanonicalName(root), ".")
	return &FakeConnectTemplate{
		ProviderId:   "bringyour.com",
		ProviderName: "URnetwork",
		ServiceId:    "mail",
		ServiceName:  "URnetwork mail",
		Version:      1,
		KeyDomain:    "bringyour.com",
		Records: []FakeConnectRecord{
			{GroupId: "delegate", Type: "NS", Host: "ur._domainkey", Value: "ns1." + root + "."},
			{GroupId: "delegate", Type: "NS", Host: "ur._domainkey", Value: "ns2." + root + "."},
			{GroupId: "delegate", Type: "CNAME", Host: "_mta-sts", Value: "_mta-sts.%net%." + root + "."},
			{GroupId: "delegate", Type: "CNAME", Host: "_smtp._tls", Value: "_smtp._tls.%net%." + root + "."},
			{GroupId: "delegate", Type: "CNAME", Host: "_acme-challenge.mta-sts", Value: "%acme%.acme." + root + "."},
			{GroupId: "delegate", Type: "CNAME", Host: "mta-sts", Value: "mta-sts.%net%." + root + "."},
			{GroupId: "mx", Type: "MX", Host: "@", Value: "mx.%net%." + root + ".", Priority: 10},
			{GroupId: "dmarc", Type: "TXT", Host: "_dmarc", Value: "v=DMARC1; p=none; adkim=s; rua=mailto:%tok%@" + reportHost, OnlyIfAbsent: true},
			{GroupId: "managed", Type: "CNAME", Host: "_dmarc", Value: "%acme%._dmarc.%net%." + root + "."},
		},
	}
}

// The TXT strings that publish a signing key: numbered parts of its SubjectPublicKeyInfo, one TXT record
// each, partByteCount characters of base64 a part.
func FakeConnectKeyTxts(key *rsa.PublicKey, partByteCount int) ([]string, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	texts := []string{}
	for encoded := base64.StdEncoding.EncodeToString(der); encoded != ""; {
		part := encoded[:min(partByteCount, len(encoded))]
		encoded = encoded[len(part):]
		texts = append(texts, fmt.Sprintf("p=%d,a=RS256,d=%s", len(texts)+1, part))
	}
	return texts, nil
}

// The key a set of such records publishes.
func parseFakeConnectKey(texts []string, minBitCount int) (*rsa.PublicKey, error) {
	numberParts := map[int]string{}
	for _, text := range texts {
		tagValues := map[string]string{}
		for field := range strings.SplitSeq(text, ",") {
			tag, value, _ := strings.Cut(strings.TrimSpace(field), "=")
			tagValues[tag] = value
		}
		number, err := strconv.Atoi(tagValues["p"])
		if err != nil {
			continue
		}
		if algorithm := tagValues["a"]; algorithm != "" && algorithm != "RS256" {
			return nil, fmt.Errorf("%w: key algorithm %s", ErrFakeDnsHostSignature, algorithm)
		}
		numberParts[number] = tagValues["d"]
	}
	encoded := ""
	for number := 1; number <= len(numberParts); number += 1 {
		encoded += numberParts[number]
	}
	der, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: published key: %w", ErrFakeDnsHostSignature, err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: published key: %w", ErrFakeDnsHostSignature, err)
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < minBitCount {
		return nil, fmt.Errorf("%w: published key is no RSA key of %d bits", ErrFakeDnsHostSignature, minBitCount)
	}
	return key, nil
}

// One web request to the host.
type FakeDnsHostRequest struct {
	At         time.Time
	From       string
	Method     string
	Path       string
	Parameters url.Values
	Status     int
	// why it was refused, or nil
	Err error
}

// One template applied: approved by the customer.
type FakeDnsHostApply struct {
	At         time.Time
	Domain     string
	ProviderId string
	ServiceId  string
	Groups     []string
	Parameters url.Values
	Consent    *FakeDnsHostConsentScreen
}

// What the consent screen shows, each record as "owner type value".
type FakeDnsHostConsentScreen struct {
	ServiceName string
	Domain      string
	Added       []string
	// taken away for the added ones
	Removed []string
	// already there as the template has them
	Unchanged []string
	// there already, and the template writes only where there is none
	Kept []string
	// the template asks for them and the host takes no such record
	Refused []string
}

// A customer's sign-in at the host.
type FakeDnsHostAccount struct {
	User     string
	Password string
}

// An apply request that passed its gates.
type fakeDnsHostPendingConsent struct {
	template   *FakeConnectTemplate
	domain     string
	groups     []string
	parameters url.Values
	screen     *FakeDnsHostConsentScreen
	plan       *fakeDnsPlan
	decided    bool
}

// The web server's state, under the host's lock.
type fakeDnsHostConnect struct {
	host     *FakeDnsHost
	settings *FakeDnsHostConnectSettings
	server   *http.Server
	listener net.Listener
	roots    *x509.CertPool
	served   chan struct{}

	domainAccounts  map[string]*FakeDnsHostAccount
	idConsents      map[string]*fakeDnsHostPendingConsent
	sessionAccounts map[string]*FakeDnsHostAccount
	requests        []FakeDnsHostRequest
	applies         []FakeDnsHostApply
	secrets         []string
}

// Starts the host's web server on loopback, under a certificate made for its web name.
func newFakeDnsHostConnect(host *FakeDnsHost, settings *FakeDnsHostConnectSettings) (*fakeDnsHostConnect, error) {
	certificate, roots, err := newFakeDnsHostCertificate(host.settings.WebHost)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	self := &fakeDnsHostConnect{
		host:            host,
		settings:        settings,
		listener:        listener,
		roots:           roots,
		served:          make(chan struct{}),
		domainAccounts:  map[string]*FakeDnsHostAccount{},
		idConsents:      map[string]*fakeDnsHostPendingConsent{},
		sessionAccounts: map[string]*FakeDnsHostAccount{},
	}
	mux := http.NewServeMux()
	mux.Handle("GET /v2/{domain}/settings", self.route(self.serveSettings))
	mux.Handle("GET /v2/domainTemplates/providers/{provider}/services/{service}", self.route(self.serveTemplate))
	mux.Handle("GET /v2/domainTemplates/providers/{provider}/services/{service}/apply", self.route(self.serveApply))
	mux.Handle("POST /consent/{id}/sign-in", self.route(self.serveSignIn))
	mux.Handle("POST /consent/{id}/approve", self.route(func(request *http.Request) (any, error) { return self.serveDecision(request, true) }))
	mux.Handle("POST /consent/{id}/decline", self.route(func(request *http.Request) (any, error) { return self.serveDecision(request, false) }))
	mux.Handle("/", self.route(func(request *http.Request) (any, error) {
		return nil, fmt.Errorf("%w: %s %s", ErrFakeDnsHostUnscripted, request.Method, request.URL.Path)
	}))
	self.server = &http.Server{
		Handler:     mux,
		ReadTimeout: settings.RequestTimeout,
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
		// a refused handshake is the client's assertion, not this log's
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() {
		defer close(self.served)
		// ends at Close
		_ = self.server.ServeTLS(listener, "", "")
	}()
	return self, nil
}

// A P-384 authority and one leaf it signs for host.
func newFakeDnsHostCertificate(host string) (tls.Certificate, *x509.CertPool, error) {
	fail := func(err error) (tls.Certificate, *x509.CertPool, error) { return tls.Certificate{}, nil, err }
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fail(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fail(err)
	}
	// good on any test clock
	notBefore := time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sidecartest DNS host authority"},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	rootDer, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		return fail(err)
	}
	root, err := x509.ParseCertificate(rootDer)
	if err != nil {
		return fail(err)
	}
	leafDer, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, root, leafKey.Public(), rootKey)
	if err != nil {
		return fail(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return tls.Certificate{Certificate: [][]byte{leafDer}, PrivateKey: leafKey}, roots, nil
}

// The loopback address behind the host's public one.
func (self *fakeDnsHostConnect) endpoint() string {
	return self.listener.Addr().String()
}

// Stops the web server and waits until it has.
func (self *fakeDnsHostConnect) close() {
	self.server.Close()
	<-self.served
}

// Logs a request with its outcome and writes the answer: JSON, or the refusal's code and words.
func (self *fakeDnsHostConnect) route(serve func(request *http.Request) (any, error)) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		request.Body = http.MaxBytesReader(writer, request.Body, self.settings.BodyByteCount)
		answer, err := serve(request)
		status := http.StatusOK
		if err != nil {
			status = http.StatusForbidden
			refusal := map[string]string{"code": "unknown", "error": err.Error()}
			for code, codeErr := range fakeDnsHostCodeErrs {
				if errors.Is(err, codeErr) {
					refusal["code"] = code
				}
			}
			if errors.Is(err, ErrFakeDnsHostUnscripted) || errors.Is(err, ErrFakeDnsHostTemplate) {
				status = http.StatusNotFound
			}
			answer = refusal
		}
		source := request.RemoteAddr
		if address, addressErr := net.ResolveTCPAddr("tcp", request.RemoteAddr); addressErr == nil {
			source = self.host.network.sourceLabel("tcp", address)
		}
		func() {
			self.host.stateLock.Lock()
			defer self.host.stateLock.Unlock()
			self.requests = append(self.requests, FakeDnsHostRequest{
				At: self.host.clock.Now(), From: source, Method: request.Method, Path: request.URL.Path,
				Parameters: request.URL.Query(), Status: status, Err: err,
			})
			if errors.Is(err, ErrFakeDnsHostUnscripted) {
				self.host.errs = append(self.host.errs, err)
			}
		}()
		if session, ok := answer.(*fakeDnsHostSession); ok {
			http.SetCookie(writer, &http.Cookie{Name: "session", Value: session.token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			answer = session.screen
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(status)
		// a client gone before its answer is the client's affair
		_ = json.NewEncoder(writer).Encode(answer)
	})
}

// The settings a service provider may read before it links to the host.
func (self *fakeDnsHostConnect) serveSettings(request *http.Request) (any, error) {
	domain := dns.CanonicalName(request.PathValue("domain"))
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	if self.host.originZones[domain] == nil {
		return nil, fmt.Errorf("%w: %s", ErrFakeDnsHostUnscripted, domain)
	}
	servers := []string{}
	for _, server := range self.host.servers {
		servers = append(servers, strings.TrimSuffix(server.settings.Name, "."))
	}
	base := "https://" + self.host.settings.WebHost
	return map[string]any{
		"providerId":          self.host.settings.WebHost,
		"providerName":        self.host.settings.Name,
		"providerDisplayName": self.host.settings.Name,
		"urlSyncUX":           base,
		"urlAPI":              base,
		"nameServers":         servers,
	}, nil
}

// The onboarded template a request's path names.
func (self *fakeDnsHostConnect) template(request *http.Request) (*FakeConnectTemplate, error) {
	for _, template := range self.settings.Templates {
		if template.ProviderId == request.PathValue("provider") && template.ServiceId == request.PathValue("service") {
			return template, nil
		}
	}
	return nil, fmt.Errorf("%w: %s/%s", ErrFakeDnsHostTemplate, request.PathValue("provider"), request.PathValue("service"))
}

// Whether the host supports a template.
func (self *fakeDnsHostConnect) serveTemplate(request *http.Request) (any, error) {
	template, err := self.template(request)
	if err != nil {
		return nil, err
	}
	return map[string]any{"version": template.Version}, nil
}

// The gates before a consent screen: template, signature, domain, variables.
func (self *fakeDnsHostConnect) serveApply(request *http.Request) (any, error) {
	template, err := self.template(request)
	if err != nil {
		return nil, err
	}
	if err := self.verify(request, template); err != nil {
		return nil, err
	}
	parameters := request.URL.Query()
	domain := dns.CanonicalName(parameters.Get("domain"))
	groups := []string{}
	if parameters.Has("groupId") {
		groups = strings.Split(parameters.Get("groupId"), ",")
	}
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	if self.host.originZones[domain] == nil {
		return nil, fmt.Errorf("%w: %s", ErrFakeDnsHostUnscripted, domain)
	}
	screen, plan, err := self.planWithLock(template, domain, groups, parameters)
	if err != nil {
		return nil, err
	}
	id := fakeDnsHostSecret("consent")
	self.idConsents[id] = &fakeDnsHostPendingConsent{
		template: template, domain: domain, groups: groups, parameters: parameters, screen: screen, plan: plan,
	}
	return map[string]string{"consent": id}, nil
}

// Checks the signature over the query string as it arrived, less its sig and key.
func (self *fakeDnsHostConnect) verify(request *http.Request, template *FakeConnectTemplate) error {
	signed := []string{}
	seen := map[string]bool{}
	signature, keyName := "", ""
	for parameter := range strings.SplitSeq(request.URL.RawQuery, "&") {
		name, value, _ := strings.Cut(parameter, "=")
		// a repeated name could show one value to the check and another to the template
		if seen[name] {
			return fmt.Errorf("%w: %s twice", ErrFakeDnsHostSignature, name)
		}
		seen[name] = true
		unescaped, err := url.QueryUnescape(value)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrFakeDnsHostSignature, err)
		}
		switch name {
		case "sig":
			signature = unescaped
		case "key":
			keyName = unescaped
		default:
			signed = append(signed, parameter)
		}
	}
	if signature == "" || keyName == "" {
		return fmt.Errorf("%w: no sig or no key", ErrFakeDnsHostSignature)
	}
	signatureBytes, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFakeDnsHostSignature, err)
	}
	texts, err := self.settings.LookupKey(request.Context(), fakeDnsUnder(keyName, dns.CanonicalName(template.KeyDomain)))
	if err != nil {
		return fmt.Errorf("%w: reading the key: %w", ErrFakeDnsHostSignature, err)
	}
	key, err := parseFakeConnectKey(texts, self.settings.KeyMinBitCount)
	if err != nil {
		return err
	}
	hash := sha256.Sum256([]byte(strings.Join(signed, "&")))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], signatureBytes); err != nil {
		return fmt.Errorf("%w: %w", ErrFakeDnsHostSignature, err)
	}
	return nil
}

// A template's variable, as %name%.
var fakeConnectVariablePattern = regexp.MustCompile(`%([A-Za-z0-9_@-]+)%`)

// One record of the chosen groups with its variables filled in.
type fakeConnectWantedRecord struct {
	rr           dns.RR
	onlyIfAbsent bool
}

// What applying the groups does to the zone as it will stand, every edit still to be served counted. A record the
// template also wants is never taken away for another of its own, so applying again repairs a half-made set.
func (self *fakeDnsHostConnect) planWithLock(template *FakeConnectTemplate, domain string, groups []string, parameters url.Values) (*FakeDnsHostConsentScreen, *fakeDnsPlan, error) {
	for _, group := range groups {
		if !slices.ContainsFunc(template.Records, func(record FakeConnectRecord) bool { return record.GroupId == group }) {
			return nil, nil, fmt.Errorf("%w: group %q", ErrFakeDnsHostVariables, group)
		}
	}
	var missing error
	fill := func(text string) string {
		return fakeConnectVariablePattern.ReplaceAllStringFunc(text, func(match string) string {
			name := strings.Trim(match, "%")
			if name == "domain" || name == "fqdn" || name == "@" {
				return strings.TrimSuffix(domain, ".")
			}
			value := parameters.Get(name)
			if value == "" {
				missing = cmp.Or(missing, fmt.Errorf("%w: variable %s", ErrFakeDnsHostVariables, name))
			}
			return value
		})
	}
	zone := self.host.originZones[domain]
	zone.settle(self.host.clock.Now())
	screen := &FakeDnsHostConsentScreen{ServiceName: template.ServiceName, Domain: strings.TrimSuffix(domain, ".")}
	plan := &fakeDnsPlan{}
	wanted := []fakeConnectWantedRecord{}
	for _, record := range template.Records {
		if 0 < len(groups) && !slices.Contains(groups, record.GroupId) {
			continue
		}
		owner := fakeDnsOwner(fill(record.Host), domain)
		rrtype := dns.StringToType[record.Type]
		value := fill(record.Value)
		if rrtype == dns.TypeMX {
			value = strconv.Itoa(record.Priority) + " " + value
		}
		if missing != nil {
			return nil, nil, missing
		}
		rr, err := self.host.record(owner, rrtype, value)
		if err != nil {
			return nil, nil, err
		}
		if self.host.refusesNs(owner, rrtype) {
			screen.Refused = append(screen.Refused, fakeDnsRecordText(rr))
			continue
		}
		for _, other := range wanted {
			if other.rr.Header().Name == owner && (rrtype == dns.TypeCNAME || other.rr.Header().Rrtype == dns.TypeCNAME) {
				return nil, nil, fmt.Errorf("%w: the groups want %s and %s", ErrFakeDnsHostConflict, fakeDnsRecordText(other.rr), fakeDnsRecordText(rr))
			}
		}
		wanted = append(wanted, fakeConnectWantedRecord{rr: rr, onlyIfAbsent: record.OnlyIfAbsent})
	}
	for _, record := range wanted {
		rrtype := record.rr.Header().Rrtype
		text := fakeDnsRecordText(record.rr)
		there := zone.latest(record.rr.Header().Name)
		present := slices.ContainsFunc(there, func(other dns.RR) bool { return dns.IsDuplicate(other, record.rr) })
		if present {
			screen.Unchanged = append(screen.Unchanged, text)
			if record.onlyIfAbsent {
				continue
			}
		}
		// what the record cannot stand beside, or replaces
		conflicts := []dns.RR{}
		for _, other := range there {
			if !record.onlyIfAbsent && slices.ContainsFunc(wanted, func(own fakeConnectWantedRecord) bool { return dns.IsDuplicate(own.rr, other) }) {
				continue
			}
			otherType := other.Header().Rrtype
			if rrtype == dns.TypeCNAME || rrtype == dns.TypeNS || otherType == dns.TypeCNAME ||
				rrtype == dns.TypeMX && otherType == dns.TypeMX ||
				record.onlyIfAbsent && otherType == rrtype {
				conflicts = append(conflicts, other)
			}
		}
		if record.onlyIfAbsent && 0 < len(conflicts) {
			for _, other := range conflicts {
				screen.Kept = append(screen.Kept, fakeDnsRecordText(other))
			}
			continue
		}
		for _, other := range conflicts {
			if !slices.Contains(plan.Removed, other) {
				plan.Removed = append(plan.Removed, other)
				screen.Removed = append(screen.Removed, fakeDnsRecordText(other))
			}
		}
		if !present {
			plan.Added = append(plan.Added, record.rr)
			screen.Added = append(screen.Added, text)
		}
	}
	return screen, plan, nil
}

// An answer that also sets the session's cookie.
type fakeDnsHostSession struct {
	token  string
	screen *FakeDnsHostConsentScreen
}

// The customer signs in at the host, and only then sees the consent screen.
func (self *fakeDnsHostConnect) serveSignIn(request *http.Request) (any, error) {
	account := &FakeDnsHostAccount{}
	if err := json.NewDecoder(request.Body).Decode(account); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFakeDnsHostSignIn, err)
	}
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	consent := self.idConsents[request.PathValue("id")]
	if consent == nil {
		return nil, fmt.Errorf("%w: consent %s", ErrFakeDnsHostUnscripted, request.PathValue("id"))
	}
	owner := self.accountWithLock(consent.domain)
	if *owner != *account {
		return nil, ErrFakeDnsHostSignIn
	}
	token := fakeDnsHostSecret("session")
	self.sessionAccounts[token] = owner
	self.secrets = append(self.secrets, token)
	return &fakeDnsHostSession{token: token, screen: consent.screen}, nil
}

// The customer's answer to the consent screen, once.
func (self *fakeDnsHostConnect) serveDecision(request *http.Request, approve bool) (any, error) {
	cookie, err := request.Cookie("session")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFakeDnsHostSignIn, err)
	}
	now := self.host.clock.Now()
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	consent := self.idConsents[request.PathValue("id")]
	if consent == nil || consent.decided {
		return nil, fmt.Errorf("%w: consent %s", ErrFakeDnsHostUnscripted, request.PathValue("id"))
	}
	if account := self.sessionAccounts[cookie.Value]; account == nil || account != self.accountWithLock(consent.domain) {
		return nil, ErrFakeDnsHostSignIn
	}
	if !approve {
		consent.decided = true
		return map[string]bool{"applied": false}, nil
	}
	zone := self.host.originZones[consent.domain]
	if zone == nil {
		return nil, fmt.Errorf("%w: %s", ErrFakeDnsHostUnscripted, consent.domain)
	}
	screen, plan, err := self.planWithLock(consent.template, consent.domain, consent.groups, consent.parameters)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(screen.Added, consent.screen.Added) || !slices.Equal(screen.Removed, consent.screen.Removed) || !slices.Equal(screen.Kept, consent.screen.Kept) {
		return nil, ErrFakeDnsHostStale
	}
	consent.decided = true
	self.host.applyWithLock(zone, plan, "template", now)
	self.applies = append(self.applies, FakeDnsHostApply{
		At: now, Domain: consent.domain, ProviderId: consent.template.ProviderId, ServiceId: consent.template.ServiceId,
		Groups: consent.groups, Parameters: consent.parameters, Consent: screen,
	})
	return map[string]bool{"applied": true}, nil
}

// The account that owns domain, made with its first use.
func (self *fakeDnsHostConnect) accountWithLock(domain string) *FakeDnsHostAccount {
	account := self.domainAccounts[domain]
	if account == nil {
		account = &FakeDnsHostAccount{User: "admin@" + strings.TrimSuffix(domain, "."), Password: fakeDnsHostSecret("password")}
		self.domainAccounts[domain] = account
		self.secrets = append(self.secrets, account.Password)
	}
	return account
}

// The sign-in of the customer that owns domain, zero where the host offers no Domain Connect.
func (self *FakeDnsHost) Account(domain string) FakeDnsHostAccount {
	if self.connect == nil {
		return FakeDnsHostAccount{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return *self.connect.accountWithLock(dns.CanonicalName(domain))
}

// Every customer password and session token the host ever made. None may reach URnetwork.
func (self *FakeDnsHost) Secrets() []string {
	if self.connect == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.connect.secrets)
}

// Every web request, in order.
func (self *FakeDnsHost) Requests() []FakeDnsHostRequest {
	if self.connect == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.connect.requests)
}

// Every template a customer approved, in order.
func (self *FakeDnsHost) Applies() []FakeDnsHostApply {
	if self.connect == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.connect.applies)
}

// The authority that signed the host's web certificate, for a browser that trusts it.
func (self *FakeDnsHost) Roots() *x509.CertPool {
	if self.connect == nil {
		return nil
	}
	return self.connect.roots
}

// The consent screen in a customer's browser, signed in.
type FakeDnsHostConsent struct {
	Screen *FakeDnsHostConsentScreen

	host   *FakeDnsHost
	client *http.Client
	id     string
	token  string
}

// Opens an apply URL in the customer's browser and signs in as account. The error is the host's refusal, one
// of this file's; a request refused before the consent screen gives no screen.
func (self *FakeDnsHost) OpenApply(ctx context.Context, applyUrl string, account FakeDnsHostAccount) (*FakeDnsHostConsent, error) {
	if self.connect == nil {
		return nil, fmt.Errorf("%w: this host offers no Domain Connect", ErrFakeDnsHostTemplate)
	}
	consent := &FakeDnsHostConsent{host: self, client: &http.Client{Transport: &http.Transport{
		// the customer's machine finds the host by its own DNS: the name in the URL leads here and nowhere else
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			if address != self.settings.WebHost+":443" {
				return nil, fmt.Errorf("%w: %s", ErrFakeDnsAddressUnserved, address)
			}
			return self.network.Dialer("browser")(ctx, network, net.JoinHostPort(self.settings.WebAddress.String(), "443"))
		},
		TLSClientConfig: &tls.Config{RootCAs: self.connect.roots, MinVersion: tls.VersionTLS13},
	}}}
	opened := map[string]string{}
	if err := consent.call(ctx, http.MethodGet, applyUrl, nil, &opened); err != nil {
		consent.client.CloseIdleConnections()
		return nil, err
	}
	consent.id = opened["consent"]
	consent.Screen = &FakeDnsHostConsentScreen{}
	if err := consent.call(ctx, http.MethodPost, consent.url("sign-in"), account, consent.Screen); err != nil {
		consent.client.CloseIdleConnections()
		return nil, err
	}
	return consent, nil
}

// Where the consent screen posts an answer.
func (self *FakeDnsHostConsent) url(action string) string {
	return "https://" + self.host.settings.WebHost + "/consent/" + self.id + "/" + action
}

// The customer approves: the host writes the records.
func (self *FakeDnsHostConsent) Approve(ctx context.Context) error {
	defer self.client.CloseIdleConnections()
	return self.call(ctx, http.MethodPost, self.url("approve"), nil, &map[string]bool{})
}

// The customer declines: nothing is written.
func (self *FakeDnsHostConsent) Decline(ctx context.Context) error {
	defer self.client.CloseIdleConnections()
	return self.call(ctx, http.MethodPost, self.url("decline"), nil, &map[string]bool{})
}

// One request of the customer's browser, with the session it signed in under. A refusal comes back as the host's own
// error.
func (self *FakeDnsHostConsent) call(ctx context.Context, method string, requestUrl string, body any, answer any) error {
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, method, requestUrl, bytes.NewReader(encoded))
	if err != nil {
		return err
	}
	if self.token != "" {
		request.AddCookie(&http.Cookie{Name: "session", Value: self.token})
	}
	response, err := self.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(response.Body, self.host.connect.settings.BodyByteCount))
	if response.StatusCode != http.StatusOK {
		refusal := map[string]string{}
		if err := decoder.Decode(&refusal); err != nil {
			return fmt.Errorf("the DNS host answered %s: %w", response.Status, err)
		}
		return fmt.Errorf("%w (%s)", cmp.Or(fakeDnsHostCodeErrs[refusal["code"]], ErrFakeDnsHostUnscripted), refusal["error"])
	}
	for _, cookie := range response.Cookies() {
		if cookie.Name == "session" {
			self.token = cookie.Value
		}
	}
	return decoder.Decode(answer)
}
