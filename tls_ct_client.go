//go:build !ios_extension

// The two Certificate Transparency sources D-TLS-8's watch reads (TLS-M5-24; R-TLS-8, D-TRUST-6, §2.8 ext-1): Cert
// Spotter's issuances API and crt.sh. Exported and free of connect, since §12.5's restore replay and §21.6's screen
// read the same sources from server.
//
// Each source answers the certificates logged for a domain and its subdomains past a cursor of its own, in one form:
// the key's SPKI hash, the names, the validity, and whether the entry is a precertificate. Cert Spotter gives those
// in its listing. crt.sh's listing names no key, so each entry not yet seen is fetched and parsed.
//
// A source's answer is an outside party's word, read under bounds: a response past ResponseMaxByteCount, a page or
// certificate count past its bound, or an entry that does not parse is the source failing, never a certificate. A
// keyless query is best effort, so a failure here is what the watch shows as degraded, and never an alarm. What was read
// before a failure is answered beside it with its cursor, so a source that fails now and then still moves on.
//
// crt.sh lists every live certificate of a name at once, in no pages, so the listing of a root that holds every network's
// has no size to be refused at. It is read an entry at a time, and the bounds are on each entry and on what is kept.
//
// A certificate crt.sh gives whole that x509 does not parse is no failure: the log holds it as it is, so it would stop
// the source at its id for ever. It is answered with no key, by its hash and what the listing says of it, for the
// reader to judge: D-TLS-8's watch alarms on it, since no device can have attested it.
//
// A query never rides a URnetwork proxy (§2.8 ext-1): with no Transport given the client dials directly, with no
// proxy of any kind, the environment's included. A query's url carries the domain asked about, which is what ext-1
// says the source sees; nothing here logs it (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The sources' names, as a cursor and an alarm name them.
const (
	TlsCtSourceCertSpotter = "certspotter"
	TlsCtSourceCrtSh       = "crtsh"
)

// A source gave no usable answer: unreachable, refused, rate limited, past a bound, or not in its own form.
var ErrTlsCtSource = errors.New("tls ct: the source gave no usable answer")

// A whole certificate that x509 does not parse.
var errTlsCtUnparsedCertificate = fmt.Errorf("%w: a certificate that does not parse", ErrTlsCtSource)

// RFC 6962's poison extension, which marks a precertificate.
var tlsCtPoisonExtensionId = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}

// Tunables of the client.
type TlsCtClientSettings struct {
	// Cert Spotter's issuances endpoint (https://sslmate.com/help/reference/ct_search_api_v1).
	CertSpotterUrl string
	// crt.sh's search endpoint.
	CrtShUrl string
	// One request's deadline.
	RequestTimeout time.Duration
	// The most bytes one response is read to, and the most kept of crt.sh's listings, which are read as a stream.
	ResponseMaxByteCount int64
	// The most bytes one entry of a crt.sh listing is read to. It holds each name of its certificate that was asked for.
	ListingEntryMaxByteCount int64
	// The most pages one call reads from Cert Spotter. A domain with more is continued from the cursor.
	PageMaxCount int
	// The most certificates one call answers, and so the most crt.sh certificates one call fetches. A domain with
	// more is continued from the cursor.
	CertificateMaxCount int
}

// The public endpoints, under bounds a network's own zone stays far inside.
func DefaultTlsCtClientSettings() *TlsCtClientSettings {
	return &TlsCtClientSettings{
		CertSpotterUrl:           "https://api.certspotter.com/v1/issuances",
		CrtShUrl:                 "https://crt.sh/",
		RequestTimeout:           30 * time.Second,
		ResponseMaxByteCount:     8 * 1024 * 1024,
		ListingEntryMaxByteCount: 1024 * 1024,
		PageMaxCount:             32,
		CertificateMaxCount:      1024,
	}
}

// One certificate a source logged.
type TlsCtCertificate struct {
	// The source's name and its own id for the entry.
	Source   string
	SourceId string
	// Of the key's DER SubjectPublicKeyInfo. Zero for a certificate that does not parse.
	SpkiSha256 [sha256.Size]byte
	// Of the logged certificate's DER. Zero where the source gives none.
	CertSha256 [sha256.Size]byte
	// The DNS names, lowercase, sorted, each once. For a certificate that does not parse, those the listing matched.
	DnsNames  []string
	NotBefore time.Time
	NotAfter  time.Time
	// The entry is a precertificate. Cert Spotter folds a precertificate and its certificate into one issuance.
	Precertificate bool
}

// TlsIdentifierSetHash of the certificate's names, which an attestation of it covers. An error for names that form
// no identifier set, which no attestation covers.
func (self *TlsCtCertificate) IdentifierSetSha256() ([sha256.Size]byte, error) {
	return TlsIdentifierSetHash(self.DnsNames)
}

// One source of logged certificates. Safe for concurrent use.
type TlsCtSource interface {
	// TlsCtSourceCertSpotter or TlsCtSourceCrtSh.
	Name() string
	// The certificates logged for domain, its subdomains and the wildcards over them, past cursor, and the cursor
	// past them. cursor is the source's own, "" from the start. An error wraps ErrTlsCtSource; the certificates read
	// before it come beside it with the cursor past them, and with none the cursor is "", which moves nothing.
	Issuances(ctx context.Context, domain string, cursor string) (certificates []*TlsCtCertificate, next string, err error)
}

// What NewTlsCtClient takes.
type TlsCtClientArgs struct {
	// How the client reaches the sources. nil dials directly, with no proxy. A caller's own must reach them without a
	// URnetwork proxy.
	Transport http.RoundTripper
	// Cert Spotter's API key, a Team's own (D-TLS-8). Empty queries keyless.
	CertSpotterKey string
	// nil takes the defaults.
	Settings *TlsCtClientSettings
}

// The client of both sources.
type TlsCtClient struct {
	settings       *TlsCtClientSettings
	httpClient     *http.Client
	ownTransport   *http.Transport
	certSpotterKey string
}

// A client of both sources. Close releases its connections.
func NewTlsCtClient(args *TlsCtClientArgs) (*TlsCtClient, error) {
	if args == nil {
		args = &TlsCtClientArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultTlsCtClientSettings()
	}
	for _, endpoint := range []string{settings.CertSpotterUrl, settings.CrtShUrl} {
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return nil, fmt.Errorf("%w: a ct source's url is https", errInvalidSettings)
		}
	}
	if settings.RequestTimeout <= 0 || settings.ResponseMaxByteCount <= 0 || settings.ListingEntryMaxByteCount <= 0 ||
		settings.PageMaxCount <= 0 || settings.CertificateMaxCount <= 0 {
		return nil, fmt.Errorf("%w: a ct client's bounds are positive", errInvalidSettings)
	}
	self := &TlsCtClient{settings: settings, certSpotterKey: args.CertSpotterKey}
	transport := args.Transport
	if transport == nil {
		// no proxy, the environment's included
		self.ownTransport = &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}
		transport = self.ownTransport
	}
	self.httpClient = &http.Client{
		Transport: transport,
		// a source that redirects is not answering
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return self, nil
}

// Releases the client's own connections.
func (self *TlsCtClient) Close() {
	if self.ownTransport != nil {
		self.ownTransport.CloseIdleConnections()
	}
}

// Both sources, Cert Spotter first.
func (self *TlsCtClient) Sources() []TlsCtSource {
	return []TlsCtSource{&tlsCtCertSpotter{client: self}, &tlsCtCrtSh{client: self}}
}

// One GET's body, read to the response bound. Anything but a 200 inside the bound is the source failing.
func (self *TlsCtClient) get(ctx context.Context, requestUrl string, bearer string) ([]byte, error) {
	body := []byte{}
	err := self.stream(ctx, requestUrl, bearer, func(response io.Reader) (err error) {
		body, err = io.ReadAll(io.LimitReader(response, self.settings.ResponseMaxByteCount+1))
		if err != nil {
			return fmt.Errorf("%w: a body cut short", ErrTlsCtSource)
		}
		if self.settings.ResponseMaxByteCount < int64(len(body)) {
			return fmt.Errorf("%w: a body past the bound", ErrTlsCtSource)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return body, nil
}

// One GET, whose 200's body read reads under its own bounds, within the request's deadline. Any other answer is the
// source failing.
func (self *TlsCtClient) stream(ctx context.Context, requestUrl string, bearer string, read func(body io.Reader) error) error {
	requestCtx, cancel := context.WithTimeout(ctx, self.settings.RequestTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, "GET", requestUrl, nil)
	if err != nil {
		return fmt.Errorf("%w: a request that cannot be one", ErrTlsCtSource)
	}
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := self.httpClient.Do(request)
	if err != nil {
		// a transport's error carries the url, and so the domain: not wrapped
		return fmt.Errorf("%w: unreachable", ErrTlsCtSource)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: status %d", ErrTlsCtSource, response.StatusCode)
	}
	return read(response.Body)
}

// The names of a logged certificate in one form: lowercase, sorted, each once.
func tlsCtCanonicalNames(names []string) []string {
	canonical := []string{}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			canonical = append(canonical, name)
		}
	}
	slices.Sort(canonical)
	return slices.Compact(canonical)
}

// A hex SHA-256 as a source writes one.
func tlsCtParseSha256(value string) ([sha256.Size]byte, bool) {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return [sha256.Size]byte{}, false
	}
	return [sha256.Size]byte(decoded), true
}

// What a source answers when it fails partway: the certificates it read before err and the cursor past them, or none of
// either.
func tlsCtReadBefore(certificates []*TlsCtCertificate, cursor string, err error) ([]*TlsCtCertificate, string, error) {
	if len(certificates) == 0 {
		return nil, "", err
	}
	return certificates, cursor, err
}

// Cert Spotter's issuances.
type tlsCtCertSpotter struct {
	client *TlsCtClient
}

// One issuance of Cert Spotter's listing: a certificate and its precertificate as one entry.
type tlsCtCertSpotterIssuance struct {
	Id           string   `json:"id"`
	CertSha256   string   `json:"cert_sha256"`
	PubkeySha256 string   `json:"pubkey_sha256"`
	DnsNames     []string `json:"dns_names"`
	NotBefore    string   `json:"not_before"`
	NotAfter     string   `json:"not_after"`
}

// See TlsCtSource.
func (self *tlsCtCertSpotter) Name() string {
	return TlsCtSourceCertSpotter
}

// See TlsCtSource. The cursor is the last issuance's id, which the API takes as after.
func (self *tlsCtCertSpotter) Issuances(ctx context.Context, domain string, cursor string) ([]*TlsCtCertificate, string, error) {
	settings := self.client.settings
	certificates := []*TlsCtCertificate{}
	for range settings.PageMaxCount {
		query := url.Values{}
		query.Set("domain", domain)
		query.Set("include_subdomains", "true")
		query.Set("match_wildcards", "true")
		query.Add("expand", "dns_names")
		if cursor != "" {
			query.Set("after", cursor)
		}
		body, err := self.client.get(ctx, settings.CertSpotterUrl+"?"+query.Encode(), self.client.certSpotterKey)
		if err != nil {
			return tlsCtReadBefore(certificates, cursor, err)
		}
		issuances := []*tlsCtCertSpotterIssuance{}
		if err := json.Unmarshal(body, &issuances); err != nil {
			return tlsCtReadBefore(certificates, cursor, fmt.Errorf("%w: not a listing", ErrTlsCtSource))
		}
		if len(issuances) == 0 {
			return certificates, cursor, nil
		}
		for _, issuance := range issuances {
			certificate, err := issuance.certificate()
			if err != nil {
				return tlsCtReadBefore(certificates, cursor, err)
			}
			certificates = append(certificates, certificate)
			cursor = issuance.Id
			if settings.CertificateMaxCount <= len(certificates) {
				return certificates, cursor, nil
			}
		}
	}
	return certificates, cursor, nil
}

// The issuance in the client's form. One with no id, key or validity is not the API's.
func (self *tlsCtCertSpotterIssuance) certificate() (*TlsCtCertificate, error) {
	if self == nil || self.Id == "" {
		return nil, fmt.Errorf("%w: an issuance with no id", ErrTlsCtSource)
	}
	spkiSha256, ok := tlsCtParseSha256(self.PubkeySha256)
	if !ok {
		return nil, fmt.Errorf("%w: an issuance with no key", ErrTlsCtSource)
	}
	notBefore, err := time.Parse(time.RFC3339, self.NotBefore)
	if err != nil {
		return nil, fmt.Errorf("%w: an issuance with no validity", ErrTlsCtSource)
	}
	notAfter, err := time.Parse(time.RFC3339, self.NotAfter)
	if err != nil {
		return nil, fmt.Errorf("%w: an issuance with no validity", ErrTlsCtSource)
	}
	// absent for an issuance known only by its precertificate
	certSha256, _ := tlsCtParseSha256(self.CertSha256)
	return &TlsCtCertificate{
		Source:     TlsCtSourceCertSpotter,
		SourceId:   self.Id,
		SpkiSha256: spkiSha256,
		CertSha256: certSha256,
		DnsNames:   tlsCtCanonicalNames(self.DnsNames),
		NotBefore:  notBefore.UTC(),
		NotAfter:   notAfter.UTC(),
	}, nil
}

// crt.sh's search.
type tlsCtCrtSh struct {
	client *TlsCtClient
}

// One entry of crt.sh's listing. It names no key, so the entry's certificate is fetched by its id. The rest is what is
// told of a certificate that does not parse.
type tlsCtCrtShEntry struct {
	Id int64 `json:"id"`
	// The names the search matched, a line each.
	NameValue string `json:"name_value"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

// A listing's times, in UTC.
const tlsCtCrtShTimeLayout = "2006-01-02T15:04:05"

// Gives certificate, which did not parse, the entry's names and validity. An entry with none is the source failing, since
// a certificate with no names or no end would be judged by nobody.
func (self *tlsCtCrtShEntry) describe(certificate *TlsCtCertificate) error {
	names := tlsCtCanonicalNames(strings.Split(self.NameValue, "\n"))
	notBefore, beforeErr := time.Parse(tlsCtCrtShTimeLayout, self.NotBefore)
	notAfter, afterErr := time.Parse(tlsCtCrtShTimeLayout, self.NotAfter)
	if len(names) == 0 || beforeErr != nil || afterErr != nil {
		return fmt.Errorf("%w, its entry with no names or validity", errTlsCtUnparsedCertificate)
	}
	certificate.DnsNames, certificate.NotBefore, certificate.NotAfter = names, notBefore, notAfter
	return nil
}

// What the entry holds of the listing's text.
func (self *tlsCtCrtShEntry) byteCount() int64 {
	return int64(len(self.NameValue) + len(self.NotBefore) + len(self.NotAfter))
}

// What one read keeps of crt.sh's listings of a domain: the entries past a cursor, the oldest first, as many as one call
// fetches and the response bound holds. The rest are left for the read from the cursor past them.
type tlsCtCrtShListing struct {
	settings *TlsCtClientSettings
	after    int64
	// rising
	ids       []int64
	idEntries map[int64]*tlsCtCrtShEntry
	byteCount int64
	// The lowest id left out for a bound, zero for none. None past it is kept, or the cursor would move over it.
	leftOut int64
}

// Reads one listing, an entry at a time. One that is not whole, or an entry past its bound, is the source failing.
func (self *tlsCtCrtShListing) read(body io.Reader) error {
	entryMaxByteCount := self.settings.ListingEntryMaxByteCount
	// ends the text the decoder may take in for one entry
	limited := &io.LimitedReader{R: body, N: entryMaxByteCount}
	decoder := json.NewDecoder(limited)
	if start, err := decoder.Token(); err != nil || start != json.Delim('[') {
		return fmt.Errorf("%w: not a listing", ErrTlsCtSource)
	}
	for {
		limited.N = entryMaxByteCount
		offset := decoder.InputOffset()
		if !decoder.More() {
			break
		}
		var entry *tlsCtCrtShEntry
		err := decoder.Decode(&entry)
		if entryMaxByteCount < decoder.InputOffset()-offset || err != nil && limited.N <= 0 {
			return fmt.Errorf("%w: a listing's entry past the bound", ErrTlsCtSource)
		}
		if err != nil {
			return fmt.Errorf("%w: not a listing", ErrTlsCtSource)
		}
		if entry == nil || entry.Id <= 0 {
			return fmt.Errorf("%w: an entry with no id", ErrTlsCtSource)
		}
		if err := self.keep(entry); err != nil {
			return err
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
		return fmt.Errorf("%w: a listing cut short", ErrTlsCtSource)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("%w: not a listing alone", ErrTlsCtSource)
	}
	return nil
}

// Keeps entry where it is past the cursor and before every entry left out, and then leaves out the newest ones past a
// bound. An entry that is past the bound by itself is the source failing.
func (self *tlsCtCrtShListing) keep(entry *tlsCtCrtShEntry) error {
	if entry.Id <= self.after || self.leftOut != 0 && self.leftOut <= entry.Id {
		return nil
	}
	index, listed := slices.BinarySearch(self.ids, entry.Id)
	if listed {
		// each pattern lists the names it matched
		earlier := self.idEntries[entry.Id]
		self.byteCount -= earlier.byteCount()
		entry.NameValue = strings.Join(tlsCtCanonicalNames(strings.Split(entry.NameValue+"\n"+earlier.NameValue, "\n")), "\n")
	} else {
		self.ids = slices.Insert(self.ids, index, entry.Id)
	}
	self.idEntries[entry.Id] = entry
	self.byteCount += entry.byteCount()
	for self.settings.CertificateMaxCount < len(self.ids) || self.settings.ResponseMaxByteCount < self.byteCount {
		last := len(self.ids) - 1
		if last == 0 {
			return fmt.Errorf("%w: a listing's entry past the bound", ErrTlsCtSource)
		}
		self.leftOut = self.ids[last]
		self.byteCount -= self.idEntries[self.leftOut].byteCount()
		delete(self.idEntries, self.leftOut)
		self.ids = self.ids[:last]
	}
	return nil
}

// See TlsCtSource.
func (self *tlsCtCrtSh) Name() string {
	return TlsCtSourceCrtSh
}

// See TlsCtSource. The cursor is the greatest entry id read, in decimal: crt.sh's ids rise as it logs.
func (self *tlsCtCrtSh) Issuances(ctx context.Context, domain string, cursor string) ([]*TlsCtCertificate, string, error) {
	settings := self.client.settings
	after := int64(0)
	if cursor != "" {
		parsed, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || parsed < 0 {
			return nil, "", fmt.Errorf("%w: a cursor that is not crt.sh's", ErrTlsCtSource)
		}
		after = parsed
	}
	// the name itself, then every name under it, which the wildcards over them match too
	listing := &tlsCtCrtShListing{settings: settings, after: after, idEntries: map[int64]*tlsCtCrtShEntry{}}
	for _, pattern := range []string{domain, "%." + domain} {
		query := url.Values{}
		query.Set("q", pattern)
		query.Set("output", "json")
		query.Set("exclude", "expired")
		if err := self.client.stream(ctx, settings.CrtShUrl+"?"+query.Encode(), "", listing.read); err != nil {
			return nil, "", err
		}
	}
	certificates := []*TlsCtCertificate{}
	for _, id := range listing.ids {
		sourceId := strconv.FormatInt(id, 10)
		query := url.Values{}
		query.Set("d", sourceId)
		body, err := self.client.get(ctx, settings.CrtShUrl+"?"+query.Encode(), "")
		if err != nil {
			return tlsCtReadBefore(certificates, strconv.FormatInt(after, 10), err)
		}
		certificate, err := parseTlsCtCertificate(body)
		if errors.Is(err, errTlsCtUnparsedCertificate) {
			err = listing.idEntries[id].describe(certificate)
		}
		if err != nil {
			return tlsCtReadBefore(certificates, strconv.FormatInt(after, 10), err)
		}
		certificate.Source = TlsCtSourceCrtSh
		certificate.SourceId = sourceId
		certificates = append(certificates, certificate)
		after = id
	}
	if after == 0 {
		return certificates, "", nil
	}
	return certificates, strconv.FormatInt(after, 10), nil
}

// A logged certificate or precertificate, PEM or DER, in the client's form. A PEM certificate that does not parse is
// answered by its hash alone beside errTlsCtUnparsedCertificate; other bytes that do not parse, a busy page's, are the
// source failing.
func parseTlsCtCertificate(data []byte) (*TlsCtCertificate, error) {
	der := data
	block, _ := pem.Decode(bytes.TrimSpace(data))
	if block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: not a certificate", ErrTlsCtSource)
		}
		der = block.Bytes
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		if block == nil {
			return nil, fmt.Errorf("%w: not a certificate", ErrTlsCtSource)
		}
		return &TlsCtCertificate{CertSha256: sha256.Sum256(der)}, errTlsCtUnparsedCertificate
	}
	certificate := &TlsCtCertificate{
		SpkiSha256: sha256.Sum256(parsed.RawSubjectPublicKeyInfo),
		CertSha256: sha256.Sum256(der),
		DnsNames:   tlsCtCanonicalNames(parsed.DNSNames),
		NotBefore:  parsed.NotBefore.UTC(),
		NotAfter:   parsed.NotAfter.UTC(),
	}
	for _, extension := range parsed.Extensions {
		if extension.Id.Equal(tlsCtPoisonExtensionId) {
			certificate.Precertificate = true
		}
	}
	return certificate, nil
}
