//go:build !js

// computetest.FakeFileSite (INTEGRATION.md §10.8 items 15 and 16): hosts that answer GETs of fixed files, which the
// stand-ins for ur.io, a GitHub release, the package registries and a skills site are built on. One loopback HTTPS
// listener (fake_https.go, its authority on P-384) serves every host; a file is put at its whole address
// (https://host/path) and served as it was put.
//
//	files      Put, Remove and Redirect; a host answers 404 only under an address Absent named, as a real one does for
//	           a file it does not hold. Any other address, a method but GET and HEAD, or a host never named is a call
//	           the test did not script: it answers 501 and Err returns ErrFakeFileUnscripted, naming each
//	log        Requests holds every request as received, with its headers, what answered it and how many bytes left
//	faults     AddFault withholds, breaks, swaps, cuts, pads, holds or never ends the answers it matches, a number of
//	           times or always. A fault takes only an answer it changes, so Acted shows it reached the reader: one that
//	           would leave the answer as it was, a missing file withheld or a cut past the end, neither counts nor stops
//	reach      in process, Client and DialContext; for a real program, Listen on an address of the test's own (a hosts
//	           file then names it) or Proxy, a CONNECT proxy for HTTPS_PROXY, each trusting RootPem alone
//
// Nothing sleeps: a held answer waits on the fault's Release. Safe for concurrent use.

package computetest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	// A request for an address the test did not script.
	ErrFakeFileUnscripted = errors.New("computetest: the file site was not scripted for this request")
	// Arguments no site takes.
	ErrFakeFileArgs = errors.New("computetest: the file site's arguments")
	// A reader took an endless answer past EndlessMaxByteCount, so nothing bounds what it reads.
	ErrFakeFileUnbounded = errors.New("computetest: a reader did not stop at an endless answer")
)

// What a fault does to an answer (identifiers). Those that change a body act on a GET alone, since a HEAD has none.
type FakeFileFaultKind string

const (
	// 404, as if the file were not there.
	FakeFileWithheld FakeFileFaultKind = "withheld"
	// Status in place of the file, 503 where none is named.
	FakeFileStatus FakeFileFaultKind = "status"
	// The file with one bit of the byte at At changed.
	FakeFileBroken FakeFileFaultKind = "broken"
	// Body in place of the file, with a true length.
	FakeFileSwapped FakeFileFaultKind = "swapped"
	// The file, then bytes without end and with no length named.
	FakeFileEndless FakeFileFaultKind = "endless"
	// The file, then ByteCount bytes more, all under one true length, or with no length named where Unnamed is set.
	FakeFilePadded FakeFileFaultKind = "padded"
	// The file's first At bytes under its whole length, then the connection dropped.
	FakeFileCut FakeFileFaultKind = "cut"
	// The file's first At bytes as if they were all of it.
	FakeFileShort FakeFileFaultKind = "short"
	// Nothing until Release, then the file.
	FakeFileHeld FakeFileFaultKind = "held"
	// A redirect to Location.
	FakeFileRedirected FakeFileFaultKind = "redirected"
)

// The site's settings (QD-702).
type FakeFileSiteSettings struct {
	// What an endless answer writes at a time. Positive.
	ChunkByteCount int
	// The most an endless answer sends before it drops the connection and Err says the reader was unbounded, so a
	// broken reader fails its test and never fills a disk. Positive, and well above what a connection's buffers hold
	// (10 MiB on a stock Linux): the site counts what it sent, and a reader that stopped at once is still sent that much.
	EndlessMaxByteCount int64
}

// The defaults, the only place one is set.
func DefaultFakeFileSiteSettings() *FakeFileSiteSettings {
	return &FakeFileSiteSettings{
		ChunkByteCount:      32 * 1024,
		EndlessMaxByteCount: 512 * 1024 * 1024,
	}
}

// What NewFakeFileSite builds on.
type FakeFileSiteArgs struct {
	// Nil takes DefaultFakeFileSiteSettings.
	Settings *FakeFileSiteSettings
	// Nil starts a fake clock at the shared default start.
	Clock sidecar.Clock
	// The seed the authority's keys are drawn from; empty takes "computetest".
	Seed string
}

// A file as it is served.
type FakeFile struct {
	Body []byte
	// Empty takes application/octet-stream.
	ContentType string
	// Further headers.
	Header map[string]string
	// 200 where zero.
	Status int
}

// One fault. A test keeps it to read Acted and to Release a held answer.
type FakeFileFault struct {
	Kind FakeFileFaultKind
	// The address it acts on, or a path.Match pattern of one: https://host/a/*. Required.
	Address string
	// How many answers it changes before it stops; 0 is every one.
	Count int
	// See the kinds.
	Status    int
	At        int64
	ByteCount int64
	Unnamed   bool
	Body      []byte
	Location  string

	stateLock sync.Mutex
	acted     int
	arrived   chan struct{}
	released  chan struct{}
}

// How many answers the fault changed.
func (self *FakeFileFault) Acted() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.acted
}

// Closed once the fault has taken an answer, so a test acts while one is held.
func (self *FakeFileFault) Arrived() <-chan struct{} {
	return self.arrived
}

// Lets every answer the fault holds go on, now and later.
func (self *FakeFileFault) Release() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	select {
	case <-self.released:
	default:
		close(self.released)
	}
}

// Whether the fault makes the answer to a request another one: file is what the site would serve, location where it
// would redirect, and neither is a 404.
func (self *FakeFileFault) changes(method string, file *FakeFile, location string) bool {
	switch self.Kind {
	case FakeFileHeld:
		return true
	case FakeFileWithheld:
		return file != nil || location != ""
	case FakeFileStatus:
		return self.Status != http.StatusNotFound || file != nil || location != ""
	case FakeFileRedirected:
		return location != self.Location
	}
	if method != http.MethodGet {
		return false
	}
	switch self.Kind {
	case FakeFileSwapped:
		return file == nil || !bytes.Equal(file.Body, self.Body)
	case FakeFileEndless, FakeFilePadded:
		return true
	case FakeFileBroken:
		return file != nil && 0 < len(file.Body)
	case FakeFileCut, FakeFileShort:
		return file != nil && self.At < int64(len(file.Body))
	}
	return false
}

// Whether the fault takes the answer to a request for address, counting it.
func (self *FakeFileFault) take(address string, method string, file *FakeFile, location string) bool {
	if self.Address != address {
		if matched, err := path.Match(self.Address, address); err != nil || !matched {
			return false
		}
	}
	if !self.changes(method, file, location) {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < self.Count && self.Count <= self.acted {
		return false
	}
	self.acted += 1
	if self.acted == 1 {
		close(self.arrived)
	}
	return true
}

// One request as received, and what came of it.
type FakeFileRequest struct {
	// Its place in the log, from 0.
	Index        int
	At           time.Time
	ConnectionId uint64
	Method       string
	Host         string
	Path         string
	RawQuery     string
	Header       http.Header
	// Whether it came through a proxy of the site's (Proxy).
	Proxied bool
	// The answer's status, 0 while it is served.
	Status int
	// How many of the body's bytes were written.
	ByteCount int64
	// The fault that changed the answer, empty for none.
	Fault FakeFileFaultKind
}

// The request's address, without its query.
func (self *FakeFileRequest) Address() string {
	return "https://" + self.Host + self.Path
}

// See the file header.
type FakeFileSite struct {
	settings *FakeFileSiteSettings
	clock    sidecar.Clock
	server   *fakeHttpsServer

	stateLock sync.Mutex
	// served files by address
	files map[string]*FakeFile
	// redirects by address
	redirects map[string]string
	// address prefixes that answer 404 where no file is
	absentPrefixes []string
	faults         []*FakeFileFault
	requests       []*FakeFileRequest
	problems       []error
	listeners      []io.Closer
	connects       []string
	// the addresses the proxies' connections to the site come from
	proxied map[string]bool
}

// Starts a site that serves nothing yet; Close ends it.
func NewFakeFileSite(args *FakeFileSiteArgs) (*FakeFileSite, error) {
	if args == nil {
		args = &FakeFileSiteArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultFakeFileSiteSettings()
	}
	if settings.ChunkByteCount <= 0 || settings.EndlessMaxByteCount <= 0 {
		return nil, fmt.Errorf("%w: a byte count that is not positive", ErrFakeFileArgs)
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	seed := args.Seed
	if seed == "" {
		seed = "computetest"
	}
	authority, err := newFakeTlsAuthorityP384(seed + " file site")
	if err != nil {
		return nil, err
	}
	server, err := newFakeHttpsServerWithAuthority(authority)
	if err != nil {
		return nil, err
	}
	return &FakeFileSite{
		settings:  settings,
		clock:     clock,
		server:    server,
		files:     map[string]*FakeFile{},
		redirects: map[string]string{},
		proxied:   map[string]bool{},
	}, nil
}

// The host and whole address of an https address with a path and nothing after it.
func fakeFileAddress(address string) (string, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Port() != "" ||
		!strings.HasPrefix(parsed.Path, "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w: %q is not https://host/path", ErrFakeFileArgs, address)
	}
	return parsed.Host, nil
}

// Serves the hosts named, each answering 501 for what it is not given.
func (self *FakeFileSite) serve(host string) {
	self.server.handle(host, http.HandlerFunc(self.serveHttp))
}

// Serves file at address from now on.
func (self *FakeFileSite) Put(address string, file *FakeFile) error {
	host, err := fakeFileAddress(address)
	if err != nil {
		return err
	}
	if file == nil {
		return fmt.Errorf("%w: no file for %s", ErrFakeFileArgs, address)
	}
	kept := *file
	self.stateLock.Lock()
	self.files[address] = &kept
	delete(self.redirects, address)
	self.stateLock.Unlock()
	self.serve(host)
	return nil
}

// Put with bytes alone.
func (self *FakeFileSite) PutBytes(address string, body []byte) error {
	return self.Put(address, &FakeFile{Body: body})
}

// Answers address with a redirect to location from now on.
func (self *FakeFileSite) Redirect(address string, location string) error {
	host, err := fakeFileAddress(address)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	self.redirects[address] = location
	delete(self.files, address)
	self.stateLock.Unlock()
	self.serve(host)
	return nil
}

// Stops serving address. It answers 404 only under a prefix Absent named.
func (self *FakeFileSite) Remove(address string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.files, address)
	delete(self.redirects, address)
}

// Answers 404 for every address under prefix that holds no file, as a host does for what it does not have.
func (self *FakeFileSite) Absent(prefix string) error {
	host, err := fakeFileAddress(prefix)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	self.absentPrefixes = append(self.absentPrefixes, prefix)
	self.stateLock.Unlock()
	self.serve(host)
	return nil
}

// The bytes served at address, nil where there are none.
func (self *FakeFileSite) File(address string) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if file := self.files[address]; file != nil {
		return bytes.Clone(file.Body)
	}
	return nil
}

// Every address that serves a file, sorted.
func (self *FakeFileSite) Addresses() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	addresses := make([]string, 0, len(self.files))
	for address := range self.files {
		addresses = append(addresses, address)
	}
	slices.Sort(addresses)
	return addresses
}

// Adds fault, the newest first in line, and answers it for Acted and Release. One that could change no answer is
// refused.
func (self *FakeFileSite) AddFault(fault *FakeFileFault) (*FakeFileFault, error) {
	if fault == nil || fault.Address == "" || fault.Count < 0 || fault.At < 0 || fault.ByteCount < 0 {
		return nil, fmt.Errorf("%w: a fault with no address, or a negative count", ErrFakeFileArgs)
	}
	if _, err := path.Match(fault.Address, ""); err != nil {
		return nil, fmt.Errorf("%w: the pattern %q", ErrFakeFileArgs, fault.Address)
	}
	if fault.arrived != nil {
		return nil, fmt.Errorf("%w: a fault added before, whose count goes on", ErrFakeFileArgs)
	}
	switch fault.Kind {
	case FakeFileWithheld, FakeFileStatus, FakeFileBroken, FakeFileSwapped, FakeFileEndless, FakeFileCut, FakeFileShort,
		FakeFileHeld:
	case FakeFilePadded:
		if fault.ByteCount == 0 {
			return nil, fmt.Errorf("%w: a file padded with nothing", ErrFakeFileArgs)
		}
	case FakeFileRedirected:
		if fault.Location == "" {
			return nil, fmt.Errorf("%w: a redirect to nowhere", ErrFakeFileArgs)
		}
	default:
		return nil, fmt.Errorf("%w: no fault %q", ErrFakeFileArgs, fault.Kind)
	}
	fault.arrived = make(chan struct{})
	fault.released = make(chan struct{})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.faults = append(self.faults, fault)
	return fault, nil
}

// Ends every fault, releasing what they hold.
func (self *FakeFileSite) ClearFaults() {
	self.stateLock.Lock()
	faults := self.faults
	self.faults = nil
	self.stateLock.Unlock()
	for _, fault := range faults {
		fault.Release()
	}
}

// Every request so far, in the order received.
func (self *FakeFileSite) Requests() []*FakeFileRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := make([]*FakeFileRequest, 0, len(self.requests))
	for _, request := range self.requests {
		kept := *request
		kept.Header = request.Header.Clone()
		requests = append(requests, &kept)
	}
	return requests
}

// The requests made since the first index of them, for one step of a test.
func (self *FakeFileSite) RequestsSince(index int) []*FakeFileRequest {
	requests := self.Requests()
	return requests[min(max(index, 0), len(requests)):]
}

// What no test scripted or no reader bounded, joined; nil where there is none.
func (self *FakeFileSite) Err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return errors.Join(self.problems...)
}

func (self *FakeFileSite) problem(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.problems = append(self.problems, err)
}

// What serves a request: its log entry, the file or redirect at its address, whether an absent one is a 404, and the
// fault that takes it.
func (self *FakeFileSite) receive(request *http.Request) (*FakeFileRequest, *FakeFile, string, bool, *FakeFileFault) {
	host := strings.ToLower(request.Host)
	if splitHost, _, err := net.SplitHostPort(host); err == nil {
		host = splitHost
	}
	received := &FakeFileRequest{
		At:           self.clock.Now(),
		ConnectionId: fakeConnectionId(request.Context()),
		Method:       request.Method,
		Host:         host,
		Path:         request.URL.Path,
		RawQuery:     request.URL.RawQuery,
		Header:       request.Header.Clone(),
	}
	address := received.Address()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	received.Proxied = self.proxied[request.RemoteAddr]
	received.Index = len(self.requests)
	self.requests = append(self.requests, received)
	absent := slices.ContainsFunc(self.absentPrefixes, func(prefix string) bool { return strings.HasPrefix(address, prefix) })
	file, location := self.files[address], self.redirects[address]
	// a fault acts only on what the site would answer, so one never counts a request nothing was scripted for
	if (file == nil && location == "" && !absent) || !fakeFileMethod(request.Method) {
		return received, file, location, absent, nil
	}
	for _, fault := range slices.Backward(self.faults) {
		if fault.take(address, request.Method, file, location) {
			received.Fault = fault.Kind
			return received, file, location, absent, fault
		}
	}
	return received, file, location, absent, nil
}

// Whether the site answers a method at all.
func fakeFileMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

// Notes what a request was answered with.
func (self *FakeFileSite) answered(request *FakeFileRequest, status int, byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	request.Status = status
	request.ByteCount += byteCount
}

func (self *FakeFileSite) serveHttp(w http.ResponseWriter, r *http.Request) {
	request, file, location, absent, fault := self.receive(r)
	fail := func(status int, message string) {
		self.answered(request, status, 0)
		http.Error(w, message, status)
	}
	if (file == nil && location == "" && !absent) || !fakeFileMethod(r.Method) {
		err := fmt.Errorf("%w: %s %s", ErrFakeFileUnscripted, r.Method, request.Address())
		self.problem(err)
		fail(http.StatusNotImplemented, err.Error())
		return
	}
	if fault != nil {
		switch fault.Kind {
		case FakeFileHeld:
			select {
			case <-fault.released:
			case <-r.Context().Done():
				return
			}
		case FakeFileWithheld:
			fail(http.StatusNotFound, "not found")
			return
		case FakeFileStatus:
			status := fault.Status
			if status == 0 {
				status = http.StatusServiceUnavailable
			}
			fail(status, http.StatusText(status))
			return
		case FakeFileRedirected:
			location = fault.Location
			file = nil
		case FakeFileSwapped, FakeFileEndless, FakeFilePadded:
			// these stand where no file is too: a statement no holder made, or an answer that never ends
			if file == nil {
				file, location = &FakeFile{}, ""
			}
		}
	}
	if file == nil && location != "" {
		w.Header().Set("Location", location)
		self.answered(request, http.StatusFound, 0)
		w.WriteHeader(http.StatusFound)
		return
	}
	if file == nil {
		fail(http.StatusNotFound, "not found")
		return
	}
	self.serveFile(w, r, request, file, fault)
}

// Writes file as fault leaves it.
func (self *FakeFileSite) serveFile(w http.ResponseWriter, r *http.Request, request *FakeFileRequest, file *FakeFile, fault *FakeFileFault) {
	body := file.Body
	byteCount := int64(len(body))
	endless := false
	cut := false
	unnamed := false
	if fault != nil {
		switch fault.Kind {
		case FakeFileSwapped:
			body = fault.Body
			byteCount = int64(len(body))
		case FakeFileBroken:
			body = bytes.Clone(body)
			if 0 < len(body) {
				body[min(fault.At, int64(len(body))-1)] ^= 1
			}
		case FakeFilePadded:
			body = append(bytes.Clone(body), bytes.Repeat([]byte("x"), int(fault.ByteCount))...)
			byteCount = int64(len(body))
			unnamed = fault.Unnamed
		case FakeFileShort:
			body = body[:min(fault.At, int64(len(body)))]
			byteCount = int64(len(body))
		case FakeFileCut:
			body = body[:min(fault.At, int64(len(body)))]
			cut = true
		case FakeFileEndless:
			endless = true
		}
	}
	contentType := file.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	for name, value := range file.Header {
		w.Header().Set(name, value)
	}
	if !endless && !unnamed {
		w.Header().Set("Content-Length", strconv.FormatInt(byteCount, 10))
	}
	status := file.Status
	if status == 0 {
		status = http.StatusOK
	}
	self.answered(request, status, 0)
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	if unnamed {
		// before the first byte, or the server names the length of a short answer itself
		http.NewResponseController(w).Flush()
	}
	count, err := w.Write(body)
	self.answered(request, status, int64(count))
	if cut {
		// the length named is never reached, so the reader sees the connection end early
		http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}
	if err != nil || !endless {
		return
	}
	chunk := bytes.Repeat([]byte("x"), self.settings.ChunkByteCount)
	for sent := int64(count); ; {
		if self.settings.EndlessMaxByteCount <= sent {
			self.problem(fmt.Errorf("%w: %s after %d bytes", ErrFakeFileUnbounded, request.Address(), sent))
			panic(http.ErrAbortHandler)
		}
		count, err := w.Write(chunk)
		sent += int64(count)
		self.answered(request, status, int64(count))
		if err != nil || r.Context().Err() != nil {
			return
		}
	}
}

// A client that reaches the site's hosts alone and follows no redirect.
func (self *FakeFileSite) Client() *http.Client {
	return self.server.httpClient()
}

// Dials the site for a host it serves, on any port, and nothing else.
func (self *FakeFileSite) DialContext(ctx context.Context, network string, address string) (net.Conn, error) {
	return self.server.dialContext(ctx, network, address)
}

// The pool that trusts the site's certificates alone.
func (self *FakeFileSite) RootCAs() *x509.CertPool {
	return self.server.authority.rootPool
}

// The site's root certificate for a real program: SSL_CERT_FILE, CURL_CA_BUNDLE, NODE_EXTRA_CA_CERTS.
func (self *FakeFileSite) RootPem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: self.server.authority.root.Raw})
}

// Every host the site serves, sorted.
func (self *FakeFileSite) Hosts() []string {
	return self.server.hosts()
}

// A listener at an address of this machine's own loopback, where no other machine reaches it.
func fakeFileListen(address string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFakeFileArgs, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("%w: %s is not a loopback address", ErrFakeFileArgs, address)
	}
	return net.Listen("tcp", address)
}

// Serves the same hosts at address too, 127.0.0.9:443 for a program whose hosts file names it there.
func (self *FakeFileSite) Listen(address string) (net.Addr, error) {
	listener, err := fakeFileListen(address)
	if err != nil {
		return nil, err
	}
	config := self.server.server.Config
	server := &http.Server{
		Handler:     config.Handler,
		ConnContext: config.ConnContext,
		ErrorLog:    log.New(io.Discard, "", 0),
	}
	self.keep(server)
	go server.Serve(tls.NewListener(listener, self.server.server.TLS))
	return listener.Addr(), nil
}

// Starts a CONNECT proxy at address (127.0.0.1:0 takes any port) that reaches the site's hosts alone, and answers its
// http:// address for HTTPS_PROXY. Connects lists the hosts asked of it.
func (self *FakeFileSite) Proxy(address string) (string, error) {
	listener, err := fakeFileListen(address)
	if err != nil {
		return "", err
	}
	server := &http.Server{
		Handler:  http.HandlerFunc(self.serveConnect),
		ErrorLog: log.New(io.Discard, "", 0),
	}
	self.keep(server)
	go server.Serve(listener)
	return "http://" + listener.Addr().String(), nil
}

func (self *FakeFileSite) serveConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		err := fmt.Errorf("%w: the proxy was asked %s %s", ErrFakeFileUnscripted, r.Method, r.URL)
		self.problem(err)
		http.Error(w, err.Error(), http.StatusNotImplemented)
		return
	}
	self.stateLock.Lock()
	self.connects = append(self.connects, r.Host)
	self.stateLock.Unlock()
	target, err := self.server.dialContext(r.Context(), "tcp", r.Host)
	if err != nil {
		self.problem(fmt.Errorf("%w: CONNECT %s", ErrFakeFileUnscripted, r.Host))
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer target.Close()
	from := target.LocalAddr().String()
	self.stateLock.Lock()
	self.proxied[from] = true
	self.stateLock.Unlock()
	defer func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.proxied, from)
	}()
	source, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer source.Close()
	if _, err := io.WriteString(source, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	fakeFilePipe(target, source, buffered.Reader)
}

// Copies both ways until both ends are done.
func fakeFilePipe(target net.Conn, source net.Conn, buffered *bufio.Reader) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(target, buffered)
		if half, ok := target.(interface{ CloseWrite() error }); ok {
			half.CloseWrite()
		}
	}()
	io.Copy(source, target)
	source.Close()
	<-done
}

// The hosts and ports the proxy was asked for, in order.
func (self *FakeFileSite) Connects() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.connects)
}

func (self *FakeFileSite) keep(server io.Closer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.listeners = append(self.listeners, server)
}

// Ends the site, its listeners and what its faults hold.
func (self *FakeFileSite) Close() {
	self.ClearFaults()
	self.stateLock.Lock()
	listeners := self.listeners
	self.listeners = nil
	self.stateLock.Unlock()
	for _, listener := range listeners {
		listener.Close()
	}
	self.server.close()
}
