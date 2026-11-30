// The host's signer, dnssigner (owner decision 809; §19.5's W12): one per edge host, the only process
// that holds the current ZSK, serving its host's connect blocks over a unix socket in warp's run mount,
// HTTP/1.1 with signer_wire.go's messages. connect's process parses untrusted transport traffic on the
// same sockets as the zone's queries, so a flaw there yields signatures while it lasts but never the key.
// What it signs, and its two buckets, are DnsZskLocal's: in-root RRsets only, never the DNSKEY RRset,
// answers at signatures_per_second shared by every block and connection on the host, self-checks at
// signer.check_per_second, each request all or nothing, and each signature's timing from this signer's
// clock.
//
// A new instance takes the socket over: it removes whatever socket file is at the path, a dead signer's
// or a running predecessor's, whose accepted connections stay with it while new ones come here, and
// binds its own. Close unlinks the path only while the file there is still the one it bound, so an
// instance closing after its successor started leaves the successor's socket. A successor that binds
// between Close's reading of the file and its unlink would lose its path; the window is the two calls',
// and a review may close it with a lock file.
//
// It logs lifecycle only, and its metrics carry a purpose and a result, never a name. Safe for
// concurrent use.

package dnsservice

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

var _ sidecar.Engine = (*DnsSignerService)(nil)

// The socket file's mode: its owner and group, so the signer and connect, which warp runs as one user
// on a host, reach it, and no other user there does.
const dnsSignerSocketMode = 0o660

// What a signer takes beyond its host and settings.
type DnsSignerServiceDeps struct {
	// The current ZSK, from LoadZsk. nil answers 503 to every call and stays not ready, as a signer
	// whose key file is missing or refused does.
	Zsk crypto.Signer
	// Where it serves. nil takes settings' signer.socket over (see the file header).
	Listener net.Listener
	// Lifecycle only. nil discards.
	Log sidecar.Logger
}

// The signer. An Engine: ready once its key is loaded and its socket bound.
type DnsSignerService struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *DnsSettings
	clock    sidecar.Clock
	log      sidecar.Logger
	metrics  *dnsSignerMetrics
	// nil without a key
	local      *DnsZskLocal
	publicText string
	listener   net.Listener
	server     *http.Server
	// The socket it bound, and the file it bound there, for Close's unlink. Empty for a given listener.
	socketPath string
	socketInfo fs.FileInfo
	serving    sync.WaitGroup

	stateLock sync.Mutex
	closed    bool
	// Set by Drain, and when the serve loop ends, which only a listener failing or a close ends.
	stopped bool
}

// A signer for settings' roots, serving until ctx ends or Close. host needs Metrics; its Clock times
// every signature and both buckets. Fails when the socket cannot be taken.
func NewDnsSignerService(ctx context.Context, host *sidecar.ServiceHost, settings *DnsSettings, deps *DnsSignerServiceDeps) (*DnsSignerService, error) {
	if host == nil || host.Metrics == nil {
		return nil, errors.New("dns signer needs a host with Metrics")
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if deps == nil {
		deps = &DnsSignerServiceDeps{}
	}
	logger := deps.Log
	if logger == nil {
		logger = sidecar.NewNoopLogger()
	}
	clock := host.ClockOrReal()
	var local *DnsZskLocal
	publicText := ""
	if deps.Zsk != nil {
		var err error
		if local, err = NewDnsZskLocal(deps.Zsk, settings, clock); err != nil {
			return nil, err
		}
		publicText, _ = dnsP256PublicKeyText(deps.Zsk.Public())
	}
	listener := deps.Listener
	var socketInfo fs.FileInfo
	if listener == nil {
		if settings.Signer.Socket == "" {
			return nil, errors.New("dns signer needs signer.socket or a listener")
		}
		var err error
		if listener, socketInfo, err = listenDnsSignerSocket(settings.Signer.Socket); err != nil {
			return nil, err
		}
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	timeout := time.Duration(settings.Signer.TimeoutMilliseconds) * time.Millisecond
	self := &DnsSignerService{
		ctx:        cancelCtx,
		cancel:     cancel,
		settings:   settings,
		clock:      clock,
		log:        logger,
		metrics:    newDnsSignerMetrics(host.Metrics),
		local:      local,
		publicText: publicText,
		listener:   listener,
		socketInfo: socketInfo,
	}
	if socketInfo != nil {
		self.socketPath = settings.Signer.Socket
	}
	self.server = &http.Server{
		Handler:           self.handler(),
		ReadHeaderTimeout: timeout,
		ReadTimeout:       timeout,
		WriteTimeout:      timeout,
		IdleTimeout:       dnsSeconds(settings.Signer.IdleTimeoutSeconds),
		MaxHeaderBytes:    settings.Signer.MessageMaxByteCount,
		// a refused connection's text names nothing of a caller's, but it is no lifecycle event
		ErrorLog: log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context {
			return cancelCtx
		},
	}
	self.serving.Add(1)
	go func() {
		defer self.serving.Done()
		self.server.Serve(listener)
		self.stop()
	}()
	context.AfterFunc(cancelCtx, func() {
		self.server.Close()
	})
	testHookBarrier("dnsservice.signer_serving", "")
	if local == nil {
		logger.Infof("[dnssigner] serving with no key: every call answers unavailable")
	}
	return self, nil
}

// The socket at path, taken from whatever socket file is there: a dead signer's, or a running
// predecessor's, whose accepted connections stay with it while new ones come here. Anything at path
// that is not a socket is refused rather than removed. Returns the file it bound, for Close.
func listenDnsSignerSocket(path string) (net.Listener, fs.FileInfo, error) {
	info, err := os.Lstat(path)
	switch {
	case err == nil && info.Mode()&fs.ModeSocket == 0:
		return nil, nil, fmt.Errorf("dns signer socket %s: something other than a socket is there", path)
	case err == nil:
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, nil, err
	}
	// Close decides whether the path is still this instance's to unlink
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := os.Chmod(path, dnsSignerSocketMode); err != nil {
		listener.Close()
		return nil, nil, err
	}
	bound, err := os.Lstat(path)
	if err != nil {
		listener.Close()
		return nil, nil, err
	}
	return listener, bound, nil
}

// The two routes.
func (self *DnsSignerService) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+dnsSignerKeyPath, self.serveKey)
	mux.HandleFunc("POST "+dnsSignerSignPath, self.serveSign)
	return mux
}

// GET /key: the ZSK's public key, or 503 with none or once the signer has ended.
func (self *DnsSignerService) serveKey(writer http.ResponseWriter, request *http.Request) {
	if self.local == nil || request.Context().Err() != nil {
		http.Error(writer, "no key", http.StatusServiceUnavailable)
		return
	}
	body, err := encodeDnsSignerKeyAnswer(self.publicText)
	if err != nil {
		http.Error(writer, "", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.Write(body)
}

// POST /sign: one RRSIG for each RRset, all or none, by the request's purpose's bucket.
func (self *DnsSignerService) serveSign(writer http.ResponseWriter, request *http.Request) {
	purposeLabel := dnsSignerPurposeUnknown
	answer := func(status int, result string, text string) {
		self.metrics.signRequests.Add(1, purposeLabel, result)
		http.Error(writer, text, status)
	}
	if self.local == nil {
		answer(http.StatusServiceUnavailable, dnsSignerResultUnavailable, "no key")
		return
	}
	limit := self.settings.Signer.MessageMaxByteCount
	data, err := io.ReadAll(io.LimitReader(request.Body, int64(limit)+1))
	if err != nil || limit < len(data) {
		answer(http.StatusBadRequest, dnsSignerResultMalformed, "a body that does not read under signer.message_max_bytes")
		return
	}
	signRequest, err := decodeDnsSignerSignRequest(data, self.settings)
	if err != nil {
		answer(http.StatusBadRequest, dnsSignerResultMalformed, err.Error())
		return
	}
	purposeLabel = dnsSignerPurposeLabel(signRequest.purpose)
	rrsigs, err := self.local.SignRrsets(request.Context(), signRequest.purpose, signRequest.root, signRequest.zsk, signRequest.notAfter, signRequest.rrsets)
	switch {
	case errors.Is(err, ErrDnsSignerCapped):
		answer(http.StatusTooManyRequests, dnsSignerResultCapped, err.Error())
		return
	case errors.Is(err, errDnsSignerOtherKey):
		answer(http.StatusConflict, dnsSignerResultOtherKey, err.Error())
		return
	case errors.Is(err, ErrDnsSignerRefused):
		answer(http.StatusForbidden, dnsSignerResultRefused, err.Error())
		return
	case errors.Is(err, ErrDnsSignerUnavailable):
		// the signer has ended under the request
		answer(http.StatusServiceUnavailable, dnsSignerResultUnavailable, "the signer has ended")
		return
	case err != nil:
		answer(http.StatusInternalServerError, dnsSignerResultFailed, "the key did not sign")
		return
	}
	body, err := encodeDnsSignerSignAnswer(rrsigs)
	if err != nil {
		answer(http.StatusInternalServerError, dnsSignerResultFailed, "a signature that does not pack")
		return
	}
	self.metrics.signRequests.Add(1, purposeLabel, dnsSignerResultSigned)
	self.metrics.signatures.Add(float64(len(rrsigs)), purposeLabel)
	writer.Header().Set("Content-Type", "application/json")
	writer.Write(body)
}

// Whether it has a key and serves its socket: not once it drains, closes or its serve loop ends.
func (self *DnsSignerService) Ready() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.local != nil && !self.closed && !self.stopped && self.ctx.Err() == nil
}

// Marks it no longer serving.
func (self *DnsSignerService) stop() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stopped = true
}

// Takes no new connection and returns once the requests in flight have answered, or signer.timeout_ms
// has passed, past which none would still be waited for.
func (self *DnsSignerService) Drain() {
	self.stop()
	shutdownCtx, cancel := context.WithCancel(self.ctx)
	defer cancel()
	stop := self.clock.AfterFunc(time.Duration(self.settings.Signer.TimeoutMilliseconds)*time.Millisecond, cancel)
	defer stop()
	self.server.Shutdown(shutdownCtx)
}

// Ends every connection and the listener, then unlinks the socket while the file there is still the
// one this instance bound. Safe more than once.
func (self *DnsSignerService) Close() {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.closed = true
		return true
	}()
	self.cancel()
	self.server.Close()
	self.serving.Wait()
	if !first || self.socketInfo == nil {
		return
	}
	testHookBarrier("dnsservice.signer_unlink.before", "")
	if info, err := os.Lstat(self.socketPath); err == nil && os.SameFile(info, self.socketInfo) {
		os.Remove(self.socketPath)
	}
	testHookBarrier("dnsservice.signer_unlink.after", "")
}
