// SearchSignerEngine: the search signer's block (DESIGN-COMPUTE §14.2's Search signer row, §14.4's MG-S1, §14.5, §21.5,
// D-CSRV-1, IC-13; CSRV-M13-01), the stream engine server/cli/searchsigner hosts on hosts of its own, around SRCH's
// SearchSigner.
//
//	listener  HTTPS on a port of its own, TLS 1.3 alone, with a client certificate required: the handshake refuses
//	          every client whose certificate does not chain to the broker's pinned CA (searchsigner-server.yml's ca),
//	          an expired one or none, so nothing reaches a route but the broker. /status stays the host's, on port 80.
//	          The handshake checks validity on the engine's clock
//	guard     the handshake alone: no user token is read, no header but what HTTP itself needs, and no network id is
//	          anywhere in the guard, its counts or its tables, since the signer never learns one (§21.5); a request
//	          that somehow arrives with no verified chain answers 403 and reaches no route
//	routes    the design table (engine_routes.go): an unknown path 404, another method 405, a design route nothing
//	          registered 503 not_built, each with no line logged; a request is counted by its route and status in
//	          urnetwork_compute_signer_requests_total, never logged (§14.2's Logs)
//	ready     once the signer's database is at MG-S1's head (SearchSignerEngineDeps.SchemaReady, server's own audit of
//	          its list) the engine starts the signer, which needs MG-S1's tables to start, then its jobs' runner
//	          (engine_jobs.go); a start that fails is said once and holds the engine unready until the process restarts
//	drain     no new connection (the host closes the listener), the requests and passes in flight given DrainTimeout,
//	          then Close
//
// Handshake and connection errors, whose text carries the client's address, are counted in
// urnetwork_compute_signer_connection_errors_total and never logged (I-13).
//
// This is a draft against fakes (compute-plan-adapters-before-commitment, QD-1233): signing stays off until
// G-SRCH-parallel passes (SearchSignerSettings.Enabled), and nothing here has met the live broker, gateway or Base.
//
// Safe for concurrent use.

package searchsigner

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/urnetwork/sidecar"
)

// The block's vault file the listener's credentials are read from, and the kind the privacy harness scans its key
// under: identifiers.
const (
	SearchSignerServerFileName      = "searchsigner-server.yml"
	searchSignerServerKeySecretKind = "searchsigner_server_key"
)

// The refusal codes the engine itself answers, in a JSON body: identifiers. not_built is a design route no area
// registered; unavailable is a route asked before the signer started.
const (
	SearchSignerRefusalNotBuilt    = "not_built"
	SearchSignerRefusalUnavailable = "unavailable"
)

// The listener's vault file: PEM, the signer's certificate chain and its key, and the CA every client certificate
// must chain to, the broker's, pinned here.
type searchSignerServerFile struct {
	Certificate string `yaml:"certificate"`
	Key         string `yaml:"key"`
	Ca          string `yaml:"ca"`
}

// What the engine takes beyond its settings. A nil seam fails closed.
type SearchSignerEngineDeps struct {
	// The signer's host (SRCH-M13-03): the block's vault files (the keys and the listener's credentials), the
	// policy, the signer's own database and Redis, the Base sources, the screen, the clock, metrics and the log.
	// Required.
	Signer *SearchSignerHost
	// Whether the signer's database is at MG-S1's head, with why not where it is not: server's audit of its own list
	// (ApplySearchSignerDbMigrations). nil answers never, so the engine is never ready.
	SchemaReady func(ctx context.Context) (bool, string, error)
	// The jobs' lock across the signer's hosts. nil: the Postgres session advisory lock on Signer.Db, the signer's
	// own database; with no Db either the engine does not start.
	JobLock SearchSignerJobLock

	// A test's job passes, in place of the registry's.
	testJobRuns map[string]SearchSignerJobRun
}

// The engine. See the file header.
type SearchSignerEngine struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *SearchSignerEngineSettings
	deps     SearchSignerEngineDeps
	clock    sidecar.Clock
	log      sidecar.Logger
	metrics  sidecar.Metrics
	lock     SearchSignerJobLock

	tlsConfig *tls.Config
	server    *http.Server

	requests         sidecar.MetricsCounter
	connectionErrors sidecar.MetricsCounter

	// one start at a time
	startLock sync.Mutex

	stateLock sync.Mutex
	signer    *SearchSigner
	runner    *searchSignerJobRunner
	// each registered route's handler over the started signer
	routeHandlers map[string]http.Handler
	// a start that failed: permanent until the process restarts
	startErr error
	// why the engine is not ready yet, said once at each change
	waiting  string
	draining bool
	closed   bool

	closeOnce sync.Once
}

var _ sidecar.StreamEngine = (*SearchSignerEngine)(nil)

// The engine over deps, under settings (nil: the defaults, signing off). It refuses to start where the settings do
// not validate, deps give no signer host or no lock, or the listener's vault file does not read: its certificate and
// key not a pair, or its ca holding no certificate. The signer itself starts only once the database is at MG-S1's
// head (Ready).
func NewSearchSignerEngine(ctx context.Context, deps *SearchSignerEngineDeps, settings *SearchSignerEngineSettings) (*SearchSignerEngine, error) {
	if deps == nil || deps.Signer == nil {
		return nil, errors.New("searchsigner engine: no signer host")
	}
	if settings == nil {
		settings = DefaultSearchSignerEngineSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	host := deps.Signer
	clock := host.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	logger := host.Log
	if logger == nil {
		logger = sidecar.NewNoopLogger()
	}
	var metrics sidecar.Metrics = searchSignerNoMetrics{}
	if host.Metrics != nil {
		metrics = host.Metrics
	}
	lock := deps.JobLock
	if lock == nil {
		if host.Db == nil {
			return nil, errors.New("searchsigner engine: no jobs' lock and no database to hold one on")
		}
		lock = newPgSearchSignerJobLock(host.Db, clock, settings)
	}
	tlsConfig, err := readSearchSignerServerFile(host.SecretFile, settings, clock)
	if err != nil {
		return nil, err
	}
	engineCtx, cancel := context.WithCancel(ctx)
	self := &SearchSignerEngine{
		ctx:              engineCtx,
		cancel:           cancel,
		settings:         settings,
		deps:             *deps,
		clock:            clock,
		log:              logger,
		metrics:          metrics,
		lock:             lock,
		tlsConfig:        tlsConfig,
		requests:         metrics.Counter("urnetwork_compute_signer_requests_total", "requests to the search signer's API, by route and status", "route", "status"),
		connectionErrors: metrics.Counter("urnetwork_compute_signer_connection_errors_total", "the search signer's listener's refused handshakes and connection errors"),
	}
	self.server = &http.Server{
		Handler:           http.HandlerFunc(self.serveHttp),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: settings.ReadHeaderTimeout,
		ReadTimeout:       settings.ReadTimeout,
		WriteTimeout:      settings.WriteTimeout,
		IdleTimeout:       settings.IdleTimeout,
		MaxHeaderBytes:    settings.MaxHeaderByteCount,
		// each line carries the client's address: counted, never kept
		ErrorLog:    log.New(&searchSignerConnectionErrorLog{counter: self.connectionErrors}, "", 0),
		BaseContext: func(listener net.Listener) context.Context { return engineCtx },
	}
	return self, nil
}

// The listener's TLS configuration from the block's vault file, the file's bytes cleared once read. An error names
// the file and what it lacks, never a byte of it.
func readSearchSignerServerFile(secretFile func(name string) ([]byte, error), settings *SearchSignerEngineSettings, clock sidecar.Clock) (*tls.Config, error) {
	if secretFile == nil {
		return nil, errors.New("searchsigner engine: this block reads no secret files")
	}
	data, err := secretFile(SearchSignerServerFileName)
	if err != nil {
		return nil, fmt.Errorf("searchsigner engine: %s does not read", SearchSignerServerFileName)
	}
	defer clear(data)
	if settings.ServerFileMaxByteCount < len(data) {
		return nil, fmt.Errorf("searchsigner engine: %s is longer than %d bytes", SearchSignerServerFileName, settings.ServerFileMaxByteCount)
	}
	file := &searchSignerServerFile{}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(file); err != nil {
		// never the error's text, which may quote the file
		return nil, fmt.Errorf("searchsigner engine: %s is not the listener's mapping", SearchSignerServerFileName)
	}
	key := []byte(file.Key)
	defer clear(key)
	testHookSecret(searchSignerServerKeySecretKind, key)
	certificate, err := tls.X509KeyPair([]byte(file.Certificate), key)
	if err != nil {
		return nil, fmt.Errorf("searchsigner engine: %s holds no certificate and key that pair", SearchSignerServerFileName)
	}
	brokerCas := x509.NewCertPool()
	if !brokerCas.AppendCertsFromPEM([]byte(file.Ca)) {
		return nil, fmt.Errorf("searchsigner engine: %s holds no broker CA", SearchSignerServerFileName)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    brokerCas,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
		Time:         clock.Now,
	}, nil
}

// The server's error log: each line counted and dropped, since its text holds the client's address.
type searchSignerConnectionErrorLog struct {
	counter sidecar.MetricsCounter
}

// Counts the line and keeps none of it.
func (self *searchSignerConnectionErrorLog) Write(line []byte) (int, error) {
	self.counter.Add(1)
	return len(line), nil
}

// The started signer, nil before the engine is ready: for the host and its tests.
func (self *SearchSignerEngine) Signer() *SearchSigner {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.signer
}

// Why the engine is not ready, empty once it is.
func (self *SearchSignerEngine) Waiting() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.closed:
		return "closed"
	case self.draining:
		return "draining"
	case self.signer != nil:
		return ""
	case self.startErr != nil:
		return self.startErr.Error()
	}
	return self.waiting
}

// Sets why the engine waits, said once at each change.
func (self *SearchSignerEngine) wait(reason string) {
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		changed := self.waiting != reason
		self.waiting = reason
		return changed
	}()
	if changed {
		self.log.Warningf("[searchsigner] not ready: %s", reason)
	}
}

// The signer started over a database at MG-S1's head, its jobs' runner running, and no drain begun. The first calls
// start it: while the database is not at its head this answers false and asks again next time; a start that fails
// answers false from then on. Signing off, a stopped signer or a policy with no search line leave the engine ready:
// the broker still pulls reports while signing is stopped.
func (self *SearchSignerEngine) Ready() bool {
	// answers where the engine's state already decides: closed or draining, started, or a start that failed
	decided := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case self.closed || self.draining:
			return false, true
		case self.signer != nil:
			return true, true
		case self.startErr != nil:
			return false, true
		}
		return false, false
	}
	if ready, ok := decided(); ok {
		return ready
	}
	self.startLock.Lock()
	defer self.startLock.Unlock()
	if ready, ok := decided(); ok {
		return ready
	}
	if self.deps.SchemaReady == nil {
		self.wait("no reader of the signer's database's migrations")
		return false
	}
	checkCtx, checkCancel := context.WithTimeout(self.ctx, self.settings.SchemaCheckTimeout)
	atHead, why, err := self.deps.SchemaReady(checkCtx)
	checkCancel()
	switch {
	case err != nil:
		// the answer's text is the database's: only that it did not answer is said
		self.wait("the signer's database did not say whether MG-S1 is at its head")
		return false
	case !atHead:
		self.wait(why)
		return false
	}
	signer, err := NewSearchSigner(self.ctx, self.deps.Signer, self.settings.signer())
	if err != nil {
		self.stateLock.Lock()
		self.startErr = err
		self.stateLock.Unlock()
		self.log.Errorf("[searchsigner] did not start: %v", err)
		return false
	}
	routeHandlers := map[string]http.Handler{}
	for _, design := range searchSignerRouteDesigns {
		if handler := searchSignerRouteHandlers[design.path]; handler != nil {
			routeHandlers[design.path] = handler(signer)
		}
	}
	runner := newSearchSignerJobRunner(self.ctx, signer, self.lock, self.metrics, self.log, self.settings, self.deps.testJobRuns)
	stillOpen := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.draining {
			return false
		}
		self.signer, self.runner, self.routeHandlers, self.waiting = signer, runner, routeHandlers, ""
		return true
	}()
	if !stillOpen {
		runner.Close()
		signer.Close()
		return false
	}
	if self.settings.signer().Enabled {
		self.log.Infof("[searchsigner] started, signing on")
	} else {
		self.log.Infof("[searchsigner] started, signing off (D-CPHASE-9)")
	}
	return true
}

// Serves listener until it closes or the engine does: HTTPS under the listener's mTLS configuration. nil once the
// engine has closed.
func (self *SearchSignerEngine) Serve(listener net.Listener) error {
	err := self.server.ServeTLS(listener, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// A ResponseWriter that keeps the status written.
type searchSignerStatusWriter struct {
	http.ResponseWriter
	status int
}

// Keeps the first status, then writes it.
func (self *searchSignerStatusWriter) WriteHeader(status int) {
	if self.status == 0 {
		self.status = status
	}
	self.ResponseWriter.WriteHeader(status)
}

// Keeps 200 where nothing set a status first, then writes data.
func (self *searchSignerStatusWriter) Write(data []byte) (int, error) {
	if self.status == 0 {
		self.status = http.StatusOK
	}
	return self.ResponseWriter.Write(data)
}

// Writes a refusal: status, with a JSON body naming code where there is one.
func writeSearchSignerRefusal(w http.ResponseWriter, status int, code string) {
	if code == "" {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, `{"code":"`+code+`"}`)
}

// Serves one request behind the handshake (see the file header).
func (self *SearchSignerEngine) serveHttp(w http.ResponseWriter, r *http.Request) {
	writer := &searchSignerStatusWriter{ResponseWriter: w}
	route := "unknown"
	defer func() {
		status := writer.status
		if status == 0 {
			status = http.StatusOK
		}
		self.requests.Add(1, route, strconv.Itoa(status))
	}()
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		writeSearchSignerRefusal(writer, http.StatusForbidden, "")
		return
	}
	design := searchSignerRoute(r.URL.Path)
	if design == nil {
		writeSearchSignerRefusal(writer, http.StatusNotFound, "")
		return
	}
	route = design.path
	if r.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeSearchSignerRefusal(writer, http.StatusMethodNotAllowed, "")
		return
	}
	if searchSignerRouteHandlers[design.path] == nil {
		writeSearchSignerRefusal(writer, http.StatusServiceUnavailable, SearchSignerRefusalNotBuilt)
		return
	}
	handler := func() http.Handler {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.routeHandlers[design.path]
	}()
	if handler == nil {
		writeSearchSignerRefusal(writer, http.StatusServiceUnavailable, SearchSignerRefusalUnavailable)
		return
	}
	handler.ServeHTTP(writer, r)
}

// Takes no new work: the requests in flight and the jobs' passes get DrainTimeout, then the engine stops serving.
// The host has already closed the listener.
func (self *SearchSignerEngine) Drain() {
	runner := func() *searchSignerJobRunner {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.draining = true
		return self.runner
	}()
	drainCtx, drainCancel := context.WithTimeout(context.WithoutCancel(self.ctx), self.settings.DrainTimeout)
	defer drainCancel()
	var group sync.WaitGroup
	group.Add(1)
	go func() {
		defer group.Done()
		self.server.Shutdown(drainCtx)
	}()
	if runner != nil {
		// a pass's context ends with the runner's, so the runner's close returns once its passes have
		runnerClosed := make(chan struct{})
		go func() {
			defer close(runnerClosed)
			runner.Close()
		}()
		select {
		case <-runnerClosed:
		case <-drainCtx.Done():
		}
	}
	group.Wait()
}

// Ends everything at once: the listener's connections, the jobs and the signer. Safe after Drain, and more than once.
func (self *SearchSignerEngine) Close() {
	self.closeOnce.Do(func() {
		signer, runner := func() (*SearchSigner, *searchSignerJobRunner) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.closed = true
			return self.signer, self.runner
		}()
		self.cancel()
		self.server.Close()
		if runner != nil {
			runner.Close()
		}
		if signer != nil {
			signer.Close()
		}
	})
}
