// The collateral cache at the broker (DESIGN-COMPUTE §5.7, §14.2, §14.3; R-ATTEST-1, D-ATTEST-10, IC-13; ATTEST-M14-04).
// GET /v1/collateral/{vendor}/{item}, with no credential, serves one item of the root's collateral format
// (sidecar.AttestCollateralRef: Intel PCS's TCB info, QE identities and CRLs, AMD KDS's chains, VCEKs and CRLs,
// NVIDIA's RIMs and OCSP answers), its bytes exactly as its vendor signed them:
//
//	the item   vendor and item from the path, every parameter once from the query, each checked against its kind
//	           (404 not_found for a kind the format has not, 400 invalid for parameters it does not take)
//	a hit      {cmpc_<sha256>}, the SHA-256 of the item's canonical name, holds its bytes and the header its kind keeps
//	           (Intel's issuer chains), answered unchanged
//	a miss     one vendor fetch per item in this broker, every request for it meanwhile waiting on that one: a fresh
//	           request with no Origin, since Intel's service answers an empty body to one, and nothing of the
//	           requester's; stored until the item's own next update, read from its own bytes, at most ItemMaxLifetime;
//	           an item past its own end, or whose bytes are no item of its kind, answered once and kept not at all
//	answers    application/octet-stream, with the CORS headers the vendors omit (any origin may read it; its issuer
//	           chain exposed), so the browser's Worker can read it later (§15.4)
//
// The cache verifies nothing and need not: every item is signed by its vendor, so the cache can withhold an item or
// serve a stale one but never forge one, and the device checks each one itself, signature, root, binding, age and the
// policy's floors, fetching it through its own egress when this copy is a day old (sidecar's AttestCollateralClient).
//
// What it keeps (compute-9): public vendor data by the item's hash and nothing of a requester, neither in a key, a
// value, a log line nor a metric; a request's line in the service log is its route, status and latency, which name no
// item. A flood of distinct items, which the route's having no credential allows, is held to VendorFetchMaxCount
// vendor fetches a window per vendor.
//
// Safe for concurrent use. No lock is held across I/O or a barrier.

package computeservice

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// An answer's body type: the vendor's bytes, whatever its own type, which no reader takes from the cache.
const computeContentTypeOctetStream = "application/octet-stream"

// The CORS headers the vendors omit (§5.7): any origin may read an item, and its issuer chain header.
const (
	computeCorsAllowOriginHeader   = "Access-Control-Allow-Origin"
	computeCorsExposeHeadersHeader = "Access-Control-Expose-Headers"
	computeCorsAnyOrigin           = "*"
)

// The vendor label of a request that names no vendor of the format, one closed word.
const computeCollateralUnknownVendor = "unknown"

// What a request came to, the requests metric's closed set.
const (
	computeCollateralOutcomeHit     = "hit"
	computeCollateralOutcomeMiss    = "miss"
	computeCollateralOutcomeRefused = "refused"
)

// What a vendor fetch came to, the fetches metric's closed set.
const (
	computeCollateralFetchOk       = "ok"
	computeCollateralFetchNotFound = "not_found"
	computeCollateralFetchError    = "error"
	computeCollateralFetchLimited  = "limited"
	computeCollateralFetchUnusable = "unusable"
)

// What {cmpc_<sha256>} holds: the vendor's bytes and the one header its kind keeps, unchanged. Public vendor data.
type computeCollateralStored struct {
	// By canonical name; empty for an item that has none.
	Header map[string]string `json:"h,omitempty"`
	Body   []byte            `json:"b"`
}

// One vendor fetch in flight, which every request for its item waits on.
type computeCollateralFlight struct {
	done    chan struct{}
	stored  *computeCollateralStored
	refusal *ComputeRefusal
}

// The cache's series: labels from closed sets alone, a vendor of the format and an outcome.
type computeCollateralMetrics struct {
	requests sidecar.MetricsCounter
	fetches  sidecar.MetricsCounter
}

// One engine's cache. See the file header.
type computeCollateralCache struct {
	engine   *ComputeEngine
	settings *ComputeCollateralSettings
	client   *http.Client
	limiter  *computeWindowLimiter[string]
	metrics  *computeCollateralMetrics

	stateLock sync.Mutex
	flights   map[[32]byte]*computeCollateralFlight
}

// The cache over engine's settings and deps.
func newComputeCollateralCache(engine *ComputeEngine) *computeCollateralCache {
	settings := engine.collateralSettings()
	client := engine.deps.CollateralHttpClient
	if client == nil {
		client = &http.Client{
			Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true},
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	metrics := engine.host.Metrics
	return &computeCollateralCache{
		engine:   engine,
		settings: settings,
		client:   client,
		limiter:  newComputeWindowLimiter[string](settings.VendorFetchWindow, settings.VendorFetchMaxCount),
		metrics: &computeCollateralMetrics{
			requests: metrics.Counter("urnetwork_compute_collateral_requests_total", "collateral requests by vendor and outcome", "vendor", "outcome"),
			fetches:  metrics.Counter("urnetwork_compute_collateral_vendor_fetches_total", "collateral fetches from a vendor by vendor and outcome", "vendor", "outcome"),
		},
		flights: map[[32]byte]*computeCollateralFlight{},
	}
}

// The cache's settings, the defaults where none are set.
func (self *ComputeEngine) collateralSettings() *ComputeCollateralSettings {
	if self.settings.Collateral == nil {
		return DefaultComputeCollateralSettings()
	}
	return self.settings.Collateral
}

// Registers the cache's route.
func init() {
	registerComputeRoutes(map[string]ComputeHandler{
		ComputeRouteCollateral: serveComputeCollateral,
	})
}

// GET /v1/collateral/{vendor}/{item}: see the file header.
func serveComputeCollateral(request *ComputeRequest) {
	request.Engine().collateral.serve(request)
}

// The item, from the store or its vendor, with the CORS headers on every answer, a refusal's included.
func (self *computeCollateralCache) serve(request *ComputeRequest) {
	header := request.writer.Header()
	header.Set(computeCorsAllowOriginHeader, computeCorsAnyOrigin)
	vendor, item := request.PathValue("vendor"), request.PathValue("item")
	if !sidecar.AttestCollateralItemKnown(vendor, item) {
		self.metrics.requests.Add(1, computeCollateralUnknownVendor, computeCollateralOutcomeRefused)
		request.RefuseCode(ComputeRefusalNotFound)
		return
	}
	ref, err := sidecar.ParseAttestCollateralRef(vendor, item, request.Http.URL.Query(), self.settings.attest())
	if err != nil {
		self.metrics.requests.Add(1, vendor, computeCollateralOutcomeRefused)
		request.RefuseCode(ComputeRefusalInvalid)
		return
	}
	if chainHeader := ref.ChainHeader(); chainHeader != "" {
		header.Set(computeCorsExposeHeadersHeader, chainHeader)
	}
	stored, hit, refusal := self.item(request.Ctx, ref)
	if refusal != nil {
		self.metrics.requests.Add(1, vendor, computeCollateralOutcomeRefused)
		request.Refuse(refusal)
		return
	}
	outcome := computeCollateralOutcomeMiss
	if hit {
		outcome = computeCollateralOutcomeHit
	}
	self.metrics.requests.Add(1, vendor, outcome)
	request.write(http.StatusOK, computeContentTypeOctetStream, stored.Header, stored.Body)
}

// ref's item and whether the store held it, or the refusal to answer.
func (self *computeCollateralCache) item(ctx context.Context, ref *sidecar.AttestCollateralRef) (*computeCollateralStored, bool, *ComputeRefusal) {
	key := ComputeCollateralRedisKey(ref.Sha256())
	redis, err := self.engine.MainRedis(key)
	if err != nil {
		return nil, false, NewComputeRefusal(ComputeRefusalUnavailable)
	}
	value, found, err := redis.Get(ctx, key)
	if err != nil {
		return nil, false, NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if found {
		stored := &computeCollateralStored{}
		if err := json.Unmarshal(value, stored); err == nil {
			return stored, true, nil
		}
		// a value this build cannot read is soft state, fetched again and replaced
	}
	stored, refusal := self.fetchOnce(ctx, ref)
	return stored, false, refusal
}

// One vendor fetch per item in this broker: the first request fetches and stores it, every later one waits on that
// fetch and takes its answer.
func (self *computeCollateralCache) fetchOnce(ctx context.Context, ref *sidecar.AttestCollateralRef) (*computeCollateralStored, *ComputeRefusal) {
	sum := ref.Sha256()
	flight, leader := func() (*computeCollateralFlight, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if flight := self.flights[sum]; flight != nil {
			return flight, false
		}
		flight := &computeCollateralFlight{done: make(chan struct{})}
		self.flights[sum] = flight
		return flight, true
	}()
	if !leader {
		select {
		case <-flight.done:
			return flight.stored, flight.refusal
		case <-ctx.Done():
			return nil, NewComputeRefusal(ComputeRefusalUnavailable)
		}
	}
	// the fetch runs on the engine's context, so a first requester that leaves still answers those waiting on it
	flight.stored, flight.refusal = self.fetchAndStore(self.engine.endCtx, ref)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.flights, sum)
	}()
	close(flight.done)
	return flight.stored, flight.refusal
}

// The vendor's item, within the vendor's rate, stored until its own end where it names one ahead.
func (self *computeCollateralCache) fetchAndStore(ctx context.Context, ref *sidecar.AttestCollateralRef) (*computeCollateralStored, *ComputeRefusal) {
	vendor := ref.Vendor()
	if retryAfter, admitted := self.limiter.take(vendor, self.engine.clock.Now()); !admitted {
		self.metrics.fetches.Add(1, vendor, computeCollateralFetchLimited)
		return nil, &ComputeRefusal{Code: ComputeRefusalUnavailable, RetryAfter: retryAfter}
	}
	stored, status, err := self.fetch(ctx, ref)
	if status == http.StatusNotFound {
		self.metrics.fetches.Add(1, vendor, computeCollateralFetchNotFound)
		return nil, NewComputeRefusal(ComputeRefusalNotFound)
	}
	if err != nil {
		self.metrics.fetches.Add(1, vendor, computeCollateralFetchError)
		return nil, &ComputeRefusal{Code: ComputeRefusalUnavailable, RetryAfter: self.settings.VendorRetryAfter}
	}
	end, named, err := ref.Expiry(stored.Body)
	if err != nil {
		// the vendor's answer is no item of its kind: nothing of it is kept or served
		self.metrics.fetches.Add(1, vendor, computeCollateralFetchUnusable)
		return nil, &ComputeRefusal{Code: ComputeRefusalUnavailable, RetryAfter: self.settings.VendorRetryAfter}
	}
	self.metrics.fetches.Add(1, vendor, computeCollateralFetchOk)
	ttl := self.settings.ItemMaxLifetime
	if named {
		ttl = min(ttl, end.Sub(self.engine.clock.Now()))
	}
	if ttl <= 0 {
		// past its own end already: answered once, kept not at all
		return stored, nil
	}
	if err := self.store(ctx, ref, stored, ttl); err != nil {
		// the answer stands; the next request fetches again
		self.engine.log.V(1).Info("[compute] a collateral item was not stored")
	}
	return stored, nil
}

// Writes stored under ref's key for ttl.
func (self *computeCollateralCache) store(ctx context.Context, ref *sidecar.AttestCollateralRef, stored *computeCollateralStored, ttl time.Duration) error {
	value, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	sum := ref.Sha256()
	key := ComputeCollateralRedisKey(sum)
	redis, err := self.engine.MainRedis(key)
	if err != nil {
		return err
	}
	barrierKey := hex.EncodeToString(sum[:])
	testHookBarrier(BarrierComputeCollateralStoreBefore, barrierKey)
	defer testHookBarrier(BarrierComputeCollateralStoreAfter, barrierKey)
	if err := redis.Set(ctx, key, value, ttl); err != nil {
		return errors.New("the store did not answer")
	}
	return nil
}
