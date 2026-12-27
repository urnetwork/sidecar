// The remote catalog at the broker (DESIGN-COMPUTE §6.3's sources and version rows, §4.5, §9.6, §14.3, §14.5; R-INFER-1,
// R-INFER-8, D-INFER-1, D-INFER-5; INFER-M12-01):
//
//	compute_provider_prices   hourly, on taskworker: each enabled provider's catalog read through its adapter and
//	                          stored (PROV's computeProviderReadPrices); then a full rebuild where the last one is
//	                          CatalogRebuildInterval old or none stands, whatever was pruned since, a provider whose
//	                          read failed keeping the models and prices it had, for CatalogStandingMaxAge from its last
//	                          good read; else a prune that takes out at once a model
//	                          whose cost passed its price or whose provider stopped offering it (§4.5), published as a
//	                          new version where anything changed; each direct provider's costliest worst case
//	                          recomputed and published (ComputeDirectExposure); and once a month, for each TEE seller
//	                          whose bill the deployment reads, each TEE model's cached price checked against the bill,
//	                          a confirmed billed price rebuilding the catalog at once (D-CACHE-25,
//	                          broker_cached_price_check.go)
//	GET compute/v1/catalog    the current version filtered by the current TEE policy and production gates, with the
//	                          broker's clock
//	computeCatalogAt          what the authorize and infer routes take a request's version from: the current one, or
//	                          the one before it for CatalogPreviousGrace after a newer one is published, else
//	                          catalog_stale, so a modified client cannot keep an old price (§6.3)
//
// A build: each enabled, gated inference provider's models, named <provider>-<model>-<effort> by §6.3's normalization
// over the provider's whole id list (sidecar.InferNormalizeModelId), or over the names its adapter gives beside ids that
// name no model (ComputeProviderModel.Name); two ids that still give one name keep the one the
// broker's newest verified policy names (§5.4), else neither; a TEE model needs a current policy pin and a live
// profile, under a production policy its provider's production gate passing (broker_catalog_eligibility.go), and an
// offer from its adapter at the isolation the signed label promises, and takes its label and serving-code disclosure
// from that policy; the efforts, limits, tools, modalities and license as the adapter read them; the three prices per
// million tokens BAL's price function makes of the provider's gamma price at the read's gamma value (the 1.20 markup,
// rounded up to $0.001); a price that varies by request listed at the most it charges, as the adapter reads it (§6.3);
// each model's prompt cache as its adapter documents it, a write's price at each lifetime made by the same function
// (DESIGN-SECOND-PASS.md entry 25 §50.11, D-CACHE-16), pruned as the three prices are where a write's cost passes what
// the entry charges a write, and counted in the worst case where a write costs more than input; a TEE model's cached
// price the seller's bill confirmed (D-CACHE-25) in place of its listed one, carried from version to version while the
// seller's listed input and cached prices stand as they were confirmed against, and never above its input price;
// "serving code measured: no" where §4.5 says so; and a direct model's host, receiver and target as its adapter would
// sign for them, which a device holds equal to its own policy's. The result holds to the device's own rules
// (sidecar.InferCatalogAnswerEntries): an entry that is not whole is left out, and a build in which two entries share a
// name publishes nothing. ENC's shapes and SRCH's search ids join as sections, each built by its area's own builder
// (computeCatalogRegisterSection); the shapes, which a launch takes at the price listed, follow every hour's reads
// (computeCatalogRegisterHourlySection).
//
// Each version is a compute_catalog_version row (MG-C2, INFER's part; compute-plan-catalog-versions, QD-1237): public
// prices and no user data, under compute-7, so every broker instance answers alike, and the version a request was
// admitted under prices its charge (§9.6). The catalog is unsigned and decides nothing about who reads a prompt (R1-14):
// the policy does, on the device and at the broker's authorize. The route writes no requester content into a log
// (IC-13): its line is its route, status and latency.
//
// The cache, the store and the job are safe for concurrent use; the build is a function.

package computeservice

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/bits"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// One gamma's units (§10.2): a price in nano-gamma at a gamma worth GammaNanoUsd is that price × GammaNanoUsd / 10^9
// nano-USD.
const computeNanoGammaPerGamma = 1_000_000_000

// Omission reasons that keep provider and model identifiers out of the log.
const (
	computeCatalogTeePolicyReason   = "a TEE model lacks current verified catalog coverage"
	computeCatalogDirectTeeReason   = "a direct model conflicts with a verified TEE provider"
	computeCatalogTeeNameReason     = "a provider model was omitted during catalog name validation"
	computeCatalogAdapterKindReason = "a catalog model changed kind at its provider"
)

// The gauge the monitor's compute-direct-worst-case-rise reads (server/monitor's SIGNALS.md §33.2), by provider slug.
const computeDirectWorstCaseMetric = "urnetwork_compute_direct_worst_case_nano_usd"

// The efforts in §6.3's order, which a model's default is the nearest to medium of.
var computeCatalogEffortOrder = []sidecar.InferEffort{
	sidecar.InferEffortOff, sidecar.InferEffortMinimal, sidecar.InferEffortLow, sidecar.InferEffortMedium,
	sidecar.InferEffortHigh, sidecar.InferEffortXhigh, sidecar.InferEffortMax,
}

var (
	// Another broker or job published the version this one was about to.
	ErrComputeCatalogRace = errors.New("another publish took the catalog version")
	// A build the catalog's rules refuse: entries whose names collide, more models than the format takes, a version
	// past its bound.
	errComputeCatalogBuild = errors.New("catalog build refused")
)

// One published version of the catalog (§6.3).
type ComputeCatalogVersion struct {
	Version       uint64
	PublishedTime time.Time
	// The answer as published, its broker_time_ms zero: the route answers it with the broker's clock set.
	Answer *protocol.InferCatalogAnswer
	// Each direct provider's costliest worst case as of ExposureTime, which BAL's exposure rule reads (§9.7).
	Exposures    []*ComputeDirectExposure
	ExposureTime time.Time
}

// A direct provider's costliest worst case (§6.6, §9.7): over the provider's whole model list as its hourly read gave
// it, the largest context window times the input price plus maximum output times the output price, at the network's
// prices, so the exposure rule holds every open direct call of a network to it.
type ComputeDirectExposure struct {
	Provider ComputeProviderId `json:"provider"`
	// The provider's own id of the model that costs it, and the worst case in nano-USD.
	ModelId          string `json:"model_id"`
	WorstCaseNanoUsd int64  `json:"worst_case_nano_usd"`
}

// The newest direct exposures of version, by provider; nil for a provider it names none of.
func (self *ComputeCatalogVersion) Exposure(provider ComputeProviderId) *ComputeDirectExposure {
	for _, exposure := range self.Exposures {
		if exposure.Provider == provider {
			return exposure
		}
	}
	return nil
}

// Where versions are kept: compute_catalog_version, or a test's. Safe for concurrent use.
type computeCatalogVersionStore interface {
	// The newest count versions, newest first; none where none was published.
	Newest(ctx context.Context, count int) ([]*ComputeCatalogVersion, error)
	// Publishes version, whose number must be one past the newest: ErrComputeCatalogRace where another took it.
	Publish(ctx context.Context, version *ComputeCatalogVersion) error
	// Sets version's exposures as of at.
	SetExposure(ctx context.Context, version uint64, exposures []*ComputeDirectExposure, at time.Time) error
}

// compute_catalog_version over a database, which must link MG-C2: on one without its table every call fails, never
// answers. The job and the engine's cache read and write through it; server's private-stack test runs its SQL.
type ComputeCatalogStore struct {
	db       operator.Db
	settings *ComputeBrokerSettings
}

// A store over db, its bounds from settings (nil: DefaultComputeBrokerSettings).
func NewComputeCatalogStore(db operator.Db, settings *ComputeBrokerSettings) *ComputeCatalogStore {
	if settings == nil {
		settings = DefaultComputeBrokerSettings()
	}
	return &ComputeCatalogStore{db: db, settings: settings}
}

// See computeCatalogVersionStore.
func (self *ComputeCatalogStore) Newest(ctx context.Context, count int) ([]*ComputeCatalogVersion, error) {
	if self.db == nil {
		return nil, errors.New("compute catalog: no database")
	}
	versions := []*ComputeCatalogVersion{}
	err := self.db.Db(ctx, func(conn operator.DbConn) error {
		versions = versions[:0]
		rows, err := conn.Query(ctx, `
			SELECT version, published_time, answer, answer_sha256, exposure, exposure_time
			FROM compute_catalog_version
			ORDER BY version DESC
			LIMIT $1
		`, count)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var version int64
			var publishedTime, exposureTime time.Time
			var answerBytes, answerSha256, exposureJson []byte
			if err := rows.Scan(&version, &publishedTime, &answerBytes, &answerSha256, &exposureJson, &exposureTime); err != nil {
				return err
			}
			parsed, err := computeCatalogParseRow(uint64(version), publishedTime, answerBytes, answerSha256, exposureJson, exposureTime, self.settings)
			if err != nil {
				return err
			}
			versions = append(versions, parsed)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return versions, nil
}

// One stored row as a version: its answer whole, of its own number and hash, and its exposures.
func computeCatalogParseRow(version uint64, publishedTime time.Time, answerBytes []byte, answerSha256 []byte, exposureJson []byte, exposureTime time.Time, settings *ComputeBrokerSettings) (*ComputeCatalogVersion, error) {
	if settings.CatalogAnswerMaxByteCount < len(answerBytes) {
		return nil, fmt.Errorf("compute catalog: version %d is past %d bytes", version, settings.CatalogAnswerMaxByteCount)
	}
	sum := sha256.Sum256(answerBytes)
	if !slices.Equal(sum[:], answerSha256) {
		return nil, fmt.Errorf("compute catalog: version %d does not hash to its row", version)
	}
	answer := &protocol.InferCatalogAnswer{}
	if err := proto.Unmarshal(answerBytes, answer); err != nil || answer.GetVersion() != version {
		return nil, fmt.Errorf("compute catalog: version %d does not read as itself", version)
	}
	exposures := []*ComputeDirectExposure{}
	if err := json.Unmarshal(exposureJson, &exposures); err != nil {
		return nil, fmt.Errorf("compute catalog: version %d's exposures do not read", version)
	}
	return &ComputeCatalogVersion{
		Version:       version,
		PublishedTime: publishedTime.UTC(),
		Answer:        answer,
		Exposures:     exposures,
		ExposureTime:  exposureTime.UTC(),
	}, nil
}

// The answer's stored bytes, deterministic, its broker_time_ms zero.
func computeCatalogAnswerBytes(answer *protocol.InferCatalogAnswer) ([]byte, error) {
	stored := proto.Clone(answer).(*protocol.InferCatalogAnswer)
	stored.BrokerTimeMs = 0
	return proto.MarshalOptions{Deterministic: true}.Marshal(stored)
}

// See computeCatalogVersionStore: one insert, which the version's primary key holds to one publisher.
func (self *ComputeCatalogStore) Publish(ctx context.Context, version *ComputeCatalogVersion) error {
	if self.db == nil {
		return errors.New("compute catalog: no database")
	}
	answerBytes, err := computeCatalogAnswerBytes(version.Answer)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(answerBytes)
	exposureJson, err := json.Marshal(version.Exposures)
	if err != nil {
		return err
	}
	if math.MaxInt64 < version.Version {
		return fmt.Errorf("compute catalog: version %d past a bigint", version.Version)
	}
	return self.db.Tx(ctx, func(tx operator.DbTx) error {
		result, err := tx.Exec(ctx, `
			INSERT INTO compute_catalog_version (version, published_time, answer, answer_sha256, exposure, exposure_time)
			SELECT $1::bigint, $2::timestamp, $3::bytea, $4::bytea, $5::jsonb, $6::timestamp
			WHERE COALESCE((SELECT MAX(version) FROM compute_catalog_version), 0) = $1::bigint - 1
			ON CONFLICT (version) DO NOTHING
		`, int64(version.Version), version.PublishedTime.UTC(), answerBytes, sum[:], exposureJson, version.ExposureTime.UTC())
		if err != nil {
			return err
		}
		if result.RowsAffected != 1 {
			return ErrComputeCatalogRace
		}
		return nil
	})
}

// See computeCatalogVersionStore.
func (self *ComputeCatalogStore) SetExposure(ctx context.Context, version uint64, exposures []*ComputeDirectExposure, at time.Time) error {
	if self.db == nil {
		return errors.New("compute catalog: no database")
	}
	exposureJson, err := json.Marshal(exposures)
	if err != nil {
		return err
	}
	return self.db.Tx(ctx, func(tx operator.DbTx) error {
		_, err := tx.Exec(ctx, `
			UPDATE compute_catalog_version SET exposure = $2::jsonb, exposure_time = $3::timestamp
			WHERE version = $1::bigint AND exposure_time <= $3::timestamp
		`, int64(version), exposureJson, at.UTC())
		return err
	})
}

// What a section builder reads: the hour's catalogs and the price rule.
type ComputeCatalogSectionArgs struct {
	// Each enabled provider's catalog as the hour's read checked it, nil for one whose read failed.
	Catalogs []*ComputeProviderCatalog
	// The enabled providers whose read failed: what the standing section lists of them stands, as their models do.
	Failed []ComputeProviderId
	// This section's bytes in the version standing before, nil for none.
	Standing []byte
	// The ledger's price rule (§9.6).
	Ledger *model.ComputeLedgerSettings
	Now    time.Time
}

// Builds one area's section of a version, its own message's bytes, from that area's file: ENC's shapes, SRCH's search
// ids. An error leaves the section out of the version, the models published regardless, and so does a nil body, which
// says there is nothing to list.
type ComputeCatalogSectionBuilder func(ctx context.Context, args *ComputeCatalogSectionArgs) ([]byte, error)

// One section's registration.
type computeCatalogSection struct {
	name  string
	build ComputeCatalogSectionBuilder
	// Built again at each hour's reads, not only by the day's full build (computeCatalogHourlySections).
	hourly bool
}

// The registered sections, in name order once built. Written only during the package's init.
var computeCatalogSections = []*computeCatalogSection{}

// Registers the catalog section name, from an init function in its area's own file. An empty name, a nil builder or a
// name registered twice is a build error, which panics.
func computeCatalogRegisterSection(name string, build ComputeCatalogSectionBuilder) {
	registered := slices.ContainsFunc(computeCatalogSections, func(section *computeCatalogSection) bool {
		return section.name == name
	})
	if name == "" || build == nil || registered {
		panic(fmt.Errorf("compute catalog section %q registered twice or without a builder", name))
	}
	computeCatalogSections = append(computeCatalogSections, &computeCatalogSection{name: name, build: build})
}

// Registers a section whose rows follow each hour's reads: what a seller no longer offers, or offers at another price,
// is gone from the list within the hour, since nobody can take it at the price listed.
func computeCatalogRegisterHourlySection(name string, build ComputeCatalogSectionBuilder) {
	computeCatalogRegisterSection(name, build)
	computeCatalogSections[len(computeCatalogSections)-1].hourly = true
}

// The bytes of the section name in answer, nil for none.
func computeCatalogSectionBody(answer *protocol.InferCatalogAnswer, name string) []byte {
	for _, section := range answer.GetSections() {
		if section.GetName() == name {
			return section.GetBody()
		}
	}
	return nil
}

// What a section's builder reads of args, for the section name.
func computeCatalogSectionArgs(args *computeCatalogBuildArgs, name string) *ComputeCatalogSectionArgs {
	sectionArgs := &ComputeCatalogSectionArgs{
		Catalogs: []*ComputeProviderCatalog{},
		Failed:   []ComputeProviderId{},
		Standing: computeCatalogSectionBody(args.Standing, name),
		Ledger:   args.Settings.ledger(),
		Now:      args.Now,
	}
	for _, read := range args.Reads {
		switch {
		case read == nil:
		case read.Catalog == nil:
			sectionArgs.Failed = append(sectionArgs.Failed, read.Provider)
		default:
			sectionArgs.Catalogs = append(sectionArgs.Catalogs, read.Catalog)
		}
	}
	return sectionArgs
}

// The sections a build takes, in name order.
func (self *computeCatalogBuildArgs) sections() []*computeCatalogSection {
	sections := self.Sections
	if sections == nil {
		sections = computeCatalogSections
	}
	sorted := slices.Clone(sections)
	sort.Slice(sorted, func(i int, j int) bool { return sorted[i].name < sorted[j].name })
	return sorted
}

// answer, a prune of the standing version, with each hourly section built from the hour's reads. Answers the sections
// whose bytes changed and the faults; a section that does not build stands as it is.
func computeCatalogHourlySections(ctx context.Context, answer *protocol.InferCatalogAnswer, args *computeCatalogBuildArgs) ([]string, []string) {
	changed := []string{}
	faults := []string{}
	for _, section := range args.sections() {
		if !section.hourly {
			continue
		}
		body, err := section.build(ctx, computeCatalogSectionArgs(args, section.name))
		if err != nil {
			faults = append(faults, fmt.Sprintf("the %s section did not build: %s", section.name, err))
			continue
		}
		if bytes.Equal(body, computeCatalogSectionBody(answer, section.name)) {
			continue
		}
		changed = append(changed, section.name)
		answer.Sections = slices.DeleteFunc(answer.Sections, func(standing *protocol.InferCatalogSection) bool {
			return standing.GetName() == section.name
		})
		if body != nil {
			answer.Sections = append(answer.Sections, &protocol.InferCatalogSection{Name: section.name, Body: body})
			slices.SortFunc(answer.Sections, func(a *protocol.InferCatalogSection, b *protocol.InferCatalogSection) int {
				return strings.Compare(a.GetName(), b.GetName())
			})
		}
	}
	return changed, faults
}

// What a build reads.
type computeCatalogBuildArgs struct {
	// The hour's reads, the failed ones among them.
	Reads []*computeProviderCatalogRead
	// What the build judges TEE rows by: the broker's newest compute policy, verified where its TEE rows need it, which
	// also names one of two colliding ids, each production gate's answer, and the clock read after all of them, which
	// evaluates the policy's, its profiles' and the gates' expiries. nil judges by no policy.
	Policy *computeCatalogPolicyView
	// A direct model's target as its adapter would sign for it, nil where it has none; nil for no adapter.
	DirectTarget func(provider ComputeProviderId, model string) *ComputeDirectTarget
	// The sections, nil for the registered ones.
	Sections []*computeCatalogSection
	// Each TEE model's cached price the seller's bill confirmed (D-CACHE-25, broker_cached_price_check.go), by seller
	// and its own id: the current version's, with the month's check's new ones over them. nil confirms none.
	CachedChecks map[computeCatalogCachedKey]*computeCatalogCachedCheck
	// The version standing before the build, whose models stand for a provider whose catalog didn't read. nil for none.
	Standing      *protocol.InferCatalogAnswer
	Settings      *ComputeBrokerSettings
	InferSettings *sidecar.InferSettings
	Log           sidecar.Logger
	Now           time.Time
}

// A price in nano-gamma per unit at a gamma worth gammaNanoUsd, in nano-USD, rounded up: what URnetwork pays for the
// unit at the read.
func computeNanoGammaToNanoUsd(nanoGamma int64, gammaNanoUsd int64) (int64, error) {
	if nanoGamma < 0 || gammaNanoUsd < 0 {
		return 0, fmt.Errorf("%w: a negative price or gamma", model.ErrComputePrice)
	}
	hi, lo := bits.Mul64(uint64(nanoGamma), uint64(gammaNanoUsd))
	if computeNanoGammaPerGamma <= hi {
		return 0, fmt.Errorf("%w: past int64", model.ErrComputePrice)
	}
	quotient, remainder := bits.Div64(hi, lo, computeNanoGammaPerGamma)
	if remainder != 0 {
		quotient += 1
	}
	if math.MaxInt64 < quotient {
		return 0, fmt.Errorf("%w: past int64", model.ErrComputePrice)
	}
	return int64(quotient), nil
}

// A model's three network prices per million tokens (§9.6): the provider's price at the read's gamma value, times the
// markup, rounded up to the token step.
func computeCatalogRetailPrices(providerModel *ComputeProviderModel, gammaNanoUsd int64, ledger *model.ComputeLedgerSettings) (input int64, output int64, cached int64, err error) {
	retail := func(nanoGamma int64) (int64, error) {
		cost, err := computeNanoGammaToNanoUsd(nanoGamma, gammaNanoUsd)
		if err != nil {
			return 0, err
		}
		return model.ComputeRetailPrice(ledger, model.ComputePriceClassTokens, cost)
	}
	if input, err = retail(providerModel.InputNanoGammaPerMillion); err != nil {
		return
	}
	if output, err = retail(providerModel.OutputNanoGammaPerMillion); err != nil {
		return
	}
	cached, err = retail(providerModel.CachedInputNanoGammaPerMillion)
	return
}

// A model's three costs per million tokens at the read, in nano-USD, before the markup.
func computeCatalogCosts(providerModel *ComputeProviderModel, gammaNanoUsd int64) (input int64, output int64, cached int64, err error) {
	if input, err = computeNanoGammaToNanoUsd(providerModel.InputNanoGammaPerMillion, gammaNanoUsd); err != nil {
		return
	}
	if output, err = computeNanoGammaToNanoUsd(providerModel.OutputNanoGammaPerMillion, gammaNanoUsd); err != nil {
		return
	}
	cached, err = computeNanoGammaToNanoUsd(providerModel.CachedInputNanoGammaPerMillion, gammaNanoUsd)
	return
}

// A model's prompt cache as the catalog lists it (DESIGN-SECOND-PASS.md entry 25 §50.11, D-CACHE-16): its facts as the
// provider documents them, and each lifetime's write price the provider's at the read's gamma value times the markup,
// rounded up to the token step, as every other price (§9.6); a write the provider prices at nothing stays 0, charged as
// plain input. Nil for nil.
func computeCatalogRetailCache(cache *ComputeProviderCache, gammaNanoUsd int64, ledger *model.ComputeLedgerSettings) (*protocol.InferCatalogCache, error) {
	if cache == nil {
		return nil, nil
	}
	listed := &protocol.InferCatalogCache{
		Mode:            cache.Mode.Proto(),
		MinPrefixTokens: cache.MinPrefixTokens,
		StepTokens:      cache.StepTokens,
		Lifetimes:       make([]*protocol.InferCatalogCacheLifetime, 0, len(cache.Lifetimes)),
		ReadRenews:      cache.ReadRenews,
		RoutingKey:      cache.RoutingKey.Proto(),
		HonorsSalt:      cache.HonorsSalt,
		Affinity:        cache.Affinity.Proto(),
		ReportsCached:   cache.ReportsCached,
		BillsCached:     cache.BillsCached,
	}
	for _, lifetime := range cache.Lifetimes {
		if lifetime == nil {
			return nil, fmt.Errorf("%w: a cache lifetime missing", model.ErrComputePrice)
		}
		cost, err := computeNanoGammaToNanoUsd(lifetime.WriteNanoGammaPerMillion, gammaNanoUsd)
		if err != nil {
			return nil, err
		}
		write, err := model.ComputeRetailPrice(ledger, model.ComputePriceClassTokens, cost)
		if err != nil {
			return nil, err
		}
		listed.Lifetimes = append(listed.Lifetimes, &protocol.InferCatalogCacheLifetime{Seconds: lifetime.Seconds, WriteNanoUsdPerMillion: write})
	}
	return listed, nil
}

// What a cache write costs URnetwork per million tokens at the read, in nano-USD before the markup, at the shorter
// lifetime and the longer one (QD-1884's two, as sidecar.InferRemoteCache.WritePrices maps them): the input's cost where
// the provider prices that lifetime's write at nothing or lists no such lifetime, since its bill then counts the write
// as input.
func computeCatalogCacheWriteCosts(providerModel *ComputeProviderModel, gammaNanoUsd int64) (short int64, long int64, err error) {
	input, err := computeNanoGammaToNanoUsd(providerModel.InputNanoGammaPerMillion, gammaNanoUsd)
	if err != nil {
		return 0, 0, err
	}
	short, long = input, input
	cache := providerModel.Cache
	if cache == nil || len(cache.Lifetimes) == 0 {
		return short, long, nil
	}
	cost := func(lifetime *ComputeProviderCacheLifetime) (int64, error) {
		if lifetime == nil || lifetime.WriteNanoGammaPerMillion == 0 {
			return input, nil
		}
		return computeNanoGammaToNanoUsd(lifetime.WriteNanoGammaPerMillion, gammaNanoUsd)
	}
	if short, err = cost(cache.Lifetimes[0]); err != nil {
		return 0, 0, err
	}
	if 1 < len(cache.Lifetimes) {
		long, err = cost(cache.Lifetimes[len(cache.Lifetimes)-1])
	}
	return short, long, err
}

// What a listed model charges a cache write per million tokens, in nano-USD, at the shorter lifetime and the longer one:
// its write price at each, or its input price where it lists none, as a charge prices it (computeDirectUsageCharge).
func computeCatalogWritePrices(entry *protocol.InferCatalogModel) (short int64, long int64) {
	short, long = sidecar.InferCatalogCacheWritePrices(entry.GetCache())
	if short == 0 {
		short = entry.GetInputNanoUsdPerMillion()
	}
	if long == 0 {
		long = entry.GetInputNanoUsdPerMillion()
	}
	return short, long
}

// The most a listed model charges a token of input, in nano-USD per million: its input price, or a cache write's where
// that is higher (§9.7's worst case, entry 25 §50.11), since a call may write its whole context to the cache.
func computeCatalogWorstInputPrice(entry *protocol.InferCatalogModel) int64 {
	short, long := computeCatalogWritePrices(entry)
	return max(entry.GetInputNanoUsdPerMillion(), short, long)
}

// The effort an alias asking none runs at: medium where the model takes it, else the nearest to it it takes, the lower
// of two as near (Q-INFER-5's model default, which no adapter names).
func computeCatalogDefaultEffort(efforts []sidecar.InferEffort) sidecar.InferEffort {
	medium := slices.Index(computeCatalogEffortOrder, sidecar.InferEffortMedium)
	best := sidecar.InferEffort("")
	bestDistance := len(computeCatalogEffortOrder)
	for _, effort := range efforts {
		index := slices.Index(computeCatalogEffortOrder, effort)
		if index < 0 {
			continue
		}
		distance := index - medium
		if distance < 0 {
			distance = -distance
		}
		if distance < bestDistance || (distance == bestDistance && index < slices.Index(computeCatalogEffortOrder, best)) {
			best = effort
			bestDistance = distance
		}
	}
	return best
}

// The ids of one provider's models the build names, by the model part each makes: §6.3's normalization over the
// provider's whole list, of a model's public name where its id is none, and of two that make one part, the one the
// policy names, else neither.
func computeCatalogModelParts(provider ComputeProviderId, catalog *ComputeProviderCatalog, args *computeCatalogBuildArgs, knownTeeProvider bool) (map[string]*ComputeProviderModel, []string, error) {
	ids := make([]*sidecar.InferProviderModel, 0, len(catalog.Models))
	for _, providerModel := range catalog.Models {
		ids = append(ids, &sidecar.InferProviderModel{Id: cmp.Or(providerModel.Name, providerModel.ModelId), Label: providerModel.Label})
	}
	normalized, err := sidecar.InferNormalizeModelId(string(provider), ids, args.InferSettings)
	if err != nil {
		return nil, nil, err
	}
	// the id the policy names for a model part, empty for none
	policyId := func(part string) string {
		if args.Policy == nil || args.Policy.given == nil {
			return ""
		}
		policy := args.Policy.given
		if teeProvider := policy.Provider(string(provider)); teeProvider != nil {
			return teeProvider.ProviderModelId(part)
		}
		if direct := policy.DirectProvider(string(provider)); direct != nil {
			if directModel := direct.Model(part); directModel != nil {
				return directModel.ProviderModelId
			}
		}
		return ""
	}
	// A mixed collision can expose a TEE model's name through the Direct row's diagnostic.
	teeCollisionParts := map[string]struct{}{}
	for i, result := range normalized {
		if result.Collides && catalog.Models[i].Label != sidecar.ComputeLabelNone {
			teeCollisionParts[result.Model] = struct{}{}
		}
	}
	parts := map[string]*ComputeProviderModel{}
	faults := []string{}
	for i, result := range normalized {
		providerModel := catalog.Models[i]
		if result.Refused == "" && (!result.Collides || policyId(result.Model) == providerModel.ModelId) {
			parts[result.Model] = providerModel
			continue
		}
		_, teeCollision := teeCollisionParts[result.Model]
		switch {
		case knownTeeProvider || providerModel.Label != sidecar.ComputeLabelNone || teeCollision:
			faults = append(faults, computeCatalogTeeNameReason)
		case result.Refused != "":
			faults = append(faults, fmt.Sprintf("%s's id %q: %s", provider, providerModel.ModelId, result.Refused))
		default:
			faults = append(faults, fmt.Sprintf("%s's id %q collides as %s, and the policy names another", provider, providerModel.ModelId, result.Model))
		}
	}
	return parts, faults, nil
}

// The job and engine take immutable policies from their trusted callbacks. The verifier attaches the signature.
func computeCatalogVerifiedPolicy(policy *sidecar.ComputePolicy) *sidecar.ComputePolicy {
	if policy == nil || len(policy.Signature()) == 0 {
		return nil
	}
	return policy
}

// Whether a provider's model, as its adapter offers it now, keeps the isolation label promises (§4.3): any TEE label
// for AP; for A1, A1 or A2 with the serving code that reads plaintext measured. A provider offering less than the
// signed label is a mislabeled row, left out rather than shown at the lower label, since the policy, not the adapter,
// names the label a person sees.
func computeCatalogTeeIsolationHolds(label sidecar.ComputeLabel, providerModel *ComputeProviderModel) bool {
	if !providerModel.Label.Tee() || !providerModel.Label.Meets(label) {
		return false
	}
	return label != sidecar.ComputeLabelA1 || !providerModel.ServingCodeUnmeasured
}

// The models one provider's read gives the catalog, each as the build writes it.
func computeCatalogProviderModels(read *computeProviderCatalogRead, args *computeCatalogBuildArgs, view *computeCatalogPolicyView) ([]*protocol.InferCatalogModel, []string) {
	catalog := read.Catalog
	teeProvider := view.teeProvider(read.Provider)
	parts, faults, err := computeCatalogModelParts(read.Provider, catalog, args, teeProvider != nil)
	if err != nil {
		if teeProvider != nil || slices.ContainsFunc(catalog.Models, func(model *ComputeProviderModel) bool {
			return model.Label != sidecar.ComputeLabelNone
		}) {
			return nil, []string{computeCatalogTeeNameReason}
		}
		return nil, []string{fmt.Sprintf("%s's ids do not normalize: %s", read.Provider, err)}
	}
	ledger := args.Settings.ledger()
	models := []*protocol.InferCatalogModel{}
	for _, part := range slices.Sorted(maps.Keys(parts)) {
		providerModel := parts[part]
		kind := protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE
		label := providerModel.Label
		if label == sidecar.ComputeLabelNone {
			if teeProvider != nil {
				faults = append(faults, computeCatalogDirectTeeReason)
				continue
			}
			kind = protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT
		} else {
			signed, reason := view.teeLabel(teeProvider, part, providerModel.ModelId)
			if signed == "" {
				faults = append(faults, reason)
				continue
			}
			if !computeCatalogTeeIsolationHolds(signed, providerModel) {
				faults = append(faults, computeCatalogTeeIsolationReason)
				continue
			}
			label = signed
		}
		input, output, cached, err := computeCatalogRetailPrices(providerModel, catalog.GammaNanoUsd, ledger)
		if err != nil {
			faults = append(faults, fmt.Sprintf("%s's %s does not price: %s", read.Provider, part, err))
			continue
		}
		if input <= 0 || output <= 0 {
			// a price the provider left out reads as 0, which would serve the model free
			faults = append(faults, fmt.Sprintf("%s's %s has no price", read.Provider, part))
			continue
		}
		cache, err := computeCatalogRetailCache(providerModel.Cache, catalog.GammaNanoUsd, ledger)
		if err != nil {
			faults = append(faults, fmt.Sprintf("%s's %s's cache does not price: %s", read.Provider, part, err))
			continue
		}
		// a TEE model's cached price follows the seller's bill once the monthly check confirms it (D-CACHE-25)
		var cachedCheck *protocol.InferCatalogCachedPriceCheck
		if kind == protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE {
			key := computeCatalogCachedKey{provider: read.Provider, providerModelId: providerModel.ModelId}
			cached, cachedCheck = args.CachedChecks[key].apply(input, cached)
		}
		efforts := make([]string, len(providerModel.Efforts))
		for i, effort := range providerModel.Efforts {
			efforts[i] = string(effort)
		}
		modalities := make([]string, len(providerModel.Modalities))
		for i, modality := range providerModel.Modalities {
			modalities[i] = string(modality)
		}
		entry := &protocol.InferCatalogModel{
			Provider:                     string(read.Provider),
			Model:                        part,
			Kind:                         kind,
			Label:                        string(label),
			Efforts:                      efforts,
			DefaultEffort:                string(computeCatalogDefaultEffort(providerModel.Efforts)),
			ContextWindow:                providerModel.ContextWindow,
			MaxOutput:                    providerModel.MaxOutput,
			Tools:                        providerModel.Tools,
			StructuredOutput:             providerModel.StructuredOutput,
			Modalities:                   modalities,
			License:                      providerModel.License,
			ProviderModelId:              providerModel.ModelId,
			InputNanoUsdPerMillion:       input,
			OutputNanoUsdPerMillion:      output,
			CachedInputNanoUsdPerMillion: cached,
			PriceVaries:                  providerModel.PriceVaries,
			ServingCodeUnmeasured:        label == sidecar.ComputeLabelAp,
			Cache:                        cache,
			CachedPriceCheck:             cachedCheck,
			Unavailable: computeCatalogInstances(kind, providerModel,
				computeCatalogStoodUnavailable(args.Standing, read.Provider, providerModel.ModelId), args.Settings.CatalogModelMinInstanceCount),
		}
		computeCatalogClaims(entry, providerModel, teeProvider, catalog.GammaNanoUsd, args)
		if kind == protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT && args.DirectTarget != nil {
			if target := args.DirectTarget(read.Provider, part); target != nil {
				entry.Host = target.Host
				entry.ReceiverHotkey = target.ReceiverHotkey
				entry.Targets = []*protocol.InferCatalogTarget{{Method: target.Method, Path: target.Path}}
			}
		}
		models = append(models, entry)
	}
	return models, faults
}

// The current version's models of a provider whose catalog didn't read this hour, at the prices they stand at, held to
// the policy as a prune holds them (§4.7: its last read stands). None where no version stands, or where its last good
// read is unknown or older than CatalogStandingMaxAge.
func computeCatalogStandingModels(read *computeProviderCatalogRead, args *computeCatalogBuildArgs) []*protocol.InferCatalogModel {
	if args.Standing == nil || !read.stands(args.Settings.CatalogStandingMaxAge, args.Now) {
		return nil
	}
	standing := &protocol.InferCatalogAnswer{}
	for _, catalogModel := range args.Standing.GetModels() {
		if ComputeProviderId(catalogModel.GetProvider()) == read.Provider {
			standing.Models = append(standing.Models, catalogModel)
		}
	}
	kept, _, _ := computeCatalogPrune(standing, []*computeProviderCatalogRead{read}, args)
	return kept.GetModels()
}

// A full build (§6.3): every enabled provider's models, held to the device's rules, and the sections. A provider whose
// catalog didn't read keeps the models the current version lists. Answers the
// answer, its version unset, and the faults of what it left out.
func computeCatalogBuild(ctx context.Context, args *computeCatalogBuildArgs) (*protocol.InferCatalogAnswer, []string, error) {
	answer := &protocol.InferCatalogAnswer{
		PublishedMs: args.Now.UnixMilli(),
		Models:      []*protocol.InferCatalogModel{},
		Sections:    []*protocol.InferCatalogSection{},
	}
	faults := []string{}
	view := args.view()
	for _, read := range args.Reads {
		if read == nil {
			continue
		}
		if read.Catalog == nil {
			answer.Models = append(answer.Models, computeCatalogStandingModels(read, args)...)
			continue
		}
		if kind, _ := ComputeProviderKindOf(read.Provider); kind != ComputeProviderKindInference {
			continue
		}
		models, modelFaults := computeCatalogProviderModels(read, args, view)
		answer.Models = append(answer.Models, models...)
		faults = append(faults, modelFaults...)
	}
	for _, section := range args.sections() {
		body, err := section.build(ctx, computeCatalogSectionArgs(args, section.name))
		if err != nil {
			faults = append(faults, fmt.Sprintf("the %s section did not build: %s", section.name, err))
			continue
		}
		if body == nil {
			continue
		}
		answer.Sections = append(answer.Sections, &protocol.InferCatalogSection{Name: section.name, Body: body})
	}
	kept, keptFaults, err := computeCatalogHold(answer, args.Settings, args.InferSettings)
	return kept, append(faults, keptFaults...), err
}

// answer held to the device's rules: each entry the device would leave out taken out, and refused whole where two
// share a name, it lists more models than CatalogModelMaxCount, or its bytes pass CatalogAnswerMaxByteCount.
func computeCatalogHold(answer *protocol.InferCatalogAnswer, settings *ComputeBrokerSettings, inferSettings *sidecar.InferSettings) (*protocol.InferCatalogAnswer, []string, error) {
	if settings.CatalogModelMaxCount < len(answer.Models) {
		return nil, nil, fmt.Errorf("%w: %d models, past %d", errComputeCatalogBuild, len(answer.Models), settings.CatalogModelMaxCount)
	}
	entries, faults, err := sidecar.InferCatalogAnswerEntries(answer, inferSettings)
	if err != nil {
		return nil, faults, fmt.Errorf("%w: %w", errComputeCatalogBuild, err)
	}
	kept := proto.Clone(answer).(*protocol.InferCatalogAnswer)
	kept.Models = make([]*protocol.InferCatalogModel, 0, len(entries))
	for _, entry := range entries {
		kept.Models = append(kept.Models, entry.Model)
	}
	answerBytes, err := computeCatalogAnswerBytes(kept)
	if err != nil {
		return nil, faults, err
	}
	if settings.CatalogAnswerMaxByteCount < len(answerBytes) {
		return nil, faults, fmt.Errorf("%w: %d bytes, past %d", errComputeCatalogBuild, len(answerBytes), settings.CatalogAnswerMaxByteCount)
	}
	return kept, faults, nil
}

// The current version pruned by the hour's reads (§4.5): a model whose provider's read succeeded and no longer offers
// it, whose provider is no longer enabled and gated, whose TEE policy coverage or adapter kind changed, or whose cost at
// the read passed any of its three prices, taken out at once. A failed read keeps otherwise eligible models at their
// last read, for CatalogStandingMaxAge from it.
func computeCatalogPrune(current *protocol.InferCatalogAnswer, reads []*computeProviderCatalogRead, args *computeCatalogBuildArgs) (*protocol.InferCatalogAnswer, []string, bool) {
	readsByProvider := map[ComputeProviderId]*computeProviderCatalogRead{}
	for _, read := range reads {
		if read != nil {
			readsByProvider[read.Provider] = read
		}
	}
	pruned := proto.Clone(current).(*protocol.InferCatalogAnswer)
	pruned.Models = []*protocol.InferCatalogModel{}
	reasons := []string{}
	view := args.view()
	for _, catalogModel := range current.GetModels() {
		provider := ComputeProviderId(catalogModel.GetProvider())
		read, enabled := readsByProvider[provider]
		if !enabled {
			reasons = append(reasons, fmt.Sprintf("%s-%s: its provider is no longer enabled and gated", provider, catalogModel.GetModel()))
			continue
		}
		if reason := view.refusal(catalogModel); reason != "" {
			reasons = append(reasons, reason)
			continue
		}
		if read.Catalog == nil && !read.LastReadTime.IsZero() && !read.stands(args.Settings.CatalogStandingMaxAge, args.Now) {
			reasons = append(reasons, fmt.Sprintf("%s-%s: its provider has not answered since %s", provider, catalogModel.GetModel(), read.LastReadTime.UTC().Format(time.RFC3339)))
			continue
		}
		if read.Catalog == nil {
			if stale := computeCatalogStaleClaims(catalogModel, nil, nil, 0, args); stale != nil {
				catalogModel = stale
				reasons = append(reasons, computeCatalogClaimsReason)
			}
			pruned.Models = append(pruned.Models, catalogModel)
			continue
		}
		index := slices.IndexFunc(read.Catalog.Models, func(providerModel *ComputeProviderModel) bool {
			return providerModel.ModelId == catalogModel.GetProviderModelId()
		})
		if index < 0 {
			reasons = append(reasons, fmt.Sprintf("%s-%s: its provider no longer offers it", provider, catalogModel.GetModel()))
			continue
		}
		providerModel := read.Catalog.Models[index]
		kind := catalogModel.GetKind()
		if (kind == protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE && !providerModel.Label.Tee()) ||
			(kind == protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT && providerModel.Label != sidecar.ComputeLabelNone) {
			reasons = append(reasons, computeCatalogAdapterKindReason)
			continue
		}
		if kind == protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE &&
			!computeCatalogTeeIsolationHolds(sidecar.ComputeLabel(catalogModel.GetLabel()), providerModel) {
			reasons = append(reasons, computeCatalogTeeIsolationReason)
			continue
		}
		input, output, cached, err := computeCatalogCosts(providerModel, read.Catalog.GammaNanoUsd)
		var shortWrite, longWrite int64
		if err == nil {
			shortWrite, longWrite, err = computeCatalogCacheWriteCosts(providerModel, read.Catalog.GammaNanoUsd)
		}
		listedShortWrite, listedLongWrite := computeCatalogWritePrices(catalogModel)
		cachedHolds := cached <= catalogModel.GetCachedInputNanoUsdPerMillion() ||
			computeCatalogCachedCheckStands(catalogModel, providerModel, read.Catalog.GammaNanoUsd, args.Settings.ledger())
		if err != nil || catalogModel.GetInputNanoUsdPerMillion() < input || catalogModel.GetOutputNanoUsdPerMillion() < output ||
			!cachedHolds || listedShortWrite < shortWrite || listedLongWrite < longWrite {
			reasons = append(reasons, fmt.Sprintf("%s-%s: its cost passed its price", provider, catalogModel.GetModel()))
			continue
		}
		if stale := computeCatalogStaleClaims(catalogModel, providerModel, view.teeProvider(provider), read.Catalog.GammaNanoUsd, args); stale != nil {
			catalogModel = stale
			reasons = append(reasons, computeCatalogClaimsReason)
		}
		unavailable := computeCatalogInstances(kind, providerModel, catalogModel.GetUnavailable(), args.Settings.CatalogModelMinInstanceCount)
		if unavailable != catalogModel.GetUnavailable() {
			catalogModel = proto.Clone(catalogModel).(*protocol.InferCatalogModel)
			catalogModel.Unavailable = unavailable
			reasons = append(reasons, computeCatalogInstancesChange(catalogModel))
		}
		pruned.Models = append(pruned.Models, catalogModel)
	}
	return pruned, reasons, 0 < len(reasons)
}

// The hourly prune can keep a TEE model at a discount only while both the input and cached prices
// the bill confirmed still stand, as in the full build (D-CACHE-25).
func computeCatalogCachedCheckStands(catalogModel *protocol.InferCatalogModel, providerModel *ComputeProviderModel, gammaNanoUsd int64, ledger *model.ComputeLedgerSettings) bool {
	check := catalogModel.GetCachedPriceCheck()
	if check == nil || catalogModel.GetKind() != protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE {
		return false
	}
	input, _, listed, err := computeCatalogRetailPrices(providerModel, gammaNanoUsd, ledger)
	return err == nil && input == catalogModel.GetInputNanoUsdPerMillion() && listed == check.GetListedNanoUsdPerMillion()
}

// Each direct provider's costliest worst case over its whole list as the hour's reads gave it (§6.6, §9.7), at the
// network's prices, by provider slug order; a provider whose read failed has none.
func computeDirectExposures(reads []*computeProviderCatalogRead, ledger *model.ComputeLedgerSettings) []*ComputeDirectExposure {
	exposures := []*ComputeDirectExposure{}
	for _, read := range reads {
		if read == nil || read.Catalog == nil {
			continue
		}
		var costliest *ComputeDirectExposure
		for _, providerModel := range read.Catalog.Models {
			if providerModel.Label != sidecar.ComputeLabelNone {
				continue
			}
			input, output, cached, err := computeCatalogRetailPrices(providerModel, read.Catalog.GammaNanoUsd, ledger)
			if err != nil {
				continue
			}
			cache, err := computeCatalogRetailCache(providerModel.Cache, read.Catalog.GammaNanoUsd, ledger)
			if err != nil {
				continue
			}
			// a call may write its whole context to the cache, at a write's price where that passes the input's
			worstInput := computeCatalogWorstInputPrice(&protocol.InferCatalogModel{
				InputNanoUsdPerMillion: input, CachedInputNanoUsdPerMillion: cached, Cache: cache,
			})
			worstCase, err := model.ComputeWorstCase(providerModel.ContextWindow, providerModel.MaxOutput, worstInput, output)
			if err != nil {
				// a worst case past int64 is the most any exposure can be
				worstCase = math.MaxInt64
			}
			if costliest == nil || costliest.WorstCaseNanoUsd < worstCase {
				costliest = &ComputeDirectExposure{Provider: read.Provider, ModelId: providerModel.ModelId, WorstCaseNanoUsd: worstCase}
			}
		}
		if costliest != nil {
			exposures = append(exposures, costliest)
		}
	}
	sort.Slice(exposures, func(i int, j int) bool { return exposures[i].Provider < exposures[j].Provider })
	return exposures
}

// The newest versions an engine read, kept CatalogCacheMaxAge. Safe for concurrent use: readLock makes one read of the
// store at a time across its I/O, and stateLock guards what it kept.
type computeCatalogCache struct {
	engine *ComputeEngine

	readLock sync.Mutex

	stateLock sync.Mutex
	// the newest CatalogVersionsHeld, newest first
	versions []*ComputeCatalogVersion
	readTime time.Time
	read     bool

	// the production gates replies take TEE rows by, which SetCatalogTeeEligibility installs; nil for none
	eligibility atomic.Pointer[ComputeCatalogTeeEligibility]
}

// The engine's cache.
func newComputeCatalogCache(engine *ComputeEngine) *computeCatalogCache {
	return &computeCatalogCache{engine: engine}
}

// The store versions are read from: the deps' test store, else compute_catalog_version over the engine's Env.
func (self *computeCatalogCache) store() (computeCatalogVersionStore, error) {
	if self.engine.deps.testCatalogStore != nil {
		return self.engine.deps.testCatalogStore, nil
	}
	db, err := self.engine.Env().Db()
	if err != nil {
		return nil, err
	}
	return NewComputeCatalogStore(db, self.engine.brokerSettings()), nil
}

// The newest CatalogVersionsHeld versions, read again past CatalogCacheMaxAge, or where the newest held is older than
// atLeast.
func (self *computeCatalogCache) newest(ctx context.Context, atLeast uint64) ([]*ComputeCatalogVersion, error) {
	fresh := func() ([]*ComputeCatalogVersion, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		maxAge := self.engine.brokerSettings().CatalogCacheMaxAge
		if !self.read || maxAge <= 0 || maxAge <= self.engine.clock.Now().Sub(self.readTime) {
			return nil, false
		}
		if 0 < len(self.versions) && self.versions[0].Version < atLeast {
			return nil, false
		}
		return self.versions, true
	}
	if versions, ok := fresh(); ok {
		return versions, nil
	}
	self.readLock.Lock()
	defer self.readLock.Unlock()
	if versions, ok := fresh(); ok {
		return versions, nil
	}
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	readTime := self.engine.clock.Now()
	versions, err := store.Newest(ctx, self.engine.brokerSettings().CatalogVersionsHeld)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.versions = versions
	self.readTime = readTime
	self.read = true
	return versions, nil
}

// The broker's settings, the defaults where the engine's name none.
func (self *ComputeEngine) brokerSettings() *ComputeBrokerSettings {
	if self.settings.Broker == nil {
		return DefaultComputeBrokerSettings()
	}
	return self.settings.Broker
}

// The version a request names, for the authorize and infer routes (§6.3, §9.6): the current one, or the one before it
// until CatalogPreviousGrace after the current was published; catalog_stale for any other; unavailable where none
// can be read or none was published.
func (self *ComputeEngine) computeCatalogAt(ctx context.Context, version uint64) (*ComputeCatalogVersion, *ComputeRefusal) {
	versions, err := self.catalog.newest(ctx, version)
	if err != nil {
		return nil, NewComputeRefusal(ComputeRefusalUnavailable)
	}
	if len(versions) == 0 {
		return nil, NewComputeRefusal(ComputeRefusalUnavailable)
	}
	current := versions[0]
	if version == current.Version {
		return current, nil
	}
	grace := self.brokerSettings().CatalogPreviousGrace
	if 1 < len(versions) && version == versions[1].Version && 0 < grace &&
		self.clock.Now().Before(current.PublishedTime.Add(grace)) {
		return versions[1], nil
	}
	return nil, NewComputeRefusal(ComputeRefusalCatalogStale)
}

// GET /v1/catalog filters a copy of the current version, preserving the stored version for pricing; an empty catalog
// before any version is published.
func serveComputeCatalog(request *ComputeRequest) {
	engine := request.Engine()
	versions, err := engine.catalog.newest(request.Ctx, 0)
	if err != nil {
		request.Unavailable()
		return
	}
	if len(versions) == 0 {
		// nothing is for sale here yet, which is an answer and no fault: the device tells a person their other ways to a
		// model (sidecar's InferNoModel). Its version 0 names no selection, and every published one is newer.
		request.Reply(&protocol.InferCatalogAnswer{BrokerTimeMs: request.Now().UnixMilli()})
		return
	}
	answer := proto.Clone(versions[0].Answer).(*protocol.InferCatalogAnswer)
	view := computeCatalogReadPolicyView(request.Ctx, engine.deps.Policy, engine.catalog.teeEligibility(), request.Now)
	view.filter(answer)
	answer.BrokerTimeMs = view.now.UnixMilli()
	request.Reply(answer)
}

// Registers the catalog route.
func init() {
	registerComputeRoutes(map[string]ComputeHandler{
		ComputeRouteCatalog: serveComputeCatalog,
	})
}

// What compute_provider_prices' job is built over: what server's taskworker gives it.
type ComputeProviderPricesJobArgs struct {
	// The providers this deployment enables, with their gating (provider_registry.go).
	Registry *ComputeProviderRegistry
	// compute_provider, compute_provider_price and compute_catalog_version's database, which links MG-C2.
	Db operator.Db
	// The newest immutable policy verified under the deployment's trust roots (§5.4). TEE rows require it.
	Policy func() *sidecar.ComputePolicy
	// Policy with the reason where it answers none (sidecar.ComputePolicyFollower.Current), read in Policy's place. A
	// run that finds the policy unconfirmed at any of its reads fails and publishes nothing, since a policy that may
	// stand takes no model out. nil: Policy is always known.
	CurrentPolicy func() (*sidecar.ComputePolicy, error)
	// Under a production policy, until when each TEE provider it pins passes its production gate
	// (broker_catalog_eligibility.go). nil passes none, so a production policy lists no TEE row.
	TeeEligibility ComputeCatalogTeeEligibility
	// nil: DefaultComputeBrokerSettings.
	Settings *ComputeBrokerSettings
	// The name grammar's bounds, which the device reads at the same defaults. nil: sidecar.DefaultInferSettings.
	InferSettings *sidecar.InferSettings
	// The direct worst case's gauge. nil publishes none.
	Metrics sidecar.Metrics
	// nil: the wall clock.
	Clock sidecar.Clock
	// nil discards.
	Log sidecar.Logger
	// D-CACHE-25's monthly check of each TEE model's cached price against its seller's bill
	// (broker_cached_price_check.go). nil checks none: every TEE model stays at the cached price its seller's catalog
	// lists, but for a confirmation a published version already carries, which stands until it lapses.
	CachedPriceCheck *ComputeCachedPriceCheckArgs

	// A test's reads and store, in place of the registry's and the database's.
	testReadPrices func(ctx context.Context, now time.Time) ([]*computeProviderCatalogRead, error)
	testStore      computeCatalogVersionStore
	testSections   []*computeCatalogSection
}

// compute_provider_prices' run. See the file header. Safe for concurrent use, though its schedule runs one at a time.
type ComputeProviderPricesJob struct {
	args          *ComputeProviderPricesJobArgs
	settings      *ComputeBrokerSettings
	inferSettings *sidecar.InferSettings
	clock         sidecar.Clock
	log           sidecar.Logger
	worstCase     sidecar.MetricsGauge
	unavailable   sidecar.MetricsGauge
	readPrices    func(ctx context.Context, now time.Time) ([]*computeProviderCatalogRead, error)
	store         computeCatalogVersionStore
	cachedCheck   *ComputeCachedPriceCheck

	// Each provider's newest good read by this process, and a provider's stored reads for one it has none of. nil
	// storedReads knows of none.
	readTimeLock sync.Mutex
	readTimes    map[ComputeProviderId]time.Time
	storedReads  func(ctx context.Context, provider ComputeProviderId) ([]*ComputeProviderPriceRead, error)

	// cachedStateLock guards the cached-price check's state: for each seller, the newest month whose bill was read
	// (or that sends none), and the confirmations no published version carries yet. A process that restarts checks the
	// month once more, which changes nothing a version already carries.
	cachedStateLock sync.Mutex
	cachedChecked   map[ComputeProviderId]time.Time
	cachedConfirmed map[computeCatalogCachedKey]*computeCatalogCachedCheck
}

// A job over args: settings that do not validate refuse it.
func NewComputeProviderPricesJob(args *ComputeProviderPricesJobArgs) (*ComputeProviderPricesJob, error) {
	if args == nil {
		return nil, errors.New("compute_provider_prices: no args")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeBrokerSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	inferSettings := args.InferSettings
	if inferSettings == nil {
		inferSettings = sidecar.DefaultInferSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	log := args.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	self := &ComputeProviderPricesJob{
		args:          args,
		settings:      settings,
		inferSettings: inferSettings,
		clock:         clock,
		log:           log,
		readPrices:    args.testReadPrices,
		readTimes:     map[ComputeProviderId]time.Time{},
		store:         args.testStore,
	}
	if args.Metrics != nil {
		self.worstCase = args.Metrics.Gauge(computeDirectWorstCaseMetric, "a direct compute provider's costliest worst case, in nano-USD", "provider")
		self.unavailable = args.Metrics.Gauge(computeCatalogUnavailableMetric, "a compute provider's listed models that take no new work, too few instances serving them", "provider")
	}
	if args.CachedPriceCheck != nil {
		check, err := NewComputeCachedPriceCheck(args.CachedPriceCheck, settings.ledger())
		if err != nil {
			return nil, err
		}
		self.cachedCheck = check
		self.cachedChecked = map[ComputeProviderId]time.Time{}
		self.cachedConfirmed = map[computeCatalogCachedKey]*computeCatalogCachedCheck{}
	}
	if self.readPrices == nil {
		if args.Registry == nil || args.Db == nil {
			return nil, errors.New("compute_provider_prices: a registry and a database")
		}
		providerStore := NewComputeProviderStore(args.Db, args.Registry.Settings())
		self.readPrices = func(ctx context.Context, now time.Time) ([]*computeProviderCatalogRead, error) {
			return computeProviderReadPrices(ctx, args.Registry, providerStore, now)
		}
		self.storedReads = providerStore.LatestPriceReads
	}
	if self.store == nil {
		if args.Db == nil {
			return nil, errors.New("compute_provider_prices: a database")
		}
		self.store = NewComputeCatalogStore(args.Db, settings)
	}
	return self, nil
}

// Whether version, pruned from the one before it, took models out or their claims away, or took an hourly section's
// new rows, and did nothing else. A build
// that only did the same reads as a prune too: the next hour builds again and publishes the same models, a build.
func computeCatalogPruned(version *protocol.InferCatalogAnswer, before *protocol.InferCatalogAnswer) bool {
	type modelKey struct{ provider, providerModelId string }
	standing := map[modelKey]*protocol.InferCatalogModel{}
	for _, catalogModel := range before.GetModels() {
		standing[modelKey{catalogModel.GetProvider(), catalogModel.GetProviderModelId()}] = catalogModel
	}
	changed := len(version.GetModels()) != len(before.GetModels())
	for _, catalogModel := range version.GetModels() {
		stood := standing[modelKey{catalogModel.GetProvider(), catalogModel.GetProviderModelId()}]
		if stood == nil || stood.GetInputNanoUsdPerMillion() != catalogModel.GetInputNanoUsdPerMillion() ||
			stood.GetOutputNanoUsdPerMillion() != catalogModel.GetOutputNanoUsdPerMillion() ||
			stood.GetCachedInputNanoUsdPerMillion() != catalogModel.GetCachedInputNanoUsdPerMillion() ||
			!proto.Equal(stood.GetCache(), catalogModel.GetCache()) {
			return false
		}
		changed = changed || !proto.Equal(stood, catalogModel)
	}
	return changed || !slices.EqualFunc(version.GetSections(), before.GetSections(), func(a *protocol.InferCatalogSection, b *protocol.InferCatalogSection) bool {
		return proto.Equal(a, b)
	})
}

// Whether the day's rebuild is due: the last full build is CatalogRebuildInterval old. A prune publishes a version of
// its own, which must not put the rebuild off, or a provider's price rise would not reach users within a day (§9.6).
func (self *ComputeProviderPricesJob) rebuildDue(ctx context.Context, current *ComputeCatalogVersion, now time.Time) (bool, error) {
	due := func(version *ComputeCatalogVersion) bool {
		return self.settings.CatalogRebuildInterval <= now.Sub(version.PublishedTime)
	}
	if current == nil || self.settings.CatalogRebuildInterval <= 0 || due(current) {
		return true, nil
	}
	for count := 2; ; count *= 2 {
		versions, err := self.store.Newest(ctx, count)
		if err != nil {
			return false, err
		}
		for i, version := range versions {
			switch {
			case due(version):
				// whichever version was built, it is no newer than this one
				return true, nil
			case i+1 < len(versions) && !computeCatalogPruned(version.Answer, versions[i+1].Answer):
				return false, nil
			}
		}
		if len(versions) < count {
			// the first version of all is a build
			return false, nil
		}
	}
}

// The policy as a build, a prune or a publication reads it now; an error where it is not confirmed, so the run stops
// rather than take a standing policy's models out.
func (self *ComputeProviderPricesJob) policyView(ctx context.Context) (*computeCatalogPolicyView, error) {
	read := self.args.Policy
	var unconfirmed error
	if self.args.CurrentPolicy != nil {
		read = func() *sidecar.ComputePolicy {
			policy, err := self.args.CurrentPolicy()
			if errors.Is(err, sidecar.ErrComputePolicyUnconfirmed) {
				unconfirmed = err
			}
			if err != nil {
				return nil
			}
			return policy
		}
	}
	view := computeCatalogReadPolicyView(ctx, read, self.args.TeeEligibility, self.clock.Now)
	if unconfirmed != nil {
		return nil, fmt.Errorf("compute_provider_prices waits, and the published catalog stands: %w", unconfirmed)
	}
	return view, nil
}

// One hourly run: the reads stored, the catalog rebuilt or pruned and published where it changed, and the direct
// exposures recomputed, published and gauged. A run that cannot store the hour's reads publishes nothing, since a charge
// prices from the read a version was admitted under.
func (self *ComputeProviderPricesJob) Run(ctx context.Context) error {
	now := self.clock.Now()
	reads, err := self.readPrices(ctx, now)
	if err != nil {
		return err
	}
	for _, read := range reads {
		if read.Err != nil {
			// Its last read stands for models that still qualify for the current catalog, for CatalogStandingMaxAge.
			self.log.Warningf("[compute] compute_provider_prices: %s's catalog did not read: %s", read.Provider, read.Err)
			if read.LastReadTime, err = self.lastRead(ctx, read.Provider); err != nil {
				return fmt.Errorf("compute_provider_prices: %s's last read did not read: %w", read.Provider, err)
			}
			continue
		}
		self.readTimeLock.Lock()
		self.readTimes[read.Provider] = now
		self.readTimeLock.Unlock()
	}
	newest, err := self.store.Newest(ctx, 1)
	if err != nil {
		return err
	}
	var current *ComputeCatalogVersion
	if 0 < len(newest) {
		current = newest[0]
	}
	exposures := computeDirectExposures(reads, self.settings.ledger())
	// the confirmed cached prices the current version carries, and the month's check's new ones over them
	cachedChecks := map[computeCatalogCachedKey]*computeCatalogCachedCheck{}
	if current != nil {
		cachedChecks = computeCatalogCachedChecksOf(current.Answer)
	}
	cachedConfirmed := self.checkCachedPrices(ctx, now, current)
	// A failed catalog read cannot apply a confirmation. Leave it pending for the next successful read
	// and avoid forcing a rebuild that would drop the seller's otherwise eligible models.
	for _, read := range reads {
		if read.Catalog == nil {
			maps.DeleteFunc(cachedConfirmed, func(key computeCatalogCachedKey, _ *computeCatalogCachedCheck) bool {
				return key.provider == read.Provider
			})
		}
	}
	computeCatalogCachedChecksMerge(cachedChecks, cachedConfirmed)
	buildArgs := &computeCatalogBuildArgs{
		Reads:         reads,
		Settings:      self.settings,
		InferSettings: self.inferSettings,
		Sections:      self.args.testSections,
		CachedChecks:  cachedChecks,
		Log:           self.log,
		Now:           now,
	}
	if self.args.Registry != nil {
		registry := self.args.Registry
		buildArgs.DirectTarget = func(provider ComputeProviderId, model string) *ComputeDirectTarget {
			adapter, err := registry.Enabled(ctx, provider)
			if err != nil {
				return nil
			}
			target, err := adapter.DirectTarget(model)
			if err != nil {
				return nil
			}
			return target
		}
	}
	if current != nil {
		buildArgs.Standing = current.Answer
	}
	due, err := self.rebuildDue(ctx, current, now)
	if err != nil {
		return err
	}
	var answer *protocol.InferCatalogAnswer
	built := false
	// a confirmation no version carries yet rebuilds at once, so the list follows the bill at its next read
	if due || 0 < len(cachedConfirmed) {
		if buildArgs.Policy, err = self.policyView(ctx); err != nil {
			return err
		}
		rebuilt, faults, err := computeCatalogBuild(ctx, buildArgs)
		for _, fault := range faults {
			self.log.Warningf("[compute] compute_provider_prices left out %s", fault)
		}
		if err != nil {
			self.log.Errorf("[compute] compute_provider_prices: the catalog did not build: %s", err)
		} else {
			answer, built = rebuilt, true
		}
	}
	// If a rebuild fails, only publish removals from the existing version, using the usual price and policy checks.
	if answer == nil && current != nil {
		if buildArgs.Policy, err = self.policyView(ctx); err != nil {
			return err
		}
		pruned, reasons, changed := computeCatalogPrune(current.Answer, reads, buildArgs)
		for _, reason := range reasons {
			self.log.Infof("[compute] compute_provider_prices took out %s", reason)
		}
		sections, faults := computeCatalogHourlySections(ctx, pruned, buildArgs)
		for _, fault := range faults {
			self.log.Warningf("[compute] compute_provider_prices kept a section as it stood: %s", fault)
		}
		if changed || 0 < len(sections) {
			answer = pruned
		}
	}
	if answer != nil {
		version := uint64(1)
		if current != nil {
			version = current.Version + 1
		}
		answer.Version = version
		answer.PublishedMs = now.UnixMilli()
		answer.BrokerTimeMs = 0
		versionKey := strconv.FormatUint(version, 10)
		testHookBarrier(BarrierComputeCatalogPublishBefore, versionKey)
		published, err := self.policyView(ctx)
		if err != nil {
			return err
		}
		published.filter(answer)
		err = self.store.Publish(ctx, &ComputeCatalogVersion{
			Version:       version,
			PublishedTime: now,
			Answer:        answer,
			Exposures:     exposures,
			ExposureTime:  now,
		})
		testHookBarrier(BarrierComputeCatalogPublishAfter, versionKey)
		if err != nil {
			return fmt.Errorf("compute_provider_prices: version %d was not published: %w", version, err)
		}
		if built {
			// a full build applied every confirmation, or found it lapsed, so none waits for another
			self.cachedPricesPublished(cachedConfirmed)
		}
		self.publishUnavailable(buildArgs.Standing, answer)
	} else if current != nil {
		if err := self.store.SetExposure(ctx, current.Version, exposures, now); err != nil {
			return fmt.Errorf("compute_provider_prices: the exposures were not published: %w", err)
		}
		self.publishUnavailable(current.Answer, current.Answer)
	}
	self.publishExposures(current, exposures)
	return nil
}

// When provider's catalog last read: the newer of this process's own newest good read and the newest any worker stored;
// zero for none.
func (self *ComputeProviderPricesJob) lastRead(ctx context.Context, provider ComputeProviderId) (time.Time, error) {
	self.readTimeLock.Lock()
	last := self.readTimes[provider]
	self.readTimeLock.Unlock()
	if self.storedReads == nil {
		return last, nil
	}
	reads, err := self.storedReads(ctx, provider)
	if err != nil {
		return time.Time{}, err
	}
	for _, read := range reads {
		if last.Before(read.ReadTime) {
			last = read.ReadTime
		}
	}
	return last, nil
}

// D-CACHE-25's month (broker_cached_price_check.go): where the job checks cached prices and a version stands, each
// seller whose newest due month is unread has its bill read against the month's served sums, the month marked read for
// it unless its bill could not be read or is still to be entered, and the confirmations the check makes kept until a full build publishes them.
// Answers every confirmation no published build carries yet. A check that fails is logged and read again next run.
func (self *ComputeProviderPricesJob) checkCachedPrices(ctx context.Context, now time.Time, current *ComputeCatalogVersion) map[computeCatalogCachedKey]*computeCatalogCachedCheck {
	if self.cachedCheck == nil {
		return map[computeCatalogCachedKey]*computeCatalogCachedCheck{}
	}
	month := self.cachedCheck.DueMonth(now)
	due := []ComputeProviderId{}
	func() {
		self.cachedStateLock.Lock()
		defer self.cachedStateLock.Unlock()
		for _, provider := range self.cachedCheck.Providers() {
			if checked, found := self.cachedChecked[provider]; !found || checked.Before(month) {
				due = append(due, provider)
			}
		}
	}()
	if current != nil && 0 < len(due) {
		report, err := self.cachedCheck.Check(ctx, month, now, current.Answer, due)
		if err != nil {
			self.log.Errorf("[compute] compute_provider_prices: the cached-price check of %s did not run: %s", month.Format("2006-01"), err)
		} else {
			self.logCachedPriceReport(report)
			confirmed := computeCatalogCachedChecksConfirmed(report, current.Answer)
			self.cachedStateLock.Lock()
			for _, provider := range append(slices.Clone(report.Read), report.NotOffered...) {
				self.cachedChecked[provider] = month
			}
			maps.Copy(self.cachedConfirmed, confirmed)
			self.cachedStateLock.Unlock()
		}
	}
	self.cachedStateLock.Lock()
	defer self.cachedStateLock.Unlock()
	return maps.Clone(self.cachedConfirmed)
}

// Forgets the confirmations a full build published, each only while it is still the one kept for its model.
func (self *ComputeProviderPricesJob) cachedPricesPublished(published map[computeCatalogCachedKey]*computeCatalogCachedCheck) {
	if self.cachedCheck == nil {
		return
	}
	self.cachedStateLock.Lock()
	defer self.cachedStateLock.Unlock()
	for key, check := range published {
		if self.cachedConfirmed[key] == check {
			delete(self.cachedConfirmed, key)
		}
	}
}

// Logs a month's check: each confirmed price, each month for review, each seller whose bill did not read. Model ids
// and token sums are public catalog facts and sums across every network; nothing names a network or a request.
func (self *ComputeProviderPricesJob) logCachedPriceReport(report *ComputeCachedPriceCheckReport) {
	month := report.Month.Format("2006-01")
	for _, provider := range report.Unavailable {
		self.log.Warningf("[compute] compute_provider_prices: %s's bill for %s did not read; its cached prices stay as they are until it does: %v", provider, month, report.UnavailableErrs[provider])
	}
	for _, checked := range report.Models {
		switch {
		case checked.Outcome == ComputeCachedPriceConfirmed:
			self.log.Infof("[compute] compute_provider_prices: %s's bill for %s confirms %s's cached price at %d nano-USD a million (%d listed)",
				checked.Provider, month, checked.ProviderModelId, checked.BilledNanoUsdPerMillion, checked.BilledRetailNanoUsdPerMillion)
		case checked.NeedsReview:
			self.log.Errorf("[compute] compute_provider_prices: %s's bill for %s needs review for %s (%s): %d cached tokens served, %d billed for %d nano-USD",
				checked.Provider, month, checked.ProviderModelId, checked.Outcome, checked.ServedCachedTokens, checked.BilledCachedTokens, checked.BilledNanoUsd)
		case checked.Outcome == ComputeCachedPriceUnlisted:
			self.log.Warningf("[compute] compute_provider_prices: %s's %s for %s names a model the catalog does not list (%s%s): %d cached tokens served, %d billed",
				checked.Provider, "bill or charges", month, checked.ProviderModelId, checked.Model, checked.ServedCachedTokens, checked.BilledCachedTokens)
		}
	}
}

// Gauges each direct provider's costliest worst case, which the monitor pages a rise of, and logs one above what the
// version that stood held for it (§6.6).
func (self *ComputeProviderPricesJob) publishExposures(previous *ComputeCatalogVersion, exposures []*ComputeDirectExposure) {
	for _, exposure := range exposures {
		if self.worstCase != nil {
			self.worstCase.Set(float64(exposure.WorstCaseNanoUsd), string(exposure.Provider))
		}
		if previous == nil {
			continue
		}
		if before := previous.Exposure(exposure.Provider); before != nil && before.WorstCaseNanoUsd < exposure.WorstCaseNanoUsd {
			self.log.Errorf("[compute] direct provider %s's costliest worst case rose from %d to %d nano-USD, narrowing every network's room under the exposure rule",
				exposure.Provider, before.WorstCaseNanoUsd, exposure.WorstCaseNanoUsd)
		}
	}
}
