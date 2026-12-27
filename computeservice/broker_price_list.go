// The price list read live (DESIGN-COMPUTE §48.12 as entry 23 amends it on 2026-12-16; D-TIER-24, D-TIER-34, D-TIER-35;
// COMPUTE-PLANS-HANDOFF.md row 15): model.ComputePriceListOf over what the broker has already read, so GET
// api/compute/tiers, ur.io's products page and `ur compute plan --prices` show one list that follows the providers'
// prices within a day (§9.6) and hardcodes none.
//
//	catalog  the newest compute_catalog_version, filtered by the current TEE policy and production gates as GET
//	         compute/v1/catalog serves it, so the list names exactly the private models a device can reach; without a
//	         verified policy it lists none (fails closed). The version a call is admitted under still prices its
//	         charge (§9.6): the list only names the version it read.
//	shapes   each gated enclave provider's newest hourly read of each shape (compute_provider_prices) within
//	         ShapeReadMaxAge; a provider whose reads do not answer adds no row. No outside fetch: the hourly job's
//	         reads are the only ones.
//	search   the version's search section's lowest price
//	h        the bench's measured cache use of a model from the signed policy, through CacheUse, which the policy's
//	         field (cache-bench-alarms) answers once it carries one; until then every model shows 90% projected
//	marks    whether a model is a community build: the verified policy's own community_build mark (QD-1882), or
//	         CommunityBuild where the caller gives one; none without a verified policy, and never read from a name
//	plans    the compute tiers' prices and grants, credits' and pay as you go's figures and storage's price, from the
//	         broker settings' ledger, the one the charges and grants use
//	card     the "Compared with frontier models" card (D-TIER-36), which model.ComputePriceListOf draws from the same
//	         filtered version and community marks with the release's data file (model/compute_frontier_compare.json),
//	         so a model the policy drops leaves the card with the list
//
// The source holds no state of its own beyond its immutable arguments, so it is safe for concurrent use as its stores
// and callbacks are.

package computeservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
)

// §11.5 names every GPU machine gpu-<n>: an identifier's prefix, which the list leaves out (priced per machine, later).
const computePriceListGpuShapePrefix = "gpu-"

// The source's settings. DefaultComputePriceListSourceSettings is the only place a default is set.
type ComputePriceListSourceSettings struct {
	// What the list's figures are drawn by. nil: model.DefaultComputePriceListSettings.
	List *model.ComputePriceListSettings
	// The oldest shape read the list prices an enclave from: 25 hours, the catalog's daily rebuild and an hour's read
	// more, so a shape a seller stopped offering leaves the list within the day the models' prices follow. Positive.
	ShapeReadMaxAge time.Duration
}

// The defaults.
func DefaultComputePriceListSourceSettings() *ComputePriceListSourceSettings {
	return &ComputePriceListSourceSettings{
		List:            model.DefaultComputePriceListSettings(),
		ShapeReadMaxAge: 25 * time.Hour,
	}
}

// What a ComputePriceListSource reads.
type ComputePriceListSourceArgs struct {
	// compute_catalog_version, compute_provider and compute_provider_price's database, which links MG-C2.
	Db operator.Db
	// The providers this deployment enables, whose gated enclave providers' reads price the enclaves.
	Registry *ComputeProviderRegistry
	// The newest immutable policy verified under the deployment's trust roots, which the catalog route filters by.
	// nil lists no private model.
	Policy func() *sidecar.ComputePolicy
	// Under a production policy, until when each TEE provider passes its production gate, as the catalog route reads it.
	TeeEligibility ComputeCatalogTeeEligibility
	// The bench's measured cache use of a model, in basis points (model.ComputePriceListArgs.CacheUse). nil: none.
	CacheUse func(provider string, model string) (int64, bool)
	// Whether a model is a community build (model.ComputePriceListArgs.CommunityBuild). nil: the verified policy's mark.
	CommunityBuild func(provider string, providerModelId string) bool
	// The local model's release data (model.ComputePriceListArgs.Local). nil: this release's.
	Local []byte
	// The markup and steps. nil: DefaultComputeBrokerSettings.
	Settings *ComputeBrokerSettings
	// nil: DefaultComputePriceListSourceSettings.
	SourceSettings *ComputePriceListSourceSettings
	// nil: the wall clock.
	Clock sidecar.Clock

	// A test's versions and shape offers, in place of the database's.
	testStore  computeCatalogVersionStore
	testShapes func(ctx context.Context, now time.Time) ([]*model.ComputePriceListShapeOffer, error)
}

// Reads the price list live. See the file header.
type ComputePriceListSource struct {
	args           *ComputePriceListSourceArgs
	settings       *ComputeBrokerSettings
	sourceSettings *ComputePriceListSourceSettings
	clock          sidecar.Clock
	store          computeCatalogVersionStore
	shapes         func(ctx context.Context, now time.Time, renewal bool) ([]*model.ComputePriceListShapeOffer, error)
}

// A source over args: settings that do not validate refuse it, and so does one with no database where it reads one.
func NewComputePriceListSource(args *ComputePriceListSourceArgs) (*ComputePriceListSource, error) {
	if args == nil {
		return nil, errors.New("compute price list: no args")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputeBrokerSettings()
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	sourceSettings := args.SourceSettings
	if sourceSettings == nil {
		sourceSettings = DefaultComputePriceListSourceSettings()
	}
	if sourceSettings.ShapeReadMaxAge <= 0 {
		return nil, fmt.Errorf("%w: the shape reads' age is positive", model.ErrComputePriceList)
	}
	if sourceSettings.List != nil {
		if err := sourceSettings.List.Validate(); err != nil {
			return nil, err
		}
	}
	clock := args.Clock
	if clock == nil {
		clock = sidecar.RealClock{}
	}
	self := &ComputePriceListSource{
		args:           args,
		settings:       settings,
		sourceSettings: sourceSettings,
		clock:          clock,
		store:          args.testStore,
	}
	if self.store == nil {
		if args.Db == nil {
			return nil, errors.New("compute price list: a database")
		}
		self.store = NewComputeCatalogStore(args.Db, settings)
	}
	if args.testShapes != nil {
		self.shapes = func(ctx context.Context, now time.Time, renewal bool) ([]*model.ComputePriceListShapeOffer, error) {
			return args.testShapes(ctx, now)
		}
	} else {
		if args.Db == nil || args.Registry == nil {
			return nil, errors.New("compute price list: a database and a registry")
		}
		providerStore := NewComputeProviderStore(args.Db, args.Registry.Settings())
		self.shapes = func(ctx context.Context, now time.Time, renewal bool) ([]*model.ComputePriceListShapeOffer, error) {
			return computePriceListStoreOffers(ctx, args.Registry, providerStore, now, sourceSettings.ShapeReadMaxAge, renewal)
		}
	}
	return self, nil
}

// The list now: an error where no catalog version was published or none can be read, or the gated providers'
// statuses cannot be read.
func (self *ComputePriceListSource) PriceList(ctx context.Context) (*model.ComputePriceList, error) {
	newest, err := self.store.Newest(ctx, 1)
	if err != nil {
		return nil, fmt.Errorf("compute price list: the catalog did not read: %w", err)
	}
	if len(newest) == 0 {
		return nil, fmt.Errorf("%w: no catalog version is published", model.ErrComputePriceList)
	}
	answer := proto.Clone(newest[0].Answer).(*protocol.InferCatalogAnswer)
	view := computeCatalogReadPolicyView(ctx, self.args.Policy, self.args.TeeEligibility, self.clock.Now)
	view.filter(answer)
	cacheUse := self.args.CacheUse
	if cacheUse == nil && view.verified != nil {
		cacheUse = view.verified.BenchCacheUse
	}
	communityBuild := self.args.CommunityBuild
	if communityBuild == nil && view.verified != nil {
		communityBuild = view.verified.CommunityBuild
	}
	offers, err := self.shapes(ctx, self.clock.Now(), false)
	if err != nil {
		return nil, fmt.Errorf("compute price list: the shapes did not read: %w", err)
	}
	// none where the version lists no search
	searches, err := computeSearchCatalogPrices(answer)
	if err != nil {
		searches = nil
	}
	return model.ComputePriceListOf(&model.ComputePriceListArgs{
		Catalog:        answer,
		SearchNanoUsd:  searches,
		Shapes:         offers,
		CacheUse:       cacheUse,
		CommunityBuild: communityBuild,
		Local:          self.args.Local,
		Policy:         view.verified,
		Ledger:         self.settings.ledger(),
		Settings:       self.sourceSettings.List,
	})
}

// Read cpu-1 at renewal from the same currently gated shapes, markup and
// rounding as the price list. Model publication is independent of enclave
// prices. A read error must leave the renewal retryable.
func (self *ComputePriceListSource) EnclaveHourNanoUsd(ctx context.Context, shapeId string) (int64, bool, error) {
	offers, err := self.shapes(ctx, self.clock.Now(), true)
	if err != nil {
		return 0, false, err
	}
	for _, row := range model.ComputePriceListEnclaves(offers, self.settings.ledger(), self.sourceSettings.List) {
		if row.ShapeId == shapeId {
			return row.HourNanoUsd, true, nil
		}
	}
	return 0, false, nil
}

// Each gated enclave provider's offers from its reads within maxAge of now. A provider whose reads do not answer adds
// none on a list. A renewal must be retried if any seller cannot be read.
// Unavailable statuses refuse both reads.
func computePriceListStoreOffers(ctx context.Context, registry *ComputeProviderRegistry, store *ComputeProviderStore, now time.Time, maxAge time.Duration, renewal bool) ([]*model.ComputePriceListShapeOffer, error) {
	adapters, err := registry.EnabledProviders(ctx)
	if err != nil {
		return nil, err
	}
	offers := []*model.ComputePriceListShapeOffer{}
	for _, adapter := range adapters {
		if kind, _ := ComputeProviderKindOf(adapter.Id()); kind != ComputeProviderKindEnclave {
			continue
		}
		since := now.Add(-maxAge)
		reads, err := store.PriceReads(ctx, adapter.Id(), since.UTC().Truncate(time.Hour), now.Add(time.Hour))
		if err != nil {
			if renewal {
				return nil, err
			}
			continue
		}
		if !renewal {
			reads = computePriceListWithRoom(reads)
		}
		offers = append(offers, computePriceListReadOffers(reads, since)...)
	}
	return offers, nil
}

// The reads without the machines whose newest one says that the seller has none left: a create of one is refused, so no
// list offers it. A renewal reads them, since the machine that runs stays.
func computePriceListWithRoom(reads []*ComputeProviderPriceRead) []*ComputeProviderPriceRead {
	newest := map[string]*ComputeProviderPriceRead{}
	for _, read := range reads {
		if read != nil && read.Item == ComputeProviderPriceItemShape && (newest[read.ItemId] == nil || newest[read.ItemId].ReadTime.Before(read.ReadTime)) {
			newest[read.ItemId] = read
		}
	}
	return slices.DeleteFunc(slices.Clone(reads), func(read *ComputeProviderPriceRead) bool {
		return read != nil && read.Item == ComputeProviderPriceItemShape && newest[read.ItemId].CapacityKnown && newest[read.ItemId].Capacity <= 0
	})
}

// One provider's offers from its stored reads: each shape's newest read at or after since, its hourly price turned
// from the read's gamma into nano-USD, a GPU machine marked. A read whose price does not convert is left out.
func computePriceListReadOffers(reads []*ComputeProviderPriceRead, since time.Time) []*model.ComputePriceListShapeOffer {
	newestShapeReads := map[string]*ComputeProviderPriceRead{}
	shapeIds := []string{}
	for _, read := range reads {
		if read == nil || read.Item != ComputeProviderPriceItemShape || read.ReadTime.Before(since) {
			continue
		}
		newest, found := newestShapeReads[read.ItemId]
		if !found {
			shapeIds = append(shapeIds, read.ItemId)
		}
		if !found || newest.ReadTime.Before(read.ReadTime) {
			newestShapeReads[read.ItemId] = read
		}
	}
	offers := []*model.ComputePriceListShapeOffer{}
	for _, shapeId := range shapeIds {
		read := newestShapeReads[shapeId]
		hour, err := computeNanoGammaToNanoUsd(read.HourNanoGamma, read.GammaNanoUsd)
		if err != nil {
			continue
		}
		offers = append(offers, &model.ComputePriceListShapeOffer{
			Provider:    string(read.Provider),
			ShapeId:     shapeId,
			Gpu:         strings.HasPrefix(shapeId, computePriceListGpuShapePrefix),
			HourNanoUsd: hour,
		})
	}
	return offers
}
