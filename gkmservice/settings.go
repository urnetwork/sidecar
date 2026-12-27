// What tunes the gkm engine (connect/CODESTYLE.md's settings rule): every timing, count and size, each a field here
// and read where it is used. A bound the design's argument needs, such as repo/'s 5 s cache (§10.6's checks row), is
// a field too, its default the design's value (QD-702), and a ceiling Validate holds the settings under it to, so a
// deployment shortens those and raising the bound itself changes the design's argument. Format limits move here as
// their files are touched, the protocol's value their default: one POST /gkm/delegation-keys' 256 ids, repo/'s
// 4 KiB, a wrap batch's 256, a stored delivery's 8 KiB, a Signed GroupForm's or GenRotate's 16 KiB, a ladder call's 64
// and a listing of gen/'s 65,536 keys so far. The rest still stand beside their formats until
// QD-706's sweep: a ReaderKey's 7 days and gkm's 10 minutes of clock skew (gkm_delivery.go), a token's 64 repo scopes
// (§7.8), reader-keys' 256 and the drop-key route's 64 (§10.14), and store.go's two sends of one create, whose callers
// include wraps.go.
//
// The rates are counted per process, in memory (plan-KEYS-rate-counters, decided): each limit is its rate times the
// process count, and a restart forgets it. The 24 h ReaderKey rule is exact, read from the stored object.

package gkmservice

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/urnetwork/sidecar"
)

// A settings value outside what the design allows.
var ErrGkmSettings = errors.New("gkm settings invalid")

// A limit of Count events per Interval, refilling evenly, so a quiet key may spend Count at once.
type GkmRate struct {
	Count    int
	Interval time.Duration
}

// Whether both parts are positive.
func (self GkmRate) valid() bool {
	return 0 < self.Count && 0 < self.Interval
}

// The engine's settings. Every field is read where it is used, from one instance.
type GkmServiceSettings struct {
	// Enables the deferred MLS wire only for explicit interop and legacy schedule fixtures.
	DraftMls bool `json:"-" yaml:"-"`

	// Bucket boundaries for the §19.8 group commit latency SLO.
	CommitSecondsBuckets []float64

	// place/'s resolution: a 404 cached 5 s, the placements a process keeps (§10.6's placement row).
	Place *sidecar.EvsRepoPlaceSettings

	// §10.6's checks row: repo/ is "cached at most 5 s", the bound a write in flight at a shred relies on, and the
	// most RepoCacheTtl, FormCacheTtl and GroupInfoCacheTtl may be. The design's value (QD-702): a deployment never
	// raises it alone, since the shred's argument counts on it.
	RepoCacheMaxTtl time.Duration
	// How long after a whole move's cut the source serves the mover nothing (GET /gkm/repos/<id>/migrate): a write
	// admitted on a cached active state may be sent for RepoCacheMaxTtl after the cut, and lands within the store's
	// request timeout of that, 10 s (FileClusterSettings.RequestTimeout) or never. 15 s; at least RepoCacheMaxTtl.
	MigrateSourceSettleTimeout time.Duration
	// How long a repo/ read stays cached in a process: §10.6's "cached at most 5 s". At most RepoCacheMaxTtl;
	// non-positive caches nothing, every check reading the cluster.
	RepoCacheTtl time.Duration
	// How long a repo/ read showing a state its creation leaves within moments stays cached: keying, which the
	// creator's activation ends right after KF1's deliveries, and no repo/ yet, which evs writes right after place/. A
	// write judged against either after the change would be refused for the rest of RepoCacheTtl: a LATE delivery right
	// after the activation 409 as keying ("a keying repo takes only its creation's deliveries"), which its deliverer
	// drops until the recipient asks again, a LateAskInterval later. A repo a migration is bringing stays cached no
	// longer: its driver delivers the keys right after the activation, and a 403 there fails the move. Its default 0, so the window does not occur: each
	// write to a repo in its creation reads repo/ as it issues, a creation's few. At most RepoCacheTtl; non-positive
	// caches neither.
	RepoKeyingCacheTtl time.Duration
	// The most repo/ objects one process caches; past it one is evicted. Non-positive caches none.
	RepoCacheCount int
	// §11.8's bound on repo/'s bytes, 4 KiB, the format's value (sidecar.EvsRepoObjectMaxByteCount), which evs writes
	// within: a repo/ past it is a fault that alarms.
	RepoObjectMaxByteCount int64
	// How long a repo's GroupForms stay cached, so "the newest GroupForm names the group" reads as fresh as repo/
	// does. At most RepoCacheMaxTtl; non-positive caches nothing.
	FormCacheTtl time.Duration
	// The most repos whose GroupForms one process caches. Non-positive caches none.
	FormCacheCount int
	// The most GroupForms one repo's list reads. A re-form is rare (§10.8), so a repo past this is a fault, which
	// answers 503 and alarms.
	FormMaxCount int
	// The groups whose repo a process remembers. A group's repo never changes, since a re-form draws a new
	// group_id, so an evicted entry costs only its next resolution.
	GroupRepoCacheCount int
	// The most repos one request examines to find a group's: a token's 64 repo scopes (§7.8).
	GroupResolveRepoMaxCount int

	// The most bytes of a request body a route reads: 4 MiB, past a 1,000-leaf group's sealed GroupInfo of about
	// 2.8 MB with the 207-B credential §10.6's sizes price, and past v0's largest bodies under the identity key's
	// double signature (owner decision 821): a wrap batch of WrapBatchMaxCount deliveries at DeliveryMaxByteCount,
	// 2 MiB, and a ladder of LadderMaxCount GenRotates at StatementMaxByteCount, 1 MiB. The dark MLS code's credential
	// carries the whole double key (QD-1733), which takes its 1,000-leaf GroupInfo and Add-only commit to about 8 MB,
	// past this: MLS's freeze sizes them (owner decision 610).
	RequestBodyMaxByteCount int64
	// The most bytes of one stored object a route reads: 4 MiB, the same bound.
	ObjectMaxByteCount int64
	// The most bytes of a Signed GroupForm or GenRotate a route reads or a gen/ object holds: 16 KiB, past a GenRotate
	// with a drop key, about 5.0 KB under the identity key's double signature (§10.6's sizes; owner decision 821). A
	// closing marker and a closing's verdict hold a GroupForm's bytes, so they are read within it too (reform.go).
	StatementMaxByteCount int64
	// How many keys one LIST page asks for.
	ListPageCount int
	// How many objects one page of GET .../migrate names, each read whole for its hash.
	MigratePageCount int

	// How long Drain waits for requests in flight before it returns. Non-positive returns at once.
	DrainTimeout time.Duration
	// Retry-After on a 503 from a store or state that did not answer, which a retry may soon find answering: 1 s.
	// A closed gate answers its own reread interval instead (§19.11). Non-positive sends 1 s.
	UnavailableRetryAfter time.Duration
	// How often the readiness probe reads the first metadata cluster. Non-positive probes once, at start.
	StoreProbeInterval time.Duration
	// How long one probe read may take before the cluster reads as unreachable.
	StoreProbeTimeout time.Duration

	// The hints a request hands off, so no request waits on Redis: a hint is lossy, and a client that misses one
	// resyncs within the hour (§6.8). A hint past a full queue is dropped and counted.
	HintQueueCount int
	// The goroutines that send queued hints.
	HintWorkerCount int
	// How long one send may take.
	HintTimeout time.Duration

	// The most per-process rate entries a process keeps; past it, entries that have refilled go first.
	RateEntryCount int
	// §10.6's checks row: 60 commits an hour per uploader per group.
	CommitRate GkmRate
	// The claim checks' rate row: 60 claims an hour per uploader per group.
	ClaimRate GkmRate
	// The wrap checks' bound row: an uploader's STAGED objects in a group, 60 an hour per reader and live Delegation.
	StagedRate GkmRate
	// §10.6's KeyPackages row: 10 claims a minute per (claimer, target).
	KeyPackageClaimRate GkmRate

	// §10.6's KeyPackages row: up to 128 one-time KeyPackages per sidecar, beside its one last-resort.
	KeyPackageOneTimeMaxCount int
	// The same row's refill point: a claim that leaves a sidecar fewer than 32 one-time KeyPackages hints
	// key-packages-low to it.
	KeyPackageLowCount int
	// The longest a KeyPackage may stay valid past its upload: 90 days, a KeyPackage's life (§10.6), which gkm-4's
	// ttl repeats.
	KeyPackageMaxLifetime time.Duration
	// The refs whose last-resort flag a process remembers, which never changes for a ref, since the ref hashes the
	// KeyPackage that carries the flag.
	KeyPackageKindCacheCount int
	// §10.6's own row: a ReaderKey at most once per 24 h per sidecar after its first.
	ReaderKeyUploadInterval time.Duration
	// The signed ReaderKey's envelope bound on uploads, reads and retention. Non-positive uses the format default.
	ReaderKeySignedMaxByteCount int64
	// Reads that one POST /gkm/reader-keys issues at once.
	ReaderKeysReadConcurrency int
	// Reads that one POST /gkm/delegation-keys issues at once, the same bound for the same shape of batch (QD-637).
	DelegationKeysReadConcurrency int
	// §10.14's bound on one POST /gkm/delegation-keys (QD-637), as on reader-keys' (QD-066): 256 ids, a format value
	// the client's batches keep too (gkm_api.go), so a deployment never changes it on one side alone.
	DelegationKeysMaxCount int
	// The most Welcomes one GET /gkm/welcomes answers. The client asks again once it has joined or acked them.
	WelcomesReplyMaxCount int
	// The most keys one sidecar's welcome/ prefix may hold before a read of it alarms: 65,536, far past what 90 days
	// of Adds leave one device.
	WelcomePointerListMaxCount int

	// The most epoch objects one GET .../epochs answers, and the most of their bytes: the answer stops at the first
	// bound it meets, and the client asks again after its last epoch until none comes (QD-526 row 7). One epoch
	// always goes, whatever its size, so a page never comes back empty while epochs remain.
	EpochsReplyMaxCount     int
	EpochsReplyMaxByteCount int64
	// The most bytes of a sealed GroupInfo inside an epoch object: §10.6 puts one there only at 16 leaves or fewer,
	// so a larger one is refused, and above 16 leaves it goes to POST group-info. 160 KiB: each leaf's credential
	// carries the identity key whole and its double signature (QD-1733; owner decision 821), 5,261 B past the 207-B
	// Ed25519 credential under which §10.6 prices a 16-leaf GroupInfo under 50 KB, so 10 leaves measure 79,924 B and
	// 16, every member's path filled, 123,422 B (§22.8's groups harness; TestGkmBoundsHoldSection106sObjects).
	EpochGroupInfoMaxByteCount int64
	// How long a group-info read stays cached for an epoch PUT's pointer check: §10.6's store operations price it as
	// a "5 s cache". At most RepoCacheMaxTtl; non-positive caches nothing.
	GroupInfoCacheTtl time.Duration
	// The groups whose group-info read one process caches. Non-positive caches none.
	GroupInfoCacheCount int
	// How far an epoch carrying a sealed GroupInfo may run past the pointer before gkm rewrites the pointer to it, so
	// a crash between an epoch and its pointer heals at the next commit and a resyncing device probes about this many
	// epochs past the pointer (§10.6's group-info row: 16).
	GroupInfoPointerLagCount uint64
	// How often, per group and process, a read that wants a newer GroupInfo than gkm holds hints wrap-pending to the
	// repo's writers (§10.6's GroupInfo row: every 60 s).
	GroupInfoWantHintInterval time.Duration
	// The groups whose newest epoch one process remembers, so a claim's commit hint lists only epoch keys past it.
	NewestEpochCacheCount int
	// The most recipients one Welcome names: a 1,000-leaf group's first Add (§10.6's sizes).
	WelcomeRecipientMaxCount int
	// An ack is written at most once per this per leaf and group (§10.6: at most daily); an ack inside it answers 200
	// and writes nothing.
	AckInterval time.Duration
	// How long {gka_<group_id>} lives past its last write (§2.8's gkm-10: 31 d).
	AckTtl time.Duration

	// The most GenRotates one GET .../gen answers; the client asks again after its last (QD-526 row 7).
	GenerationsReplyMaxCount int
	// The most generation keys one listing of a group's gen/ reads before it alarms: 65,536, far past what years of
	// monthly and REMOVE rotations leave.
	GenerationListMaxCount int
	// The most generations one GET .../holder looks through for another device with the repo's keys. A repo of more
	// answers that it can't be told.
	HolderGenerationMaxCount int
	// §10.8's ladder route takes at most this many Signed GenRotates a call (QD-074 rule 4): 64, a format value whose
	// default is the client's (sidecar.GkmSettings.LadderBatchCount), so the two sides keep one.
	LadderMaxCount int
	// How many writes a re-form's closing of the group it re-forms makes to the group's closing marker before it
	// answers 503 (QD-1186; reform_fence.go): a write past the first follows one that another request's write to the
	// marker, between this one's read of it and its own, refused.
	ReformCloseWriteCount int
	// How old, by the store's LastModified and gkm's clock, a closing marker whose closing has no verdict must be before
	// another re-form at an equal or higher generation may void it and take the marker (QD-1188; reform_fence.go): 10
	// minutes, far past the lb's 30 s and the store's deadlines, so only a closing whose re-former stopped between its
	// marker and its verdict gives way. The verdict's one If-None-Match create keeps a takeover safe at any age; this
	// keeps two live re-forms from voiding each other in turn.
	ReformClosingStallAge time.Duration
	// The generations whose commitment and auth pin one process remembers: gen/ is create-only, so an entry never
	// goes stale, and an evicted one costs a GET.
	GenerationCacheCount int
	// §10.14's bound on one POST /gkm/groups/<id>/wraps/<g>/<c8> or recovery-wraps batch (QD-066): 256 deliveries, a
	// format value whose default is the client's (sidecar.GkmSettings.WrapBatchMaxCount), so the two sides keep one.
	WrapBatchMaxCount int
	// The most bytes of one stored delivery a write or read takes: 8 KiB, past a LATE delivery's ~4.7 KB, its double
	// signature included (owner decision 821), and a RecoveryWrap's (§10.6's sizes).
	DeliveryMaxByteCount int64
	// Deliveries one batch PUTs at once (QD-066: 16).
	WrapPutConcurrency int
	// How far into a batch request gkm still starts a PUT, under the lb's 30 s; later items answer 0, not tried
	// (QD-066: 20 s).
	WrapBatchStartDeadline time.Duration
	// The most deliveries one GET .../wraps/<g> answers.
	WrapsReplyMaxCount int
	// A late delivery's ask widens its wrap-pending hint from the repo's writers to other holders once its since is
	// this old, to at most LateAskOtherHolderMaxCount of them (§10.6's late wraps: 15 min, 64).
	LateAskWidenAge            time.Duration
	LateAskOtherHolderMaxCount int
	// A recipient's late asks for one generation hint at most once per this per process, so a client that asks faster
	// than once a minute (§10.6's late wraps) costs the writers little more. Half the asker's interval, 30 s: the asker
	// counts its minute from when it asked, so an ask right after one that took longer on its way arrives here less than
	// a minute after it, and one that was passed over would wait another minute.
	LateAskHintInterval time.Duration
	// A drop key with under this left before drop_not_after_ms hints pending to the repo's writers at a drop-key read,
	// at most once per DropKeyRenewalHintInterval per group and process (QD-065: 7 days, 1 h).
	DropKeyRenewalWindow       time.Duration
	DropKeyRenewalHintInterval time.Duration
	// The most recovery wraps one GET /gkm/recovery/<member_id>/wraps answers, the newest per group and binding.
	RecoveryWrapsReplyMaxCount int
	// The most keys one member's recovery/ prefix may hold on one cluster before a read of it alarms.
	RecoveryWrapListMaxCount int

	// §11.13's cost rows each write is priced by before it spends the write budget (budget.go): the 4 KiB block's
	// inferred figures until §22.8's nvme run measures them.
	Prices *GkmWritePrices
}

// The production defaults.
func DefaultGkmServiceSettings() *GkmServiceSettings {
	return &GkmServiceSettings{
		CommitSecondsBuckets: []float64{0.3},
		Place:                sidecar.DefaultEvsRepoPlaceSettings(),

		RepoCacheMaxTtl:            5 * time.Second,
		MigrateSourceSettleTimeout: 15 * time.Second,
		RepoCacheTtl:               5 * time.Second,
		RepoKeyingCacheTtl:         0,
		RepoCacheCount:             100 * 1000,
		RepoObjectMaxByteCount:     sidecar.EvsRepoObjectMaxByteCount,
		FormCacheTtl:               5 * time.Second,
		FormCacheCount:             100 * 1000,
		FormMaxCount:               1000,
		GroupRepoCacheCount:        1000 * 1000,
		GroupResolveRepoMaxCount:   64,

		RequestBodyMaxByteCount: 4 * 1024 * 1024,
		ObjectMaxByteCount:      4 * 1024 * 1024,
		StatementMaxByteCount:   16 * 1024,
		ListPageCount:           1000,
		MigratePageCount:        100,

		DrainTimeout:          30 * time.Second,
		UnavailableRetryAfter: 1 * time.Second,
		StoreProbeInterval:    10 * time.Second,
		StoreProbeTimeout:     5 * time.Second,

		HintQueueCount:  64 * 1024,
		HintWorkerCount: 8,
		HintTimeout:     5 * time.Second,

		RateEntryCount:      1000 * 1000,
		CommitRate:          GkmRate{Count: 60, Interval: 1 * time.Hour},
		ClaimRate:           GkmRate{Count: 60, Interval: 1 * time.Hour},
		StagedRate:          GkmRate{Count: 60, Interval: 1 * time.Hour},
		KeyPackageClaimRate: GkmRate{Count: 10, Interval: 1 * time.Minute},

		KeyPackageOneTimeMaxCount:   128,
		KeyPackageLowCount:          32,
		KeyPackageMaxLifetime:       90 * 24 * time.Hour,
		KeyPackageKindCacheCount:    256 * 1024,
		ReaderKeyUploadInterval:     24 * time.Hour,
		ReaderKeySignedMaxByteCount: int64(sidecar.DefaultGkmSettings().ReaderKeySignedMaxByteCount),
		ReaderKeysReadConcurrency:   16,
		WelcomesReplyMaxCount:       1024,

		WelcomePointerListMaxCount: 64 * 1024,

		DelegationKeysReadConcurrency: 16,
		DelegationKeysMaxCount:        256,

		EpochsReplyMaxCount:        256,
		EpochsReplyMaxByteCount:    8 * 1024 * 1024,
		EpochGroupInfoMaxByteCount: 160 * 1024,
		GroupInfoCacheTtl:          5 * time.Second,
		GroupInfoCacheCount:        100 * 1000,
		GroupInfoPointerLagCount:   16,
		GroupInfoWantHintInterval:  60 * time.Second,
		NewestEpochCacheCount:      100 * 1000,
		WelcomeRecipientMaxCount:   1024,
		AckInterval:                24 * time.Hour,
		AckTtl:                     31 * 24 * time.Hour,

		GenerationsReplyMaxCount:   1024,
		GenerationListMaxCount:     64 * 1024,
		HolderGenerationMaxCount:   256,
		LadderMaxCount:             sidecar.DefaultGkmSettings().LadderBatchCount,
		ReformCloseWriteCount:      4,
		ReformClosingStallAge:      10 * time.Minute,
		GenerationCacheCount:       256 * 1024,
		WrapBatchMaxCount:          sidecar.DefaultGkmSettings().WrapBatchMaxCount,
		DeliveryMaxByteCount:       8 * 1024,
		WrapPutConcurrency:         16,
		WrapBatchStartDeadline:     20 * time.Second,
		WrapsReplyMaxCount:         64,
		LateAskWidenAge:            15 * time.Minute,
		LateAskOtherHolderMaxCount: 64,
		LateAskHintInterval:        sidecar.DefaultGkmSettings().LateAskInterval / 2,
		DropKeyRenewalWindow:       7 * 24 * time.Hour,
		DropKeyRenewalHintInterval: 1 * time.Hour,
		RecoveryWrapsReplyMaxCount: 4096,
		RecoveryWrapListMaxCount:   64 * 1024,

		Prices: DefaultGkmWritePrices(),
	}
}

// The signed ReaderKey's configured bound or the Sidecar format default.
func (self *GkmServiceSettings) readerKeySignedMaxByteCount() int64 {
	if 0 < self.ReaderKeySignedMaxByteCount {
		return min(self.ReaderKeySignedMaxByteCount, math.MaxInt64-1)
	}
	return int64(sidecar.DefaultGkmSettings().ReaderKeySignedMaxByteCount)
}

// Refuses a value the design's argument cannot take.
func (self *GkmServiceSettings) Validate() error {
	if self.Place == nil {
		return fmt.Errorf("%w: no place settings", ErrGkmSettings)
	}
	if self.Prices == nil {
		return fmt.Errorf("%w: no write prices", ErrGkmSettings)
	}
	if err := self.Prices.validate(); err != nil {
		return err
	}
	if self.Place.NotFoundTtl < 0 {
		return fmt.Errorf("%w: a negative place/ 404 ttl", ErrGkmSettings)
	}
	if self.RepoCacheMaxTtl <= 0 {
		return fmt.Errorf("%w: RepoCacheMaxTtl must be positive", ErrGkmSettings)
	}
	if self.RepoCacheMaxTtl < self.RepoCacheTtl || self.RepoCacheMaxTtl < self.FormCacheTtl || self.RepoCacheMaxTtl < self.GroupInfoCacheTtl {
		return fmt.Errorf("%w: repo/, GroupForms or group-info cached past §10.6's %s", ErrGkmSettings, self.RepoCacheMaxTtl)
	}
	if self.MigrateSourceSettleTimeout < self.RepoCacheMaxTtl {
		return fmt.Errorf("%w: a move's source serves its keys %s after the cut, inside repo/'s cache of %s", ErrGkmSettings, self.MigrateSourceSettleTimeout, self.RepoCacheMaxTtl)
	}
	if self.RepoCacheTtl < self.RepoKeyingCacheTtl {
		return fmt.Errorf("%w: a keying repo/ cached past RepoCacheTtl", ErrGkmSettings)
	}
	if self.GroupInfoPointerLagCount == 0 {
		return fmt.Errorf("%w: GroupInfoPointerLagCount must be positive", ErrGkmSettings)
	}
	for _, count := range []struct {
		name  string
		value int64
	}{
		{name: "RepoObjectMaxByteCount", value: self.RepoObjectMaxByteCount},
		{name: "FormMaxCount", value: int64(self.FormMaxCount)},
		{name: "GroupResolveRepoMaxCount", value: int64(self.GroupResolveRepoMaxCount)},
		{name: "RequestBodyMaxByteCount", value: self.RequestBodyMaxByteCount},
		{name: "ObjectMaxByteCount", value: self.ObjectMaxByteCount},
		{name: "StatementMaxByteCount", value: self.StatementMaxByteCount},
		{name: "ListPageCount", value: int64(self.ListPageCount)},
		{name: "MigratePageCount", value: int64(self.MigratePageCount)},
		{name: "StoreProbeTimeout", value: int64(self.StoreProbeTimeout)},
		{name: "HintQueueCount", value: int64(self.HintQueueCount)},
		{name: "HintWorkerCount", value: int64(self.HintWorkerCount)},
		{name: "HintTimeout", value: int64(self.HintTimeout)},
		{name: "RateEntryCount", value: int64(self.RateEntryCount)},
		{name: "KeyPackageOneTimeMaxCount", value: int64(self.KeyPackageOneTimeMaxCount)},
		{name: "KeyPackageLowCount", value: int64(self.KeyPackageLowCount)},
		{name: "KeyPackageMaxLifetime", value: int64(self.KeyPackageMaxLifetime)},
		{name: "ReaderKeyUploadInterval", value: int64(self.ReaderKeyUploadInterval)},
		{name: "ReaderKeysReadConcurrency", value: int64(self.ReaderKeysReadConcurrency)},
		{name: "DelegationKeysReadConcurrency", value: int64(self.DelegationKeysReadConcurrency)},
		{name: "DelegationKeysMaxCount", value: int64(self.DelegationKeysMaxCount)},
		{name: "WelcomesReplyMaxCount", value: int64(self.WelcomesReplyMaxCount)},
		{name: "WelcomePointerListMaxCount", value: int64(self.WelcomePointerListMaxCount)},
		{name: "EpochsReplyMaxCount", value: int64(self.EpochsReplyMaxCount)},
		{name: "EpochsReplyMaxByteCount", value: self.EpochsReplyMaxByteCount},
		{name: "EpochGroupInfoMaxByteCount", value: self.EpochGroupInfoMaxByteCount},
		{name: "WelcomeRecipientMaxCount", value: int64(self.WelcomeRecipientMaxCount)},
		{name: "AckInterval", value: int64(self.AckInterval)},
		{name: "AckTtl", value: int64(self.AckTtl)},
		{name: "GenerationsReplyMaxCount", value: int64(self.GenerationsReplyMaxCount)},
		{name: "GenerationListMaxCount", value: int64(self.GenerationListMaxCount)},
		{name: "HolderGenerationMaxCount", value: int64(self.HolderGenerationMaxCount)},
		{name: "LadderMaxCount", value: int64(self.LadderMaxCount)},
		{name: "ReformCloseWriteCount", value: int64(self.ReformCloseWriteCount)},
		{name: "ReformClosingStallAge", value: int64(self.ReformClosingStallAge)},
		{name: "WrapBatchMaxCount", value: int64(self.WrapBatchMaxCount)},
		{name: "DeliveryMaxByteCount", value: self.DeliveryMaxByteCount},
		{name: "WrapPutConcurrency", value: int64(self.WrapPutConcurrency)},
		{name: "WrapBatchStartDeadline", value: int64(self.WrapBatchStartDeadline)},
		{name: "WrapsReplyMaxCount", value: int64(self.WrapsReplyMaxCount)},
		{name: "LateAskOtherHolderMaxCount", value: int64(self.LateAskOtherHolderMaxCount)},
		{name: "RecoveryWrapsReplyMaxCount", value: int64(self.RecoveryWrapsReplyMaxCount)},
		{name: "RecoveryWrapListMaxCount", value: int64(self.RecoveryWrapListMaxCount)},
	} {
		if count.value <= 0 {
			return fmt.Errorf("%w: %s must be positive", ErrGkmSettings, count.name)
		}
	}
	if self.KeyPackageOneTimeMaxCount < self.KeyPackageLowCount {
		return fmt.Errorf("%w: a refill point past the KeyPackage count", ErrGkmSettings)
	}
	for _, rate := range []GkmRate{self.CommitRate, self.ClaimRate, self.StagedRate, self.KeyPackageClaimRate} {
		if !rate.valid() {
			return fmt.Errorf("%w: a rate's count and interval must be positive", ErrGkmSettings)
		}
	}
	return nil
}
