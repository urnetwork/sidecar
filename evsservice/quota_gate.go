// The storage-limit gate on evs (EVSB-M2-15): §11.13's limit, wait and transfer rows and §20.7's limit, closure
// and allow rows. QuotaGate keeps the over-limit list Quota.OverLimit gives, reread every OverLimitInterval on
// its own goroutine, and classifies a push or an upload against it with no I/O, so a network past its storage
// limit, or spent, is refused new payload within one interval of api's list, itself a minute behind the usage
// batches (overshooting by up to a minute), and nothing else is:
//
//   - CheckUpload, a segment upload (EVSB-M2-09): refused while the network is over its limit or spent, a
//     re-seed upload excepted. A ?closure=1 upload goes to ChargeClosure instead, and a ?drop=1 upload to
//     ChargeDropUpload.
//   - CheckPush, step 5c (EVS1-M2-11): a push naming a new segment, a staged segment (format 2's, EVS2-M10-06) or
//     an inline record is refused, so a push that only removes versionless files, adding none, passes; maintenance,
//     which adds no payload (CONSUME, BASE, ERASE, PATH_EPOCH and its maps, DELETE, a repo's deletion and
//     restore, EvsReseed), a CUT, an erasure's CLOSURE, a DROP, whose uploads were charged as they came, a cancel,
//     and config and mailcfg pushes, which §7.9's own limits bound, are accepted.
//   - ChargeClosure, a ?closure=1 upload at the limit or while spent: at most 1,088 KiB, the eraser's own 60 a
//     minute and its turn of the network's pacing (evs_closure_uploads_per_s in equal turns), and its own daily
//     allowance, never under evs_closure_bytes_floor, all counted by Quota.CountRate on {sq_<network_id>}, a
//     refusal 429 with retry_after_ms. The eraser is the token's sidecar, so no eraser spends another's.
//   - ChargeClosureRecords, a CLOSURE push's inline records at the limit or while spent: the eraser's daily
//     allowance alone.
//   - ChargeDropUpload, a ?drop=1 upload at the limit or while spent, the newest version a drop writes again: the
//     network's own daily allowance, evs_drop_upload_bytes_per_day, counted on {sq_<network_id>}, a refusal 429 with
//     retry_after_ms to the next 00:00 UTC. A person whose storage is full makes room by deleting old versions, and
//     that must not need room first. Only a DROP push may name such an upload there, and only while its uploads are no
//     larger than the versions it writes again (QuotaPush.DropGrows): any other push naming a new segment is refused
//     at 5c as always, and GC takes an upload no push names.
//   - CheckRead, a read by a spent network (quota_read_gate.go): its own repos at evs_unpaid_read_rate, another
//     network's not at all. A storage limit never touches a read.
//
// A downgrade's grace (§20.7's downgrade row, §11.13.1's, D-QUOTA-19, D-EVS-80): a network on the list's
// GraceNetworks has its hosted store read-only whatever enforce_sidecar_limits says. The gate refuses in the order
// storage, grace, spent: the grace's Refusal answers a payload-adding upload or push as the limit does, and so a
// closure upload and a CLOSURE push's records are charged as at the limit, while reads, deletes, erasures,
// maintenance, re-seed uploads, the migration's reads and frees (lifecycle and re-seed pushes), and config and mailcfg
// pushes pass. A mail deposit (QuotaPush.MailDeposit, a DEPOSIT ref in a mail repo; D-MAIL-20, D-MAIL-21) is the one
// payload a grace may take: a lapse's (kind lapse, or a kind not yet known) takes it while the grace's MailRefusal
// is nil and refuses it with MailRefusal past the paid limit, the sender's retries then waiting; a chosen
// downgrade's refuses it with Refusal. A grace's mail rule stands in for the storage and spent lists for a deposit,
// so a lapsed card loses no mail. Ingest pushes, the outbox and sent copies are no deposits and are refused in either
// grace. A segment upload into a mail repo is judged as a deposit (question storage-plan-grace-deposit-uploads): the
// push that would name it, if no deposit, is refused at 5c and GC takes the orphan.
//
// A metadata cluster at §19.9's cohort limit holds every repo placed on it to what the limit accepts
// (cluster_limit.go): QuotaRefusesAtLimit classifies a push alone, and ChargeClosureAtClusterLimit and
// ChargeClosureRecordsOn hold its closure uploads and records to the closure bounds as at the limit. A drop's own
// upload has no allowance there: a full cluster takes a DROP that uploads nothing, and refuses one that does.
//
// TakesWritesFor says for how long at least the store has refused a network nothing for its plan, which a fresh read's
// answer tells the network's own devices (EvsReadFrame.takes_writes_ms; QD-2094). It is never longer than is sure:
//
//   - While the list names the network it is zero, and it counts from the read that first left it out.
//   - Another host may still refuse by the list before, so OverLimitSpread comes off. A gate that reads the list at every
//     check judges its store alone, and nothing comes off.
//   - A host that starts knows of nothing before its first list, and counts from there. So a restart is a break too, but
//     one that ends: it can make a wait for a session begin anew, and never for good.
//   - Before a first list it is unknown. While api gives no list it goes by the last one, as every refusal here does.
//
// Below the limit and not spent, closure uploads and records and a drop's uploads are ordinary payload, counted
// nowhere here.
// Storage quotas are soft (owner decisions 2, 10): until the first list is read, and while reads fail, the
// last list stands, none at first, so a gate that cannot read errs toward accepting, as CountRate fails open
// for a window when Redis is lost (§20.7). Safe for concurrent use.

package evsservice

import (
	"context"
	"errors"
	"iter"
	"maps"
	"sync"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The push flags of §11.13's maintenance pushes, which add no payload.
const quotaMaintenanceFlags = uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE |
	protocol.EvsPushFlag_EVS_PUSH_BASE |
	protocol.EvsPushFlag_EVS_PUSH_CONSUME |
	protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH |
	protocol.EvsPushFlag_EVS_PUSH_ERASE)

type QuotaGateSettings struct {
	// How often Quota.OverLimit is reread: 5 s (§20.6).
	OverLimitInterval time.Duration
	// Bounds one read. Non-positive leaves it to the gate's context: 4 s, inside the interval.
	OverLimitTimeout time.Duration
	// Reads the in-process quota at each decision so a changed local cap takes effect immediately.
	OverLimitEveryCheck bool
	// How much later than this host another host of the store may still refuse a network that the list no longer names:
	// 30 s, which holds two of its rereads where one failed (22 s) and what api's own caches keep of a plan (5 s).
	OverLimitSpread time.Duration
	// How long a network that left the list is remembered by itself, 1 h. One that left earlier counts as a break of every
	// network's writes, so what is remembered stays small and no answer is longer than is sure.
	OverLimitLeftDuration time.Duration
	// Times the rereads and what TakesWritesFor counts. nil takes the host's.
	Clock sidecar.Clock
	// A spent network's reads (quota_read_gate.go). nil takes the defaults.
	Read *QuotaReadSettings
}

func DefaultQuotaGateSettings() *QuotaGateSettings {
	return &QuotaGateSettings{
		OverLimitInterval:     5 * time.Second,
		OverLimitTimeout:      4 * time.Second,
		OverLimitSpread:       30 * time.Second,
		OverLimitLeftDuration: time.Hour,
		Read:                  DefaultQuotaReadSettings(),
	}
}

// What step 5c knows of a push when it asks the gate. EVS1-M2-11 fills it from the push, its payload and its
// repo.
type QuotaPush struct {
	// The repo's network: its storage and spent state count, as its stored bytes do.
	NetworkId connect.Id
	// EvsPush.flags.
	Flags uint32
	// The repo is a config or mailcfg repo: authorization, which §7.9's limits bound.
	Authorization bool
	// The push deletes or restores the repo (repo/ lifecycle), or is an EvsReseed's.
	Lifecycle bool
	// The segments the push introduces, the staged segments it carries (format 2) and the inline records it adds.
	NewSegmentCount    int
	StagedSegmentCount int
	InlineRecordCount  int
	// A push to a DEPOSIT ref in a MAILBOX repo, or in a general repo whose projected inbox is GROUP or ADMIN
	// (QuotaMailRepo): what a lapse's grace takes up to the paid limit. A vault or record deposit is never mail.
	MailDeposit bool
	// A DROP that uploads more than the versions it writes again held (check_drop.go's dropUploadsFit).
	DropGrows bool
}

// Whether a repo of kind and projected inbox holds mail (§15.4): a MAILBOX, or a general repo whose inbox is GROUP or
// ADMIN. A vault's or a record's deposits are never mail.
func QuotaMailRepo(kind protocol.RepoKind, inbox protocol.RepoInbox) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_MAILBOX:
		return true
	case protocol.RepoKind_REPO_KIND_GENERAL:
		return inbox == protocol.RepoInbox_REPO_INBOX_GROUP || inbox == protocol.RepoInbox_REPO_INBOX_ADMIN
	}
	return false
}

// Whether a push to a ref of refKind in a repo of kind and inbox is a mail deposit (QuotaPush.MailDeposit).
func QuotaMailDeposit(refKind uint32, kind protocol.RepoKind, inbox protocol.RepoInbox) bool {
	return refKind == uint32(protocol.EvsRefKind_EVS_REF_DEPOSIT) && QuotaMailRepo(kind, inbox)
}

// See the file header.
type QuotaGate struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *QuotaGateSettings
	clock    sidecar.Clock
	quota    sidecar.Quota
	// spent networks' reads, paced here (quota_read_gate.go)
	reads *quotaReadGate
	// Serializes reads and publication when the quota source runs in process.
	liveReadLock sync.Mutex

	stateLock sync.Mutex
	overLimit *sidecar.QuotaOverLimit
	readTime  time.Time
	// when each network that was on the list had left it, and since when no other was refused, zero while that is unknown
	networkIdLeftTimes map[connect.Id]time.Time
	takesWritesSince   time.Time
}

// The gate over host.Quota, its first read started at once. settings may be nil for the defaults. Close ends
// it.
func NewQuotaGate(ctx context.Context, host *sidecar.ServiceHost, settings *QuotaGateSettings) (*QuotaGate, error) {
	self, err := newQuotaGate(ctx, host, settings)
	if err != nil {
		return nil, err
	}
	if !self.settings.OverLimitEveryCheck {
		go self.run()
	}
	return self, nil
}

// NewQuotaGate without its goroutine, which a test drives through refresh.
func newQuotaGate(ctx context.Context, host *sidecar.ServiceHost, settings *QuotaGateSettings) (*QuotaGate, error) {
	if settings == nil {
		settings = DefaultQuotaGateSettings()
	}
	if host == nil || host.Quota == nil {
		return nil, errors.New("the quota gate needs ServiceHost.Quota")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	clock := settings.Clock
	if clock == nil {
		clock = host.ClockOrReal()
	}
	self := &QuotaGate{
		ctx:                cancelCtx,
		cancel:             cancel,
		settings:           settings,
		clock:              clock,
		quota:              host.Quota,
		reads:              newQuotaReadGate(clock, host.Quota, settings.Read),
		networkIdLeftTimes: map[connect.Id]time.Time{},
	}
	if settings.OverLimitEveryCheck {
		// every refusal of the store is this gate's, and it has made none
		self.takesWritesSince = clock.Now()
	}
	return self, nil
}

// Ends the rereads. The last list stands.
func (self *QuotaGate) Close() {
	self.cancel()
}

// Reads at once, then every interval, until Close.
func (self *QuotaGate) run() {
	for {
		self.refresh(self.ctx)
		select {
		case <-self.ctx.Done():
			return
		case <-self.clock.After(self.settings.OverLimitInterval):
		}
	}
}

// One read, then the spent readers' rates. A failed read keeps the last list and every rate.
func (self *QuotaGate) refresh(ctx context.Context) {
	if self.settings.OverLimitEveryCheck {
		self.liveReadLock.Lock()
		defer self.liveReadLock.Unlock()
	}
	readCtx := ctx
	if 0 < self.settings.OverLimitTimeout {
		var cancel context.CancelFunc
		readCtx, cancel = context.WithTimeout(ctx, self.settings.OverLimitTimeout)
		defer cancel()
	}
	overLimit, err := self.quota.OverLimit(readCtx)
	if err != nil || overLimit == nil {
		return
	}
	readTime := self.clock.Now()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.noteLeftWithLock(overLimit, readTime)
		self.overLimit = overLimit
		self.readTime = readTime
	}()
	// Update the limits of the spent networks reading here under the same bound.
	self.reads.refresh(readCtx, overLimit)
}

// Notes which networks of the last list the next one, read at readTime, no longer refuses.
func (self *QuotaGate) noteLeftWithLock(next *sidecar.QuotaOverLimit, readTime time.Time) {
	if self.takesWritesSince.IsZero() {
		self.takesWritesSince = readTime
	}
	if last := self.overLimit; last != nil {
		for _, networkIds := range []iter.Seq[connect.Id]{
			maps.Keys(last.StorageNetworkIdRefusals), maps.Keys(last.GraceNetworks), maps.Keys(last.SpentNetworkIdRefusals),
		} {
			for networkId := range networkIds {
				if quotaRefusalForNetwork(next, networkId) == nil {
					self.networkIdLeftTimes[networkId] = readTime
				}
			}
		}
	}
	for networkId, leftTime := range self.networkIdLeftTimes {
		if self.settings.OverLimitLeftDuration < readTime.Sub(leftTime) {
			delete(self.networkIdLeftTimes, networkId)
			if self.takesWritesSince.Before(leftTime) {
				self.takesWritesSince = leftTime
			}
		}
	}
}

// For how long at least the store has refused the network no write for its plan, zero while it does. false while that is
// unknown. See the file header.
func (self *QuotaGate) TakesWritesFor(networkId connect.Id) (time.Duration, bool) {
	if self.settings.OverLimitEveryCheck {
		self.refresh(self.ctx)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.takesWritesSince.IsZero() {
		return 0, false
	}
	if quotaRefusalForNetwork(self.overLimit, networkId) != nil {
		return 0, true
	}
	since := self.takesWritesSince
	if leftTime := self.networkIdLeftTimes[networkId]; since.Before(leftTime) {
		since = leftTime
	}
	if !self.settings.OverLimitEveryCheck {
		since = since.Add(self.settings.OverLimitSpread)
	}
	return max(0, self.clock.Now().Sub(since)), true
}

// The refusal the list holds for the network, in the order storage, grace, spent; nil while it is under the
// limit, in no grace and not spent.
func (self *QuotaGate) refusal(networkId connect.Id) *sidecar.QuotaRefusal {
	return quotaRefusalForNetwork(self.overLimitSnapshot(), networkId)
}

// Returns the latest successful quota snapshot, refreshing it inline for a local store.
func (self *QuotaGate) overLimitSnapshot() *sidecar.QuotaOverLimit {
	if self.settings.OverLimitEveryCheck {
		self.refresh(self.ctx)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.overLimit
}

// The refusal a grace answers payload with when api's row carries none: at the limit, a payment lifting it, so a
// grace never admits payload for want of its refusal (fails closed).
func quotaGraceDefaultRefusal() *sidecar.QuotaRefusal {
	return &sidecar.QuotaRefusal{LimitKey: "storage", Upgrade: true}
}

// The network's grace on the list, nil for none.
func quotaGraceForNetwork(overLimit *sidecar.QuotaOverLimit, networkId connect.Id) *sidecar.QuotaGrace {
	if overLimit == nil {
		return nil
	}
	return overLimit.GraceNetworks[networkId]
}

// Whether a grace is a lapse's, which takes mail: kind lapse, or a kind not yet known (question
// storage-plan-grace-detection). Any other kind reads as chosen, which takes none (fails closed).
func quotaGraceLapse(grace *sidecar.QuotaGrace) bool {
	return grace.Kind == sidecar.QuotaGraceKindLapse || grace.Kind == ""
}

// The grace's refusal of payload, copied.
func quotaGraceRefusal(grace *sidecar.QuotaGrace) *sidecar.QuotaRefusal {
	if grace.Refusal == nil {
		return quotaGraceDefaultRefusal()
	}
	copied := *grace.Refusal
	return &copied
}

// The grace's answer to a mail deposit, copied: a lapse's MailRefusal (nil takes it), a chosen downgrade's Refusal.
func quotaGraceMailRefusal(grace *sidecar.QuotaGrace) *sidecar.QuotaRefusal {
	if !quotaGraceLapse(grace) {
		return quotaGraceRefusal(grace)
	}
	if grace.MailRefusal == nil {
		return nil
	}
	copied := *grace.MailRefusal
	return &copied
}

// Copies the refusal so the caller cannot modify the quota snapshot. Storage, then grace, then spent.
func quotaRefusalForNetwork(overLimit *sidecar.QuotaOverLimit, networkId connect.Id) *sidecar.QuotaRefusal {
	if overLimit == nil {
		return nil
	}
	if refusal := overLimit.StorageNetworkIdRefusals[networkId]; refusal != nil {
		copied := *refusal
		return &copied
	}
	if grace := overLimit.GraceNetworks[networkId]; grace != nil {
		return quotaGraceRefusal(grace)
	}
	if refusal := overLimit.SpentNetworkIdRefusals[networkId]; refusal != nil {
		copied := *refusal
		return &copied
	}
	return nil
}

// Whether the network is over its storage limit, in a downgrade's grace, or spent.
func (self *QuotaGate) Over(networkId connect.Id) bool {
	return self.refusal(networkId) != nil
}

// A segment upload to a repo of the network: nil admits it. A re-seed upload passes at the limit and in a grace.
// One into a mail repo (QuotaMailRepo) in a grace is judged as a deposit: within a lapse's room it passes
// (question storage-plan-grace-deposit-uploads), and the non-deposit push that would name it is refused at 5c.
func (self *QuotaGate) CheckUpload(networkId connect.Id, reseed bool, mailRepo bool) *sidecar.QuotaRefusal {
	if reseed {
		return nil
	}
	overLimit := self.overLimitSnapshot()
	if grace := quotaGraceForNetwork(overLimit, networkId); grace != nil && mailRepo {
		return quotaGraceMailRefusal(grace)
	}
	return quotaRefusalForNetwork(overLimit, networkId)
}

// Step 5c's check: nil accepts the push. See the file header.
func (self *QuotaGate) CheckPush(push *QuotaPush) *sidecar.QuotaRefusal {
	overLimit := self.overLimitSnapshot()
	if grace := quotaGraceForNetwork(overLimit, push.NetworkId); grace != nil && push.MailDeposit && QuotaRefusesAtLimit(push) {
		// a grace's mail rule stands in for the storage and spent lists for a deposit (D-MAIL-20, D-MAIL-21)
		return quotaGraceMailRefusal(grace)
	}
	refusal := quotaRefusalForNetwork(overLimit, push.NetworkId)
	if refusal == nil || !QuotaRefusesAtLimit(push) || quotaDropPush(push) && !push.DropGrows {
		return nil
	}
	return refusal
}

// Whether the push is a drop or its cancel, whose uploads ChargeDropUpload has charged, or took as payload before the
// network was full, and which passes at the limit while they are no larger than what it writes again (DropGrows).
func quotaDropPush(push *QuotaPush) bool {
	return push.Flags&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) != 0
}

// Whether §20.7's storage limit refuses the push, as it does for a network at its limit or spent and, through the
// cohort limit, for every repo of a full cluster (cluster_limit.go): it names a new segment or inline record and is
// none of what the limit accepts. A DROP that names a new segment is among what it refuses, which a full cluster
// holds to, and a network's own limit does not (CheckPush). Pure.
func QuotaRefusesAtLimit(push *QuotaPush) bool {
	switch {
	case push.Authorization || push.Lifecycle:
		return false
	case push.Flags&uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE) != 0:
		// its inline records spend the eraser's allowance through ChargeClosureRecords, and its uploads
		// were charged through ChargeClosure
		return false
	case push.Flags&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP|protocol.EvsPushFlag_EVS_PUSH_CUT) != 0:
		// a drop or its cancel, or a CUT whose one staged record replaces its ref's erasure set: accepted
		// while it uploads no segment
		return push.NewSegmentCount != 0
	case push.Flags&quotaMaintenanceFlags != 0 && push.NewSegmentCount == 0 && push.StagedSegmentCount == 0 && push.InlineRecordCount == 0:
		return false
	}
	// a push that adds no payload passes whatever its flags: one that only removes versionless files among them
	return push.NewSegmentCount != 0 || push.StagedSegmentCount != 0 || push.InlineRecordCount != 0
}

// A ?closure=1 upload of byteCount by eraserId, the token's sidecar, to a repo of the network. Below the limit
// and not spent it is ordinary payload and nil comes back with no host call. At the limit or while spent: one
// over QuotaClosureUploadMaxByteCount is refused as any upload is, and the rest count on the eraser's rate,
// pacing and allowance under debitId, which a retry of the same upload repeats. An error means the count's
// outcome is unknown.
func (self *QuotaGate) ChargeClosure(ctx context.Context, networkId connect.Id, eraserId connect.Id, byteCount int64, debitId connect.Id) (*sidecar.QuotaRefusal, error) {
	refusal := self.refusal(networkId)
	if refusal == nil {
		return nil, nil
	}
	if byteCount < 0 || sidecar.QuotaClosureUploadMaxByteCount < byteCount {
		return refusal, nil
	}
	return self.quota.CountRate(ctx, networkId, map[string]int64{
		sidecar.QuotaRateKeyClosureUpload(eraserId): 1,
		sidecar.QuotaRateKeyClosureBytes(eraserId):  byteCount,
	}, debitId)
}

// A ?drop=1 upload of byteCount to a repo of the network. Below the limit and not spent it is ordinary payload and nil
// comes back with no host call. At the limit, in a grace or while spent it counts on the network's daily allowance for
// what its drops write again, under debitId, which a retry of the same upload repeats. An error means the count's
// outcome is unknown.
func (self *QuotaGate) ChargeDropUpload(ctx context.Context, networkId connect.Id, byteCount int64, debitId connect.Id) (*sidecar.QuotaRefusal, error) {
	refusal := self.refusal(networkId)
	if refusal == nil {
		return nil, nil
	}
	if byteCount < 0 {
		return refusal, nil
	}
	return self.quota.CountRate(ctx, networkId, map[string]int64{
		sidecar.QuotaRateKeyDropUploadBytes: byteCount,
	}, debitId)
}

// A CLOSURE push's inline records of byteCount by eraserId at the limit or while spent: the eraser's daily
// allowance alone (§20.7's allow row). Below the limit and not spent, nil with no host call.
func (self *QuotaGate) ChargeClosureRecords(ctx context.Context, networkId connect.Id, eraserId connect.Id, byteCount int64, debitId connect.Id) (*sidecar.QuotaRefusal, error) {
	return self.ChargeClosureRecordsOn(ctx, networkId, eraserId, byteCount, debitId, false)
}

// ChargeClosureRecords for a repo whose cluster stands at its cohort limit when clusterFull, which holds the
// records to the eraser's allowance as the storage limit does, whatever the network's own state (cluster_limit.go).
func (self *QuotaGate) ChargeClosureRecordsOn(ctx context.Context, networkId connect.Id, eraserId connect.Id, byteCount int64, debitId connect.Id, clusterFull bool) (*sidecar.QuotaRefusal, error) {
	if (self.refusal(networkId) == nil && !clusterFull) || byteCount <= 0 {
		return nil, nil
	}
	return self.quota.CountRate(ctx, networkId, map[string]int64{
		sidecar.QuotaRateKeyClosureBytes(eraserId): byteCount,
	}, debitId)
}

// ChargeClosure for a repo on a cluster at its cohort limit, which holds a closure upload to the storage limit's
// closure bounds whatever the network's own state (cluster_limit.go). A network at its own limit or spent is answered
// as ChargeClosure answers it. Otherwise oversize is true for an upload past QuotaClosureUploadMaxByteCount, which
// the cohort limit refuses 507, and refusal is the eraser's rate, pacing or allowance, a 429.
func (self *QuotaGate) ChargeClosureAtClusterLimit(ctx context.Context, networkId connect.Id, eraserId connect.Id, byteCount int64, debitId connect.Id) (refusal *sidecar.QuotaRefusal, oversize bool, err error) {
	if self.refusal(networkId) != nil {
		refusal, err := self.ChargeClosure(ctx, networkId, eraserId, byteCount, debitId)
		return refusal, false, err
	}
	if byteCount < 0 || sidecar.QuotaClosureUploadMaxByteCount < byteCount {
		return nil, true, nil
	}
	refusal, err = self.quota.CountRate(ctx, networkId, map[string]int64{
		sidecar.QuotaRateKeyClosureUpload(eraserId): 1,
		sidecar.QuotaRateKeyClosureBytes(eraserId):  byteCount,
	}, debitId)
	return refusal, false, err
}
