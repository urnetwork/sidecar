// The compute ledger's settings (DESIGN-COMPUTE §9, §14.4, §14.5, §16.5; BAL-M12-01): every limit §9 names, each
// defaulting to the design's figure, so no later ledger task adds a constant (QD-702). Every value that sets a limit,
// size, count, time, interval, threshold, retry or budget is a field here, set only in DefaultComputeLedgerSettings and
// read from the instance; only identifiers stay constants (compute_kinds.go).
//
// Money is int64 nano-USD, USD × 10^9 (D-BAL-2), never a float; packs and plans are counted in credits, one credit a
// dollar. Days are UTC days (Q-BAL-8).
//
// Where the device's compute client shares a format value with the routes (the packs, the plans, the promotion
// code's length, the charges page, the spend view's days), each side's settings carry it at the same default, and
// compute_kinds_client_test.go holds them to one another.
//
// Entry 23 of DESIGN-SECOND-PASS.md (§48, built before the second pass folds it in; tier-ledger-schema-1216) adds its
// figures here as fields: the tiers' prices and grants, credits in $5 steps, crypto's quantity, pay as you go's
// threshold, block, billing threshold and cap, storage's GB-month price over a 730-hour month and the retention
// reserve's 30 days, the reserve estimate's 1 credit, the month reserve's 30 days and 3-day warning, and the reserves'
// 400 days. Its 2026-12-16 amendment (D-TIER-39, CO-140; tier-credit-expiry) adds credit expiry's year, its notices at
// 30 and 7 days, its job's day and batch, and the terms' effective time, unset until the owner publishes them.

package model

import (
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One compute tier's monthly price and grant (§48.5): what every app, store and Stripe sell it at, and the compute
// credits its month's grant adds to the mail enclave's month.
type ComputeTierPlanSettings struct {
	Tier ComputeTierLevel
	// The monthly price in US dollars, nano-USD: one price everywhere, no regional tier, no yearly (D-TIER-1).
	PriceNanoUsd int64
	// The compute credits each month's grant holds beside the mail enclave's month (D-TIER-12).
	ComputeCredits int64
}

// One credit, a US dollar, in nano-USD (D-BAL-2): a unit, not a limit.
const ComputeCreditNanoUsd int64 = 1_000_000_000

// What one price unit of tokens counts: §6.3's prices are per million tokens.
const computeTokensPerPriceUnit int64 = 1_000_000

// The ledger's settings. See the file header.
type ComputeLedgerSettings struct {
	// §9.6's markup, a ratio: 6/5, the 1.20 Q-BAL-2 and CO-35 set on every model and shape, whichever market bought
	// the credits. The denominator is positive.
	MarkupNumerator   int64
	MarkupDenominator int64
	// The steps §9.6 rounds a retail price up to: $0.001 a million tokens, $0.001 an hour, $0.0001 a search. A GiB of
	// host egress takes the hour's $0.001, which §9.6 does not name (a reading; kind 4 is M14's). Each is positive.
	TokenPriceStepNanoUsd  int64
	HourPriceStepNanoUsd   int64
	GibPriceStepNanoUsd    int64
	SearchPriceStepNanoUsd int64

	// §9.5's Stripe packs, in credits: 10, 25, 50, 100, 250 and 500, none of 5, on which Stripe's fees take 9%.
	StripePackCredits []int64
	// The longest store subscription a store's monthly plan names, the App Store's original transaction id or Play's
	// purchase token, in bytes: 1024, past both stores' ids. A reading: neither store bounds a purchase token. §9.5's
	// store consumables and §9.8's monthly plans are gone: the stores and Stripe sell TierPlans' tiers (§48.5).
	StoreSubscriptionRefMaxByteCount int

	// §9.11's balance cap: $10,000 a network. A purchase that would pass it is refused before payment.
	BalanceCapNanoUsd int64
	// §9.11's new-account purchase limits, for each network and for each payer: $100 a UTC day and $200 in the first
	// NewAccountWindow (7 days), a payer's counted from its first purchase anywhere.
	NewAccountDayNanoUsd    int64
	NewAccountWindowNanoUsd int64
	NewAccountWindow        time.Duration
	// §9.11's daily load: at most $1,500 a UTC day for each network and each payer, across markets, promotion codes
	// counted with purchases (Q-BAL-15).
	DailyLoadNanoUsd int64
	// The most uncovered charges a credit or a reversal draws an overrun for (§9.4's "drawn from the next lot
	// credited"), oldest first within the charges' retention: 500, past any overrun the floor and the direct-call
	// exposure leave. An overrun no charge found within it stays in settled's negative, for the next lot. Not
	// positive draws none. A reading: §9.4 names no figure.
	OverrunDrawMaxChargeCount int
	// §9.11: 3-D Secure is requested on a first purchase above this: $50.
	ThreeDSecureAboveNanoUsd int64

	// §9.8's threshold top-up: T, the balance under which it fires ($5); P, the pack it buys (20 credits); L, the
	// most its top-ups charge in a calendar month ($200).
	ThresholdBelowNanoUsd      int64
	ThresholdPackCredits       int64
	ThresholdMonthLimitNanoUsd int64
	// At most 3 top-ups a UTC day.
	ThresholdDayMaxCount int
	// A failed top-up's retries, after the failure: 1 h, then 6 h.
	ThresholdRetryIntervals []time.Duration
	// The failures in a row after which threshold turns off and says so: 3.
	ThresholdFailureMaxCount int
	// The networks with threshold on that one compute_auto_renew run examines, by its cursor, before it continues where
	// it stopped: 500. A reading: §14.5 names no figure.
	AutoRenewBatchCount int

	// §48.6's other plans (compute_other_plan.go): the least time a plan's next bill is moved by, an hour, under which
	// two stores' clocks and a purchase's minutes are let go; the rows one run works on, 100; the waits after a store
	// that failed, from a minute, doubling to an hour; after how many failures a person is asked to end the other plan
	// themselves, 4, about a quarter of an hour; and after how many URnetwork is told, 8. Readings: the design names none.
	OtherPlanMoveMinTime      time.Duration
	OtherPlanBatchCount       int
	OtherPlanRetryInterval    time.Duration
	OtherPlanRetryMaxInterval time.Duration
	OtherPlanAskTryCount      int32
	OtherPlanAlarmTryCount    int32

	// §9.11's promotion codes: each lot at most $10; lapsing PromoLapse (30 days) after redemption; one code a
	// network in PromoNetworkInterval (30 days); after PromoFailureDayMaxCount (5) failed codes in a UTC day, a
	// network's attempts answer rate_limited until the next.
	PromoMaxNanoUsd         int64
	PromoLapse              time.Duration
	PromoNetworkInterval    time.Duration
	PromoFailureDayMaxCount int
	// A code is 8 to 32 letters and digits; one made for a single network is 16 random characters, about 80 bits.
	PromoCodeMinCharacterCount     int
	PromoCodeMaxCharacterCount     int
	PromoNetworkCodeCharacterCount int
	// A network's repeat of its redemption of a code within this answers the redemption's lot again, a retry; past
	// it, code_redeemed: 24 hours, past any client's retries of one request. A reading: §9.11 says a retry answers
	// the lot and names no window.
	PromoRetryWindow time.Duration
	// How long {cmpk_<network_id>} lives past its last write: a day, compute-2's ttl. Each UTC day's count is its own
	// field, so no count carries into the next day whatever the key's life.
	PromoFailureKeyTtl time.Duration
	// The most promotional lots one run of compute_promo_lapse lapses: 500, the rest left for the next hour's run. A
	// reading: §14.5 names no figure.
	PromoLapseBatchCount int
	// The longest campaign, operator's name or reason a code keeps, in bytes: 256. A reading: §14.4 names no figure.
	PromoTextMaxByteCount int

	// §9.12: a Stripe lot's unspent part is refundable for 30 days from purchase.
	RefundWindow time.Duration
	// How long after a self-serve refund the ledger asks Stripe for it once more, past the request's own try: 5 minutes.
	RefundSendDelay time.Duration
	// §9.12: a deleted network's unspent purchased credit goes back to the card within 90 days of purchase.
	ClosureRefundWindow time.Duration
	// How far back a closure reads the App Store's monthly grants for subscriptions that may still bill, as Pro's are
	// checked at deletion: 92 days, a period of at most 31 days and the App Store's 60 days of billing retry, past which
	// a subscription with no grant renews nothing. A reading: §9.12 names no figure.
	ClosureStoreWindow time.Duration
	// The most of those grants a closure asks the App Store about: 24, three months of eight subscriptions; past it the
	// closure counts the network's App Store subscriptions as renewing, so its deletion waits (fails closed). A
	// reading: §9.12 names no figure.
	ClosureStoreGrantMaxCount int

	// §9.4's and §14.6's retention: per-request rows 90 days; a web search's at most 72 hours, purged from 71 h 55 min
	// (§14.5); the day rows 400 days; lots, promotion codes and redemptions 7 years (financial records); a payer's
	// first day 2 years and its days 30 days; disputes 400 days.
	ChargeRetention          time.Duration
	SearchChargeRetention    time.Duration
	SearchChargePurgeAge     time.Duration
	DayRowRetention          time.Duration
	FinancialRecordRetention time.Duration
	PayerRetention           time.Duration
	PayerDayRetention        time.Duration
	DisputeRetention         time.Duration
	// How many UTC days of compute_charge partitions compute_rollup_day keeps made ahead of today: 7, so a missed
	// run or a week of them leaves no charge without its partition. A reading: §14.5 names no figure.
	ChargePartitionDaysAhead int
	// The networks one of compute_rollup_day's batches checks and prunes, each batch its own transactions, its indexed
	// cursor advancing past them: 100, so a batch's 400 days of day rows stay one short transaction's work. Must be
	// positive. A reading: §14.5 names no figure.
	RollupNetworkBatchCount int
	// How long a charge partition's drop waits for its locks on compute_charge: 5 s. A detach waits for an ACCESS
	// EXCLUSIVE lock, and every booking queues behind it while it waits, so the wait stays short and a busy pass drops
	// the partition on its next run. Must be positive. A reading: §14.5 names no figure.
	RollupDropLockTimeout time.Duration

	// §9.7's settlement: compute_settle runs every 2 s and books up to 500 settled operation rows a shard a run.
	SettleInterval      time.Duration
	SettleBatchRowCount int
	// The shards compute_op.shard spreads networks over, which compute_settle's runs take apart: 16. A reading: §9.4
	// names the column, not the count.
	SettleShardCount int
	// §9.7's handoff: a hold still unconfirmed after 60 s is dropped by the network's next script.
	UnconfirmedHoldMaxAge time.Duration
	// The most an admission waits for PostgreSQL to take its operation's row before it voids its hold and refuses
	// capacity: 10 s, well inside UnconfirmedHoldMaxAge, so a confirm follows the hold it confirms. A reading: §9.7
	// gives no figure.
	OpRowWriteMaxTime time.Duration
	// The retry a capacity refusal carries where PostgreSQL could not take the row (§9.7, §6.6): 5 s, a few of
	// compute_settle's runs. A reading: §9.7 asks for a retry time and gives none.
	CapacityRetry time.Duration
	// How long after its outcome's commit a settlement still turns its hold into an unsettled charge: 5 minutes, half
	// of ProjectionMemoTtl, so a script that runs late never meets a booked operation whose memo has gone, and
	// counts it twice. Past it, compute_settle's drop releases the hold with its charge counted. Must stay below
	// ProjectionMemoTtl.
	SettleScriptWindow time.Duration
	// How long a compute tier's change on Stripe and its record may take, whatever becomes of the request that asked
	// for it (§48.6): 2 minutes, past two calls of 30 s and their tries again. A reading: no section names a figure.
	// The host's repeat time of a change (ComputeStripeSettings.TierChangeRepeatTime) must stay above it.
	TierChangeTimeout time.Duration
	// How long one change of a network's tier may keep the network's others waiting (ComputeTierLock): 3 minutes, past
	// TierChangeTimeout, so only a process that died lets it lapse; and how often one that waits asks again: 100 ms.
	TierChangeLockTime     time.Duration
	TierChangeLockPollTime time.Duration
	// The grain a search's and a direct call's times are kept to, and a search's key is timed to: a minute (§9.7,
	// §14.6's compute-1 and compute-10).
	OpMinuteGrain time.Duration
	// The period of kind 4's charges, an enclave's host egress, and of an egress hour's key: an hour (§9.6).
	EnclaveHostEgressInterval time.Duration
	// The longest catalog id a row may name, in bytes: 96, the device's label bound (ComputeClientSettings'
	// LabelMaxCharacterCount), past which the device refuses an answer naming it.
	CatalogIdMaxByteCount int
	// The longest provider reference a row keeps, a TEE call's instance and provider nonce, in bytes: 256. A
	// reading: §9.4 gives no figure.
	ProviderRefMaxByteCount int
	// The most open rows compute_op_recover examines in a run: 500, as a settle batch, so a backlog is worked through
	// run by run rather than in one pass.
	RecoverBatchRowCount int
	// §14.7: a row settled and unbooked past 60 s pages.
	SettledUnbookedPageAge time.Duration
	// §9.7's recovery: a TEE call open 10 minutes settles from its provider's usage record; any row open 24 hours is
	// released at no charge, its cost URnetwork's.
	TeeRecoverAfter time.Duration
	OpReleaseAfter  time.Duration
	// §14.5's runs: compute_op_recover every minute, compute_auto_renew every minute, compute_suspend every minute,
	// compute_promo_lapse hourly, compute_rollup_day daily at RollupDayOffset past 00:00 UTC (02:00).
	RecoverInterval    time.Duration
	AutoRenewInterval  time.Duration
	SuspendInterval    time.Duration
	PromoLapseInterval time.Duration
	RollupDayOffset    time.Duration

	// §9.7's exposure rule, the network's exposure: its open direct calls may leave it at most $5 below its floor, and
	// their shortfalls, how far past their budget reservations they may run, at most $5, an overrun its network is
	// charged (Q-BAL-16 by the owner, QD-1678).
	DirectExposureNanoUsd int64
	// §44.7: a second unanswered overrun within 30 days pauses that provider. Must be positive.
	DirectMismatchWindow time.Duration
	// compute-1's ttl for a direct-call mismatch (QD-1476): 400 days, as disputes, so a review finds it well past the
	// window; compute_rollup_day deletes it after, and with its network before. Longer than DirectMismatchWindow.
	DirectMismatchRetention time.Duration
	// The longest reference an operator's review of a direct-call mismatch keeps, a ticket's id, in bytes: 256, as
	// a provider reference. A reading: §9.11 names a review and no figure (BAL-M12-21).
	DirectMismatchReviewRefMaxByteCount int

	// §9.9's floor: the smaller of $5 and FloorEnclaveTime (an hour) of the network's running enclaves' rates.
	FloorMaxNanoUsd  int64
	FloorEnclaveTime time.Duration
	// §9.9's grace: grace older than an hour suspends.
	GraceMaxAge time.Duration
	// §9.9's burn: the trailing 24 h of charges, or the running enclaves' hourly rates × 24 if larger; low under
	// LowBurnTime (24 h) of it.
	BurnWindow  time.Duration
	LowBurnTime time.Duration
	// §9.9's fixed amount: low under $1 as well, whatever the burn (owner decision 1715). It is below the smallest
	// purchase (CreditMinNanoUsd), so an account isn't low after the first cent of one, and below pay as you go's
	// PaygoThresholdNanoUsd, whose block doesn't wait for this state.
	LowNanoUsd int64
	// compute_suspend's accounts: one run examines at most SuspendBatchCount, by its cursor, before it continues where
	// it stopped (500), and takes every account not active and every one whose update_time moved in the last
	// SuspendLookback (10 minutes, past several missed runs of its minute). A reading: §14.5 names no figure.
	SuspendBatchCount int
	SuspendLookback   time.Duration

	// §9.11's search cap: at most 200 searches a UTC day for a network until 7 days after its oldest unreversed paid
	// lot, then 2,000; more only by URnetwork's review (`sidecarctl compute search-cap`).
	SearchCapNew         int64
	SearchCapEstablished int64
	SearchCapAge         time.Duration

	// §9.11's new-account enclave gates: 1 CPU enclave until 24 h after the first successful payment; GPU shapes after
	// $50 of lifetime purchases.
	EnclaveNewAccountCpuCount  int
	EnclaveNewAccountWait      time.Duration
	EnclaveGpuPurchasesNanoUsd int64
	// §9.6's enclave interval: running time is written every 10 minutes and the next 10 held.
	EnclaveInterval time.Duration
	// §9.9's indexer enclave: past its month reserve (§48.13, MonthReserveTime below), 72 hours of grace at
	// suspension, its intervals held past the floor by up to that much of its price.
	IndexerGraceTime time.Duration

	// §48.4 and §48.5's compute tiers, in 48.4's order: Compute Mini at $14.99 with 5 compute credits a month, Compute
	// Pro at $29.99 with 15, Compute Ultra at $99.99 with 70 (CO-121, Q-TIER-1, Q-TIER-12).
	TierPlans []ComputeTierPlanSettings
	// The month a tier's grant counts the mail enclave's time at, the cheapest verified cpu-1 offer for an average
	// month: 730 hours (§48.5).
	TierEnclaveMonthTime time.Duration
	// §48.7's credits: bought in steps of $5, from $5 to $500 a purchase, at that many dollars (D-TIER-3).
	CreditStepNanoUsd int64
	CreditMinNanoUsd  int64
	CreditMaxNanoUsd  int64
	// §48.8's crypto invoice for credits: quantity, the number of credit steps, 1 to 20, so $5 to the rail's $100 an
	// invoice (D-TIER-14).
	CryptoStepMinCount int64
	CryptoStepMaxCount int64
	// §48.9's pay as you go: T, the balance (holds left out) a block is added below, $5; the block, $5; the billing
	// threshold Stripe invoices the period's blocks at, $50, which cannot rise above PaygoFirstBillAtMaxNanoUsd ($50)
	// until the network's first pay-as-you-go invoice is paid; and the month's cap a payer sets by default, $200
	// (D-TIER-19, Q-TIER-14).
	PaygoThresholdNanoUsd      int64
	PaygoBlockNanoUsd          int64
	PaygoBillAtNanoUsd         int64
	PaygoFirstBillAtMaxNanoUsd int64
	PaygoCapNanoUsd            int64
	// The longest a meter event may be retried under the same id. Leave
	// an hour inside Stripe's 24 hour deduplication window.
	PaygoMeterRetryWindow time.Duration
	// How long a network is told that the last setup it finished isn't used
	// (ComputePaygoSetupEnded), and that longer than Stripe repeats an event, 72 hours.
	PaygoSetupEndedMaxAge time.Duration
	// §48.11's storage: 0.05 credits a GB-month (CO-126) of the network's logical stored bytes, a GB being
	// StorageGbByteCount (10^9) bytes, as 48.11's "100 GB reserves 4.93 credits" counts it; a month of storage is
	// StorageMonthTime, 730 hours, so an hour's charge is the GB-month price ÷ 730; charged every StorageChargeInterval,
	// an hour (D-TIER-25, Q-TIER-23).
	StorageGbMonthNanoUsd int64
	StorageGbByteCount    int64
	StorageMonthTime      time.Duration
	StorageChargeInterval time.Duration
	// The hourly storage job (compute_storage): the networks one page of the hosted store's sample names, each page's
	// hours written before the next is read.
	StorageSamplePageSize int
	// §48.11's retention reserve: held bytes, live and retained, × the GB-month price for StorageRetentionTime, 30
	// days of 24 hours, the longest a hosted byte can be kept unpaid (Q-TIER-28), so the target is 720 h ÷ 730 of a
	// month's storage: 4.93 credits for 100 GB. Recomputed with each StorageChargeInterval's sample (Q-TIER-29).
	StorageRetentionTime time.Duration
	// Before an upload, push or copy that would raise the storage reserve by more than this, `ur` and the apps show its
	// estimate once: 1 credit (Q-TIER-34).
	ReserveEstimateAboveNanoUsd int64
	// §48.11's "When the balance runs out" (D-TIER-25, Q-TIER-22): a suspended network's hosted storage is deleted
	// StorageSuspendDeleteAfter (30 days) after its suspension, its billing contacts and devices warned
	// StorageSuspendWarningLeadDays (14, 7 and 1 days) before, and never before the shortest warning has had its whole
	// lead.
	StorageSuspendDeleteAfter     time.Duration
	StorageSuspendWarningLeadDays []int
	// Since when a person can bring their network's hosted storage home to their own devices (owner decisions 1188 and
	// 1203): the days above count from it where the suspension is older. Zero, the default, says that nobody can yet, and
	// then no hosted store is deleted for a suspension, warned of or given a day: it stays, read-only.
	StorageMoveHomeTime time.Time
	// §48.13's month reserve: 30 days of the shape's price, renewed at the period's end, the sponsor's devices and the
	// billing contacts told MonthReserveWarning (3 days) before when available cannot cover the next (D-TIER-6).
	MonthReserveTime    time.Duration
	MonthReserveWarning time.Duration
	// How long the person's on or off waits for a change of the enclave under way, a provider's call in it, before it
	// is refused: under the 30 seconds a device gives the request.
	MonthReserveChoiceWait time.Duration
	// §48.17: a reserve's rows, and what it returned, are kept 400 days, as the day rollups are.
	ReserveRetention time.Duration
	// §48.7's credit expiry (D-TIER-39, CO-140; tier-credit-expiry): a network's free balance, a Team's shared one,
	// lapses CreditLifetimeMonthCount calendar months (12, a year) after the last credit added to it, a purchase, a
	// compute plan's grant or a pay-as-you-go block, each moving compute_account.credit_expire_time; a promotion, an
	// adjustment and a reversal move nothing. Calendar months, not a fixed duration, so a year from Dec 16, 2026 is
	// Dec 16, 2027 whatever leap day lies between. Must be positive.
	CreditLifetimeMonthCount int
	// The notices before the date, to the Owners and Billing admins: 30 and 7 days. Each positive; the job owes one
	// at the smallest offset the time left falls within, so a date it first sees 6 days ahead owes the 7-day notice
	// alone.
	CreditExpiryNoticeOffsets []time.Duration
	// compute_credit_expiry's run: daily, beside compute_promo_lapse. A reading: §48.7 says "at the date" and names no
	// cadence, and a day is the date's grain.
	CreditExpiryInterval time.Duration
	// The networks one page of compute_credit_expiry reads, by its network-id cursor; a run reads pages until one comes
	// back short: 500. A reading: §48.7 names no figure.
	CreditExpiryBatchCount int
	// When the new terms take effect (§48.7's "Credits sold before the rule, if any, start their year on the day the
	// new terms take effect, with notice"): every network's date is at least a lifetime past it. nil, the default
	// until the owner publishes the terms, keeps the rule off: compute_credit_expiry lapses nothing and owes no notice,
	// and the balance route names no date, while credits added still move the stored date.
	CreditExpiryTermsTime *time.Time
	// The times in which nothing could spend a network's credit, which move that date on (owner decision 1507;
	// controller/compute_credit_closed.go): one check every CreditClosedInterval, an hour. One counts from
	// CreditClosedLeast, a day.
	CreditClosedInterval time.Duration
	CreditClosedLeast    time.Duration
	// How long after a check that found everything closed it counts as closed with no answer since: three days. Neither
	// a check that fails nor one that comes late then shortens it, and one that never comes again doesn't keep it
	// going.
	CreditClosedUnseenMax time.Duration
	// The networks asked about at once.
	CreditClosedWorkerCount int

	// D-BAL-11: at most 10 disputes a network a UTC day; disputes from at least 3 networks past 0.5% of a provider's
	// requests in a day page (DisputePageBasisPoints 50, in hundredths of a percent).
	DisputeNetworkDayMaxCount int
	DisputePageNetworkCount   int
	DisputePageBasisPoints    int64

	// §16.5's budgets the broker enforces by default, until CACL's resolver reads the policy's (C§16.4): per agent
	// id and per tagged subject $5 a UTC day and $50 a month; per untagged device, for calls naming no agent, $20 a
	// day and $200 a month; per untagged device across all its agents and calls, $50 a day (CO-41, Q-CACL-4).
	DefaultAgentDayNanoUsd         int64
	DefaultAgentMonthNanoUsd       int64
	DefaultDeviceDayNanoUsd        int64
	DefaultDeviceMonthNanoUsd      int64
	DefaultDeviceCeilingDayNanoUsd int64

	// §9.7's lost cache: an absent or marked projection answers held with this retry: one second.
	ProjectionRebuildRetry time.Duration
	// A hold that open holds, not the balance or a budget, stand in the way of answers held with this retry: 2 s,
	// compute_settle's run, after which a booked batch has freed room. A reading: §6.6 asks for a retry time.
	HeldRetry time.Duration
	// How long a projection script remembers an operation it voided or dropped, so a repeat answers its first
	// outcome: 10 minutes, past every retry of a call or search; the operation row's state is the lasting record.
	// Within compute-1's hour for what Redis holds of a call.
	ProjectionMemoTtl time.Duration
	// A subject's budget counters live this long past their last write: 63 days, past this UTC month and the last,
	// the two a counter's fields name.
	BudgetCounterTtl time.Duration
	// The longest budget name a counter's field carries: 24 bytes of [a-z0-9_], room for §16.5's names and a
	// policy budget's own, short enough that a hold's field stays small. A reading: §16.4 names no figure.
	ProjectionBudgetNameMaxByteCount int
	// The most budget lines one hold carries: 32, past any policy's lines for one call's subjects (its agent, device,
	// member and network, a day's and a month's each, and their defaults), so one script's work stays bounded. A
	// reading: §16.4 names no figure.
	ProjectionHoldMaxLineCount int

	// The most decisions one POST compute/v1/budget/raise presents (§16.3's kind 21): 16, past any requests rule's k,
	// so a body of many tiny decisions makes the gate verify no more than that many signatures. A reading: §16.6
	// names no figure.
	BudgetRaiseDecisionMaxCount int

	// The spend view's window for callers that omit the days parameter, including today so far. The established
	// default is seven UTC days.
	SpendDayCount int
	// The explicit request limit in UTC days. Zero uses the larger of 30 days (Q-UI-13) and the configured
	// legacy window. A positive value caps explicit requests, while an omitted day count uses SpendDayCount.
	SpendMaxDayCount int
	// The compact JSON byte limit for the explicit default window grouped by member. A positive value
	// can tighten the protocol default. A nonpositive value uses that default.
	SpendMemberAnswerMaxByteCount int64
	// §14.3's charges route: 100 rows a page, the device's ChargesPageRowCount.
	ChargesPageRowCount int
	// The lots a page of the credits holds at least, whole months together, while the network has as many.
	LotsPageRowCount int
	// The most rows a charges, statement or spend answer holds: 10,000, the device's AnswerMaxRowCount, past which
	// the device refuses an answer whole.
	AnswerMaxRowCount int
}

// The most UTC days an explicit spend request can ask for.
func (self *ComputeLedgerSettings) SpendRequestMaxDayCount() int {
	if self.SpendMaxDayCount == 0 {
		return max(protocol.DefaultComputeSpendSettings().DayCount, self.SpendDayCount)
	}
	return self.SpendMaxDayCount
}

// The maximum response size for the explicit default window grouped by member.
func (self *ComputeLedgerSettings) SpendMemberAnswerByteLimit() int64 {
	limit := protocol.DefaultComputeSpendSettings().MemberAnswerMaxByteCount
	if self.SpendMemberAnswerMaxByteCount > 0 {
		return min(self.SpendMemberAnswerMaxByteCount, limit)
	}
	return limit
}

// What held bytes of hosted storage cost for held, at the GB-month price over a month of StorageMonthTime, rounded up
// to the nano-USD: for StorageRetentionTime, the retention reserve's target (§48.11: held bytes × 0.05 a GB-month ×
// 720 ÷ 730). Zero for no bytes, no time, or a settings value that is not positive; past an int64, the largest one,
// which no balance funds.
func (self *ComputeLedgerSettings) StorageNanoUsd(heldBytes int64, held time.Duration) int64 {
	return (sidecar.ComputeStoragePrice{
		GbMonthNanoUsd: self.StorageGbMonthNanoUsd,
		GbByteCount:    self.StorageGbByteCount,
		MonthTime:      self.StorageMonthTime,
	}).NanoUsd(heldBytes, held)
}

// The retention reserve's target for held bytes (§48.11): StorageNanoUsd over StorageRetentionTime.
func (self *ComputeLedgerSettings) StorageRetentionTargetNanoUsd(heldBytes int64) int64 {
	return self.StorageNanoUsd(heldBytes, self.StorageRetentionTime)
}

// The date a credit added at added carries the balance to (§48.7): CreditLifetimeMonthCount calendar months on, in
// UTC.
func (self *ComputeLedgerSettings) CreditExpireTimeAfter(added time.Time) time.Time {
	return added.UTC().AddDate(0, self.CreditLifetimeMonthCount, 0)
}

// Whether §48.7's expiry is in force: the terms' effective time is set and the lifetime is positive. Off, nothing
// lapses and no date is shown (CreditExpiryTermsTime).
func (self *ComputeLedgerSettings) CreditExpiryInForce() bool {
	return self.CreditExpiryTermsTime != nil && 0 < self.CreditLifetimeMonthCount
}

// The earliest date any balance can expire on: a lifetime after the terms take effect, which credits added before
// them start their year at (§48.7). nil while the rule is off.
func (self *ComputeLedgerSettings) CreditExpiryFloor() *time.Time {
	if !self.CreditExpiryInForce() {
		return nil
	}
	floor := self.CreditExpireTimeAfter(*self.CreditExpiryTermsTime)
	return &floor
}

// The date a balance whose stored compute_account.credit_expire_time is stored expires on: the later of it and the
// floor, a stored nil (credit added before the column, or none) taking the floor. nil while the rule is off.
func (self *ComputeLedgerSettings) CreditExpireTimeOf(stored *time.Time) *time.Time {
	floor := self.CreditExpiryFloor()
	if floor == nil {
		return nil
	}
	if stored != nil && floor.Before(*stored) {
		expire := stored.UTC()
		return &expire
	}
	return floor
}

// The tier's price and grant, nil for a tier TierPlans does not hold.
func (self *ComputeLedgerSettings) TierPlan(tier ComputeTierLevel) *ComputeTierPlanSettings {
	for i := range self.TierPlans {
		if self.TierPlans[i].Tier == tier {
			plan := self.TierPlans[i]
			return &plan
		}
	}
	return nil
}

// The ledger's defaults, the only place one is set.
func DefaultComputeLedgerSettings() *ComputeLedgerSettings {
	spend := protocol.DefaultComputeSpendSettings()
	usd := func(dollars int64) int64 {
		return dollars * ComputeCreditNanoUsd
	}
	day := 24 * time.Hour
	// a price in US cents, for the tiers' prices
	cents := func(cents int64) int64 {
		return cents * (ComputeCreditNanoUsd / 100)
	}
	return &ComputeLedgerSettings{
		MarkupNumerator:        6,
		MarkupDenominator:      5,
		TokenPriceStepNanoUsd:  1_000_000,
		HourPriceStepNanoUsd:   1_000_000,
		GibPriceStepNanoUsd:    1_000_000,
		SearchPriceStepNanoUsd: 100_000,

		StripePackCredits: []int64{10, 25, 50, 100, 250, 500},

		StoreSubscriptionRefMaxByteCount: 1024,

		BalanceCapNanoUsd:         usd(10_000),
		NewAccountDayNanoUsd:      usd(100),
		NewAccountWindowNanoUsd:   usd(200),
		NewAccountWindow:          7 * day,
		DailyLoadNanoUsd:          usd(1_500),
		OverrunDrawMaxChargeCount: 500,
		ThreeDSecureAboveNanoUsd:  usd(50),

		ThresholdBelowNanoUsd:      usd(5),
		ThresholdPackCredits:       20,
		ThresholdMonthLimitNanoUsd: usd(200),
		ThresholdDayMaxCount:       3,
		ThresholdRetryIntervals:    []time.Duration{1 * time.Hour, 6 * time.Hour},
		ThresholdFailureMaxCount:   3,
		AutoRenewBatchCount:        500,

		OtherPlanMoveMinTime:      1 * time.Hour,
		OtherPlanBatchCount:       100,
		OtherPlanRetryInterval:    1 * time.Minute,
		OtherPlanRetryMaxInterval: 1 * time.Hour,
		OtherPlanAskTryCount:      4,
		OtherPlanAlarmTryCount:    8,

		PromoMaxNanoUsd:                usd(10),
		PromoLapse:                     30 * day,
		PromoNetworkInterval:           30 * day,
		PromoFailureDayMaxCount:        5,
		PromoCodeMinCharacterCount:     8,
		PromoCodeMaxCharacterCount:     32,
		PromoNetworkCodeCharacterCount: 16,
		PromoRetryWindow:               24 * time.Hour,
		PromoFailureKeyTtl:             24 * time.Hour,
		PromoLapseBatchCount:           500,
		PromoTextMaxByteCount:          256,

		RefundWindow:              30 * day,
		RefundSendDelay:           5 * time.Minute,
		ClosureRefundWindow:       90 * day,
		ClosureStoreWindow:        92 * day,
		ClosureStoreGrantMaxCount: 24,

		ChargeRetention:          90 * day,
		SearchChargeRetention:    72 * time.Hour,
		SearchChargePurgeAge:     71*time.Hour + 55*time.Minute,
		DayRowRetention:          400 * day,
		FinancialRecordRetention: 7 * 365 * day,
		PayerRetention:           2 * 365 * day,
		PayerDayRetention:        30 * day,
		DisputeRetention:         400 * day,
		ChargePartitionDaysAhead: 7,
		RollupNetworkBatchCount:  100,
		RollupDropLockTimeout:    5 * time.Second,

		SettleInterval:        2 * time.Second,
		SettleBatchRowCount:   500,
		SettleShardCount:      16,
		UnconfirmedHoldMaxAge: 60 * time.Second,
		OpRowWriteMaxTime:     10 * time.Second,
		CapacityRetry:         5 * time.Second,
		SettleScriptWindow:    5 * time.Minute,
		TierChangeTimeout:     2 * time.Minute,

		TierChangeLockTime:     3 * time.Minute,
		TierChangeLockPollTime: 100 * time.Millisecond,

		OpMinuteGrain: time.Minute,

		EnclaveHostEgressInterval: time.Hour,
		CatalogIdMaxByteCount:     96,
		ProviderRefMaxByteCount:   256,
		RecoverBatchRowCount:      500,

		SettledUnbookedPageAge: 60 * time.Second,
		TeeRecoverAfter:        10 * time.Minute,
		OpReleaseAfter:         24 * time.Hour,
		RecoverInterval:        1 * time.Minute,
		AutoRenewInterval:      1 * time.Minute,
		SuspendInterval:        1 * time.Minute,
		PromoLapseInterval:     1 * time.Hour,
		RollupDayOffset:        2 * time.Hour,

		DirectExposureNanoUsd:   usd(5),
		DirectMismatchWindow:    30 * day,
		DirectMismatchRetention: 400 * day,

		DirectMismatchReviewRefMaxByteCount: 256,

		FloorMaxNanoUsd:   usd(5),
		FloorEnclaveTime:  1 * time.Hour,
		GraceMaxAge:       1 * time.Hour,
		BurnWindow:        24 * time.Hour,
		LowBurnTime:       24 * time.Hour,
		LowNanoUsd:        usd(1),
		SuspendBatchCount: 500,
		SuspendLookback:   10 * time.Minute,

		SearchCapNew:         200,
		SearchCapEstablished: 2_000,
		SearchCapAge:         7 * day,

		EnclaveNewAccountCpuCount:  1,
		EnclaveNewAccountWait:      24 * time.Hour,
		EnclaveGpuPurchasesNanoUsd: usd(50),
		EnclaveInterval:            10 * time.Minute,
		IndexerGraceTime:           72 * time.Hour,

		TierPlans: []ComputeTierPlanSettings{
			{Tier: ComputeTierLevelMini, PriceNanoUsd: cents(1_499), ComputeCredits: 5},
			{Tier: ComputeTierLevelPro, PriceNanoUsd: cents(2_999), ComputeCredits: 15},
			{Tier: ComputeTierLevelUltra, PriceNanoUsd: cents(9_999), ComputeCredits: 70},
		},
		TierEnclaveMonthTime:        730 * time.Hour,
		CreditStepNanoUsd:           usd(5),
		CreditMinNanoUsd:            usd(5),
		CreditMaxNanoUsd:            usd(500),
		CryptoStepMinCount:          1,
		CryptoStepMaxCount:          20,
		PaygoThresholdNanoUsd:       usd(5),
		PaygoBlockNanoUsd:           usd(5),
		PaygoBillAtNanoUsd:          usd(50),
		PaygoFirstBillAtMaxNanoUsd:  usd(50),
		PaygoCapNanoUsd:             usd(200),
		PaygoMeterRetryWindow:       23 * time.Hour,
		PaygoSetupEndedMaxAge:       7 * 24 * time.Hour,
		StorageGbMonthNanoUsd:       cents(5),
		StorageGbByteCount:          1_000_000_000,
		StorageMonthTime:            730 * time.Hour,
		StorageChargeInterval:       time.Hour,
		StorageSamplePageSize:       500,
		StorageRetentionTime:        30 * day,
		ReserveEstimateAboveNanoUsd: usd(1),
		MonthReserveTime:            30 * day,
		MonthReserveWarning:         3 * day,
		MonthReserveChoiceWait:      20 * time.Second,
		ReserveRetention:            400 * day,
		CreditLifetimeMonthCount:    12,
		CreditExpiryNoticeOffsets:   []time.Duration{30 * day, 7 * day},
		CreditExpiryInterval:        day,
		CreditExpiryBatchCount:      500,
		CreditExpiryTermsTime:       nil,
		CreditClosedInterval:        time.Hour,
		CreditClosedLeast:           day,
		CreditClosedUnseenMax:       3 * day,
		CreditClosedWorkerCount:     8,

		StorageSuspendDeleteAfter:     30 * day,
		StorageSuspendWarningLeadDays: []int{14, 7, 1},
		StorageMoveHomeTime:           time.Time{},

		DisputeNetworkDayMaxCount: 10,
		DisputePageNetworkCount:   3,
		DisputePageBasisPoints:    50,

		DefaultAgentDayNanoUsd:         usd(5),
		DefaultAgentMonthNanoUsd:       usd(50),
		DefaultDeviceDayNanoUsd:        usd(20),
		DefaultDeviceMonthNanoUsd:      usd(200),
		DefaultDeviceCeilingDayNanoUsd: usd(50),

		ProjectionRebuildRetry: 1 * time.Second,
		HeldRetry:              2 * time.Second,
		ProjectionMemoTtl:      10 * time.Minute,
		BudgetCounterTtl:       63 * day,

		ProjectionBudgetNameMaxByteCount: 24,
		ProjectionHoldMaxLineCount:       32,

		BudgetRaiseDecisionMaxCount: 16,

		SpendDayCount:                 spend.LegacyDayCount,
		SpendMemberAnswerMaxByteCount: spend.MemberAnswerMaxByteCount,
		ChargesPageRowCount:           100,
		LotsPageRowCount:              20,
		AnswerMaxRowCount:             10_000,
	}
}
