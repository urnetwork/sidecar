// searchsigner's settings (DESIGN-COMPUTE §21.5, §21.9, §14.4, §14.5, §14.7; SRCH-M13-03; QD-702): every limit the
// payer key's engine reads, each a field set only by DefaultSearchSignerSettings, so the settlement and transfer
// watchers (SRCH-M13-04), the payee screen and its lists (SRCH-M13-05) and the float (SRCH-M13-06) only read it. The
// format the device checks what the signer signs against (the authorization's minute and its window, the nonce's
// size, the network name's bound, USDC's unit in nano-USD) is the root's WebSearchSettings, which these carry rather
// than copy (connect/CODESTYLE.md's "a limit both ends share"). Identifiers (routes, refusal codes, alarm kinds,
// Redis families, the vault file's name) stay constants in their files.
//
// Several defaults are the draft's figures until G-SRCH-parallel's load test sets the global rate (§21.9, §21.11):
// the signer's own rate, its daily cap and max_unsettled are each written in terms of the broker's draft global rate,
// 10 searches a second at the gateway's 10,000 units ($0.01), and move with it.

package searchsigner

import (
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
)

// The signer's tunables.
type SearchSignerSettings struct {
	// D-CPHASE-9: signing stays off, every sign answering stopped, whatever else holds, until the signer block's config
	// sets it; false by default, so a host that sets nothing signs nothing.
	Enabled bool
	// The search engines the signer pays (decision 1498), by their names in the policy's search line. One absent here is
	// closed alone, its signs answering engine_closed, whatever the line says, while the others are paid on.
	SearchEngines map[string]*SearchSignerSearchEngineSettings

	// The format both ends share (§21.5): the authorization's minute grain and its window of 60 s before the minute to
	// 120 s after it, the 32-byte nonce, the network name's bound and USDC's 1,000 nano-USD a unit. nil:
	// sidecar.DefaultWebSearchSettings.
	WebSearch *sidecar.WebSearchSettings

	// The signer's own rate (§21.5's "a rate-limited signer"): at most RateWindowCount sign requests each RateWindow
	// on one host, 20 a second, twice the broker's draft global rate, so a breached broker meets it before the float.
	// Each must be positive.
	RateWindow      time.Duration
	RateWindowCount int
	// The signer's own daily cap (§21.5's "under a daily cap of its own"): at most DayMaxCount authorizations and
	// DayMaxValue of value, in the asset's units, a UTC day by their minute: 432,000 and $4,320, half a day at the
	// draft global rate, which no honest day reaches before the load test sets the rate; all engines together. Each
	// must be positive.
	DayMaxCount int64
	DayMaxValue uint64
	// max_unsettled (§21.5's Finality and attribution, §21.9): the value issued and not yet final the signer signs
	// under, in the asset's units: an hour of searches at the draft global rate, 36,000 at 10,000 units, so one lost
	// ticket map leaves at most that unattributed. Past it a sign answers unsettled_cap; at UnsettledPageBasisPoints of
	// it, 8,000 (80%), the gauge the monitor pages from crosses its line (§14.7). Must be positive.
	MaxUnsettledValue        uint64
	UnsettledPageBasisPoints int

	// What MG-S1 keeps (§14.4, compute-10): each issued nonce a day past its window, NonceRetention; each day's totals
	// seven years, DayRetention. Each must be positive.
	NonceRetention time.Duration
	DayRetention   time.Duration
	// The most rows one retention pass deletes: 1,000.
	PruneBatchMaxCount int

	// A ticket's life in the signer's own Redis (§21.5's No shared key): ticket to nonce, payee and value, kept until
	// the broker answers the authorization's report, at most TicketTtl, 3 hours, past the window's end, Base's
	// finality of about 30 minutes, the broker's hour of report grace and a pull's wait. A ticket that outlives it is
	// one whose report no broker answered, and its settlement, if any, counts unattributed. Must be positive.
	TicketTtl time.Duration

	// The API's bounds (§14.2): a request's body at most RequestMaxByteCount, 1 MiB, room for a batch of answers; a
	// sealed payee at most SealedPayeeMaxByteCount, 4 KiB (X-Wing's encapsulation and one AES-128-GCM payee take under
	// 1.2 KiB); a ticket exactly TicketByteCount, 32 bytes, the broker's draw, a format of the signer's API; at most
	// ReportBatchMaxCount reports a pull and AnswerBatchMaxCount answers a call, 500 each, the broker's batch.
	RequestMaxByteCount     int64
	SealedPayeeMaxByteCount int
	TicketByteCount         int
	ReportBatchMaxCount     int
	AnswerBatchMaxCount     int

	// The vault file that holds the keys (searchsigner-keys.yml): at most KeysFileMaxByteCount, 16 KiB.
	KeysFileMaxByteCount int
	// The signer's Redis must keep nothing (§14.4): its persistence is asked at start within
	// PersistenceCheckTimeout, 5 s, and the signer does not start unless it is sure persistence is off.
	PersistenceCheckTimeout time.Duration

	// Base read twice (§21.5, §14.5; SRCH-M13-04): compute_search_settle reads each finalized block both sources
	// report, polling their finalized heads every SettleInterval, 2 s, Base's block time; compute_search_watch reads
	// each block at latest every WatchInterval, 2 s. A pass moves at most SettleBlockBatchMaxCount blocks, 100, and
	// the watcher reads at most WatchBlockBatchMaxCount blocks a pass, 100, each eth_getLogs spanning at most
	// WatchLogsBlockRangeMaxCount, 50, under every provider's cap.
	SettleInterval              time.Duration
	WatchInterval               time.Duration
	SettleBlockBatchMaxCount    int
	WatchBlockBatchMaxCount     int
	WatchLogsBlockRangeMaxCount int
	// The source-agreement rule (§21.5): a finalized block counts only once at least AgreeingSourceCount sources, 2,
	// report it with one hash, and every source the signer reads must agree, so a source behind holds the cursor and a
	// source that disagrees pauses signing and settlement and pages. Must be at least 2.
	AgreeingSourceCount int
	// One JSON-RPC call to a Base source (base_rpc.go): within BaseCallTimeout, 10 s; its answer at most
	// BaseAnswerMaxByteCount, 4 MiB; a block's logs at most BaseLogMaxCount, 10,000, past which the answer is refused
	// and the block read again; a log's topics at most BaseLogTopicMaxCount, the EVM's 4, and its data at most
	// BaseLogDataMaxByteCount, 64 KiB, where USDC's logs hold 32 bytes.
	BaseCallTimeout         time.Duration
	BaseAnswerMaxByteCount  int64
	BaseLogMaxCount         int
	BaseLogTopicMaxCount    int
	BaseLogDataMaxByteCount int

	// The payee screen's lists (§21.5's Screening the payee, §14.5's compute_sanctions_list; SRCH-M13-05): fetched
	// every ListsFetchInterval, an hour; a source failing ListsPageAfter, 24 hours, pages; at ListsStopAfter, 72 hours,
	// all signing stops (lists_stale) until a fetch succeeds.
	ListsFetchInterval time.Duration
	ListsPageAfter     time.Duration
	ListsStopAfter     time.Duration
	// The lists the screen reads (lists.go): OFAC's SDN list first, then each list counsel names (G-SRCH-parallel),
	// each its name, URL and parser. At least one, each name its own; a list no fetch has yet brought holds the screen
	// stale, so a list added here stops signing until its first fetch succeeds.
	ListSources []*SearchListSourceSettings
	// One list's fetch through the host's egress: within ListFetchTimeout, 2 minutes, under the jobs' pass bound; its
	// body at most ListMaxByteCount, 256 MiB, OFAC's SDN XML running to tens of MB; at most ListAddressMaxCount
	// addresses, 1,000,000, a list past it refused whole. Each must be positive.
	ListFetchTimeout    time.Duration
	ListMaxByteCount    int64
	ListAddressMaxCount int
	// A host that does not run compute_sanctions_list (one not holding the jobs' lock) reloads its screen from
	// search_signer_screen at its next check once its copy is ListsReloadInterval old, 5 minutes, so every host
	// screens by the leader's fetch. Must be positive.
	ListsReloadInterval time.Duration

	// The float (§21.5's payer key, §21.8's Paying Parallel, §14.5's compute_search_float; SRCH-M13-06): refilled
	// every FloatInterval, an hour, to at most FloatReach of searches at the current daily rate, two days; a payer
	// balance under FloatPageReach of searches, a day, pages. The signer's half of §21.8's reconciliation, CheckDay,
	// runs at CheckDayTimeOfDay past 00:00 UTC, 04:00, for the day before.
	FloatInterval     time.Duration
	FloatReach        time.Duration
	FloatPageReach    time.Duration
	CheckDayTimeOfDay time.Duration
	// A payer balance under FloatLowAmount, in the asset's units, 25,000,000 ($25, 5,000 of Brave's searches), alarms at
	// every pass (search_float_low), whether or not any search ran and whether or not there is a funder: so a float
	// filled by hand is filled again in time. Zero never alarms.
	FloatLowAmount uint64
	// The current daily rate those reaches are measured in (float.go): the value of the authorizations whose minutes
	// fell in the last FloatRateWindow, 24 hours, that settled or still may, scaled to a day. Must be positive.
	FloatRateWindow time.Duration
	// Each refill window, a FloatInterval of the clock, explains the authorizations whose minutes fell in the window
	// FloatSettleLag before it, an hour, by when Base has made each final (about 30 minutes past its window), so each
	// settlement is explained by one window alone; a window with an authorization not yet final waits. A pass looks
	// back FloatCatchUpCount windows, 12, for one no pass reached, within the day search_signer_nonce keeps a nonce.
	// The lag must be positive and the catch-up's reach within NonceRetention.
	FloatSettleLag    time.Duration
	FloatCatchUpCount int
	// The treasury's withdrawal API (float_coinbase.go), Coinbase Prime's REST API at FloatFunderUrl: a withdrawal of
	// USDC on FloatFunderNetworkId's FloatFunderNetworkType network ("base", "mainnet"), only for a policy whose asset is
	// on FloatFunderChain, the CAIP-2 network those name (eip155:8453), so a test chain's policy withdraws nothing;
	// each call within FloatFunderCallTimeout, 30 s, its answer at most FloatFunderAnswerMaxByteCount, 1 MiB; a
	// listing at most FloatFunderPageMaxCount pages, 20, of FloatFunderPageLimit withdrawals, 100; the credentials'
	// vault file at most FloatFunderFileMaxByteCount, 16 KiB. Each bound must be positive.
	FloatFunderUrl                string
	FloatFunderNetworkId          string
	FloatFunderNetworkType        string
	FloatFunderChain              string
	FloatFunderCallTimeout        time.Duration
	FloatFunderAnswerMaxByteCount int64
	FloatFunderPageLimit          int
	FloatFunderPageMaxCount       int
	FloatFunderFileMaxByteCount   int
	// CheckDay's read of a day's settlements on Base (float.go): each eth_getLogs spans at most
	// CheckDayLogsBlockRangeMaxCount blocks, 100, so the payer's logs at the draft global rate stay within
	// BaseLogMaxCount; the day's bounds are found by bisection within CheckDayBisectMaxCount reads each, 64. Each must
	// be positive.
	CheckDayLogsBlockRangeMaxCount int
	CheckDayBisectMaxCount         int
}

// What the signer holds one search engine to, beside what it holds them to together.
type SearchSignerSearchEngineSettings struct {
	// The most value it signs for the engine a UTC day, by the authorizations' minutes, in the asset's units. Reached,
	// the engine is closed until the next day, so searches go to the others. Must be positive.
	DayMaxValue uint64
}

// The defaults, the only place one is set.
func DefaultSearchSignerSettings() *SearchSignerSettings {
	return &SearchSignerSettings{
		Enabled: false,
		// each to the whole day's value, which holds them together; a block's config sets a lower one
		SearchEngines: map[string]*SearchSignerSearchEngineSettings{
			sidecar.WebSearchEngineBrave:    {DayMaxValue: 4_320_000_000},
			sidecar.WebSearchEngineParallel: {DayMaxValue: 4_320_000_000},
		},
		WebSearch: sidecar.DefaultWebSearchSettings(),

		RateWindow:      1 * time.Second,
		RateWindowCount: 20,
		DayMaxCount:     432_000,
		DayMaxValue:     4_320_000_000,

		MaxUnsettledValue:        360_000_000,
		UnsettledPageBasisPoints: 8_000,

		NonceRetention:     24 * time.Hour,
		DayRetention:       7 * 365 * 24 * time.Hour,
		PruneBatchMaxCount: 1_000,

		TicketTtl: 3 * time.Hour,

		RequestMaxByteCount:     1024 * 1024,
		SealedPayeeMaxByteCount: 4 * 1024,
		TicketByteCount:         32,
		ReportBatchMaxCount:     500,
		AnswerBatchMaxCount:     500,

		KeysFileMaxByteCount:    16 * 1024,
		PersistenceCheckTimeout: 5 * time.Second,

		SettleInterval:              2 * time.Second,
		WatchInterval:               2 * time.Second,
		SettleBlockBatchMaxCount:    100,
		WatchBlockBatchMaxCount:     100,
		WatchLogsBlockRangeMaxCount: 50,
		AgreeingSourceCount:         2,
		BaseCallTimeout:             10 * time.Second,
		BaseAnswerMaxByteCount:      4 * 1024 * 1024,
		BaseLogMaxCount:             10_000,
		BaseLogTopicMaxCount:        4,
		BaseLogDataMaxByteCount:     64 * 1024,

		ListsFetchInterval: 1 * time.Hour,
		ListsPageAfter:     24 * time.Hour,
		ListsStopAfter:     72 * time.Hour,
		ListSources: []*SearchListSourceSettings{
			{
				// OFAC's SDN list as its Sanctions List Service publishes it, the classic XML (unverified against the
				// live service in this draft: compute-plan-adapters-before-commitment)
				Name:   SearchListOfacSdn,
				Url:    "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML",
				Format: SearchListFormatOfacSdnXml,
			},
		},
		ListFetchTimeout:    2 * time.Minute,
		ListMaxByteCount:    256 * 1024 * 1024,
		ListAddressMaxCount: 1_000_000,
		ListsReloadInterval: 5 * time.Minute,

		FloatInterval:     1 * time.Hour,
		FloatReach:        48 * time.Hour,
		FloatPageReach:    24 * time.Hour,
		CheckDayTimeOfDay: 4 * time.Hour,
		FloatLowAmount:    25_000_000,
		FloatRateWindow:   24 * time.Hour,
		FloatSettleLag:    1 * time.Hour,
		FloatCatchUpCount: 12,

		FloatFunderUrl:                "https://api.prime.coinbase.com",
		FloatFunderNetworkId:          "base",
		FloatFunderNetworkType:        "mainnet",
		FloatFunderChain:              "eip155:8453",
		FloatFunderCallTimeout:        30 * time.Second,
		FloatFunderAnswerMaxByteCount: 1024 * 1024,
		FloatFunderPageLimit:          100,
		FloatFunderPageMaxCount:       20,
		FloatFunderFileMaxByteCount:   16 * 1024,

		CheckDayLogsBlockRangeMaxCount: 100,
		CheckDayBisectMaxCount:         64,
	}
}

// The shared format, the defaults where none is set.
func (self *SearchSignerSettings) webSearch() *sidecar.WebSearchSettings {
	if self.WebSearch == nil {
		return sidecar.DefaultWebSearchSettings()
	}
	return self.WebSearch
}

// An error for settings no signer could sign or settle under: a rate, cap, size, life or interval that is not
// positive, a window the format does not give, or a source-agreement rule that reads one source alone.
func (self *SearchSignerSettings) Validate() error {
	webSearch := self.webSearch()
	switch {
	case webSearch.AuthorizationGrain < time.Second || webSearch.AuthorizationGrain%time.Second != 0:
		return fmt.Errorf("searchsigner: the authorization's grain is whole seconds")
	case webSearch.WindowAfter <= 0 || webSearch.WindowBefore < 0 || webSearch.NonceByteCount <= 0 || webSearch.NetworkMaxByteCount <= 0:
		return fmt.Errorf("searchsigner: the window, the nonce's size and the network's bound are positive")
	case self.RateWindow <= 0 || self.RateWindowCount <= 0:
		return fmt.Errorf("searchsigner: the signer's rate is positive")
	case self.DayMaxCount <= 0 || self.DayMaxValue == 0 || self.MaxUnsettledValue == 0:
		return fmt.Errorf("searchsigner: the daily cap and max_unsettled are positive")
	case self.UnsettledPageBasisPoints <= 0 || 10_000 < self.UnsettledPageBasisPoints:
		return fmt.Errorf("searchsigner: max_unsettled's page is a share of it")
	case self.NonceRetention <= 0 || self.DayRetention <= 0 || self.PruneBatchMaxCount <= 0:
		return fmt.Errorf("searchsigner: the retentions and the prune's batch are positive")
	case self.TicketTtl <= webSearch.WindowAfter:
		return fmt.Errorf("searchsigner: a ticket outlives its window")
	case self.RequestMaxByteCount <= 0 || self.SealedPayeeMaxByteCount <= 0 || self.TicketByteCount <= 0 ||
		self.ReportBatchMaxCount <= 0 || self.AnswerBatchMaxCount <= 0 || self.KeysFileMaxByteCount <= 0:
		return fmt.Errorf("searchsigner: the API's bounds are positive")
	case self.PersistenceCheckTimeout <= 0:
		return fmt.Errorf("searchsigner: the persistence check's bound is positive")
	case self.SettleInterval <= 0 || self.WatchInterval <= 0 || self.SettleBlockBatchMaxCount <= 0 || self.WatchBlockBatchMaxCount <= 0 ||
		self.WatchLogsBlockRangeMaxCount <= 0:
		return fmt.Errorf("searchsigner: the watchers' cadences and batches are positive")
	case self.AgreeingSourceCount < 2:
		return fmt.Errorf("searchsigner: Base is read from at least two sources")
	case self.BaseCallTimeout <= 0 || self.BaseAnswerMaxByteCount <= 0 || self.BaseLogMaxCount <= 0 || self.BaseLogTopicMaxCount < 3 ||
		self.BaseLogDataMaxByteCount < 32:
		return fmt.Errorf("searchsigner: a Base call's bounds are positive")
	case self.ListsFetchInterval <= 0 || self.ListsPageAfter <= 0 || self.ListsStopAfter < self.ListsPageAfter:
		return fmt.Errorf("searchsigner: the lists' cadence and page are positive, and their stop comes at or after the page")
	case self.ListFetchTimeout <= 0 || self.ListMaxByteCount <= 0 || self.ListAddressMaxCount <= 0 || self.ListsReloadInterval <= 0:
		return fmt.Errorf("searchsigner: a list's fetch bounds are positive")
	case self.FloatInterval <= 0 || self.FloatReach <= 0 || self.FloatPageReach <= 0 || self.FloatRateWindow <= 0 ||
		self.FloatSettleLag <= 0 || self.FloatCatchUpCount < 0:
		return fmt.Errorf("searchsigner: the float's cadence, reaches, rate window and lag are positive")
	case self.NonceRetention <= time.Duration(self.FloatCatchUpCount+1)*self.FloatInterval+self.FloatSettleLag:
		return fmt.Errorf("searchsigner: the float looks back past the nonces' retention")
	case self.CheckDayTimeOfDay < 0 || searchSignerUtcDay <= self.CheckDayTimeOfDay:
		return fmt.Errorf("searchsigner: the day's check runs within a day")
	case self.FloatFunderNetworkId == "" || self.FloatFunderNetworkType == "" || self.FloatFunderChain == "" ||
		self.FloatFunderCallTimeout <= 0 || self.FloatFunderAnswerMaxByteCount <= 0 || self.FloatFunderPageLimit <= 0 ||
		self.FloatFunderPageMaxCount <= 0 || self.FloatFunderFileMaxByteCount <= 0:
		return fmt.Errorf("searchsigner: the funder's network is named and its bounds are positive")
	case self.CheckDayLogsBlockRangeMaxCount <= 0 || self.CheckDayBisectMaxCount <= 0:
		return fmt.Errorf("searchsigner: the day's check's bounds are positive")
	}
	for name, engine := range self.SearchEngines {
		if !slices.Contains(sidecar.WebSearchEngines, name) || engine == nil || engine.DayMaxValue == 0 {
			return fmt.Errorf("searchsigner: %q is a search engine of this build with a positive daily cap", name)
		}
	}
	if err := validateSearchFloatFunderUrl(self.FloatFunderUrl); err != nil {
		return err
	}
	return validateSearchListSources(self.ListSources)
}
