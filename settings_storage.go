// Community's storage settings (§5.4's SidecarStorageSettings; owner decision 816; D-CORE-24), on every leg: the
// storage service a device runs for the store it holds (storage_service.go), and the cache, write queue, hints,
// pairing and migration a device whose store another holds keeps. Hosts adjust them per class as for Search (§18.4),
// and the person's cap and cache choices persist per network in §5.9's storage.state over them.
//
// This file is a shared list from storage-service on: a later track adds its fields to its sub-object here, keeping
// every other track's at track-sync.

package sidecar

import (
	"time"
)

// §5.4's Storage settings. Every number is positive but the two settings:"zero" byte counts, whose zero is unbounded.
type SidecarStorageSettings struct {
	// settings:"zero": Zero means none: the default leaves a held store unbounded, limited only by its disk; at a cap
	// the service refuses the pushes that add payload, as §20.7's over-limit list does (§11.13.1).
	CapByteCount int64 `settings:"zero"`
	// settings:"zero": Zero means unbounded, the default on daemon hosts; 2 GiB on app hosts and every js leg:
	// Community's cache of a store another device holds, evicting least recently used clean, unpinned content, never a
	// queued write (§11.11).
	CacheByteCount int64 `settings:"zero"`
	// 64 MiB on daemon hosts, 4 MiB on app hosts and every js leg: a held store's in-process state (leases, the push
	// sequence, hints, the head cache), inside MemoryBudgetByteCount; pushes stream through §11.15's Blobs.
	MemoryByteCount int64
	// 30 s, doubling to HolderRetryMaxInterval: redialing an unreachable holder, and at once at a foreground, the person's
	// retry, this device's return to the network or the holder's own word (§9.9).
	HolderRetryInterval time.Duration
	// 10 min: where HolderRetryInterval's doubling stops.
	HolderRetryMaxInterval time.Duration
	// settings:"zero": 1 min: how long after somebody's read, list or search found the holder away the device redials it
	// from Device.ListenRetryInterval on, doubling to HolderRetryInterval, in place of the schedule above. Zero means that
	// the schedule above holds whoever waits.
	HolderWaitWindow time.Duration `settings:"zero"`
	// 4 http streams a device keeps to its holder, beside one hints stream; the in-process transport's too.
	StreamCount int
	// 60 s: an idle http stream to the holder closes.
	StreamIdleTimeout time.Duration
	// 1,024: the holder's evs/store max_streams, so 200 devices' five each fit.
	ListenStreamCount int
	// 1 GiB: a held store refuses payload while its disk's free space is under it, as at its cap (§11.13.1's refusal
	// row).
	ReserveByteCount int64
	// App hosts: true, the default: a phone's island rides its iCloud or Google backup, sealed objects only, its keys
	// kept out (§5.9's backup; §11.13.1's backup row); the person's switch in storage settings persists over it.
	OsBackup bool
	// The hints a held store sends and a device takes over evs/store's kind 2 (§6.8, §9.9): storage-socket-hints and
	// storage-hints-wake fill it.
	Hints *SidecarStorageHintsSettings
	// Island pairing (§7.9's pair row; owner decision 816's answer 19): storage-pair-route fills it.
	Pairing *SidecarStoragePairingSettings
	// Store migrations (§11.12): storage-migrate-routes and storage-migrate-engine fill it.
	Migrate *SidecarStorageMigrateSettings
	// The cache of a store another device holds (§11.11), beside CacheByteCount: storage-cache fills it.
	Cache *SidecarStorageCacheSettings
	// The write queue for a holder that is away (§11.11): storage-queue fills it.
	Queue *SidecarStorageQueueSettings
	// The storage component's own (storage-daemon-core): its status events and its cached limits.
	Device *SidecarStorageDeviceSettings

	// The clock a held store's log takes its entries' times and ends its recovery windows by, nil, the only value a
	// release has, for the device's own: a test's (SetLogClockForTest).
	logClock Clock

	// How this device keeps and takes over full copies, a *StorageCopiesSettings, which not every build has. nil, the only
	// value a release has, for the defaults: a test's (SetStorageCopiesForTest).
	copies any
}

// The hints' settings beyond the router's wire limits, which the root's StorageHintRouterSettings keeps: a held
// store's router takes them (StorageHintRouterSettingsOf), and a device's dialer FrameMaxByteCount.
type SidecarStorageHintsSettings struct {
	// 100 ms: how long a holder's batch of hints for one stream waits from its first, coalesced as §6.8's listener
	// coalesces.
	CoalesceInterval time.Duration
	// 64: the newest hints of a topic in a batch that keep their bytes (§6.8's TopicHintBodyCount).
	TopicHintBodyCount int
	// 1,024: the hints a holder keeps unsent for one stream; past it the stream closes and its next reset carries
	// what moved.
	StreamQueueMaxCount int
	// 1 h: how long a holder keeps the versions of a client with no open hints stream, as {scp_<C>}ver lives.
	ClientIdleLifetime time.Duration
	// 2: the hints streams a holder keeps open for one client, its one (§9.9's count) and the one it opens as it
	// reconnects before the holder sees the old one end; past it the client's oldest closes.
	ClientStreamMaxCount int
	// 8 MiB on daemon hosts, about 60,000 topics, and 512 KiB on app hosts and every js leg, within
	// MemoryByteCount: what a holder's table of its clients' versions holds at most, past which it forgets the
	// clients with no open stream that it hinted longest ago.
	TableMaxByteCount int64
	// 64 KiB: the largest hints frame a device reads from its holder, far past a reset part's 48 versions.
	FrameMaxByteCount int
	// 1 s: how long a holder's batch of wakes waits from its first, so a burst of pushes is one POST /sidecar/hint
	// (D-PROTO-24; storage_backend_wake.go).
	WakeBatchInterval time.Duration
	// 64: the items one POST /sidecar/hint carries, D-PROTO-24's most; a larger value sends 64.
	WakeItemMaxCount int
	// 4,096: the (repo, sidecar) wakes a holder keeps to ask api for, the newest version of each; past it a new one is
	// dropped, which its subscriber's next wake or resync covers.
	WakePendingMaxCount int
	// 30 s: how long a holder waits after a POST /sidecar/hint that failed other than by 429.
	WakeRetryInterval time.Duration
	// 1 s: how long it waits after a 429 that named no retry_after_ms.
	WakeRateLimitInterval time.Duration
	// 4,096: the clients whose sidecar a holder remembers, from their requests and their hints streams, so it can ask
	// api for one whose stream is closed; past it the one named longest ago is forgotten, and is not woken until it
	// reaches the store again.
	WakeTargetMaxCount int
	// 1 min: how long a holder keeps the evs hints it gave an open stream, so that api is asked for them where the
	// stream then ends by its device's silence and not by its close: longer than a peer may stay silent (§6.7's
	// PeerSilenceTimeout and a PingTimeout). 0 keeps none.
	WakeLostStreamInterval time.Duration
}

// The hints' defaults (§6.8; D-CORE-24).
func defaultSidecarStorageHintsSettings() *SidecarStorageHintsSettings {
	return &SidecarStorageHintsSettings{
		CoalesceInterval:     100 * time.Millisecond,
		TopicHintBodyCount:   64,
		StreamQueueMaxCount:  1024,
		ClientIdleLifetime:   1 * time.Hour,
		ClientStreamMaxCount: 2,
		TableMaxByteCount:    8 * 1024 * 1024,
		FrameMaxByteCount:    64 * 1024,

		WakeBatchInterval:     1 * time.Second,
		WakeItemMaxCount:      64,
		WakePendingMaxCount:   4096,
		WakeRetryInterval:     30 * time.Second,
		WakeRateLimitInterval: 1 * time.Second,
		WakeTargetMaxCount:    4096,

		WakeLostStreamInterval: 1 * time.Minute,
	}
}

// Island pairing's settings (§7.9's pair and unpair rows; STORAGE-814.md's limits as settings).
type SidecarStoragePairingSettings struct {
	// 5 min: how long pairing stays open on this device once the person opens it: the pairing route answers offer,
	// confirm and cancel only meanwhile, and an unfiled pairing ends with it.
	PairingOpenTimeout time.Duration
	// 7 days: how long an ended or retired pairing stays listed by storage.pairings.
	EndedRetention time.Duration
	// 30 s, HolderRetryInterval's default: the wait between tries of an unpairing's hand-off to the peer, which
	// retries until it lands.
	UnpairRetryInterval time.Duration
	// 24 h: how long a paired device's SSH key is taken after that device last stated it. Every reach exchange states
	// it again, so a key it revoked while the two could not talk is taken no longer than this.
	PairedSshKeyMaxAge time.Duration
	// 6 h: how old the kept time of a paired device's SSH key may be before the same key, stated again, is written
	// again. Each reach exchange states it, and a keychain write for each would be one a paired device every refresh.
	PairedSshKeyKeepInterval time.Duration
	// 10 min: how far ahead of this device's clock a paired device's SSH key statement may have been issued. Of two
	// statements the later issued stands, so one from a clock far ahead would stand over every later one.
	PairedIssuedSkew time.Duration
	// 2 s, ListenPositionWait's default: how long a paired device's ask of this one's reach waits for the policy to
	// come to the position its admission is read at. One asked the moment the pairing ends would else be told of no
	// route and no name.
	ReachPolicyWait time.Duration
	// 5 s: how long a pairing whose admission the island's log just took waits for this device's own state to hold it
	// before it reads paired. A dial made in between would know of no pairing with the peer.
	FiledAdmissionWait time.Duration
}

// Store migrations' settings (storage-migrate-engine).
type SidecarStorageMigrateSettings struct {
	// 3: copy rounds while the source keeps moving, before the cut-over and its final round (§11.13.1's copy row).
	CopyRoundCount int
	// 1 MiB: the most bytes one mirror read of a copy round asks, inside §11.15's 4 MiB working set.
	CopyRangeByteCount int64
	// 20,000: how many staged segments the verification holds in memory at once, some 2 MiB, as it looks for the one that a
	// copy lacks (storage_migrate_staged.go). It reads the copy's list of segments once for each so many.
	StagedChunkCount int
	// 1 MiB: how much of the rows of a repo's proof to its source stays in memory, those of some 12,000 objects
	// (storage_home_rows.go). The rest lies sealed on disk until the source has taken them.
	ProofMemoryByteCount int64
	// 4 MiB/s: the inventory's time estimate's rate (§11.13.1's inventory row), until the move's own is measured.
	EstimateByteRate int64
	// 10 s: how much copying EstimateByteRate counts as beside the measured rate (storage_migrate_estimate.go), so that
	// a few small repos, which take a call's time and not their bytes', do not make days of a large one.
	EstimateSetTime time.Duration
	// 1 min: how long a proposed move's count of its repos in their source may take, which the bar shows
	// (StorageMigrationProposal.Count).
	ProposalCountTimeout time.Duration
	// 64 KiB: the largest request the migration driver's route on a held store takes (storage_migrate_remote.go).
	DriverRequestMaxByteCount int64
	// How many acts of drivers the mover remembers, so that one which comes again is done once: the last 256.
	DriverActCount int
	// 16 MiB: the largest answer a driver reads from that route, every migration's record with its repos and clashes.
	DriverAnswerMaxByteCount int64
	// 8 MiB: the largest record of one migration, its repos and clashes, about 20,000 repos, inside a driver's answer
	// (storage_migrate_record.go). A move with more is refused as it is proposed.
	RecordMaxByteCount int64
	// 2 s: how often a run asks again for the deliveries of a moved repo's keys that wait, and for this device's own key of a
	// repo it merges into; no interval, never. A device's first use of a moved repo turns its key, and until that rotation
	// is at the store no delivery can be made; a device its network's store just admitted is handed that store's keys a
	// moment later.
	KeysRetryInterval time.Duration
	// 2 min: for how long it asks before it stops paused.
	KeysRetryTime time.Duration
	// 30 days: how long the holder of a store that moved up whole goes on telling the Owner's other devices how that move
	// ended (storage_follow.go). A device away for longer reads it from the hosted store.
	MovedAnswerTime time.Duration
	// 64: the most entries a device asks evs for in one try, for the stop of the config repo that another Owner's device
	// left behind as it handed the hosted log back (storage_log_handback.go). The next try goes on past them.
	HandbackClaimCount int
}

// The cache's settings beyond its cap.
type SidecarStorageCacheSettings struct {
}

// The write queue's settings.
type SidecarStorageQueueSettings struct {
}

// The storage component's settings (§5.4's storage event, §20.5's limits).
type SidecarStorageDeviceSettings struct {
	// 5 s: a storage event that changes only Queued, the quiet sync status, is raised at most once in it; any other
	// change raises one at once, carrying the queue count too.
	StatusEventInterval time.Duration
	// 15 min: how often the component asks api GET /sidecar/limits again while a generation runs, its last answer
	// cached for the store's quota and StorageMode with no I/O.
	LimitsRefreshInterval time.Duration
	// 1 s: the first wait before api is asked again where the network's storage went elsewhere than its answer says,
	// doubled each time up to LimitsRefreshInterval, which ends the asking (followStorageLimits).
	LimitsFollowInterval time.Duration
	// 15 s: how old the component's last ask may be while a page shows the storage, whose hosted size is in that answer; an
	// older one is asked again (StorageViewed).
	LimitsViewedInterval time.Duration
	// 24 h: how old an answer of GET /sidecar/limits may be and still say that the network is billed outside the EEA and
	// the UK. An older one says nothing, so the rule for the EEA and the UK holds (billedOutsideEuAndUk).
	LimitsBilledMaxAge time.Duration
	// 1 min: how long a device that holds a store waits before it tries again to open one that did not open, as on a
	// full disk. The other devices of the network reach nothing until it opens.
	OpenRetryInterval time.Duration
	// 10 min: how often a Community device holding its island lists evs/store for its network store's holder, beside
	// each start and each foreground (§7.9's discover and join rows; storage-network-store's join, storage_join.go).
	// Under a plan that hosts, how often a device that still uses another device's network store asks api whether that
	// store moved up while its holder answers, too (§11.13.1's switch row; lookForStoreUpgrade).
	ListenersListInterval time.Duration
	// 1 min: how often a device whose store another holds asks its holder's status again while the last one said the
	// store is full, so "Storage full on nas" goes once there is room (storage_holder_status.go).
	HolderStatusInterval time.Duration
	// 1 s, doubling to HolderRetryInterval: the wait before a device that holds the network's store tries again to
	// listen for the others, while its gate, its engines or its registration are not ready. No other device finds the
	// store until it listens, so the first tries after a designation or a start come soon. The wait before a device asks
	// a store again that the listeners list names as serving and that did not answer, too, and before it redials the
	// holder of its own store while somebody waits for it (HolderWaitWindow).
	ListenRetryInterval time.Duration
	// 64: the most projection pages a join reads from one holder per pass.
	JoinReadPageCount int
	// 16 MiB, like the log client: the largest wire page, also the limit on the entry prefix needed to start at a retained base.
	JoinReadPageByteCount int64
	// 60 s: how long one pass's read of one listed holder's log may take, its dial included.
	JoinReadTimeout time.Duration
	// 60 s: how long a change to the network's store may go on before its status and each failure say that it waits for
	// the device that holds the store, where that device hasn't answered.
	SwitchingWaitsAfter time.Duration
	// 20 s: how long a person's call waits while this device goes over to another store, by a join or because the store
	// it used left it, before it is refused in words for a person (Sidecar.AwaitStoreClients).
	StoreClientsTimeout time.Duration
	// How long a listing of this device's moves waits for the moves the store's holder adds to it: 10 s, well under a
	// control call's 30 s, so a holder that has just gone away does not take the device's own moves with it.
	HolderListTimeout time.Duration
	// 2^62 B: the largest cap or cache cap the person's storage acts take (storage.cap, storage.cache, an app's SetCap
	// and SetCacheCap; storage_acts.go), past any disk, so a count read from a wire or a binding cannot overflow a sum.
	ChoiceMaxByteCount int64
}

// D-CORE-24's defaults for this leg: a daemon's, but on the phone legs and js, which are app hosts and browsers, a
// 2 GiB cache and 4 MiB of in-process state. A desktop app host applies the same where its leg does not
// (ApplyAppHostStorageSettings).
func DefaultSidecarStorageSettings() *SidecarStorageSettings {
	settings := &SidecarStorageSettings{
		CapByteCount:           0,
		CacheByteCount:         0,
		MemoryByteCount:        64 * 1024 * 1024,
		HolderRetryInterval:    30 * time.Second,
		HolderRetryMaxInterval: 10 * time.Minute,
		HolderWaitWindow:       1 * time.Minute,
		StreamCount:            4,
		StreamIdleTimeout:      60 * time.Second,
		ListenStreamCount:      1024,
		ReserveByteCount:       1024 * 1024 * 1024,
		OsBackup:               true,
		Hints:                  defaultSidecarStorageHintsSettings(),
		Pairing: &SidecarStoragePairingSettings{
			PairingOpenTimeout:  5 * time.Minute,
			EndedRetention:      7 * 24 * time.Hour,
			UnpairRetryInterval: 30 * time.Second,
			PairedSshKeyMaxAge:  24 * time.Hour,

			PairedSshKeyKeepInterval: 6 * time.Hour,
			PairedIssuedSkew:         10 * time.Minute,
			ReachPolicyWait:          2 * time.Second,
			FiledAdmissionWait:       5 * time.Second,
		},
		Migrate: &SidecarStorageMigrateSettings{
			CopyRoundCount:            3,
			CopyRangeByteCount:        1024 * 1024,
			StagedChunkCount:          20000,
			ProofMemoryByteCount:      1024 * 1024,
			EstimateByteRate:          4 * 1024 * 1024,
			EstimateSetTime:           10 * time.Second,
			ProposalCountTimeout:      1 * time.Minute,
			DriverRequestMaxByteCount: 64 * 1024,
			DriverActCount:            256,
			DriverAnswerMaxByteCount:  16 * 1024 * 1024,
			RecordMaxByteCount:        8 * 1024 * 1024,
			KeysRetryInterval:         2 * time.Second,
			KeysRetryTime:             2 * time.Minute,
			MovedAnswerTime:           30 * 24 * time.Hour,
			HandbackClaimCount:        64,
		},
		Cache: &SidecarStorageCacheSettings{},
		Queue: &SidecarStorageQueueSettings{},
		Device: &SidecarStorageDeviceSettings{
			StatusEventInterval:   5 * time.Second,
			LimitsRefreshInterval: 15 * time.Minute,
			LimitsFollowInterval:  1 * time.Second,
			LimitsViewedInterval:  15 * time.Second,
			LimitsBilledMaxAge:    24 * time.Hour,
			OpenRetryInterval:     1 * time.Minute,
			ListenersListInterval: 10 * time.Minute,
			HolderStatusInterval:  1 * time.Minute,
			ListenRetryInterval:   1 * time.Second,
			JoinReadPageCount:     64,
			JoinReadPageByteCount: 16 * 1024 * 1024,
			JoinReadTimeout:       60 * time.Second,
			SwitchingWaitsAfter:   60 * time.Second,
			StoreClientsTimeout:   20 * time.Second,
			HolderListTimeout:     10 * time.Second,
			ChoiceMaxByteCount:    int64(1) << 62,
		},
	}
	if sidecarPhoneLeg || sidecarSettingsLeg == sidecarLegWorker {
		ApplyAppHostStorageSettings(settings)
	}
	return settings
}

// An app host's and a browser's values (D-CORE-24): a 2 GiB cache and 4 MiB of in-process state, a held store's
// hints table 512 KiB of it, and its wakes through api 512 waiting and 512 clients' sidecars kept, some 100 KiB.
func ApplyAppHostStorageSettings(settings *SidecarStorageSettings) {
	settings.CacheByteCount = 2 * 1024 * 1024 * 1024
	settings.MemoryByteCount = 4 * 1024 * 1024
	if settings.Hints != nil {
		settings.Hints.TableMaxByteCount = 512 * 1024
		settings.Hints.WakePendingMaxCount = 512
		settings.Hints.WakeTargetMaxCount = 512
	}
}
