// A Sidecar's settings, on every leg. DefaultSidecarSettings is the only source of a default (§5.10;
// connect/CODESTYLE.md:144): hosts adjust what it returns per class, as sdk's
// applyMobileLowMemoryClientSettings does for connect (§18.4), and keep no second copy of a number.
// Defaults here are the desktop daemon's, but where owner decision 815 gives a leg its own, by the class
// its settings_leg_*.go names (sidecarSettingsLeg): on the phone legs a phone's pass cost,
// MemoryBudgetByteCount, ProtocolSettings, Evs and Search (defaultSidecarPassCost,
// defaultSidecarMemoryBudgetByteCount, ApplyMobileSidecarProtocolSettings, ApplyMobileEvsSettings,
// ApplyMobileSidecarSearchSettings), and on js/wasm a browser Worker's pass cost, budget,
// ProtocolSettings, searches and evs uploads (ApplyWorkerSidecarSearchSettings, ApplyWorkerEvsSettings).
// A field's comment gives a mobile value after a semicolon where the design sets one, for the host that
// applies it where the leg does not.
//
// A ByteCount is in bytes and a time.Duration is a span of time. Every number in these structs must
// be positive: validate refuses anything else, so a zero is never unlimited or off, and no implementer
// has to decide what one means. A field tagged settings:"zero" gives zero the meaning its comment
// states, and refuses a negative value all the same.
//
// Format values that every reader applies alike are constants beside their formats, not settings
// (connect/CODESTYLE.md:145). settings_connect.go and settings_http.go declare the connect settings
// per leg, envelope_settings.go §6's, and settings_mcp.go §16's.

package sidecar

import (
	"fmt"
	"time"
)

// What a host adjusts and hands to NewSidecar, which refuses what validate refuses.
type SidecarSettings struct {
	// The instance name (§5.9): [a-z0-9][a-z0-9-]{0,31}, which names a directory, so anything else is
	// refused. Default "default". A host reads UR_INSTANCE or --instance and sets it here.
	Instance string
	// Service urls, absolute, with no trailing slash, query or fragment. None has a default yet, so
	// each host sets its environment's, and validate refuses one left empty. A dial would not catch
	// it: in the page Worker fetch resolves an empty url against the Worker's own origin, which
	// would send the bearer token to the page's host (api_transport.go). §5.4 has EvsUrl, GkmUrl,
	// SocketsUrl and DnsUrl default from §19.4, which waits on whether a production hostname may sit
	// in code.
	ApiUrl string
	// ws or wss, read only on connect legs. Every other url is http or https.
	PlatformUrl string
	AuthUrl     string
	EvsUrl      string
	GkmUrl      string
	SocketsUrl  string
	DnsUrl      string
	// §12.4's user root, dns.yml's, under which a network's label sits as <label>.<root>: lowercase, with
	// no trailing dot, which validate holds it to. A host resolves the <net> of `.ur`, a git remote and
	// an address under it (ur daemon's DaemonSettings.LabelRoot), and a network's label refresh files
	// GET /sidecar/label's answer under it (dns_label_refresh.go), since that answer names no root.
	// Empty in DefaultSidecarSettings, as the urls are (owner decision 282): a host sets its
	// environment's, as ApplyServiceUrls does from §18.9's host table, which carries production's
	// (QD-1407). Empty: nothing resolves a <net> by name, and no label is read from api.
	UserRoot string
	// What a client reports as its version. Default Version, which is empty in a development build,
	// and empty here reports none.
	AppVersion string

	// The key exchange a sidecar's TLS to URnetwork's own services offers and accepts (§6.9; D-PROTO-29):
	// X25519MLKEM768 alone, and validate refuses any other group, so the rule has no off switch. connect's platform
	// transports take it only in its PlatformTransports' post-quantum mode, and keep Chrome's hello by default
	// (question sig-plan-chrome-hello). Read on the connect legs; the sidecar_http leg's fetch takes the browser's
	// (§18.8).
	ServiceKeyExchange *ServiceKeyExchangeSettings

	// Client generations, empty on the sidecar_http leg.
	Connect *SidecarConnectSettings
	// §6.6's bounds.
	ProtocolSettings *SidecarProtocolSettings
	// sdk's schedule (sdk/device_token_manager.go:20-27, :266-275), which D-CORE-8's refresher
	// repeats, since sdk is not importable here.
	TokenRefreshSettings *SidecarTokenRefreshSettings
	// The pass's cost and limits, and auto-lock (§5.9).
	KeychainSettings *SidecarKeychainSettings
	// The daemon's sockets, idle exit and request bound (§5.8).
	LocalSettings *SidecarLocalSettings
	// §16.4's bounds on an MCP session.
	Mcp *SidecarMcpSettings
	// §16.7's capture bounds.
	Ingest *SidecarIngestSettings
	// §16.8's record defaults.
	Record *SidecarRecordSettings
	// The index files pushed beside each record log (record_index.go), at Record's CardInterval.
	RecordIndex *RecordIndexSettings
	// The index files of the general repos this device writes, git repos' companion pushes and their upkeep
	// (repo_index.go).
	RepoIndex *RepoIndexSettings
	// §16.10's limits, 5.9's index cache and §11.14's remote search.
	Search *SidecarSearchSettings
	// §16.11's team directory.
	Directory *SidecarDirectorySettings
	// §11's client: its calls, verifying reader and local tier.
	Evs *EvsSettings
	// §11.13's full mirrors on a device designated for them (evs_mirror_host.go).
	EvsMirrors *EvsMirrorHostSettings
	// §11.11's daily git-lfs prune of the repos mounted on a device (evs_lfs_prune_host.go).
	EvsLfsPrunes *EvsLfsPruneHostSettings
	// §13.8's device key and the self-signed leaf that stands in for an issued chain.
	Tls *SidecarTlsSettings
	// §10's client: its calls to gkm, its hints and its key upkeep.
	Gkm *GkmSettings
	// §9.5's registrar: its heartbeats, eager load reports and waits after a refusal.
	Sockets *SidecarSocketSettings
	// §5.5's agent subkeys: how long each certificate runs, the bound every reader holds it to, and when a new one
	// replaces it.
	AgentSubkeys *SidecarAgentSubkeySettings
	// §6.9's keys row: the signing keys a reader holds by their hash (signing_keys.go; owner decision 821).
	SigningKeys *SidecarSigningKeySettings
	// §5.6's admission by a pre-approved auth key's bundle: what its reads, posts and waits may take (identity_bundle.go).
	Bundle *SidecarBundleSettings
	// §5.6's alarms and §7.10's cleanup on the device: the windows they measure and the cap's reads.
	Alarms *SidecarAlarmSettings
	// §8.8's save on a config writer: the tier bounds it holds a document to beside GET /sidecar/limits' acl_* keys.
	AclWriter *SidecarAclWriterSettings
	// Whether an app's member device keeps §7.9's log in full on its disk, as its retain row has a desktop host do: it
	// then restarts on its own verified policy with its store away. False, a phone's, keeps the newest entries, the pin
	// and the newest bases' rows within a bound, and a restart does the same where they reach, and else reads the rest
	// from api. ur's daemon sets its followers' own.
	RetainFullAuthLog bool
	// Community's storage service and cache (§5.4; owner decision 816; D-CORE-24): settings_storage.go.
	Storage *SidecarStorageSettings

	// The compute components' settings (DESIGN-COMPUTE §3.3; CARCH-M11-01, CONTRACTS C-38), one field a component, each
	// its area's to fill in its own file, so this file is not edited for them again. Their names are the API apps and
	// the sdk read, as the rest are. On the forwarding and page Worker legs, which run no compute (owner decision 197;
	// DESIGN-COMPUTE §15.4), each is an empty stand-in (sidecar_compute_leg.go).
	//
	// §7's Harness (harness_settings.go).
	Harness *HarnessSettings
	// §24's context history (session_settings.go).
	Session *SessionSettings
	// §29's programs (program_settings.go).
	Program *ProgramSettings
	// §6's inference: the catalog, the router, the local engine and the remote path (infer_settings.go).
	Infer *InferSettings
	// §5's attestation and the signed compute policy (attest_settings.go).
	Attest *AttestSettings
	// §2.8's disclosures and their acknowledgments (disclosure_settings.go).
	Disclosure *ComputeDisclosureSettings
	// §16.4's budgets (budget_settings.go).
	Budget *BudgetSettings
	// §16.4's models key (models_settings.go).
	ModelsKey *ModelsKeySettings
	// §16's compute policy and its enforcement (acl_compute_settings.go).
	ComputePolicy *ComputePolicySettings
	// §9's compute client: the balance, purchases, auto-renew and the spend view (compute_client_settings.go).
	Compute *ComputeClientSettings
	// §8's local gateway (gateway_settings.go).
	Gateway *GatewaySettings
	// §11's secure enclaves (enclave_settings.go).
	Enclave *EnclaveSettings
	// §12's bundled SSH (ssh_settings.go).
	Ssh *SshSettings
	// §13's bundled git (git_settings.go).
	Git *GitSettings
	// §20's sidecar skill (skill_settings.go).
	Skill *SkillSettings
	// §21's web search (websearch_settings.go); Search is §16.10's index search.
	WebSearch *WebSearchSettings
	// §22's web fetch (fetch_settings.go).
	Fetch *FetchSettings
	// §23's mail and calendar for agents (calendar_settings.go).
	Calendar *CalendarSettings
	// §25's connected services (oauth_settings.go).
	Oauth *OauthSettings
	// §26's listeners (listeners_settings.go).
	Listeners *ListenersSettings
	// §27's automatic approvals (safety_settings.go).
	Safety *SafetySettings
	// §28's support skill: the support log and the support client (support_settings.go).
	Support *SupportSettings
	// The cloud wizard for the person's own cloud (cloud_settings.go; owner decision 817).
	Cloud *CloudSettings
	// §30's plans and the exits a model call leaves by (plan_settings.go).
	Plan *PlanSettings

	// Envelopes one component's queue holds. Complete envelopes wait here without blocking the
	// inline handler, and a full queue drops and counts (§5.4; connect/CODESTYLE.md:119). Default
	// 256, a reading: the design sets no number, so this is four of §6.6's 64-message peer queues.
	ComponentQueueMessageCount int
	// Bytes one component's queue holds: 1 MiB, a reading, ComponentQueueMessageCount envelopes of the
	// 4,080 B maximum in their 4 KiB pool class.
	ComponentQueueByteCount int
	// The process's whole budget, §6's process-wide reassembly, idempotency and credit caps and
	// Search.MemoryByteCount inside it: 128 MiB on a desktop or CLI daemon (§18.4), which a host
	// raises to 192 MiB on a daemon designated for search (owner decision 175); iOS 32 MiB, Android
	// 16 MiB added, and a browser Worker 32 MiB, inside its 64 MiB heap, the phone and js legs'
	// defaults (defaultSidecarMemoryBudgetByteCount). A cap that would pass it answers
	// RESOURCE_EXHAUSTED.
	MemoryBudgetByteCount int64
	// The most stream data one StreamData message carries: 4,000 B, the format's limit (§6.5). A
	// value above it is refused by peers.
	StreamChunkByteCount int
	// The most of one api answer's body a SidecarApi reads: 2 MiB, connect's own bound on an api
	// answer (connect/net_http.go:63's MaxHttpResponseBodyBytes), and far past any body §5's and
	// §7's routes answer. A longer answer is refused, so api cannot make a sidecar buffer more. §5.4
	// names no such bound, so this is a reading.
	ApiResponseByteCount int64
	// The longest round trip whose answer's Date a SidecarApi keeps as the api's clock (§7.4, QD-757): 30 s. The
	// api read its clock somewhere inside the round trip, so a reading is off by at most half of it and a Date's
	// whole second, 16 s here against §7.4's 60 s window; a longer answer leaves the reading before it standing.
	ApiClockMaxRoundTrip time.Duration
	// How far a refused DPoP proof's iat must lie from the one a new proof would carry, by the refusal's own Date
	// and the time the request took, for the request to go once more with that new proof (§7.4, QD-757): 5 s. Past
	// the 1 s a Date's whole seconds move a reading by, so a proof refused at once for anything but its iat is not
	// sent again, and far inside §7.4's 60 s window, so one refused for its iat always is.
	ApiClockRetryShift time.Duration
	// How long a statement this sidecar signs may wait to land: its StatementHeader's not_after, and so how long a
	// kill or a lost answer leaves it pending, retried with the same bytes (§5.6's sign row, §5.9). 7 days, §7.9's
	// most, a reading: §5.6 sets none shorter, and a cosign at k > 1 needs the whole of it.
	StatementTimeout time.Duration
	// How much of §7.9's 7 days a statement leaves for this device's clock having been set forward since api's last
	// answer: 1 min, §7.4's window, since api takes no request whose proof reads its clock further off. Without it, the
	// first statement after such a step is dated past the 7 days and refused. Zero leaves nothing.
	StatementClockMargin time.Duration
	// How long a change of the admins' roles waits for their signatures (identity_role_change.go), at most
	// StatementTimeout: 3 days.
	RoleChangeTimeout time.Duration
	// How long a person's act on their keys waits, once it landed, for this device's own log to hold it, so the list
	// they read next shows it: 10 s, a reading. A log that takes longer, its store out of reach say, follows on its
	// own, and the act stands. Non-positive is the default.
	ActFollowTimeout time.Duration
	// How long a Community revocation's pending remove-client waits before it goes to api again, after a post api did
	// not answer (§7.10's Community paragraph; identity_remove_api.go): 30 s. Non-positive is the default.
	PendingRemoveRetryInterval time.Duration
	// How often a device that waits to be let in sends its join again (identity_member_invite.go): 6 h after one api
	// took. api takes 20 a day of a person, a new invite's among them, and counts none it refuses. Non-positive is the
	// default.
	MemberJoinInterval time.Duration
	// The same after a join that api did not take: 1 min, which doubles up to 1 h while nobody looks (JoinState).
	// Non-positive is the default.
	MemberJoinRetryInterval time.Duration
	// How often a device that its network's number of connected devices holds off asks whether there is room again
	// (sidecar_device_limit.go): 1 min.
	DeviceLimitRoomInterval time.Duration

	// How long one removal of a client a re-enrollment replaced waits for api's answer, and all of them together at a
	// sign-out (§5.6; identity_remove_api.go): 10 s, a third of the 30 s a daemon's call has, so the sign-out has the
	// rest. The removal is kept and goes again after it. Non-positive is the default.
	ReplacedRemoveTimeout time.Duration
	// How long a start waits for api's answer to a binding that an enrollment before it left unfinished (§5.6;
	// identity_binding_retry.go): 10 s, as ReplacedRemoveTimeout, since a lock, a logout and an enrollment all wait for it.
	// The binding is kept and goes again after it. Non-positive is the default.
	PendingBindingTimeout time.Duration
	// How long such a binding waits before it goes to api again, while the device runs no client: 30 s. Non-positive is
	// the default.
	PendingBindingRetryInterval time.Duration
	// How long a signed statement whose post's answer was lost, or that api could not take, waits before its post goes
	// again (§5.6's sign row; identity_pending.go): 30 s, doubled after each round that leaves one, to at most ten times
	// it. Non-positive is the default.
	PendingStatementRetryInterval time.Duration
	// The most devices of one of api's answers that are looked at as waiting for their member to let them in (§5.6;
	// identity_waiting_devices.go): 16, as many as api names. Non-positive is the default.
	WaitingDeviceCount int
	// Whether this sidecar signs the recovery bindings derived from the §5.9 code.
	RecoveryBindings bool

	// Nil, the default: connect's default logger, glog, on connect legs (adapted, log_connect.go); no
	// logging at all on the sidecar_http leg.
	Log Logger
	// The time the Sidecar reads and waits on (clock.go). Nil, the default, is real time; a test
	// passes sidecartest's FakeClock. connect's own timers stay real (X9).
	Clock Clock
	// The process's support log (DESIGN-COMPUTE §28.7; support_log.go), which a host opens once for its process and
	// every Sidecar it runs writes through: ur daemon's ring, or an app's. Nil, the default, writes nothing.
	SupportLog SupportLogWriter
}

// §5.6's alarms (identity_alarms.go) and §7.10's cleanup (identity_cleanup.go) on the device.
type SidecarAlarmSettings struct {
	// §7.9's Recovery window, which recovery_unseen measures this device's own application times against: the
	// log's own value object, DefaultConfigRecoverySettings' 72 h (D-TEAM-21), so the device and every verifier
	// hold one default.
	Recovery *ConfigRecoverySettings
	// How far short of the window an activation may land after this device applied the window's start before
	// recovery_unseen raises: 10 min (§5.6's alarm row), for delivery and clocks.
	RecoveryUnseenTolerance time.Duration
	// How long after a proposal's not_after this device reads the log to say that an act its person signed lapsed
	// without the others' signatures: 1 min, for clocks and for an entry on its way.
	ProposalLapseMargin time.Duration
	// How long one such read may take, and how long after one that failed the next runs: 10 min.
	ProposalLapseRetryInterval time.Duration
	// How many of the acts that waited for others and ended stay in the approvals until the person takes them away, the
	// newest: 32.
	EndedProposalMaxCount int
	// How long a read of GET /sidecar/limits's config_admissions stands before an entry the log applies reads it
	// again, off the follower's goroutine, so admissions_near_cap judges the count against a cap no older: 1 h, a
	// reading (QD-250 names the route and no cadence; a tier changes the cap rarely, and every cleanup preview and
	// revoke reads it afresh). Zero reads it at no entry, leaving those and RefreshAdmissionCap to read it.
	AdmissionCapTimeout time.Duration `settings:"zero"`
	// How long a list of what waits holds for the names its waiting devices gave themselves (AdmissionClaims): 2 s, a
	// person's patience, after which the list is shown without them.
	AdmissionNameTimeout time.Duration
	// How long after a name that didn't come, or is empty, it is asked for again: 1 min.
	AdmissionNameRetryTimeout time.Duration
	// How long a read of when a member's browsers last ran stands before a list of the devices has it read again
	// (identity_worker_use.go): 1 h, since a browser becomes stale over days.
	WorkerUseReadInterval time.Duration
	// How long one such read may take: 30 s. The list doesn't wait for it.
	WorkerUseReadTimeout time.Duration
}

// §8.8's save on a config writer (acl_writer_subjects.go): the bounds it holds a document to where GET /sidecar/limits
// names no key, which a public name is held to before anybody is asked (Sidecar.publishPlanLongest).
type SidecarAclWriterSettings struct {
	// The longest a publish request may last on Community, §13.9's 7 days (owner decision 41), which the limits route
	// names no key for. Positive.
	CommunityPublishMaxExpiry time.Duration
	// The longest one may last on every plan while the limits route says that the network's first days still run (§21.7):
	// 24 hours. Positive.
	FirstDaysPublishMaxExpiry time.Duration
}

// The alarm settings, DefaultSidecarSettings' where a host left them out.
func (self *SidecarSettings) alarmSettings() *SidecarAlarmSettings {
	if self == nil || self.Alarms == nil {
		return DefaultSidecarSettings().Alarms
	}
	return self.Alarms
}

// sdk's refresh schedule (§5.4). A token refreshes at a point of its lifetime drawn from the window
// by its jti, so clients spread out and one token's point never moves.
type SidecarTokenRefreshSettings struct {
	// The window's start, as a fraction of the token's lifetime: 0.4, sdk's, which leaves a client
	// more than half a token's life to retry in.
	RefreshWindowStart float64
	// The window's end, as a fraction of the token's lifetime: 0.5, the half-life, which no token's
	// point passes. At or below RefreshWindowStart every token refreshes at the window's start.
	RefreshWindowEnd float64
	// The least time from one attempt to the next scheduled one, so a server-set lifetime can never
	// make a hot loop: 5 min.
	MinRefreshTimeout time.Duration
	// After a failed refresh the next attempt waits a uniform draw from [0, this): 15 min, which
	// spreads clients that failed together.
	RefreshRetryTimeout time.Duration
	// How long after it is first scheduled a token with no readable exp refreshes: 7 days, sdk's,
	// so a token without an expiration is revalidated weekly rather than kept for good.
	NoExpirationRefreshTimeout time.Duration
	// How long ServiceToken keeps a service token for its audience and scopes before it exchanges
	// again: 10 min, a reading of §5.6's "under 15 min", which leaves a token handed out at the end
	// of its stay 5 min of its 15 (§7.8). A token whose expires_in is shorter is kept no longer
	// than that.
	ServiceTokenCacheTimeout time.Duration
	// How long after api refused the credential for good the device keeps asking whether the refusal carries its own
	// signed removal (§5.6): 2 min, past which it stays signed out with no removal known.
	RemovalCheckTimeout time.Duration
	// The wait between two of those questions while api does not answer, or no verified state stands yet: 1 s.
	RemovalCheckRetryInterval time.Duration
}

// The pass's Argon2id cost (§5.9) and the rules around it. Opening a keychain reads the parameters
// stored beside its wrap, so changing these moves only new wraps. A cost of zero would be a pass with
// no cost, and an interval of zero a limit that never counts, so these are held as every number is.
type SidecarKeychainSettings struct {
	// The largest sidecar.json read from disk, in bytes. A larger document fails closed.
	StateJsonMaxByteCount int
	// Argon2id memory: 64 MiB (RFC 9106 §4); 19 MiB on mobile and wasm (OWASP).
	PassMemoryByteCount int64
	// Argon2id passes: t=3 (RFC 9106 §4); 2 on mobile and wasm (OWASP).
	PassIterationCount int
	// Argon2id lanes: p=4 (RFC 9106 §4); 1 on mobile and wasm (OWASP).
	PassThreadCount int
	// A wrong pass is refused past this many attempts in an interval: 5 (§5.4), which bounds guessing
	// at this device.
	PassAttemptCount int
	// That interval: 10 min (§5.4).
	PassAttemptInterval time.Duration
	// Idle time before an unlocked keychain locks, dropping U and every R_n from memory: 10 min. §5.4
	// names the setting and no value, so this is a reading, kept on the side that protects keys until
	// the owner sets it, and the same bound as IdleExitTimeout. Zero never locks, which a host running
	// a daemon that must keep serving with no person present sets on purpose.
	AutoLockTimeout time.Duration `settings:"zero"`
	// On a phone the idle time runs from the person's last touch or request (SidecarInstance.Use), so what the core reads by
	// itself, as mail does every few minutes, doesn't prolong it. Zero lets every read prolong it, as elsewhere.
	AutoLockIgnoresReads bool `settings:"zero"`
	// How long work that a person started and watches keeps an unlocked keychain open without getting on: 10 min. The
	// idle time begins then, or a copy whose other device went away would keep the keys in memory for days.
	HoldProgressTimeout time.Duration
	// How much a network's log of durable writes holds before its files are synced and it is cut (DESIGN-COMPUTE
	// §53.2): 16 MiB, a reading. A larger log syncs each file less often and takes longer to replay at a start.
	LogCheckpointByteCount int64
	// How many times one writer appends to that log while other writers' syncs keep failing under it, past which the store
	// is said to have failed: 8, a reading.
	LogAppendRounds int
	// When a document kept with its changes beside it is written whole again (state_document.go): once the changes pass
	// both its own size and 64 KiB, or are DocumentChangeCount files.
	DocumentChangeByteCount int64
	// The most change files a document keeps beside it before it is written whole again: 256. A start reads every one.
	DocumentChangeCount int
	// How long after a key store was locked or failed before the daemon, or a request to it, reads the key store again:
	// 5 s, soon after a person unlocks it, and seldom enough that a store that answers slowly holds up few requests.
	StoreRetryInterval time.Duration
}

// The daemon's local IPC (§5.8). §5.4 names sockets, idle exit and a request bound without values, so
// the numbers here are readings, each with its reason.
type SidecarLocalSettings struct {
	// The control socket or pipe. Empty: §5.9's per-platform path for the instance.
	SocketPath string
	// One more app-group socket for a sandboxed desktop app (§5.9), served beside the ones the daemon finds in the
	// app-group containers ur claims on macOS (daemon_pair.go): a host's own container path. Empty: none more.
	AppGroupSocketPath string
	// How often a daemon looks for an app-group container made since it started (daemon_pair.go): 1 min, so an app
	// installed while ur runs finds it soon after its first start. Zero never looks again.
	AppGroupLookInterval time.Duration `settings:"zero"`
	// How long an auto-spawned daemon with nothing to serve waits before it exits: 10 min, so a run
	// of `ur` commands reuses one daemon. Zero never exits. A unit-run daemon and one that mail,
	// sockets, bridge or an indexer keeps busy never idle out (§5.8).
	IdleExitTimeout time.Duration `settings:"zero"`
	// How long an enclave made in the person's own cloud, verified and waiting to be admitted, holds off a restart for an
	// update, which would lose it (Sidecar.EndingLosesEnclave): 24 h, so an Owner or Admin has a day to answer and no
	// older release runs on for good. Zero never holds one off. The idle exit waits for as long as it takes.
	UnfinishedEnclaveHold time.Duration `settings:"zero"`
	// The most one local request may hold: 4 MiB, above §16.7's 1 MiB body once JSON escapes it. A
	// larger one closes its session.
	RequestByteCount int64
	// How long a local request may run: 30 s, §16.4's call timeout.
	RequestTimeout time.Duration
	// The first port of the local services (§5.8, §11.11, §15): git over http or https at it, git's ssh one past it,
	// submission two past it and IMAP three past it: 17000 (plan-CORE-cli-ui-missing #6). ur daemon's --port sets
	// it, and a second instance on one host passes its own. Zero lets the OS choose each service's port, as a test
	// does.
	FirstPort int `settings:"zero"`
	// This host opens no port of its own to the internet, as a cloud VM's or an enclave's daemon does not (D-SOCK-20,
	// D-ENC-22): the mail receiver binds no direct MX there, whatever an Admin named the device for (§15.4). False, the
	// default and every other host's, leaves that to the network's designations. ur sets it, never a person.
	EgressOnly bool
	// How long a local service's address waits after an accept that failed for now, as while the process is out of file
	// descriptors, before it accepts again: 100 ms, as the edges wait (mxedgeservice, tlsedgeservice).
	AcceptRetryDelay time.Duration
	// The longest hello line either end reads, the daemon's hello and its answer (§5.8): 16 KiB, far past any real
	// one, which a cwd of a few hundred bytes bounds, and far below RequestByteCount, so a hello cannot hold memory.
	// DaemonClientSettings carries the same value for a client.
	HelloByteCount int64
	// The read buffer of one local session: 4 KiB, a hello's size and a request line's usual one; a longer line
	// reads through it in pieces.
	SessionBufferByteCount int
	// How deep the reply walk follows a reply's values before it refuses the reply (daemon_rpc.go): 32, far past the
	// few levels a reply nests, so a cycle ends.
	ReplyMaxDepth int
	// The events the daemon keeps for its events method (§18.5; QD-821, daemon_events.go): 1,024, a busy minute of
	// every hosted network's alarms and state moves, with room for a reader a few seconds behind. Past it the oldest
	// goes, and a reader whose cursor the ring passed is answered gap and reads status for where things stand.
	EventRingEventCount int
	// The most events one events reply carries: 256, a few hundred bytes each, so a reply stays far below a native
	// messaging frame's 1 MiB (cli/native_host_frame.go); a reply holding this many may leave more, which the next call
	// answers at once.
	EventReplyEventCount int
	// The longest an events call waits for an event before it answers none: 25 s, under RequestTimeout's 30 s, so the
	// wait answers before the request bound does, and so under ur's call bound and the sdk's.
	EventWaitTimeout time.Duration
	// The most connections git's ssh front holds at once (evs_local_ssh_daemon.go), authenticated or not: 32, a reading,
	// far past a few devices' fetches, so a host on the LAN that opens connections and never authenticates holds
	// bounded memory. One past it closes at once.
	GitSshConnCount int
	// The most sessions one of its connections holds at once, each one git process: 10, OpenSSH's MaxSessions, which a
	// client that shares a connection expects.
	GitSshSessionCount int
	// How often git's ssh front asks again whether what runs over it still may, beside each config entry: 1 min, for a
	// grant or a key that ends by its time, with no entry to say so. Zero or less asks at entries alone.
	GitSshRecheckInterval time.Duration
	// How long an act a remote-mode app's call began waits, built and unsigned, for the app's next call (§5.8's two
	// calls, daemon_approvals.go): 2 min, room for the person's presence check on the app between them, which is
	// outside each call's RequestTimeout (QD-518), and the sdk's own bound on such a call. Past it the act ends
	// unsigned and its next call is refused. Each hold the act reaches starts it again. Zero or less ends every such
	// act unsigned as soon as it holds, so no two-call act signs.
	PresenceActTimeout time.Duration
	// How many such acts the daemon holds at once: 16, far past the one or two a person runs at a time, so a caller
	// that begins acts and never finishes them holds bounded memory and goroutines. Past it a first call is refused,
	// and zero or less refuses every one.
	PresenceActCount int
	// How far this device's clock may be off api's, beyond what the measure itself leaves open, before an app, `ur
	// status` and an MCP answer name it (sidecar_clock.go): 5 min, connect's own threshold.
	ClockSkewThreshold time.Duration
}

// §16.10's limits, 5.9's cache and §11.14's remote search. A daemon designated for search (§7.9)
// applies CacheByteCount 16 GiB and MemoryBudgetByteCount 192 MiB (owner decision 175).
type SidecarSearchSettings struct {
	// The index cache on disk, past which all partitions go first: 4 GiB (§5.9). Zero keeps it in
	// memory, inside MemoryBudgetByteCount, as ephemeral sidecars do.
	CacheByteCount int64 `settings:"zero"`
	// Decoded index state, inside MemoryBudgetByteCount: 64 MiB; on a phone one search's 4 MiB beside
	// VersionCacheByteCount (§18.4's targets row; ApplyMobileSidecarSearchSettings), and on js/wasm a page
	// Worker's one search's 8 MiB beside them (the targets row; ApplyWorkerSidecarSearchSettings).
	MemoryByteCount int64
	// 5.9's version-table pages a process, inside MemoryByteCount: 256 KiB, 64 pages of VersionPageByteCount.
	VersionCacheByteCount int64
	// The most one ref's holdings record in the index cache may hold: 16 MiB, a reading, room for some 100,000 kept
	// files. One past it reads as failed, and the ref's files are dropped to fetch again (§5.9's rebuild row).
	CacheHoldingsByteCount int
	// The most one kept file's meta in the index cache may hold, a version-table run's included: 64 KiB, a reading, far
	// above a record's 160 B sealed header, 72 B wrapped key and ids. One past it reads as failed, and the file is
	// dropped to fetch again.
	CacheMetaByteCount int
	// The erasure masks one ref of the index cache holds ahead of its version table, an ERASE's keys and a CUT's
	// documents applied at once (CORE-M10-04): 16,384, a reading, the documents of some twenty full erasure sets
	// (§11.14's x, 16,208 B). One past it masks every candidate of the ref until the ref is dropped and synced again.
	EraseMaskCount int
	// Sync downloads a day a network, since each debits the transfer balance: 1 GiB (§16.10).
	BackgroundByteCount int64
	// Downloads a "search more" call, where its page turns partial: 1 GiB (§16.10).
	MoreByteCount int64
	// §18.4's mode for all: background (desktops, indexers), wifi_charging (phones, tabs), on_demand
	// (ephemeral, cloud) or never. Anything else is refused.
	AllPolicy string
	// Hints coalesce a repo over this, so a busy repo costs one sync: 1 min (§16.10).
	HintCoalesce time.Duration
	// Idle time before a local or remote cursor goes: 10 min (§16.10).
	CursorTimeout time.Duration
	// At most one forced head refresh a repo in this: 10 min (§16.10).
	HeadRefreshInterval time.Duration
	// A reader that is not a writer syncs an owner-bound index at most this often: 15 min (§16.10's
	// receipts).
	NonWriterSyncInterval time.Duration
	// Searches at once a session, inside §16.4's 8 calls in flight: 2. One past this waits up to its
	// wait_ms, then answers busy (§16.10).
	SessionSearchCount int
	// Searches a session may start: 5 a second, burst 10. One past this waits as above (§16.10).
	SessionSearchRate SidecarRate
	// Open cursors a session, the oldest dropped: 16 (§16.10).
	SessionCursorCount int
	// Local searches at once: 4 (§16.10); 1 on a phone and on js/wasm, whose MemoryByteCount holds one (§18.4's
	// targets row; owner decision 815).
	DaemonSearchCount int
	// CPU a page, local or remote: 2 s (§16.10).
	PageCpu time.Duration
	// The most one search waits in all for syncs that are reading the signed logs it opens: 2 s, wait_ms's default, a
	// reading (QD-1721). Past it a log still being read is reported as a gap (search_sync_wait.go).
	RecordSyncWaitTimeout time.Duration
	// Candidates verified a page: 1,000 (§16.10).
	PageCandidateCount int
	// Candidates in a partition past which it answers too_broad: 20,000 (§16.10).
	TooBroadCandidateCount int
	// MCP results a page: 64 KiB, under §16.4's 256 KiB result limit.
	PageByteCount int
	// "on" until the person picks on, own or off (5.9's state). Anything else is refused.
	RemoteMode string
	// How long a requester waits for a first page before it tries the next indexer: unmetered, then
	// metered, 3 s and 5 s (§11.14).
	RemoteTimeout [2]time.Duration
	// Answer remote searches once designated: true on daemon hosts; false on app hosts, which never
	// serve (§11.14).
	RemoteServe bool
	// Remote searches computing at once, beside DaemonSearchCount: 4 (§11.14).
	RemoteSearchCount int
	// Remote searches waiting, each at most RemoteQueueTimeout, else RESOURCE_EXHAUSTED: 16 (§11.14).
	RemoteQueueCount int
	// The most a remote search waits in that queue: 1 s (§11.14).
	RemoteQueueTimeout time.Duration
	// CPU a minute for all remote work, D-CORE-17's budget: 30 s (§11.14).
	RemoteCpuPerMinute time.Duration
	// Open remote cursors, the oldest dropped: 64 (§11.14).
	RemoteCursorCount int
	// Per requester at an indexer, and per indexer at a requester: 30 a minute, burst 10 (§11.14).
	RemoteRequesterRate SidecarRate
	// How long an owner's indexer keeps 5.9's served records, by their day: a row goes once its UTC day ended longer
	// ago than this: 30 d (D-CORE-17).
	ServedRecordTimeout time.Duration
	// The most served rows an owner's indexer keeps a network, each the searches of one (requester, repo, UTC day), so
	// the count bounds rows per (requester, repo, day), not searches: 8,192, the oldest days going first and a day's by
	// requester then repo. A last bound beneath ServedRecordTimeout's 30 days that ordinary use and one abusive reader
	// never reach, since a reader's rate raises a row's count rather than adding rows (owner decision 294, QD-961).
	// Zero or less keeps no row, so no EvsShare reader's remote search is served (state_search_state.go).
	ServedRecordCount int
	// How long the asker remembers which repos each indexer served, in search.state: 24 h (DESIGN-DETAILS 7.2.1's
	// RemoteServedTimeout, §5.9's state row).
	RemoteServedTimeout time.Duration
	// The most search.state may hold: 4 MiB, a reading, above ServedRecordCount's rows and a phone's served memory
	// of a few thousand repos. A file past it reads as failed, and a change that would pass it is refused.
	StateByteCount int64
	// Hits a page when a request names none: 50 (§5.4's SearchRequest.PageSize, §11.14's confirm row).
	PageHitCount int
	// Whether this host runs remote search's requester side (§18.4): true on app hosts, false on daemon hosts, the
	// default, whose remote-mode apps reach them and whose own searches stay local, and on page Workers, whose
	// requesters are Later (§5.4). A host without it lists no indexers and refuses SetSearchRemote and
	// AcknowledgeSearchIndexer (§18.7's control row), a reading: §5.4 sets no such field.
	RemoteAsk bool
	// The window RemoteCpuPerMinute is spent over: 1 min, sliding (D-CORE-17).
	RemoteCpuWindow time.Duration
	// The most one computing remote search holds: 8 MiB (D-CORE-17, §11.14's limits row), inside MemoryBudgetByteCount.
	RemoteSearchMemoryByteCount int64
	// How often a designated daemon checks its designation besides at each config entry, for an authority installed
	// after serving began: 10 min, a reading.
	ServeRecheckInterval time.Duration
	// A daemon designated for search's cache bound, which it holds while designated whatever CacheByteCount says: 16
	// GiB (owner decision 175, D-CORE-17).
	DesignatedCacheByteCount int64
	// A daemon designated for search's process budget, which ApplySearchDesignatedSettings raises
	// MemoryBudgetByteCount to: 192 MiB (owner decision 175).
	DesignatedMemoryBudgetByteCount int64
	// The version table's page (§5.9's versions row): 4 KiB, sealed one a file, so a probe decrypts one page.
	VersionPageByteCount int
	// The inputs one pass of the version table's merge holds open at once: 16 (§5.9's versions row).
	VersionMergeInputCount int
	// What one pass of the version table's merge holds in all, its inputs' buffers counted: 1 MiB (§5.9's versions
	// row).
	VersionMergeByteCount int64
	// §11.14's hourly resync of each index ref this device follows for search: 1 h (DESIGN-DETAILS 7.2.1).
	ResyncInterval time.Duration
	// Sync rounds at once a network: 4 on daemon hosts, 1 on app hosts and page Workers (DESIGN-DETAILS 7.2.1;
	// ApplyMobileSidecarSearchSettings, ApplyWorkerSidecarSearchSettings).
	SyncRoundCount int
	// A round that failed on a read is tried again after this, doubling up to ResyncInterval: 30 s (DESIGN-DETAILS
	// 7.2.1).
	SyncRetryInterval time.Duration
	// The (version, chain) pairs replayed that a ref's manifest keeps, to match a coverage's pin: 64 (DESIGN-DETAILS
	// 7.2.1, 7.2.6).
	PinRingCount int
	// A retained bucket lives at most this many of its windows after its roll-up: 2 (§11.14's retained row,
	// DESIGN-DETAILS 7.2.1).
	RetainFactor int
	// A round a read answered collected restarts on the new head at most this many times, then waits for
	// SyncRetryInterval: 4, a reading, since DESIGN-DETAILS 7.2.7 bounds the restarts nowhere.
	SyncRestartCount int
	// A committer's companion push on ur/index at most this often while its journal holds a committed unit: 5 min on
	// every host, moving to 1 min once D-TEST-11 fixes 1 KiB blocks (QD-511, §11.14's companion row).
	CompanionInterval time.Duration
	// The journal past which its oldest units lose their key sets, keeping their documents' keys and versions: 64 MiB,
	// a reading, since DESIGN-DETAILS 1.2.6 names the bound and no value.
	JournalByteCount int64
	// Builds of one companion push, the first included, before it gives up on the refusals it rebuilds after: 8, a
	// reading, as the backfill's.
	CompanionAttemptCount int
	// What bounds a git-mode ref's companion (evs_index_companion.go), each a reading; non-positive bounds nothing but
	// the first. The versions of a ref past what the index holds that one looks through before it leaves the ref to a
	// backfill: 4,096.
	CompanionLogCount int
	// 8 MiB: the entries one of a companion's pushes carries.
	CompanionBuildByteCount int
	// 32 MiB: the names partition a device that may not merge reads (§18.4's partition cap).
	CompanionNamesByteCount int64
	// The pushes of its own whose journal is lost that a device that may not merge makes up for itself: 64.
	CompanionMissedCount int
	// 30 s: how long a push that no unit holds is left to the process that is journaling it.
	CompanionJournalWait time.Duration
	// A "search more" whose missing all passes this on a metered link waits, reporting waiting=metered and the bytes,
	// until the host repeats it with AllowMetered: 25 MiB (§18.4's metered row).
	MeteredMoreByteCount int64
	// The most of one network's all a device keeps: on phones min(256 MiB, a tenth of free space), which sdk's host
	// reads by statfs on StateDir and passes here; 128 MiB in the page Worker (§18.4's caps row). Past it the device
	// keeps all on demand, and a "search more" searches each shard as it lands and keeps the youngest within it.
	// Zero sets no cap beyond CacheByteCount, as desktops and indexers keep.
	AllCacheByteCount int64 `settings:"zero"`
	// All shards no search used this long are evicted: 30 d on phones and in browsers (§18.4's caps row). Zero evicts
	// none for age, as desktops and indexers keep.
	UnusedAllAge time.Duration `settings:"zero"`
	// Whether the team directory's buckets are kept synced: true, but false on phones, which fetch its cards while a
	// view is open and its buckets and all only for "search more" (§18.4's directory row).
	DirectoryBuckets bool
	// A "search more"'s first progress report, from its start: 500 ms (§16.10's cold contract).
	MoreFirstProgress time.Duration
	// How often a "search more" reports progress at the least, beside a report at each shard: 1 s (§16.10's cold
	// contract).
	MoreProgressInterval time.Duration
	// The own search indexers a remote search asks at once, the first by ownKey: 2 (§11.14's order row; owner decision
	// 391, QD-707). No pair is kept warm for them (owner decision 609).
	RemoteOwnAskCount int
	// A failed indexer is not asked for this long: 2 min (D-SDK-27, DESIGN-DETAILS 7.2.1).
	RemoteSkipTimeout time.Duration
	// How long a HelloResult, Pong or page keeps an indexer online, and the own indexer that answered last first: 10 min
	// (DESIGN-DETAILS 7.2.1).
	RemoteOnlineTimeout time.Duration
	// A repo an indexer refused in coverage is not asked of it for this long: 10 min (DESIGN-DETAILS 7.2.1).
	RemoteRefusedTimeout time.Duration
	// Mismatches from one indexer within RemoteMismatchInterval that void it for RemoteDistrustTimeout: 3 (§11.14's merge
	// row, DESIGN-DETAILS 7.2.6).
	RemoteMismatchCount int
	// The window RemoteMismatchCount is counted over: 24 h, three mismatches in a day (§11.14's merge row).
	RemoteMismatchInterval time.Duration
	// How long an indexer past RemoteMismatchCount is not asked, kept in search.state: 24 h (§11.14's merge row).
	RemoteDistrustTimeout time.Duration
	// evs's time check both ways, which bounds a fold below an indexer's pinned push: 40 min, 10 min ahead on the pinned
	// push and 30 min behind on a push in parts (§11.8's 5b; DESIGN-DETAILS 7.2.1, QD-709). A value of the format and of
	// evs's check, so no deployment changes it on one side alone.
	SkewGuard time.Duration
	// The open searches one requester holds at one indexer, a third's page 0 superseding the oldest; and at an
	// indexer, the live cursors one requester holds: 2 (§11.14's limits row).
	RemoteRequesterCursorCount int
	// The search ids an indexer remembers a requester ended, each for CursorTimeout, so no page of one is computed
	// again: 300, the most RemoteRequesterRate admits in ten minutes (DESIGN-DETAILS 7.2.5). Past it the oldest goes.
	RemoteEndedIdCount int
	// Times a later page is asked again, with the same search_id and page, before its leg fails: 1 (DESIGN-DETAILS
	// 7.2.4).
	RemotePageRetryCount int
	// Times one search reopens a leg on CURSOR_EXPIRED: 1 (§11.14's status row, DESIGN-DETAILS 7.2.4).
	RemoteReopenCount int
	// Times one search asks an indexer seen again for the repos that fell back from it: 1 (§11.14's failover row).
	RemoteSeenAgainCount int
	// Claims one search's merge keeps, past which the oldest pages' own possible claims go first: 20,000, 1.1 MiB at
	// 56 B a claim (DESIGN-DETAILS 7.2.6's memory row).
	RemoteClaimCount int
	// Coverage pins of a ref that wait for a replay to reach their version before the pin check: PinRingCount's 64
	// (DESIGN-DETAILS 7.2.6). Past it the oldest waiting goes unchecked.
	RemotePinWaitCount int
	// The last searches that ended whose indexers' verified claims stay in memory, for the open check of a hit opened
	// after its list was whole: 4 (§3's F12 step 8). Zero checks a hit only while its search is open.
	RemoteOpenedSearchCount int `settings:"zero"`
	// The largest opened file the open check copies and extracts: 8 MiB, twice the most an app reads at once. A larger
	// one is shown unchecked.
	RemoteOpenedByteCount int
}

// Count per Interval, bursting to Burst. All three must be positive, as every number here is, so a
// rate of zero never reads as no limit.
type SidecarRate struct {
	// Events an Interval, the long-run rate.
	Count int
	// Events at once from an idle start.
	Burst int
	// The span Count is over.
	Interval time.Duration
}

// §16.11's team directory, in team networks. Its renewal and expiry times are format values that
// every reader applies alike (§16.11), not settings.
type SidecarDirectorySettings struct {
	// How often cards sync while the daemon serves a harness session in the network: 15 min (§16.11).
	SessionSyncInterval time.Duration
	// How often they sync otherwise: 1 h (§16.11).
	IdleSyncInterval time.Duration
	// A sync at each directory search or view, coalesced over this: 30 s (§16.11).
	ViewCoalesce time.Duration
	// Cards a metered session on phones, which keep cards only while the view is open: 8 MiB (§16.11).
	PhoneMeteredByteCount int64
	// What a phone's view takes a version to cost before it has fetched one: an entry, about 1.5 KiB by Padmé, and its
	// push statement, about 0.8 KiB (§16.11's sizes row), 2,336 B.
	PhoneVersionByteCount int64
	// ±this on hourly run renewals, so a team's cards do not renew together: 5 min (§16.11).
	RenewJitter time.Duration
	// A phone renews a notice lease this old at its next resync, at once: 24 h, §11.10's renew row as a phone runs it
	// (D-SDK-28). Non-positive renews every lease at each resync.
	PhoneLeaseRenewAge time.Duration
	// evs drops a lease this long after its last renewal, so a phone that held one this long reads its path again:
	// 7 d (§11.10's renew row).
	PhoneLeaseExpiry time.Duration
	// Whether sessions read §16.11's instructions as they are from M10: <tool> is search_agents and a personal
	// network's session takes its text. False, the default until M10's rollout reaches a deployment, keeps M6's texts,
	// whose tool is directory_list.
	SearchInstructions bool
	// Whether a device announces to its team what nobody chose to show there: each agent run as it starts (§16.11's start
	// row, `claims` auto) and each repo made before the directory (its default row). False, the default until the owner
	// turns it on: a run stays off, whatever its session's claims value, and a repo is announced by a person's act alone.
	// No release may have it on that doesn't read the notes of git_repository_unshown.go: it would announce, from one of
	// the person's devices, what they kept from the team on another. None has had it on.
	AnnounceUnasked bool
	// Whether members ask each other for access to a repository or a session through the directory (§16.11's requests).
	// It is the one switch over asking, answering and the unattended filing of a team's first directory. True by default
	// (owner decision 1490). While it is false no full core starts the directory, no request is bound, and a new repo is
	// offered to no team that has none. A repo is made all the same, and that the team isn't shown it is noted
	// (git_repository_unshown.go).
	AccessRequests bool
}

// §13.8's device key and the self-signed leaf a device presents until §13 issues it (§15.5, §11.11). The
// tls component's, declared on every leg so that SidecarSettings is one shape everywhere; the
// sidecar_http leg runs no tls component and reads none of it (§18.10).
type SidecarTlsSettings struct {
	// How long a device key serves before TlsKeyRotationDue answers true and a successor is ordered:
	// 180 days (§13.8). The old key serves until its successor's certificate installs.
	KeyRotationInterval time.Duration
	// The longest a scheduled or requested successor, the network's certificate on it installed, waits from its making
	// for each custom host's own, which an ordering desktop issues when one is online: 30 days, a reading, inside a
	// custom certificate's 45. Past it the key is swapped and a host still without a chain on it serves none until its
	// desktop issues one. Non-positive waits for none.
	KeyRotationCustomWait time.Duration
	// How long a self-signed leaf is valid: 30 days, a reading, since §13.8 and §15.5 set none. Past
	// half of it the next call makes a new one on the same key, which TlsCertificateFingerprint
	// answers alike, since that pins the key.
	SelfSignedLifetime time.Duration
	// How far before its making a self-signed leaf's validity starts, so a peer whose clock runs
	// behind accepts it: 1 h, a reading.
	SelfSignedBackdate time.Duration

	// The certificate manager's (TLS-M5-18, tls_cert_manager.go).
	//
	// The url a certificate order's service token names as its audience, https://certs.<domain> (§7.8): absolute,
	// with no path. No default, since no hostname sits in code; empty orders nothing, and EnsureTlsCertificate
	// answers ErrTlsCertsUnconfigured. The routes themselves are api's, at ApiUrl.
	CertsResource string
	// How many times one call of the manager's, or of an ordering desktop's custom routes, asks for its service token
	// for aud certs again after a failure that may change, as sidecarServiceTokenRefusalOf reads §7.8's answers: no
	// answer from api, its 429 or 5xx, a keychain still locked, no api yet (Sidecar.certsServiceToken). 3, as gkm's
	// client asks (GkmSettings.ExchangeRetryCount). Each waits the exchange's retry_after, else CertsExchangeRetryWait. A
	// refusal for good, as invalid_grant or no enrolled client, ends the call at once, nothing having reached api's
	// certs routes. Non-positive asks once.
	CertsExchangeRetryCount int
	// The wait before asking again when the exchange named none: 1 s.
	CertsExchangeRetryWait time.Duration
	// The longest retry_after a call waits out before it ends with the exchange's answer: 10 s, well inside an
	// ordering desktop's claim renewal every LockLease / 3, 40 s (DESIGN-DETAILS 17.2.6), and short of the pass lock a
	// person's EnsureTlsCertificate waits on.
	CertsExchangeRetryMaxWait time.Duration
	// How long the manager goes without reading GET /tls/certs when no hint asks: 1 h, §6.8's resync, which covers a
	// lost TlsHint.
	CertResyncInterval time.Duration
	// The least time between two reads hints ask for, so a burst of hints costs one read: 1 s.
	CertHintMinInterval time.Duration
	// How long to wait before asking GET /tls/cert-order/<id> again when its answer names no wait: 5 s.
	CertOrderPollInterval time.Duration
	// The least a server's retry_after is held to: 1 s, so a zero or tiny wait cannot spin.
	CertOrderPollMinInterval time.Duration
	// The most a server's retry_after is held to: 5 min, so a wrong one cannot park an order past a person's
	// patience.
	CertOrderPollMaxInterval time.Duration
	// The first wait after an order's refusal or failure before the background pass tries that name again: 1 min,
	// doubling from there. A person's EnsureTlsCertificate does not wait on it. An order whose certs token was refused
	// for good waits on no time: the name is held until the device's state or its enrollment moves (tls_cert_manager.go).
	CertRetryMinInterval time.Duration
	// The longest that wait grows to: 1 h.
	CertRetryMaxInterval time.Duration
	// How long a save of an endpoint's routes or invites waits for this device to compile them before it answers
	// (tls_publish_rules.go): 5 s. The rules stand saved past it, and the policy that holds them follows.
	RulesCompileTimeout time.Duration
	// The most certificates a chain may hold, leaf first: 8 (DESIGN-DETAILS 17.2.15's ChainMaxCount).
	CertChainMaxCount int
	// The most bytes the chains and orders the manager keeps may take in its store: 1 MiB, some hundreds of chains.
	// Past it nothing new installs, the closed direction.
	CertStateMaxByteCount int
	// About how often D-TLS-8's CT watch runs a pass: 6 hours.
	CtWatchInterval time.Duration
	// The most a pass is moved from CtWatchInterval either way, so devices do not ask in step: 30 minutes.
	CtWatchJitter time.Duration
	// The least the CT watch waits for its first pass after it starts, a pass long overdue included: 5 minutes, so the
	// host's network is up by then and restarts in a row do not each ask the sources. Zero for none.
	CtWatchStartMinWait time.Duration
	// How long before a certificate's issuance its attesting identity must have been pinned, or the watch alarms:
	// D-TLS-8's 24 hours.
	CtIdentityPinMinAge time.Duration
	// The most certificates the watch remembers as known, the soonest to expire dropped first: 4096.
	CtKnownMaxCount int
	// The most bytes the watch's cursors, known certificates and alarms may take in its store: 1 MiB.
	CtStateMaxByteCount int
	// How long §13.10's target probe waits for the local service to take a connection and answer: 3 s.
	ProbeTimeout time.Duration
	// The most bytes of the local service's answer the probe reads: 64 KiB, the start of a page.
	ProbeResponseMaxByteCount int
	// How long a raw link's client certificate is valid when the publish names no expiry, and an http publish's guest
	// link under a grant that never ends: 7 days, the longest a Community grant lasts (§13.9).
	PublishLinkCertificateLifetime time.Duration
	// How long a publish waits for the grant its approval activated to reach this device's engine before its listen
	// (tls_publish.go's grant effect, AclGrantFiler.awaitGrant): 30 s, a reading, a forward's AddressLandTimeout, well
	// past §8.9's p99 of 5 s from the entry. Past it the publish answers unavailable and the same publish asked again
	// completes it; non-positive waits not at all, so a grant not yet installed always answers so.
	PublishGrantLandTimeout time.Duration
}

// §5.5's agent subkeys (identity_agent.go): each agent registration's Ed25519 subkey, which the daemon holds and
// signs sealed provenance with, under a certificate its identity key signs (QD-159).
type SidecarAgentSubkeySettings struct {
	// How long a new subkey's certificate runs: 29 days, a day under §5.5's v1 most. An entry keeps the time it was
	// captured, which is before the mint of the subkey that signs it when it is its agent's first, and a reader counts
	// MaxLifetime from that time. At MaxLifetime itself, which a longer value mints at, no such entry verifies.
	Lifetime time.Duration
	// The format's bound, which signer and reader share: a certificate runs at most 30 days (§5.5), so a reader
	// attributes nothing to one whose not_after lies further than this past the entry it rides in, whatever its
	// signature (QD-159). Changing it is a format change, so no deployment changes it on one side alone.
	MaxLifetime time.Duration
	// A subkey with less than this left is replaced by a new one, under a new certificate, at its next use: 1 day, a
	// reading, so a run that spans the old one's end never signs with it past its not_after.
	RenewBefore time.Duration
	// Whether this sidecar's record seals an entry an agent filed as RecordEntry.version 3, the agent's subkey
	// signing its body's SHA-256 inside its body (RECORD.md section 5.3's agent key row; D-RECORD-17): false until
	// M6's rollout sets it. False seals every entry version 1, whose agent is the writer's word; a reader opens 1, 2
	// and 3 whatever this says.
	SignRecordEntries bool
}

// §6.9's keys row (signing_keys.go; owner decision 821; D-TEAM-44): a reader's copy of the signing keys it has used,
// by their 32-byte hash.
type SidecarSigningKeySettings struct {
	// How many keys a SigningKeyStore keeps in memory, the oldest kept going first; every one stays sealed on disk:
	// 1,024, a reading, about 2 MiB of double keys, well inside an iOS extension's budget (D-TEAM-44).
	MemoryKeyCount int
	// How long one GET /sidecar/signing-key/<hex hash> may take: 10 s, a reading, an identity lookup's span.
	FetchTimeout time.Duration
}

// A fresh value each call.
func DefaultSidecarSigningKeySettings() *SidecarSigningKeySettings {
	return &SidecarSigningKeySettings{
		MemoryKeyCount: 1024,
		FetchTimeout:   10 * time.Second,
	}
}

// A fresh value each call.
func DefaultSidecarAgentSubkeySettings() *SidecarAgentSubkeySettings {
	return &SidecarAgentSubkeySettings{
		Lifetime:    29 * 24 * time.Hour,
		MaxLifetime: 30 * 24 * time.Hour,
		RenewBefore: 24 * time.Hour,
	}
}

// A fresh value each call.
func DefaultSidecarTlsSettings() *SidecarTlsSettings {
	return &SidecarTlsSettings{
		KeyRotationInterval:   180 * 24 * time.Hour,
		KeyRotationCustomWait: 30 * 24 * time.Hour,
		SelfSignedLifetime:    30 * 24 * time.Hour,
		SelfSignedBackdate:    1 * time.Hour,

		CertsExchangeRetryCount:        3,
		CertsExchangeRetryWait:         time.Second,
		CertsExchangeRetryMaxWait:      10 * time.Second,
		CertResyncInterval:             time.Hour,
		CertHintMinInterval:            time.Second,
		CertOrderPollInterval:          5 * time.Second,
		CertOrderPollMinInterval:       time.Second,
		CertOrderPollMaxInterval:       5 * time.Minute,
		CertRetryMinInterval:           time.Minute,
		CertRetryMaxInterval:           time.Hour,
		RulesCompileTimeout:            5 * time.Second,
		CertChainMaxCount:              8,
		CertStateMaxByteCount:          1024 * 1024,
		CtWatchInterval:                6 * time.Hour,
		CtWatchJitter:                  30 * time.Minute,
		CtWatchStartMinWait:            5 * time.Minute,
		CtIdentityPinMinAge:            24 * time.Hour,
		CtKnownMaxCount:                4096,
		CtStateMaxByteCount:            1024 * 1024,
		ProbeTimeout:                   3 * time.Second,
		ProbeResponseMaxByteCount:      64 * 1024,
		PublishLinkCertificateLifetime: 7 * 24 * time.Hour,
		PublishGrantLandTimeout:        30 * time.Second,
	}
}

// §10's client (KEYS-M2-18): its calls to gkm, its hint intake and its key upkeep. Format values every reader
// applies alike stay constants beside their formats: a ReaderKey's 7-day bound (GkmReaderKeyLifetime), gkm's 10
// minutes of skew (GkmClockSkew) and a token's 64 repo scopes (§7.8).
type GkmSettings struct {
	// The longest one call to gkm takes: 30 s, inside the lb's 60 s idle bound, past gkm's 20 s for a wrap batch
	// (QD-066).
	RequestTimeout time.Duration
	// How many times a read retries a 429 or a 503, each after its Retry-After: 3. A write never retries here, since
	// each flow resolves its own unknown outcome.
	ReadRetryCount int
	// The longest Retry-After a read waits out before giving up with the refusal: 30 s.
	ReadRetryMaxWait time.Duration
	// The wait before a retry when gkm names none: 1 s.
	ReadRetryWait time.Duration
	// How long a call rides out the token exchange's invalid_scope to the call's own repo scope at the role it needs,
	// which the client's verified state gives it, from the call's first such answer, before it ends with it: 5 s,
	// §8.9's target for an entry to reach server gates, which a grant this device already acts on may not have reached
	// at api (QD-1230, as QD-1226 has evs's client ride it out). The call asks again ReadRetryWait apart, its last try
	// at the window's end, so a scope never granted, or taken away, costs api an exchange and gkm a call about once a
	// second for this long. Non-positive rides out nothing: the first such answer ends the call.
	ExchangeScopeWaitTimeout time.Duration
	// How many times one call asks the token exchange again after a failure that may change, as
	// sidecarServiceTokenRefusalOf reads §7.8's answers: no answer from api, its 429 or 5xx, a keychain still locked,
	// no api yet. Each waits the exchange's retry_after, else ReadRetryWait, and one asking past ReadRetryMaxWait ends
	// the call: 3. Nothing reached gkm, so a write goes again as a read does. A refusal for good, as invalid_grant or
	// no enrolled client, ends the call at once. Non-positive asks once.
	ExchangeRetryCount int
	// How many values that do not extend a repo's pin raise head_alarm (fork) while the pin stands where it is, each once
	// (gkm_pins.go): 16, as EvsSettings.HeadForkAlarmCount. Non-positive bounds nothing.
	HeadForkAlarmCount int
	// The most one answer may hold: 16 MiB, past an epochs page carrying a 1,000-leaf group's sealed GroupInfo of
	// about 2.8 MB (§10.6's sizes), and past the dark MLS code's, about 8 MB with QD-1733's credential carrying the
	// whole double key, and past a reader-keys answer of 256 Signed ReaderKeys of 4.7 KB (owner decision 821).
	ReplyMaxByteCount int64
	// The reply bound for one page of signed generations while a migration carries or verifies a ladder.
	MovedLadderReplyMaxByteCount int64
	// One historical signed GroupForm up to the service object limit and its protobuf envelope.
	GroupReplyMaxByteCount int64
	// How often every hint handler refetches whatever its hints would have told it, so a lost hint costs at most
	// this: 1 h (§6.8's hourly resync).
	ResyncInterval time.Duration
	// The wakes the hint intake holds pending, coalesced by kind and group: 4,096. Past it a new one is dropped and
	// a resync asked for instead. The groups a group client holds queued for its look at hinted groups' repos, below,
	// stop at it too.
	HintPendingCount int
	// A commit hint naming a group this device holds none of has it read the forms of the repos it holds, for the one a
	// re-form gave that group, whose form it follows at once (gkm_sync.go's followHintedGroups); a group no verified
	// newest form named is looked for once more this long after, then dropped: 5 s, gkm's FormCacheTtl, since a gkm
	// process serves a repo's forms from a cache up to that old, so a look that met another process's list from before
	// the form meets the new one. Non-positive looks once.
	HintedGroupRecheckWait time.Duration
	// How often key upkeep checks what is due: 1 h, besides each resync and each refill a hint asks for.
	UpkeepInterval time.Duration
	// D-KEYS-25: a ReaderKey is replaced by a fresh pair once it is this old: 6 days.
	ReaderKeyReplaceAge time.Duration
	// D-KEYS-25: a new ReaderKey's not_after after its signing: 7 days, at most GkmReaderKeyLifetime and past
	// ReaderKeyReplaceAge, so one key is always valid.
	ReaderKeyLifetime time.Duration
	// D-KEYS-25: a replaced or lapsed private key is kept this long past its not_after, for what was sealed to it:
	// 30 days.
	ReaderKeyKeepAfterNotAfter time.Duration
	// How often a sidecar reads its own ReaderKey back from gkm to compare it with those it signed: 24 h
	// (g0-recheck-0-readerkey-forgery #2).
	ReaderKeySelfCheckInterval time.Duration
	// The most bytes the Signed ReaderKey in one of upkeep's keychain records may take: 8 KiB, past its 4.7 KB, its
	// key's 1,216 B, its fields and the identity key's 3,373-byte double signature (§10.6; owner decision 821). A
	// record holding more is malformed.
	ReaderKeySignedMaxByteCount int
	// A ReaderKey upload that failed is tried again this long after, between passes, so a device whose upload went
	// before its state gave it a scope to present, or while the token exchange or gkm was still loading its network's
	// state, publishes its key within seconds and not at the next pass an hour on: no holder seals a delivery to a
	// sidecar gkm serves no ReaderKey for, so until then rotations skip it and an admission's first wrap passes it by.
	// 1 s, a reading, about what gkm takes to load a network it has not served yet. Each failed try in a row waits
	// ReaderKeyRetryFactor times longer, up to ReaderKeyRetryMaxWait and at least a 429's Retry-After, until a try or
	// a pass uploads it; gkm's 400 and 401, which no try of the same bytes and token mends, wait for the next pass.
	// Non-positive tries again only at the next pass.
	ReaderKeyRetryWait time.Duration
	// What each failed try in a row multiplies the retry's wait by: 2. 1 keeps the wait; below 1 is refused.
	ReaderKeyRetryFactor float64
	// Where the retry's wait stops growing: 1 min, a reading, LateAskInterval's, so a device whose late ask waits on
	// its ReaderKey is not held past the pace it asks at, and a device gkm keeps refusing, a parked one, makes about
	// one more call a minute until a try or a pass lands. At least ReaderKeyRetryWait.
	ReaderKeyRetryMaxWait time.Duration
	// §10.6's KeyPackages row: the one-time KeyPackages a full set holds at gkm, 128.
	KeyPackageCount int
	// The same row's refill point: 32, below which gkm hints key-packages-low and a refill brings the set back to
	// KeyPackageCount.
	KeyPackageLowCount int
	// A full set of one-time KeyPackages goes up again this long after the last upload: 90 days, a KeyPackage's
	// life, so every one uploaded before has lapsed and gkm takes the whole set.
	KeyPackageRenewAge time.Duration
	// A new last-resort KeyPackage goes up this long after the last: 60 days, well inside its 90, so one is always
	// valid.
	KeyPackageLastResortRenewAge time.Duration
	// A renewal gkm refused past its count is tried again this much later: 1 h.
	KeyPackageRetryInterval time.Duration
	// §10.6's ack row: a leaf acks a group at most this often: 24 h.
	AckInterval time.Duration
	// §10.6's late wraps: a recipient asks for a late delivery of one generation at most this often: 1 min.
	LateAskInterval time.Duration
	// How long after a failed try the wraps of a recovery code in effect are tried again: 5 s, about what gkm takes to
	// read of a new code. Each failed try in a row waits twice as long, up to ResyncInterval, from when the resyncs
	// alone try. Non-positive leaves every try to a wake.
	RecoveryRetryInterval time.Duration
	// A repo this device holds nothing of, and that gkm has no placement of or gave no answer about, is asked for again
	// this much later, and then each time twice as long after the last, until the resyncs ask: 6 s, just past the 5 s for
	// which gkm keeps the answer it read before the repo's creator placed it (§11.8). Non-positive leaves it to what next
	// syncs the repo.
	UnplacedRetryInterval time.Duration
	// QD-031 (decided): a GenRotate's drop key lives this long, drop_not_after_ms = time_ms + this: 90 days.
	DropKeyLifetime time.Duration
	// How long before a drop key lapses a writer renews it with a SCHEDULE rotation, at its hourly resync and at
	// gkm's renewal hint: 7 days (plan-KEYS-drop-key-lifetime's rule, which gkm's hint holds alike).
	DropKeyRenewBefore time.Duration
	// How many pages of gen/ one refresh, first wrap or drop-key read takes before it gives up for this pass: 1,024.
	// gkm answers in pages, and a device asks again after the last until none comes.
	GenerationPageMaxCount int
	// KF2 and KF3 (DESIGN-DETAILS 6.2.2): a writer leaf that did not sign the statement a pending change answers
	// waits this long before it commits it, so the granting device normally commits alone: 15 s.
	PendingCommitDelay time.Duration
	// The most a writer adds to PendingCommitDelay, drawn uniformly, so the others do not all commit at once: 5 s.
	PendingCommitJitter time.Duration
	// §10.9's Directory group: a writer of the team directory that no hint reached waits a random time of up to
	// this, which a covering generation ends, before it rotates for a push the gate refused: 15 s. Non-positive
	// rotates at once.
	DirectoryRotateWait time.Duration
	// §10.6's re-add: a joiner whose Welcome has not appeared this long after its epoch is removed and added again
	// by a writer leaf: 10 min. A writer leaf that adopted the Add from another leaf's commit asks gkm once, this
	// long after the epoch, whether the Welcome stands (QD-747). Non-positive asks at the next run of the engine.
	WelcomeTimeout time.Duration
	// QD-747: the most Adds of other leaves' commits whose Welcomes a device watches for at once, per repo: 64, far
	// past the Adds ten minutes bring one group. Past it the oldest is dropped unasked, which leaves its joiners
	// waiting on their uploader; non-positive watches none.
	WelcomeWatchMaxCount int
	// A writer leaf commits a stale Remove only this long past §10.9's stale rule (plan-KEYS-stale-remove-evidence):
	// 24 h, so two clocks a minute apart do not disagree on it. Every committer follows it alike, so a deployment
	// never changes it on one device alone.
	StaleRemoveMargin time.Duration
	// §10.6: at most this many leaves, an epoch's object carries its sealed GroupInfo inline, and above, group-info
	// holds it: 16, the protocol's value, which gkm's EpochGroupInfoMaxByteCount is sized to.
	GroupInfoInlineLeafCount int
	// §10.14's bound on one POST /gkm/reader-keys (QD-066): 256 ids, the protocol's value, which gkm holds too.
	// Below 1 sends one id a request.
	ReaderKeysBatchCount int
	// The bound on one POST /gkm/delegation-keys (QD-637): 256 ids, reader-keys' own and gkm's
	// DelegationKeysMaxCount. Below 1 sends one id a request.
	DelegationKeysBatchCount int
	// §10.6's late wraps: a holder waits a random time up to this before it answers wrap-pending, so one normally
	// delivers: 15 s. The holder that signed the recipient's admission, KF2's granting device, waits none.
	LateDeliverJitter time.Duration
	// §10.6's late wraps at a sync, the KeyDelivery resync's answer to the asks whose hints it lost (KEYS-M2-20): the
	// most LATE deliveries one sync of one repo writes to holders the newest generation's own state did not hold, so
	// a burst of joins is answered over several syncs: 64. Non-positive writes none, leaving every join to its ask's
	// hint.
	ResyncLateDeliverMaxCount int
	// §10.14's bound on one POST /gkm/groups/<id>/wraps/<g>/<c8> (QD-066): 256 deliveries, the protocol's value, which
	// gkm holds too. A staging batch is RotateBatchSize, never past this.
	WrapBatchMaxCount int
	// §10.4: a leaf that committed no path this long commits a path-only self-update: 7 days.
	SelfUpdateInterval time.Duration
	// The same above LargeGroupLeafCount leaves: 30 days.
	SelfUpdateIntervalLarge time.Duration
	// The leaf count above which SelfUpdateIntervalLarge applies: 50.
	LargeGroupLeafCount int
	// §10.5's SCHEDULE: a writer rotates a generation older than this: 30 days.
	ScheduleInterval time.Duration
	// KF5: a device at most this many epochs behind processes each in order, and one further behind resyncs: 100.
	ResyncReplayMax int
	// QD-066: the deliveries one staging request carries: 256, gkm's bound.
	RotateBatchSize int
	// How many staging requests of one rotation run at once: 4.
	RotateBatchConcurrency int
	// How many times one staging request is sent while gkm answers some delivery with no result, and a late delivery
	// while gkm sheds it too: 3.
	RotateStageSendCount int
	// The wait before a delivery gkm shed goes again, or a group's creation it shed naming no wait. A delivery's own
	// status can't name one, so this is the Retry-After of gkm's write budget (§11.13), 5 s, by when its next shares
	// are given out. Non-positive sends it again at once.
	ShedRetryWait time.Duration
	// How many times a claim whose answer was lost is sent again with the same bytes, each after gen/ showed
	// nothing there: 3.
	RotateClaimSendCount int
	// How many generations one rotation may start, each after losing the claim before to a winner that does not
	// cover what it rotates for or is poisoned: 4.
	RotatePassCount int
	// QD-1147: a rotation resumes the keychain's draft only while the draft's time_ms is within this of the time a
	// fresh draft would carry, else it draws afresh, nothing of the draft standing at gen/: gkm's claim check refuses a
	// time_ms more than its 10 minutes of skew (GkmClockSkew) off its clock (§10.6), so a draft past it never lands, and
	// a claim gkm refused, or one a kill cut short, tried again later would be refused at every try: 5 min, so a device
	// clock a few minutes off still lands the claim. Non-positive resumes no draft. A repo's first group, whose request holds
	// gen/1, is signed again past it too (gkm_create.go).
	RotateDraftMaxAge time.Duration
	// How long a key call waits for this device's authorization log to reach the entry a key was made at, before it ends
	// with GkmLogBehindError (gkm_pin_wait.go; §10.9's judged row): one follow's bound, 60 s, as a reader's wait for a
	// statement's pin has it (EvsSettings.AuthPinWaitTimeout). Non-positive waits for nothing.
	AuthPinWaitTimeout time.Duration
	// §8.12: the most leaves a committer seats in a data repo's tree: 1,000, never past MLS's bound
	// (GkmSeatCount), which every member holds alike.
	SeatCount int
	// How many times one run of the pending engine commits again after losing an epoch to another's commit (KF6), or
	// after gkm refused a header a newer generation outran, which it then took (QD-956): 4.
	PendingPassCount int
	// How many times a commit, or a group's creation, whose answer was lost is sent again with the same bytes: 3.
	CommitSendCount int
	// How many times a group's creation, a generation's staged deliveries and its claim are each sent while gkm
	// sheds them: 6, over 25 s. While others' writes take all of the write budget (§11.13) an idle gkm process has no
	// share, and its next comes up to three intervals of 5 s after a write asks for one. Non-positive sends each once.
	// A late delivery isn't among them: it holds up the repo's other flows, and its recipient asks again.
	ShedSendCount int
	// KF1: how many group ids a creation draws while each is another repo's at the owner marker: 4. Ids are 16
	// random bytes, so a second draw means a squatter.
	CreateGroupDrawCount int
	// When and how many times a device tries again to form the group of an agent repo its member's enclave just
	// created (DESIGN-COMPUTE §16.6), which evs places moments after its RepoCreate: 200 ms after the first try, then
	// twice as long after each, at most 3 s, 8 times over 12 s; gkm's pending hint tries it again after that.
	AgentRepoFormWait     time.Duration
	AgentRepoFormMaxWait  time.Duration
	AgentRepoFormTryCount int
	// QD-074's rule 4: the most Signed GenRotates one ladder call of a re-form carries: 64, the protocol's value,
	// which gkm holds too. Below 1 sends one a call.
	LadderBatchCount int
	// QD-1143: a re-former whose own re-form stands at its finishing phase, a repo re-seeded as deleted's until it is
	// restored, tries the rotation and the Adds at its syncs at most this often while gkm refuses them, which it takes
	// for an active repo/ alone: 15 min, under the hourly resync, so each resync tries once while the syncs a commit
	// hint or a restart brings between add no refused call. Non-positive tries at every sync.
	ReformResumeInterval time.Duration
	// QD-1187: how many times one ReformGroup call drafts again when gkm refuses its form 409 with a generation of the
	// group it re-forms past the form's, a claim having landed first, taking that generation each time so the next
	// form and ladder carry it: 3. Past it the call waits (ErrGkmWait), its draft dropped; non-positive drafts none
	// again.
	ReformRedraftCount int
	// How long the rows must go on naming no other device that held the key of a person's vault before the reason says
	// so (ErrRecordVaultKeyNoDevice), from the first look that found none: 30 s, past the moments between a vault's
	// making and its maker's own filing as its admin, which end by themselves. ErrRecordVaultKeyWaiting till then.
	VaultKeyNoDeviceWait time.Duration
}

// The desktop daemon's gkm settings, the only source of their defaults.
func DefaultGkmSettings() *GkmSettings {
	return &GkmSettings{
		RequestTimeout:               30 * time.Second,
		ReadRetryCount:               3,
		ReadRetryMaxWait:             30 * time.Second,
		ReadRetryWait:                1 * time.Second,
		ExchangeScopeWaitTimeout:     5 * time.Second,
		ExchangeRetryCount:           3,
		HeadForkAlarmCount:           16,
		ReplyMaxByteCount:            16 * 1024 * 1024,
		ResyncInterval:               1 * time.Hour,
		HintPendingCount:             4096,
		HintedGroupRecheckWait:       5 * time.Second,
		UpkeepInterval:               1 * time.Hour,
		ReaderKeyReplaceAge:          6 * 24 * time.Hour,
		ReaderKeyLifetime:            7 * 24 * time.Hour,
		ReaderKeyKeepAfterNotAfter:   30 * 24 * time.Hour,
		ReaderKeySelfCheckInterval:   24 * time.Hour,
		ReaderKeySignedMaxByteCount:  8 * 1024,
		ReaderKeyRetryWait:           1 * time.Second,
		ReaderKeyRetryFactor:         2,
		ReaderKeyRetryMaxWait:        1 * time.Minute,
		KeyPackageCount:              128,
		KeyPackageLowCount:           32,
		KeyPackageRenewAge:           90 * 24 * time.Hour,
		KeyPackageLastResortRenewAge: 60 * 24 * time.Hour,
		KeyPackageRetryInterval:      1 * time.Hour,
		AckInterval:                  24 * time.Hour,
		LateAskInterval:              1 * time.Minute,
		RecoveryRetryInterval:        5 * time.Second,
		UnplacedRetryInterval:        6 * time.Second,
		DropKeyLifetime:              90 * 24 * time.Hour,
		DropKeyRenewBefore:           7 * 24 * time.Hour,
		GenerationPageMaxCount:       1024,
		PendingCommitDelay:           15 * time.Second,
		PendingCommitJitter:          5 * time.Second,
		DirectoryRotateWait:          15 * time.Second,
		WelcomeTimeout:               10 * time.Minute,
		WelcomeWatchMaxCount:         64,
		StaleRemoveMargin:            24 * time.Hour,
		GroupInfoInlineLeafCount:     16,
		ReaderKeysBatchCount:         256,
		DelegationKeysBatchCount:     256,
		LateDeliverJitter:            15 * time.Second,
		ResyncLateDeliverMaxCount:    64,
		WrapBatchMaxCount:            256,
		SelfUpdateInterval:           7 * 24 * time.Hour,
		SelfUpdateIntervalLarge:      30 * 24 * time.Hour,
		LargeGroupLeafCount:          50,
		ScheduleInterval:             30 * 24 * time.Hour,
		ResyncReplayMax:              100,
		RotateBatchSize:              256,
		RotateBatchConcurrency:       4,
		RotateStageSendCount:         3,
		ShedRetryWait:                5 * time.Second,
		RotateClaimSendCount:         3,
		RotatePassCount:              4,
		RotateDraftMaxAge:            5 * time.Minute,
		AuthPinWaitTimeout:           DefaultConfigClientSettings().FollowTimeout,
		SeatCount:                    1000,
		PendingPassCount:             4,
		CommitSendCount:              3,
		ShedSendCount:                6,
		CreateGroupDrawCount:         4,
		AgentRepoFormWait:            200 * time.Millisecond,
		AgentRepoFormMaxWait:         3 * time.Second,
		AgentRepoFormTryCount:        8,
		LadderBatchCount:             64,
		MovedLadderReplyMaxByteCount: 1200 * 1024,
		GroupReplyMaxByteCount:       4*1024*1024 + 5,
		ReformResumeInterval:         15 * time.Minute,
		ReformRedraftCount:           3,
		VaultKeyNoDeviceWait:         30 * time.Second,
	}
}

// What the walk of numbers cannot hold: a ReaderKey valid at most GkmReaderKeyLifetime and replaced before it lapses
// (D-KEYS-25), a ReaderKey retry whose wait grows and stops where it starts or later, a refill point inside the full
// count, a last-resort renewed before the set's renewal, and a rotation draft drawn afresh before gkm's claim check
// would refuse its time.
func (self *GkmSettings) validate() error {
	switch {
	case GkmReaderKeyLifetime < self.ReaderKeyLifetime || self.ReaderKeyLifetime <= self.ReaderKeyReplaceAge:
		return fmt.Errorf("%w: Gkm.ReaderKeyLifetime past its bound or not past its replacement", errInvalidSettings)
	case 0 < self.ReaderKeyRetryWait && (self.ReaderKeyRetryFactor < 1 || self.ReaderKeyRetryMaxWait < self.ReaderKeyRetryWait):
		return fmt.Errorf("%w: Gkm.ReaderKeyRetryFactor below 1 or ReaderKeyRetryMaxWait below its first wait", errInvalidSettings)
	case self.KeyPackageCount < self.KeyPackageLowCount:
		return fmt.Errorf("%w: Gkm.KeyPackageLowCount past the full count", errInvalidSettings)
	case self.KeyPackageRenewAge <= self.KeyPackageLastResortRenewAge:
		return fmt.Errorf("%w: Gkm.KeyPackageLastResortRenewAge not before the set's renewal", errInvalidSettings)
	case GkmSeatCount < self.SeatCount:
		return fmt.Errorf("%w: Gkm.SeatCount past a tree's 1,000 leaves", errInvalidSettings)
	case self.WrapBatchMaxCount < self.RotateBatchSize:
		return fmt.Errorf("%w: Gkm.RotateBatchSize past gkm's WrapBatchMaxCount a request", errInvalidSettings)
	case GkmClockSkew <= self.RotateDraftMaxAge:
		return fmt.Errorf("%w: Gkm.RotateDraftMaxAge not inside gkm's 10 minutes of claim skew", errInvalidSettings)
	}
	return nil
}

// §9.5's registrar (socket_registrar.go): when it renews the client's leases, when it reports load between renewals,
// and how it waits after a refusal. §9.5 sets the heartbeat, its jitter and the eager report; the call's timeout and
// the waits after a failure are readings, each with its reason. A page's 1,024 entries is §9.5's format limit
// (SocketRegistrationPageMaxEntryCount), and K_sock's 10 min overlap the ring's (SocketKeyRingSettings), so neither
// is here. The tls component's sibling: declared on every leg so that SidecarSettings is one shape everywhere, and
// read only where a component runs.
type SidecarSocketSettings struct {
	// How often the whole set renews its 45 s leases: 15 s (§9.5, D-SOCK-3), so two lost heartbeats still leave each
	// lease standing.
	HeartbeatInterval time.Duration
	// ±this fraction, drawn uniformly, on each heartbeat and each wait after a failure: 0.2, §9.5's ±20%, so clients
	// that started together spread out. Below 1, so no wait reaches zero.
	Jitter float64
	// The least time from one eager load report to the next: 2 s (§9.5).
	EagerReportInterval time.Duration
	// An entry reports its in-flight count early once the count has moved from what the service last saw by at least
	// this many streams: 8, §9.5's max(8, ...).
	EagerReportMinMove int
	// ...and by at least this fraction of the entry's max_streams: 0.25, §9.5's 25%. At most 1.
	EagerReportMoveFraction float64
	// The longest one registrations call may take: 10 s, a reading: inside one heartbeat, so a call that hangs costs
	// no lease, and far past what a page of 1,024 entries needs.
	RequestTimeout time.Duration
	// The first wait after a failed call that names no retry_after_ms: 1 s, a reading, doubling with each failure in
	// a row.
	RetryInterval time.Duration
	// Where that doubling stops: 15 s, a reading, one heartbeat, so a failing service sees no more calls from a
	// client than a healthy one, and a 45 s lease outlasts two failures in a row.
	RetryMaxInterval time.Duration
	// The longest retry_after_ms the registrar waits out before it calls again: 5 min, a reading: §2.8's sock-5 keeps
	// a client's set 5 min after its last call, so a longer wait gains nothing that starting over does not, and a
	// bogus hint cannot silence the registrar for days.
	RetryAfterMaxWait time.Duration
	// How long one ticket's open waits for its listener's accept, Hello included, when a Dial names none: 5 s (§9.6,
	// D-SOCK-6), after which the next ticket is tried.
	DialAcceptTimeout time.Duration
	// The most Finds one Dial sends, the first included: 3 (§9.6, D-SOCK-6).
	DialFindCount int
	// The wait before a Find after one whose tickets or answer were busy: 250 ms, a reading, doubling with each busy
	// Find, drawn within ±Jitter, and never less than the service's retry_after_ms.
	DialBusyBackoff time.Duration
	// Where that doubling stops: 2 s, a reading, so three Finds stay well inside a caller's patience.
	DialBusyBackoffMax time.Duration
	// The longest quota retry_after_ms a dialer waits out before its next ticket: 30 s, a reading, so a listener's
	// answer cannot hold a Dial for longer than a person would wait.
	DialQuotaMaxWait time.Duration
	// How long Drain waits for a listener's in-flight streams to end before it resets the rest with RST_DRAINING:
	// 30 s (§9.5, cloudflared's default), unless the caller's ctx ends first.
	ListenDrainTimeout time.Duration
	// How long admission waits for this device's verified state to reach a ticket's log position before it answers
	// retry (§9.6's step 6): 2 s, a reading, inside the dialer's 5 s accept timeout so the dialer still has time for
	// its backup.
	ListenPositionWait time.Duration
	// How long a listener still takes a ticket under a lease's previous ticket_key once an answer gives it a new one:
	// 60 s (§9.6, owner decision 821, D-SOCK-23), so a ticket a Find made under the old key just before the lease took
	// its new one still opens within its 30 s.
	TicketKeyOverlap time.Duration
	// How long a listen whose approval has just activated its grant waits for this device's engine to hold the grant
	// before it registers, on the network's config up to the GrantActivate's receipt (Sidecar.Listen's tls/ and smtp/
	// listens, socket_listen.go, and MCP's socket_listen, socket_listen_grant.go; acl_grant_keep.go's landed row): 30 s,
	// a reading, a publish's PublishGrantLandTimeout and a forward's AddressLandTimeout, well past §8.9's p99 of 5 s. A
	// grant not held by then answers uncertain, naming the grant, which the listen asked again completes.
	ListenGrantLandTimeout time.Duration
	// How long the streams open on this device wait for it to read the local detail of a config base just saved, once
	// the base's own rows still allow them (D-SOCK-14; installSocketConfig): 30 s, a reading, past the one read's own
	// timeout. A detail not read by then says nothing for them any more, and they are reset.
	ListenDetailTimeout time.Duration
	// What an smtp/ listen's max_streams of 0 takes: 16, a receiver's (§15.5). Other names take the registration
	// format's default (SocketFormatSettings.DefaultMaxStreams).
	ReceiverMaxStreams int
	// The daemon's forwards: ur socket listen and ur socket dial (§9.9; daemon_socket.go).
	Forward *SidecarSocketForwardSettings
	// ur share (§9.9, D-SOCK-16; socket_share.go).
	Share *SidecarShareSettings
	// The listeners list (§9.6, D-SOCK-22; socket_listeners.go). nil takes DefaultSidecarSocketListenersSettings.
	Listeners *SidecarSocketListenersSettings
	// The names this device keeps to, whatever the network's policy would allow it (socket_names_held.go): ur.io's
	// page's. Zero (nil) holds the device to none, and a page's Worker is refused with it (validate).
	Names *SidecarSocketNamesSettings `settings:"zero"`
}

// The names a device keeps to on §9's sockets, each canonical and in its own network, or the platform's.
type SidecarSocketNamesSettings struct {
	// What it listens on.
	Listen []string
	// What it dials.
	Dial []string
}

// The daemon's socket forwards (§9.9; daemon_socket.go): a listen forward's local target, which sets serving, and the
// listings `ur socket ls` reads. Every value is a reading: §9.9 names the behavior and no number.
type SidecarSocketForwardSettings struct {
	// How long one dial of a listen forward's local target may take before it counts as refusing: 2 s, a local
	// connect, which answers at once or not at all.
	TargetDialTimeout time.Duration
	// How often a listen forward whose local target refused dials it again, to take tickets once it answers: 2 s, as
	// often as §9.5's eager report may tell the service.
	TargetProbeInterval time.Duration
	// The most GET /socket/list pages one listing reads: 1,024 pages of the service's 1,024 names, each page one
	// token of the caller's bucket, after which the listing says it stopped short.
	ListPageMaxCount int
	// The bytes one splice copies at a time in each direction: 32 KiB, io.Copy's own buffer.
	SpliceBufferByteCount int
}

// The client's listeners list (§9.6, D-SOCK-22): its bounds and how long a sidecar's identity is kept. Every value is a
// reading: §9 names the behavior and no number.
type SidecarSocketListenersSettings struct {
	// The most pages one listing reads: 64, so 65,536 listeners of one name at the service's 1,024 a page, each page
	// one token of the caller's bucket, after which the listing says it stopped short.
	PageMaxCount int
	// The most sidecars one listing fetches an identity for: 1,024; an entry past it is dropped, since it cannot be
	// checked.
	IdentityMaxCount int
	// How long a fetched identity serves later listings: 10 min, a service token's cache time, so a holder's
	// rebinding or revocation is seen within it.
	IdentityKeepTimeout time.Duration
}

// The defaults, a fresh value each call.
func DefaultSidecarSocketListenersSettings() *SidecarSocketListenersSettings {
	return &SidecarSocketListenersSettings{
		PageMaxCount:        64,
		IdentityMaxCount:    1024,
		IdentityKeepTimeout: 10 * time.Minute,
	}
}

// ur share (§9.9, D-SOCK-16; socket_share.go): what a share may be asked for, and the sharer's waits on a getter.
type SidecarShareSettings struct {
	// --expires when a share names none: 24 h (§9.9).
	ExpiresDefault time.Duration
	// The longest --expires a share takes: 30 days, the longest ordinary grant (owner decision 74), so every share
	// ends. Longer is refused.
	ExpiresMax time.Duration
	// How long a sharer waits for a getter's header once its stream is admitted: 10 s, a reading, so a stream that
	// never speaks holds nothing.
	HeaderTimeout time.Duration
	// How long a sharer waits for a getter's done once the last byte is sent: 30 s, a reading, past a slow getter's
	// whole-file SHA-256.
	DoneTimeout time.Duration
	// The bytes a sharer reads of the file and a getter hashes at a time: 64 KiB, a reading.
	ChunkByteCount int
	// How long the daemon waits before it tries again to load and serve a network's shares while its store is locked
	// or its sockets cannot listen: 30 s, a reading, so a share comes back soon after an unlock or a reconnect.
	ResumeInterval time.Duration
}

// The desktop daemon's registrar settings, the only source of their defaults.
func DefaultSidecarSocketSettings() *SidecarSocketSettings {
	settings := &SidecarSocketSettings{
		HeartbeatInterval:       15 * time.Second,
		Jitter:                  0.2,
		EagerReportInterval:     2 * time.Second,
		EagerReportMinMove:      8,
		EagerReportMoveFraction: 0.25,
		RequestTimeout:          10 * time.Second,
		RetryInterval:           1 * time.Second,
		RetryMaxInterval:        15 * time.Second,
		RetryAfterMaxWait:       5 * time.Minute,
		DialAcceptTimeout:       5 * time.Second,
		DialFindCount:           3,
		DialBusyBackoff:         250 * time.Millisecond,
		DialBusyBackoffMax:      2 * time.Second,
		DialQuotaMaxWait:        30 * time.Second,
		ListenDrainTimeout:      30 * time.Second,
		ListenPositionWait:      2 * time.Second,
		TicketKeyOverlap:        60 * time.Second,
		ListenGrantLandTimeout:  30 * time.Second,
		ListenDetailTimeout:     30 * time.Second,
		ReceiverMaxStreams:      16,
		Forward: &SidecarSocketForwardSettings{
			TargetDialTimeout:     2 * time.Second,
			TargetProbeInterval:   2 * time.Second,
			ListPageMaxCount:      1024,
			SpliceBufferByteCount: 32 * 1024,
		},
		Share: &SidecarShareSettings{
			ExpiresDefault: 24 * time.Hour,
			ExpiresMax:     30 * 24 * time.Hour,
			HeaderTimeout:  10 * time.Second,
			DoneTimeout:    30 * time.Second,
			ChunkByteCount: 64 * 1024,
			ResumeInterval: 30 * time.Second,
		},
		Listeners: DefaultSidecarSocketListenersSettings(),
	}
	if sidecarSettingsLeg == sidecarLegWorker {
		// a browser has the sockets for its mail and its network's store (owner decisions 1150 and 1440)
		settings.Names = &SidecarSocketNamesSettings{
			Listen: []string{"smtp/25/mx"},
			Dial:   []string{"ur/smtpedge", "evs/store"},
		}
	}
	return settings
}

// What the walk of numbers cannot hold: a jitter that never takes a wait to zero, a move fraction no larger than the
// whole, and a backoff that starts at or below where it stops.
func (self *SidecarSocketSettings) validate() error {
	switch {
	case 1 <= self.Jitter:
		return fmt.Errorf("%w: Sockets.Jitter is not below 1", errInvalidSettings)
	case 1 < self.EagerReportMoveFraction:
		return fmt.Errorf("%w: Sockets.EagerReportMoveFraction is past 1", errInvalidSettings)
	case self.RetryMaxInterval < self.RetryInterval:
		return fmt.Errorf("%w: Sockets.RetryInterval is past RetryMaxInterval", errInvalidSettings)
	case self.DialBusyBackoffMax < self.DialBusyBackoff:
		return fmt.Errorf("%w: Sockets.DialBusyBackoff is past DialBusyBackoffMax", errInvalidSettings)
	case self.Share != nil && self.Share.ExpiresMax < self.Share.ExpiresDefault:
		return fmt.Errorf("%w: Sockets.Share.ExpiresDefault is past ExpiresMax", errInvalidSettings)
	case sidecarSettingsLeg == sidecarLegWorker && self.Names == nil:
		// a page never runs held to no names, whoever made its settings
		return fmt.Errorf("%w: Sockets.Names is nil in a page's Worker", errInvalidSettings)
	}
	return nil
}

// The host class a leg builds for, which picks the defaults the Default...Settings constructors give (owner decision
// 815): sidecarSettingsLeg, which the leg's settings_leg_*.go declares, its build tags choosing one file of the four.
type sidecarLegClass int

const (
	// Desktops, the CLI, the engines and gomobile's macOS slices (settings_leg_other.go): the desktop daemon's.
	sidecarLegDesktop sidecarLegClass = iota
	// gomobile's iPhone and simulator slices and their network extensions (settings_leg_ios.go): a phone's, iOS's.
	sidecarLegIos
	// gomobile's Android slices (settings_leg_android.go): a phone's, Android's.
	sidecarLegAndroid
	// js/wasm, the browser Workers' (settings_leg_js.go): the desktop daemon's, but for a phone's §6.6 values, §5.9's
	// wasm pass cost, a 32 MiB budget, one search at a time in §18.4's 8 MiB, one sync round and one evs upload at a
	// time.
	sidecarLegWorker
)

// Whether this leg is a phone's.
const sidecarPhoneLeg = sidecarSettingsLeg == sidecarLegIos || sidecarSettingsLeg == sidecarLegAndroid

// The budget by leg (owner decision 815): §18.4's 32 MiB in the iOS app, and 32 MiB on js/wasm, inside a browser
// Worker's 64 MiB heap; §18.4's 16 MiB, added, on Android; and 128 MiB on every other leg, a desktop or CLI daemon's.
func defaultSidecarMemoryBudgetByteCount() int64 {
	switch sidecarSettingsLeg {
	case sidecarLegIos, sidecarLegWorker:
		return 32 * 1024 * 1024
	case sidecarLegAndroid:
		return 16 * 1024 * 1024
	default:
		return 128 * 1024 * 1024
	}
}

// A fresh value each call, sharing nothing mutable with any other (connect/CODESTYLE.md:151): the leg's, whose pass
// cost and budget (defaultSidecarPassCost, defaultSidecarMemoryBudgetByteCount), ProtocolSettings, Evs and Search are a
// phone's on the phone legs, and whose pass cost, budget, ProtocolSettings and searches are a browser Worker's on
// js/wasm, its Evs taking one upload at a time (owner decision 815).
func DefaultSidecarSettings() *SidecarSettings {
	passMemoryByteCount, passIterationCount, passThreadCount := defaultSidecarPassCost()
	settings := &SidecarSettings{
		RecoveryBindings: true,
		Instance:         "default",
		AppVersion:       Version,

		Connect:            defaultSidecarConnectSettings(),
		ServiceKeyExchange: DefaultServiceKeyExchangeSettings(),
		ProtocolSettings:   DefaultSidecarProtocolSettings(),
		TokenRefreshSettings: &SidecarTokenRefreshSettings{
			RefreshWindowStart:         0.4,
			RefreshWindowEnd:           0.5,
			MinRefreshTimeout:          5 * time.Minute,
			RefreshRetryTimeout:        15 * time.Minute,
			NoExpirationRefreshTimeout: 7 * 24 * time.Hour,
			ServiceTokenCacheTimeout:   10 * time.Minute,
			RemovalCheckTimeout:        2 * time.Minute,
			RemovalCheckRetryInterval:  time.Second,
		},
		KeychainSettings: &SidecarKeychainSettings{
			StateJsonMaxByteCount: 1024 * 1024,
			PassMemoryByteCount:   passMemoryByteCount,
			PassIterationCount:    passIterationCount,
			PassThreadCount:       passThreadCount,
			PassAttemptCount:      5,
			PassAttemptInterval:   10 * time.Minute,
			AutoLockTimeout:       10 * time.Minute,
			AutoLockIgnoresReads:  sidecarPhoneLeg,
			HoldProgressTimeout:   10 * time.Minute,

			LogCheckpointByteCount:  16 * 1024 * 1024,
			LogAppendRounds:         8,
			DocumentChangeByteCount: 64 * 1024,
			DocumentChangeCount:     256,
			StoreRetryInterval:      5 * time.Second,
		},
		LocalSettings: &SidecarLocalSettings{
			AppGroupLookInterval:   time.Minute,
			IdleExitTimeout:        10 * time.Minute,
			UnfinishedEnclaveHold:  24 * time.Hour,
			RequestByteCount:       4 * 1024 * 1024,
			RequestTimeout:         30 * time.Second,
			FirstPort:              17000,
			AcceptRetryDelay:       100 * time.Millisecond,
			HelloByteCount:         16 * 1024,
			SessionBufferByteCount: 4 * 1024,
			ReplyMaxDepth:          32,
			EventRingEventCount:    1024,
			EventReplyEventCount:   256,
			EventWaitTimeout:       25 * time.Second,
			GitSshConnCount:        32,
			GitSshSessionCount:     10,
			GitSshRecheckInterval:  1 * time.Minute,
			PresenceActTimeout:     2 * time.Minute,
			PresenceActCount:       16,
			ClockSkewThreshold:     5 * time.Minute,
		},
		Mcp:         defaultSidecarMcpSettings(),
		Ingest:      defaultSidecarIngestSettings(),
		Record:      defaultSidecarRecordSettings(),
		RecordIndex: DefaultRecordIndexSettings(),
		RepoIndex:   DefaultRepoIndexSettings(),
		Search: &SidecarSearchSettings{
			CacheByteCount:         4 * 1024 * 1024 * 1024,
			MemoryByteCount:        64 * 1024 * 1024,
			VersionCacheByteCount:  256 * 1024,
			CacheHoldingsByteCount: 16 * 1024 * 1024,
			CacheMetaByteCount:     64 * 1024,
			EraseMaskCount:         16384,
			BackgroundByteCount:    1024 * 1024 * 1024,
			MoreByteCount:          1024 * 1024 * 1024,
			AllPolicy:              "background",
			HintCoalesce:           1 * time.Minute,
			CursorTimeout:          10 * time.Minute,
			HeadRefreshInterval:    10 * time.Minute,
			NonWriterSyncInterval:  15 * time.Minute,
			SessionSearchCount:     2,
			SessionSearchRate:      SidecarRate{Count: 5, Burst: 10, Interval: 1 * time.Second},
			SessionCursorCount:     16,
			DaemonSearchCount:      4,
			PageCpu:                2 * time.Second,
			RecordSyncWaitTimeout:  2 * time.Second,
			PageCandidateCount:     1000,
			TooBroadCandidateCount: 20000,
			PageByteCount:          64 * 1024,
			RemoteMode:             "on",
			RemoteTimeout:          [2]time.Duration{3 * time.Second, 5 * time.Second},
			RemoteServe:            true,
			RemoteSearchCount:      4,
			RemoteQueueCount:       16,
			RemoteQueueTimeout:     1 * time.Second,
			RemoteCpuPerMinute:     30 * time.Second,
			RemoteCursorCount:      64,
			RemoteRequesterRate:    SidecarRate{Count: 30, Burst: 10, Interval: 1 * time.Minute},
			ServedRecordTimeout:    30 * 24 * time.Hour,
			ServedRecordCount:      8192,
			RemoteServedTimeout:    24 * time.Hour,
			StateByteCount:         4 * 1024 * 1024,
			PageHitCount:           50,

			RemoteCpuWindow:                 1 * time.Minute,
			RemoteSearchMemoryByteCount:     8 * 1024 * 1024,
			ServeRecheckInterval:            10 * time.Minute,
			DesignatedCacheByteCount:        16 * 1024 * 1024 * 1024,
			DesignatedMemoryBudgetByteCount: 192 * 1024 * 1024,
			VersionPageByteCount:            4 * 1024,
			VersionMergeInputCount:          16,
			VersionMergeByteCount:           1024 * 1024,
			ResyncInterval:                  1 * time.Hour,
			SyncRoundCount:                  4,
			SyncRetryInterval:               30 * time.Second,
			PinRingCount:                    64,
			RetainFactor:                    2,
			SyncRestartCount:                4,
			CompanionInterval:               5 * time.Minute,
			JournalByteCount:                64 * 1024 * 1024,
			CompanionAttemptCount:           8,
			CompanionLogCount:               4096,
			CompanionBuildByteCount:         8 * 1024 * 1024,
			CompanionNamesByteCount:         32 * 1024 * 1024,
			CompanionMissedCount:            64,
			CompanionJournalWait:            30 * time.Second,
			MeteredMoreByteCount:            25 * 1024 * 1024,
			DirectoryBuckets:                true,
			MoreFirstProgress:               500 * time.Millisecond,
			MoreProgressInterval:            1 * time.Second,
			RemoteOwnAskCount:               2,
			RemoteSkipTimeout:               2 * time.Minute,
			RemoteOnlineTimeout:             10 * time.Minute,
			RemoteRefusedTimeout:            10 * time.Minute,
			RemoteMismatchCount:             3,
			RemoteMismatchInterval:          24 * time.Hour,
			RemoteDistrustTimeout:           24 * time.Hour,
			SkewGuard:                       40 * time.Minute,
			RemoteRequesterCursorCount:      2,
			RemoteEndedIdCount:              300,
			RemotePageRetryCount:            1,
			RemoteReopenCount:               1,
			RemoteSeenAgainCount:            1,
			RemoteClaimCount:                20000,
			RemotePinWaitCount:              64,
			RemoteOpenedSearchCount:         4,
			RemoteOpenedByteCount:           8 * 1024 * 1024,
		},
		Directory: &SidecarDirectorySettings{
			SessionSyncInterval:   15 * time.Minute,
			IdleSyncInterval:      1 * time.Hour,
			ViewCoalesce:          30 * time.Second,
			PhoneMeteredByteCount: 8 * 1024 * 1024,
			PhoneVersionByteCount: 1536 + 800,
			RenewJitter:           5 * time.Minute,
			PhoneLeaseRenewAge:    24 * time.Hour,
			PhoneLeaseExpiry:      7 * 24 * time.Hour,
			AccessRequests:        true,
		},
		Evs:          DefaultEvsSettings(),
		EvsMirrors:   DefaultEvsMirrorHostSettings(),
		EvsLfsPrunes: DefaultEvsLfsPruneHostSettings(),
		Tls:          DefaultSidecarTlsSettings(),
		Gkm:          DefaultGkmSettings(),
		Sockets:      DefaultSidecarSocketSettings(),

		AgentSubkeys: DefaultSidecarAgentSubkeySettings(),
		SigningKeys:  DefaultSidecarSigningKeySettings(),
		Bundle:       DefaultSidecarBundleSettings(),
		Alarms: &SidecarAlarmSettings{
			Recovery:                   DefaultConfigRecoverySettings(),
			RecoveryUnseenTolerance:    10 * time.Minute,
			ProposalLapseMargin:        1 * time.Minute,
			ProposalLapseRetryInterval: 10 * time.Minute,
			EndedProposalMaxCount:      32,
			AdmissionCapTimeout:        1 * time.Hour,

			AdmissionNameTimeout:      2 * time.Second,
			AdmissionNameRetryTimeout: 1 * time.Minute,
			WorkerUseReadInterval:     1 * time.Hour,
			WorkerUseReadTimeout:      30 * time.Second,
		},
		AclWriter: &SidecarAclWriterSettings{
			CommunityPublishMaxExpiry: 7 * 24 * time.Hour,
			FirstDaysPublishMaxExpiry: 24 * time.Hour,
		},
		Storage: DefaultSidecarStorageSettings(),

		Harness:       DefaultHarnessSettings(),
		Session:       DefaultSessionSettings(),
		Program:       DefaultProgramSettings(),
		Infer:         DefaultInferSettings(),
		Attest:        DefaultAttestSettings(),
		Disclosure:    DefaultComputeDisclosureSettings(),
		Budget:        DefaultBudgetSettings(),
		ModelsKey:     DefaultModelsKeySettings(),
		ComputePolicy: DefaultComputePolicySettings(),
		Compute:       DefaultComputeClientSettings(),
		Gateway:       DefaultGatewaySettings(),
		Enclave:       DefaultEnclaveSettings(),
		Ssh:           DefaultSshSettings(),
		Git:           DefaultGitSettings(),
		Skill:         DefaultSkillSettings(),
		WebSearch:     DefaultWebSearchSettings(),
		Fetch:         DefaultFetchSettings(),
		Calendar:      DefaultCalendarSettings(),
		Oauth:         DefaultOauthSettings(),
		Listeners:     DefaultListenersSettings(),
		Safety:        DefaultSafetySettings(),
		Support:       DefaultSupportSettings(),
		Cloud:         DefaultCloudSettings(),
		Plan:          DefaultPlanSettings(),

		ComponentQueueMessageCount:    256,
		ComponentQueueByteCount:       1024 * 1024,
		MemoryBudgetByteCount:         defaultSidecarMemoryBudgetByteCount(),
		StreamChunkByteCount:          4000,
		ApiResponseByteCount:          2 * 1024 * 1024,
		ApiClockMaxRoundTrip:          30 * time.Second,
		ApiClockRetryShift:            5 * time.Second,
		StatementTimeout:              7 * 24 * time.Hour,
		StatementClockMargin:          time.Minute,
		RoleChangeTimeout:             3 * 24 * time.Hour,
		ActFollowTimeout:              10 * time.Second,
		PendingRemoveRetryInterval:    30 * time.Second,
		MemberJoinInterval:            6 * time.Hour,
		MemberJoinRetryInterval:       1 * time.Minute,
		DeviceLimitRoomInterval:       1 * time.Minute,
		ReplacedRemoveTimeout:         10 * time.Second,
		PendingBindingTimeout:         10 * time.Second,
		PendingBindingRetryInterval:   30 * time.Second,
		PendingStatementRetryInterval: 30 * time.Second,
		WaitingDeviceCount:            16,
	}
	switch sidecarSettingsLeg {
	case sidecarLegIos, sidecarLegAndroid:
		ApplyMobileSidecarSearchSettings(settings.Search)
	case sidecarLegWorker:
		ApplyWorkerSidecarSearchSettings(settings.Search)
	}
	return settings
}

// §18.4's search values for an app host on a phone over the desktop daemon's (owner decision 815): all kept on Wi-Fi
// while charging, at most 256 MiB a network, which the host lowers to a tenth of free space, and its shards evicted
// after 30 days unused (the modes and caps rows); one search at a time in 4 MiB beside the version-table pages (the
// targets row); one sync round a network (DESIGN-DETAILS 7.2.1); no directory buckets (the directory row); and remote
// search asked, never served (the remote row). The phone legs' DefaultSidecarSettings applies it; exported so a host
// keeps no second copy of a number.
func ApplyMobileSidecarSearchSettings(settings *SidecarSearchSettings) {
	settings.AllPolicy = "wifi_charging"
	settings.AllCacheByteCount = 256 * 1024 * 1024
	settings.UnusedAllAge = 30 * 24 * time.Hour
	settings.MemoryByteCount = 4*1024*1024 + settings.VersionCacheByteCount
	settings.DaemonSearchCount = 1
	settings.SyncRoundCount = 1
	settings.DirectoryBuckets = false
	settings.RemoteServe = false
	settings.RemoteAsk = true
}

// §18.4's search values for a browser Worker over the desktop daemon's (owner decision 815): one search at a time in
// the targets row's 8 MiB beside the version-table pages, so the Worker's searches fit inside its 64 MiB heap, and one
// sync round a network, as DESIGN-DETAILS 7.2.1 gives page Workers; its main sets the rest, which differ between the
// page Worker and the extension's. The js legs' DefaultSidecarSettings applies it; exported so a host keeps no second
// copy of a number.
func ApplyWorkerSidecarSearchSettings(settings *SidecarSearchSettings) {
	settings.MemoryByteCount = 8*1024*1024 + settings.VersionCacheByteCount
	settings.DaemonSearchCount = 1
	settings.SyncRoundCount = 1
}
