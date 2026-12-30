//go:build !ios_extension && !sidecar_http

// Inference's settings, DESIGN-COMPUTE §6's, which INFER's tasks fill. Every limit, size, count, time, interval,
// threshold, retry or budget the component reads is a field here, its default set only in DefaultInferSettings,
// protocol and format limits included; only identifiers stay constants (QD-702). The struct is created empty by the
// compute skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go: SidecarSettings holds it, and
// DefaultSidecarSettings sets it from DefaultInferSettings.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"time"
)

// DESIGN-COMPUTE §6, inference: the catalog, the router, the local engine and the remote path.
type InferSettings struct {
	// A test's clock for the device's model calls alone (SetClockForTest); nil for the device's.
	clock Clock
	// Worked examples required in an admitted pack. Non-positive permits none.
	TeacherMinimumExamples int
	// Maximum worked examples. Non-positive admits none.
	TeacherMaximumExamples int
	// Curated skills per pack. Zero permits no skills.
	TeacherMaximumSkills int
	// Maximum signed teaching text, in bytes. Non-positive disables.
	TeacherByteCount int
	// §6.3's names. The longest canonical name, alias or search id a parse reads, in bytes: 96, the bound §7.5's
	// models_list and §9.13's labels put on a name, and twice the longest any provider's catalog gave on 2026-11-23. A
	// longer one is refused before any other work, so the parser is bounded, and a model part whose names would pass
	// it makes no name. A format limit both ends read: the broker's catalog and the policy's names must fit it.
	// Non-positive refuses every name.
	NameMaxByteCount int
	// The longest id a provider gives a model that InferNormalizeModelId reads, in bytes: 256, room for a Hugging
	// Face organization and repository with a revision. A longer id is refused, never cut. Non-positive refuses all.
	ProviderModelIdMaxByteCount int
	// The most ids one InferNormalizeModelId call reads: 4096, some sixty times the largest provider catalog of
	// 2026-11-23 (67 models), so a hostile catalog bounds the work. Non-positive refuses every call with an id.
	ProviderModelIdMaxCount int
	// A model's tool budget (§7.4), the tokens a request's tool schemas and the skill may take, is its context window
	// divided by this: 4, a quarter of the window, as §6.3 and §7.4 set it. Non-positive gives no model a tool budget.
	ToolBudgetWindowDivisor int64

	// §6.5's release manifest. The largest infer_manifest.json a parse reads, in bytes: 4 MiB, room for hundreds of
	// models' entries where a release carries a handful. A larger one is refused before it is decoded.
	ManifestMaxByteCount int
	// The largest file a manifest may list, in bytes: 64 GiB, four times §6.5's largest default (about 16 GB), so a
	// typo cannot list an unbounded download; the manifest's own size of each file bounds what a pull fetches
	// (INFER-M11-06). Non-positive refuses every file.
	ManifestFileMaxByteCount int64

	// §6.5's defaults by memory, best first: InferCatalog.Recommended takes the first whose device classes hold the
	// device's, whose memory floor the device meets, unified where asked, and whose model this device may use. Each
	// floor is the design's: phones with 6 GiB or more get the E2B Gemma 4, laptops with 16 GiB the E4B, desktops with
	// 32 GiB the 12B, and desktops with 48 GiB of unified memory the 26B A4B. Each default also serves the larger
	// classes, so a laptop or desktop below the next floor still gets the largest default its memory fits. Empty
	// recommends nothing.
	LocalDefaults []*InferLocalDefault
	// How much of the memory a device is sold with it may keep back from what it reports, as a fraction: 0.125, past what
	// phones and laptops with shared graphics hold (5.4 of 6 GiB, 14.9 of 16). Clamped to 0 to 1.
	DeviceMemoryHeldFraction float64
	// Whether this Sidecar runs in ur.io's page Worker. No tab runs a local model in version 1 (CO-145), so its catalog
	// lists the release's own as ones the person's computers run (§40.16), each unavailable there. False by default;
	// the page's build sets it. An engine set on the router ends it.
	BrowserTab bool

	// §6.4's stream. The events a call's channel holds ahead of its reader: 64, a few seconds of a fast local model's
	// deltas at the Harness's 30 renders a second, past which the router holds them, folding text, reasoning and
	// argument deltas, so a slow reader never blocks the engine. Non-positive holds one.
	EventBufferCount int
	// The most a call's held events may come to, in bytes, before the router stops the call, answering canceled: 16
	// MiB, many times the longest answer a model's maximum output gives, so only a reader that stopped reading reaches
	// it, and a stopped reader holds no engine. Non-positive stops a call whose reader falls behind at all.
	EventPendingMaxByteCount int

	// §6.5's engine helper, ur-engine. The longest request line the daemon sends the helper and the helper reads, in
	// bytes: 64 MiB, a whole conversation with its images, which the gateway bounds at 32 MiB of body (§8.7) and base64
	// grows by a third. A protocol limit both ends read from these settings. Non-positive refuses every request.
	EngineRequestMaxByteCount int
	// The longest answer line the helper writes and the daemon reads, in bytes: 1 MiB, far past any delta or a tool
	// call's arguments as the engine parses them. A line past it ends the helper. Non-positive refuses every answer.
	EngineAnswerMaxByteCount int
	// The helpers the daemon runs at once, one a loaded model: 2, so a second model loads beside a first without
	// unloading it, and a third stops the least recently used idle one. Non-positive starts none.
	EngineProcessMaxCount int
	// The most engines of one model a helper holds, each running one call at a time: 2, §6.5's "up to two on a desktop
	// with the memory for both", a second only where the device's memory holds the model's minimum twice over. Below 2
	// holds one.
	EngineInstanceMaxCount int
	// How long a helper may take to load its model: 5 minutes, a 16 GB model read from a slow disk. Past it the helper is
	// ended and the call answers engine_failed. Non-positive ends every load at once.
	EngineLoadTimeout time.Duration
	// How long a canceled call's helper may take to stop it before the helper is ended, which frees its engine: 10
	// seconds, many times a stream's cancel. Non-positive ends the helper at once.
	EngineCancelTimeout time.Duration
	// Wait before an app's engine is told again to stop a canceled call that hasn't ended: 100 milliseconds. Told as the call
	// is only just given to it, it may know of none. Non-positive tells it once.
	EngineCancelAgainInterval time.Duration
	// Wait before a call asks again for an engine that a feature's question still lets go of (infer_question_line.go): 50
	// milliseconds. Non-positive asks again at once.
	EngineQuestionRetryInterval time.Duration
	// How long a helper asked to exit, its input closed, may take before it is killed: 5 seconds. Non-positive kills it
	// at once.
	EngineStopTimeout time.Duration
	// How long a helper may take to start, confine itself and answer when the daemon looks whether one runs here, with
	// no model: 20 seconds, a slow disk's read of its program. Past it nothing is known yet. Non-positive ends every such
	// look at once.
	EngineCheckTimeout time.Duration
	// How long a read of what this device can run waits for that look: 2 seconds. Past it the read says that nothing is
	// known yet, and the next one asks again. Non-positive waits for none.
	EngineCheckWaitTimeout time.Duration
	// How long a loaded model stays with no call on it: 5 minutes. It holds gigabytes, and the next call loads it again
	// in under a minute. Non-positive keeps it loaded.
	EngineIdleTimeout time.Duration
	// The openings an engine keeps, each a system text with its tools that it has read once (infer_engine_opening.go): 2, a
	// person's agents and the children that have fewer tools. Each takes the memory of one more conversation. Past it the
	// one used longest ago goes. Non-positive keeps none, and every conversation reads its whole text.
	EngineOpeningMaxCount int
	// The same on a phone, which has the memory for fewer: 1.
	EngineOpeningPhoneMaxCount int
	// The least bytes of an opening that is kept: 4 KiB, some 1,000 tokens. A shorter one is soon read again, and would take
	// a long one's place. Non-positive keeps every opening.
	EngineOpeningMinByteCount int
	// The part of the device's memory that must be free for openings to be kept: a twentieth, since one takes far less than
	// its model and minutes to read again. With less, an engine drops the ones it has once its call ends. A Mac says itself
	// when it is short, and only then are they dropped there. Non-positive keeps them whatever is free.
	EngineOpeningMinFreeMemoryFraction float64
	// The least tokens a second that a device's memory must allow a model (infer_engine_speed.go): 4, about 3 words. The
	// engine writes fewer, since it also computes. Below it the model is not offered. Non-positive finds no device too slow.
	EngineMinDecodeTokensPerSecond float64
	// How a device's memory is measured: the threads that read, 4 as the engine's own default, the bytes each reads over
	// and over, 16 MiB, past what most processors hold in their cache, the samples, 5, of which the best counts, and how
	// long each takes, 40 milliseconds, twice the coarsest tick of a Windows clock. No sample leaves every device unmeasured.
	EngineSpeedThreadCount    int
	EngineSpeedByteCount      int
	EngineSpeedSampleCount    int
	EngineSpeedSampleDuration time.Duration
	// Wait before a device that was found too slow is measured again: 1 minute, since it may have been busy. Non-positive
	// measures at each read.
	EngineSpeedInterval time.Duration
	// The memory the system must still leave an app that runs its engine itself before it loads a model, as a part of the
	// model file's length: 1, since the engine packs the weights in memory of its own. Only iOS says what it leaves. Not
	// measured on a phone yet: weights that stay mapped from the file would need less. Non-positive loads in any case.
	EngineAppMemoryFraction float64
	// §6.5's confinement on Linux (INFER-M11-05; infer_engine_confine_linux.go): the system's paths the helper may read
	// beneath once Landlock holds it, beside its engine and model directories, each passed over where it is not there:
	// the loader's libraries and cache, the GPU's loaders and their tables, and the processor, memory and device facts
	// the engine and its GPU drivers read. Nothing beneath any is writable. Other OSes read none of it.
	EngineConfineSystemReadPaths []string
	// The device nodes the helper may open to read and write, with ioctl where the kernel's Landlock handles it, each
	// passed over where it is not there: the GPU's render nodes and NVIDIA's and AMD's compute nodes, and the null,
	// zero and random devices libraries open. A device node holds no file, so nothing on disk becomes writable.
	EngineConfineDevicePaths []string

	// §6.5's engine files on a desktop (INFER-M11-06's InferPull): the C library, its GPU plugins and Dawn, each whole
	// from LiteRT-LM's release at the manifest's https url. How long one file's download may take: 30 minutes, an
	// 85 MB library on a link under half a megabit a second. Past it the pull stops with download_unavailable.
	EngineDownloadTimeout time.Duration
	// The redirects one engine file's request may follow: 3, room for a release asset's redirect to its storage host.
	// Each must be https, to the url's own host or one under EngineDownloadRedirectHostSuffixes.
	EngineDownloadRedirectMaxCount int
	// The hosts an engine file's request may be redirected to besides the url's own, each a domain matching itself and
	// every name under it: GitHub's and its release assets' storage, as LiteRT-LM's release serves them on 2026-11-25.
	EngineDownloadRedirectHostSuffixes []string

	// §6.5's app host (INFER-M11-06's inferHostEngine). The models the app's engine holds loaded at once: 1, a phone's
	// memory holding one model, so a second model's call unloads the first once it is idle.
	HostLoadedModelMaxCount int
	// How long ur.io's engine Worker may say nothing while it generates before it counts as hung and is ended
	// (infer_host_worker.go): 30 seconds, §6.5's bound. Non-positive waits for as long as the call does.
	HostWorkerSilenceTimeout time.Duration

	// §6.5's phones in the background (INFER-M11-06's InferRouter.Background). How long a call in flight may run on
	// once an iOS app leaves the foreground, where the app names no grant of its own: 30 seconds, a background task's
	// time. Past it the call is cancelled; a local call on the GPU is cancelled at once, since iOS gives a background
	// app no GPU. Also the grant where the device is not known, the shorter of the two.
	BackgroundIosGrant time.Duration
	// The same on Android: 3 minutes, a short foreground service's time.
	BackgroundAndroidGrant time.Duration
	// How long a call on a local model may run on, and the model stay loaded, once a phone's app leaves the foreground: 3
	// seconds, a glance elsewhere. A loaded model holds gigabytes, and the OS ends first the app that holds the most. The
	// harness makes the call again once the app is back. Non-positive ends both at once.
	BackgroundLocalGrant time.Duration
	// How long the engine may then take to stop that call before its model is let go under it: 2 seconds, so that all of
	// it fits in the few seconds an app gets. Non-positive lets the model go at once.
	BackgroundLocalStopTimeout time.Duration

	// §6.5's model downloads (CO-49): the chunk index's format (compute-plan-model-index-format, QD-1408), whose bounds
	// are format limits both ends read, the api (server's ComputeModelConfigStore) as every
	// device and the browser's engine Worker (INFER-M13-02) does. The chunk size InferModelIndexBuild writes an index
	// with, in bytes: 16 MiB, §6.5's, the last chunk shorter. Non-positive builds no index.
	ModelChunkByteCount int64
	// The least chunk size an index may name, in bytes: 1 MiB, a sixteenth of ModelChunkByteCount, so an index stays
	// within ModelIndexMaxByteCount for any file a manifest may list at a size the release could still choose. An index
	// naming less is refused, and InferModelIndexBuild builds none.
	ModelChunkMinByteCount int64
	// The most chunk size an index may name, in bytes: 64 MiB, four times ModelChunkByteCount, the most one chunk the
	// download holds in memory before its check, ModelChunkFetchConcurrency times over. An index naming more is refused,
	// and InferModelIndexBuild builds none.
	ModelChunkMaxByteCount int64
	// The largest index a parse reads, in bytes: 1 MiB. An index takes about 67 bytes a chunk, so a 64 GiB file's at
	// 16 MiB chunks (4096 chunks, about 270 KiB) fits nearly four times over. A larger one is refused before it is hashed,
	// and InferModelIndexBuild builds none. Non-positive refuses every index.
	ModelIndexMaxByteCount int

	// §6.5's download (INFER-M11-11), every Go host's. The chunks fetched at once: 4, §6.5's "up to four at a time".
	// Below 1 fetches one at a time.
	ModelChunkFetchConcurrency int
	// How many more times a chunk that fails its check, or the index that fails its pin, is fetched before the download
	// stops with download_corrupt naming it: 2, §6.5's "fetched again, twice". Negative counts as 0.
	ModelChunkRetryCount int
	// The timeouts and 5xx answers in a row, a connection dropped mid-answer among them, after which the api counts as
	// unreachable and the download stops with download_unavailable: 3, so one slow answer or a restart of one api host
	// does not end a download. A connection refused, no route or no name counts as unreachable at once. Below 1 counts
	// the api unreachable at its first.
	ModelApiUnreachableCount int
	// How long the index's fetch may take, its answer read whole: 30 seconds, an index being at most a megabyte.
	// Past it the fetch counts as unanswered. Non-positive leaves only the caller's context.
	ModelIndexTimeout time.Duration
	// How long one chunk's fetch may take, its answer read whole: 5 minutes, a 16 MiB chunk on a link under half a
	// megabit a second, the api's own write deadline for one (CSRV-M11-01). As ModelIndexTimeout past it or when
	// non-positive.
	ModelChunkTimeout time.Duration
	// The room a download needs beyond what it has left to write, as a fraction of the file's size: 0.1, so a fresh
	// download starts only with the file's size free and a tenth more (§6.5), as the browser's probe asks. Negative
	// counts as 0.
	ModelFreeSpaceMarginFraction float64
	// How long a download waits before it asks the api again after a timeout, a 5xx or a dropped connection: 2
	// seconds. Non-positive asks again at once.
	ModelFetchRetryInterval time.Duration
	// The longest Retry-After a 429 is waited out for: 1 minute, the api's per-address window (CSRV-M11-01). A longer
	// one is waited this long; a 429 with none waits ModelFetchRetryInterval.
	ModelRetryAfterMaxDuration time.Duration
	// The 429s in a row one chunk or the index may take before the download stops with download_unavailable: 10, ten
	// windows of the api's limit with no progress. Negative counts as 0.
	ModelRateLimitedMaxCount int

	// ur.io's browser view of the catalog (INFER-M13-01; §6.5's In the browser block, Q-INFER-9). The least
	// navigator.deviceMemory, in GiB as the browser reports it, at which local-gemma-4-e4b-off is offered beside the
	// E2B default: 16. Where the browser reports none, as Safari, the E4B is listed for the person to choose, with the
	// memory it needs. Non-positive offers it wherever the probe passes.
	BrowserLargeModelMemoryGiB float64
	// The least decode rate a browser's first-load test turn must reach, in tokens a second, below which local models
	// are marked unavailable in that browser until its version or the engine's changes: 8. Non-positive marks none
	// unavailable for its rate.
	BrowserMinDecodeTokensPerSecond float64

	// §6.6's cache salt (QD-1653; infer_cache_salt.go). The most runs whose salt this process keeps because their recorded
	// system text holds none, the gateway's: 4096, past the sessions a daemon serves before it restarts. Past it the run
	// used longest ago is forgotten, and its next call takes a new salt, one cache miss. Non-positive keeps none, and each
	// call of such a run takes a fresh salt.
	CacheSaltRunMaxCount int

	// §14.2's compute service (INFER-M12-01; infer_compute_client.go). The broker's base url, https://compute.<root>
	// with no path, which a host fills from §18.9's host table (SidecarHostList.ComputeUrl). Empty by default, as the
	// service urls are: every remote model, enclave and web search is then unavailable, and local inference runs on.
	// Any url but https is refused, so no token travels in the clear.
	ComputeServiceUrl string
	// How long one request to the broker may take, its answer read whole: 30 s. A stream's own calls set their own
	// bound through their context. Non-positive leaves only the caller's context.
	ComputeServiceRequestTimeout time.Duration
	// How many more times a request is sent after a 503 or a connection that failed before any answer: 2. A refusal of
	// any other kind is never sent again. Negative counts as 0.
	ComputeServiceRetryCount int
	// How long a retry waits where the broker gave no Retry-After: 1 s. Non-positive retries at once.
	ComputeServiceRetryInterval time.Duration
	// The longest Retry-After a retry waits out: 30 s, past which the caller's own retry decides. Non-positive retries at
	// once.
	ComputeServiceRetryAfterMaxDuration time.Duration
	// The largest request body the client sends, in bytes: 32 MiB, the broker's bound on its largest route, POST
	// compute/v1/infer, and the gateway's on a request (§8.7). A larger one is refused before anything is sent.
	ComputeServiceRequestMaxByteCount int
	// The largest answer the client reads where its caller names no bound, in bytes: 1 MiB. A longer one is refused
	// whole, never cut.
	ComputeServiceAnswerMaxByteCount int
	// The longest code or reason word of a refusal the client takes, in bytes: 64, past the broker's longest
	// (idempotency_key_required). A longer one, or one of other characters, reads as the status alone, so nothing a
	// broker answers carries text into an error.
	ComputeServiceRefusalWordMaxByteCount int

	// §6.3's remote catalog (INFER-M12-01; infer_catalog_remote.go). The largest catalog answer the device reads, in
	// bytes: 4 MiB, the broker's own bound on a published version (ComputeBrokerSettings.CatalogAnswerMaxByteCount), a
	// format limit both ends read at one default. A longer one is refused, and the last good catalog kept.
	RemoteCatalogMaxByteCount int
	// How long a fetched catalog is listed before it is fetched again: 10 minutes, so a version the broker publishes
	// reaches the picker within it, and a request naming an older one meets catalog_stale and fetches at once (§6.3).
	// Non-positive fetches at every list.
	RemoteCatalogMaxAge time.Duration
	// How long a failed fetch is not tried again, the last good catalog listed meanwhile: 1 minute, so a broker that is
	// down is not asked at every list. Non-positive tries again at once.
	RemoteCatalogFailureRetryInterval time.Duration
	// How long a list with no catalog kept yet waits for the first fetch: 5 s, so the picker's first list shows the
	// remote models a reachable broker answers, while a call on a device that cannot reach it waits that long once and
	// lists the local models, the fetch going on in the background. Non-positive waits for none.
	RemoteCatalogFirstFetchWait time.Duration
	// The most lifetimes one model's cache lists in the catalog (DESIGN-SECOND-PASS.md entry 25 §50.11, D-CACHE-16;
	// infer_catalog_cache.go): 2, a shorter and a longer, the two a charge's units keep apart (QD-1884) and the most any
	// provider sold on 2026-12-15 (Messages' 5 minutes and hour, Responses' in-memory and extended retention). A format
	// limit both ends read: the broker's build holds itself to it, and an entry listing more is left out. Non-positive
	// lists no model that names a lifetime.
	RemoteCatalogCacheLifetimeMaxCount int

	// §6.6's direct path (INFER-M12-03; infer_direct.go, infer_direct_send.go). The largest request body the path sends,
	// in bytes: 32 MiB, the gateway's bound on a request (§8.7). A larger one is refused context_length before anything
	// leaves the device.
	DirectBodyMaxByteCount int
	// How long a body may take to upload at the measured rate: 8 s (§6.6), so it arrives inside btauth/1's 10 s with the
	// authorization's round trip. A body the rate cannot deliver within it is not sent: context_length.
	DirectUploadMaxDuration time.Duration
	// btauth/1's window at the provider: a nonce at most 10 s old when the body has arrived, the guide's max age and
	// engy's, to which the request's write is held on the broker's clock. A write past it, or the provider's 401, is a
	// missed window, asked again with a new nonce.
	DirectNonceMaxAge time.Duration
	// How long a call may run from its nonce: 9 minutes (§6.6), inside the broker's 10 minutes of the hash, so every
	// receipt is checked against it. The path ends the stream then, and the provider bills what it served by its own
	// rule.
	DirectCallMaxDuration time.Duration
	// How many more times a call whose window was missed asks again with a new nonce, each on a new connection: 2.
	DirectWindowRetryCount int
	// The longest the broker's held, the earlier nonce's window still open, is waited out in all on a call's retries:
	// 30 s, past the window's 10. Past it the call answers held to its caller.
	DirectRetryAfterMaxDuration time.Duration
	// How long opening a connection may take, the egress's window, the DoH answer, the dial and the TLS handshake
	// together: 15 s. Past it the call answers capacity.
	DirectConnectTimeout time.Duration
	// The largest response header a provider's answer may carry, in bytes: 64 KiB.
	DirectAnswerHeaderMaxByteCount int
	// The fewest bytes a send must write to measure the upload rate: 64 KiB, below which the kernel's and the egress's
	// buffers, not the link, set the time.
	DirectUploadMeasureMinByteCount int
	// The weight each new measurement takes in the running upload rate, from 0 to 1: 0.5, so the rate follows a link
	// that changes within a few calls.
	DirectUploadRateWeight float64
	// The most runs whose use of a model a failed receipt ended that the path remembers: 1024, the oldest forgotten past
	// it.
	DirectRefusedModelMaxCount int

	// §6.6's TEE path (INFER-M15-01 as M12b's teep-m12b-device-path builds it; infer_tee_path.go): the largest body it
	// seals, how far it reads past an answer's end to the envelope's, how many instances a call moves to at capacity and
	// how far the broker's load hints may weight the choice, DefaultInferTeeSettings' values. Nil reads those defaults.
	Tee *InferTeeSettings

	// §6.6's settlement on the device (INFER-M12-05; infer_direct_settle.go). How long a direct call's end waits for the
	// broker's first settlement answer, where the provider served something, so its usage event carries the charge, the
	// part charged and what URnetwork covered: 5 s, a round trip to the broker and its lookup at the provider. Past it
	// the call ends without them and the settlement goes on. Non-positive waits for none.
	DirectSettleAnswerWait time.Duration
	// How often a kept settlement the broker answered pending, or did not answer, is sent again: 1 minute,
	// compute_direct_settle's interval, the broker's own retry time where it names a later one. Positive.
	DirectSettleRetryInterval time.Duration
	// How long a call's settlement is kept from the call's start before it is dropped unanswered: 25 hours, past the
	// broker's 24, by which it has released the call at no charge and the material settles nothing. Non-positive keeps
	// a call for one send.
	DirectSettleKeepMaxAge time.Duration
	// The most calls kept at once: 1,024; past it the oldest is dropped, the broker's own lookups settling it.
	DirectSettleKeepMaxCount int
	// The largest settlement answer read, in bytes: 64 KiB, far past one answer's usage, model id and amounts.
	DirectSettleAnswerMaxByteCount int

	// §6.7's check of a charge (INFER-M12-06; infer_charge.go). A count the charge was made from differs from the
	// device's when the two are more than this many tokens apart: 50, the design's floor for a small call. Below it, no
	// difference is raised however large its share.
	ChargeMismatchTokenCount uint64
	// ...and more than this share of the device's count apart, in basis points: 200, the design's 2% (§9.7's step 5),
	// the larger of the two bounds holding.
	ChargeMismatchBasisPoints uint64
	// The newest mismatches kept for `ur status` and the apps: 64; older ones drop. Below 1 keeps one.
	ChargeMismatchKeepMaxCount int
	// How long a mismatch is shown: 7 days, past a week's statement of the charges it names. Non-positive shows each
	// for as long as it is kept.
	ChargeMismatchKeepMaxAge time.Duration
	// The largest dispute answer read, in bytes: 4 KiB, far past one recorded flag.
	DisputeAnswerMaxByteCount int

	// Each model's cached share on this device (entry 25 §50.13; infer_cache_share.go): the days a share covers and the
	// models a day counts, DefaultInferCacheShareSettings' values. Nil reads those defaults.
	CacheShare *InferCacheShareSettings
	// The runs whose counts this device keeps to estimate the next one's price. Nil reads
	// DefaultInferProgramUsageSettings.
	ProgramUsage *InferProgramUsageSettings
	// The provider limits and Gemini write transition, nil for the provider defaults.
	CacheForm *InferCacheFormSettings
	// The minimum shared head and maximum wait before starting concurrent calls.
	CacheFanout *InferCacheFanoutSettings
}

// One of §6.5's defaults by memory: the local model a device of its classes gets with at least its memory.
type InferLocalDefault struct {
	// The canonical name recommended, local-<model>-<effort>.
	Name string
	// The device classes it is for.
	DeviceClasses []InferDeviceClass
	// The least memory the device must have, in bytes, as the device is sold (InferSettings.DeviceMemoryHeldFraction).
	MinMemoryByteCount int64
	// Whether the memory must be unified, shared by CPU and GPU.
	UnifiedMemory bool
}

// The component's defaults, the only place one is set.
func DefaultInferSettings() *InferSettings {
	return &InferSettings{
		TeacherMinimumExamples:      2,
		TeacherMaximumExamples:      3,
		TeacherMaximumSkills:        3,
		TeacherByteCount:            32 * 1024,
		NameMaxByteCount:            96,
		ProviderModelIdMaxByteCount: 256,
		ProviderModelIdMaxCount:     4096,
		ToolBudgetWindowDivisor:     4,
		ManifestMaxByteCount:        4 * 1024 * 1024,
		ManifestFileMaxByteCount:    64 * 1024 * 1024 * 1024,
		EventBufferCount:            64,
		EventPendingMaxByteCount:    16 * 1024 * 1024,
		EngineRequestMaxByteCount:   64 * 1024 * 1024,
		EngineAnswerMaxByteCount:    1024 * 1024,
		EngineProcessMaxCount:       2,
		EngineInstanceMaxCount:      2,
		EngineLoadTimeout:           5 * time.Minute,
		EngineCancelTimeout:         10 * time.Second,
		EngineCancelAgainInterval:   100 * time.Millisecond,
		EngineStopTimeout:           5 * time.Second,
		EngineQuestionRetryInterval: 50 * time.Millisecond,
		EngineCheckTimeout:          20 * time.Second,
		EngineCheckWaitTimeout:      2 * time.Second,
		EngineIdleTimeout:           5 * time.Minute,
		EngineAppMemoryFraction:     1,

		EngineOpeningMaxCount:              2,
		EngineOpeningPhoneMaxCount:         1,
		EngineOpeningMinByteCount:          4 * 1024,
		EngineOpeningMinFreeMemoryFraction: 0.05,

		EngineMinDecodeTokensPerSecond: 4,
		EngineSpeedThreadCount:         4,
		EngineSpeedByteCount:           16 * 1024 * 1024,
		EngineSpeedSampleCount:         5,
		EngineSpeedSampleDuration:      40 * time.Millisecond,
		EngineSpeedInterval:            time.Minute,

		EngineConfineSystemReadPaths: []string{
			"/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib",
			"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
			"/usr/share/vulkan", "/etc/vulkan", "/usr/share/glvnd", "/usr/share/drirc.d", "/etc/drirc", "/usr/share/libdrm",
			"/proc/cpuinfo", "/proc/meminfo", "/proc/driver/nvidia",
			"/sys/devices", "/sys/bus/pci", "/sys/class/drm", "/sys/dev/char",
		},
		EngineConfineDevicePaths: []string{
			"/dev/dri", "/dev/kfd", "/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools",
			"/dev/nvidia0", "/dev/nvidia1", "/dev/nvidia2", "/dev/nvidia3",
			"/dev/null", "/dev/zero", "/dev/urandom",
		},
		EngineDownloadTimeout:              30 * time.Minute,
		EngineDownloadRedirectMaxCount:     3,
		EngineDownloadRedirectHostSuffixes: []string{"github.com", "githubusercontent.com"},
		HostLoadedModelMaxCount:            1,
		HostWorkerSilenceTimeout:           30 * time.Second,
		BackgroundIosGrant:                 30 * time.Second,
		BackgroundAndroidGrant:             3 * time.Minute,
		BackgroundLocalGrant:               3 * time.Second,
		BackgroundLocalStopTimeout:         2 * time.Second,
		ModelChunkByteCount:                16 * 1024 * 1024,
		ModelChunkMinByteCount:             1024 * 1024,
		ModelChunkMaxByteCount:             64 * 1024 * 1024,
		ModelIndexMaxByteCount:             1024 * 1024,
		ModelChunkFetchConcurrency:         4,
		ModelChunkRetryCount:               2,
		ModelApiUnreachableCount:           3,
		ModelIndexTimeout:                  30 * time.Second,
		ModelChunkTimeout:                  5 * time.Minute,
		// a tenth
		ModelFreeSpaceMarginFraction:          0.1,
		ModelFetchRetryInterval:               2 * time.Second,
		ModelRetryAfterMaxDuration:            time.Minute,
		ModelRateLimitedMaxCount:              10,
		BrowserLargeModelMemoryGiB:            16,
		BrowserMinDecodeTokensPerSecond:       8,
		CacheSaltRunMaxCount:                  4096,
		ComputeServiceRequestTimeout:          30 * time.Second,
		ComputeServiceRetryCount:              2,
		ComputeServiceRetryInterval:           1 * time.Second,
		ComputeServiceRetryAfterMaxDuration:   30 * time.Second,
		ComputeServiceRequestMaxByteCount:     32 * 1024 * 1024,
		ComputeServiceAnswerMaxByteCount:      1024 * 1024,
		ComputeServiceRefusalWordMaxByteCount: 64,
		RemoteCatalogMaxByteCount:             4 * 1024 * 1024,
		RemoteCatalogMaxAge:                   10 * time.Minute,
		RemoteCatalogFailureRetryInterval:     1 * time.Minute,
		RemoteCatalogFirstFetchWait:           5 * time.Second,
		RemoteCatalogCacheLifetimeMaxCount:    2,
		DirectBodyMaxByteCount:                32 * 1024 * 1024,
		DirectUploadMaxDuration:               8 * time.Second,
		DirectNonceMaxAge:                     10 * time.Second,
		DirectCallMaxDuration:                 9 * time.Minute,
		DirectWindowRetryCount:                2,
		DirectRetryAfterMaxDuration:           30 * time.Second,
		DirectConnectTimeout:                  15 * time.Second,
		DirectAnswerHeaderMaxByteCount:        64 * 1024,
		DirectUploadMeasureMinByteCount:       64 * 1024,
		// half
		DirectUploadRateWeight:         0.5,
		DirectRefusedModelMaxCount:     1024,
		DirectSettleAnswerWait:         5 * time.Second,
		DirectSettleRetryInterval:      1 * time.Minute,
		DirectSettleKeepMaxAge:         25 * time.Hour,
		DirectSettleKeepMaxCount:       1024,
		DirectSettleAnswerMaxByteCount: 64 * 1024,
		ChargeMismatchTokenCount:       50,
		ChargeMismatchBasisPoints:      200,
		ChargeMismatchKeepMaxCount:     64,
		ChargeMismatchKeepMaxAge:       7 * 24 * time.Hour,
		DisputeAnswerMaxByteCount:      4 * 1024,
		Tee:                            DefaultInferTeeSettings(),
		CacheShare:                     DefaultInferCacheShareSettings(),
		ProgramUsage:                   DefaultInferProgramUsageSettings(),
		CacheForm:                      DefaultInferCacheFormSettings(),
		CacheFanout:                    DefaultInferCacheFanoutSettings(),
		DeviceMemoryHeldFraction:       0.125,
		LocalDefaults: []*InferLocalDefault{
			{
				Name:               "local-gemma-4-26b-a4b-off",
				DeviceClasses:      []InferDeviceClass{InferDeviceClassDesktop},
				MinMemoryByteCount: 48 * 1024 * 1024 * 1024,
				UnifiedMemory:      true,
			},
			{
				Name:               "local-gemma-4-12b-off",
				DeviceClasses:      []InferDeviceClass{InferDeviceClassDesktop},
				MinMemoryByteCount: 32 * 1024 * 1024 * 1024,
			},
			{
				Name:               "local-gemma-4-e4b-off",
				DeviceClasses:      []InferDeviceClass{InferDeviceClassLaptop, InferDeviceClassDesktop},
				MinMemoryByteCount: 16 * 1024 * 1024 * 1024,
			},
			{
				Name:               "local-gemma-4-e2b-off",
				DeviceClasses:      []InferDeviceClass{InferDeviceClassPhone, InferDeviceClassLaptop, InferDeviceClassDesktop},
				MinMemoryByteCount: 6 * 1024 * 1024 * 1024,
			},
		},
	}
}
