//go:build !ios_extension && !sidecar_http

// The support skill's settings, DESIGN-COMPUTE §28's: the support log's ring and bundles (§28.7), and the support
// client's checks, outbox and limits (§28.6, §28.14). Every limit, size, count, time, interval, threshold, retry or
// budget either reads is a field here, its default set only in DefaultSupportSettings, format limits included; only
// identifiers stay constants (QD-702). SidecarSettings holds it, and DefaultSidecarSettings sets it from
// DefaultSupportSettings.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"sync"
	"time"
)

// DESIGN-COMPUTE §28, the support skill: the support log and the support client.
type SupportSettings struct {
	// The ring (§28.7): the most bytes its segments hold together, 8 MiB. The oldest segment goes first once they
	// pass it, so the ring holds at most this, a segment's worth of writes aside while one rotates.
	RingMaxByteCount int64
	// The ring keeps 7 days of events, whichever bound comes first: an older event is never read into a bundle, and
	// a segment whose successor began before it is removed.
	RingMaxAge time.Duration
	// One segment's most bytes before a new one begins: 512 KiB, a sixteenth of the ring, so pruning drops at most
	// that much at a time.
	SegmentMaxByteCount int64
	// One segment's longest span before a new one begins: 1 day, so the age bound removes old events within a day of
	// their passing it.
	SegmentMaxAge time.Duration
	// The encoded events Event holds for the writer: 64 KiB. Event never waits on the disk; past this it drops and
	// counts, and the count goes into the ring as events_dropped.
	PendingMaxByteCount int
	// How often the writer flushes held events to the ring: 1 s. A bundle and Close flush first.
	FlushInterval time.Duration
	// How long a daemon whose ring does not open on its disk, as on a full one, waits before it tries again: 1 min.
	OpenRetryInterval time.Duration
	// The most fields one event carries: 16, past every code the registry declares. A format limit: the ring's
	// reader refuses a record with more.
	EventMaxFieldCount int
	// The longest version a version field holds, in bytes: 32, room for yyyy.m.d+code and a harness's semver. A
	// longer one is held as invalid, never cut.
	VersionMaxByteCount int
	// The longest record the ring's reader takes, in bytes: 4 KiB, far past the largest event the registry allows. A
	// longer one ends its segment's reading, as a truncated record does.
	RecordMaxByteCount int
	// The ring's token key, in bytes: 32, HMAC-SHA256's block-safe key size.
	RingKeyByteCount int
	// A token as the ring holds it, in bytes: 16 of HMAC-SHA256 under the ring's key.
	RingTokenByteCount int

	// A bundle (§28.7): compressed, at most 4 MiB. Past it the oldest events are left out, and the header says how
	// many.
	BundleMaxByteCount int64
	// The window a message without an item takes: the last 24 hours.
	BundleDefaultWindow time.Duration
	// The longest window any bundle takes: 7 days.
	BundleMaxWindow time.Duration
	// A token as a bundle holds it, in bytes: 8, the first of HMAC-SHA256 under the bundle's salt (§28.7).
	BundleTokenByteCount int
	// A bundle's salt, in bytes: 32, drawn for each bundle and kept in none.
	BundleSaltByteCount int
	// The most times a bundle halves its events to fit BundleMaxByteCount before it gives up: 24, past the ring's
	// most events.
	BundleFitAttemptCount int

	// The support client (§28.6, §28.14). The release's support switch, on in this one: the signed list's support line
	// then decides, and without it nothing is posted (§28.10). While the switch is off every surface answers
	// ErrSupportUnavailable, no MCP session lists the tools, and nothing is posted.
	ServiceEnabled bool
	// A message's text, in bytes: the format's 16 KiB, whose one default is CanonicalActionSettings'
	// SupportTextMaxByteCount, since field 80 carries the same text.
	MessageMaxByteCount int
	// A message's files: 3, CanonicalActionSettings' SupportFileMaxCount (§28.7).
	FileMaxCount int
	// One file's bytes: 10 MiB (§28.7, FB section 9).
	FileMaxByteCount int64
	// The longest place of a file a message reads from storage, a name relative to its root (AN-39,
	// support_send_files.go): 1,023 bytes, the smaller native path limit, macOS's 1,024 less its terminating NUL, so
	// the same name opens on every platform and the descriptor walk it bounds stays shallow.
	FilePathMaxByteCount int
	// An agent's messages: 5 an hour and 20 a day (§28.14).
	AgentHourMaxCount int
	AgentDayMaxCount  int
	// The network's agents' messages a day, as this device counts them: 50 (§28.14); the service counts the network's
	// across its devices.
	NetworkDayMaxCount int
	// The person's messages: FB's 10 an hour and 50 a day (§28.14).
	PersonHourMaxCount int
	PersonDayMaxCount  int
	// Messages waiting in the outbox: 10 an agent and 50 the device (§28.14), past which a send is support_queue_full.
	OutboxAgentMaxCount  int
	OutboxDeviceMaxCount int
	// The places of what its person hides that a queued message keeps for each of its parts, as what they were told of
	// (support_scan.go): 1,024, past which it keeps their hash, and asks again once they are not the same.
	HiddenSpanMaxCount int
	// The updates that wait to be written into the inboxes of the agents they name (§28.9, agents_support.go): 256,
	// SkillSettings.OutboxMaxCount, past which the inbox's own outbox would hold no more.
	NoticeQueueMaxCount int
	// How long one read or change of the person's switches in their vault may take, and how long a caller waits for a
	// read before it goes on with what this device last read (support_person_key.go).
	PersonKeyTimeout time.Duration
	PersonKeyWait    time.Duration
	// The updates kept for a watch between its calls (support_updates.go).
	WatchUpdateMaxCount int
	// One bundle a network every 5 minutes, the server's rule today (§28.14).
	BundleMinInterval time.Duration
	// The outbox's retries: after 1 minute, then twice as long each time up to an hour, for 7 days, FB's retry window,
	// under one client_ref; then it gives up (§28.14).
	RetryFirstInterval time.Duration
	RetryMaxInterval   time.Duration
	RetryWindow        time.Duration
	// How long a sent message's bundle and files stay on the device for the person to read: 7 days (§28.7).
	SentBundleRetention time.Duration
	// How often the client's loop looks at its outbox and the member's events with no wake: 30 s.
	LoopInterval time.Duration
	// One call to the feedback service: 30 s.
	PostTimeout time.Duration
	// The most of one answer the client reads: 1 MiB, past any entry or lookup the service answers.
	ResponseMaxByteCount int64
	// The most of one event stream the client reads before it reads again from its cursor: 16 MiB.
	EventStreamMaxByteCount int64
	// One event's data: 64 KiB, a note or body of 16 KiB with room for its fields.
	EventMaxByteCount int
	// The most events one read takes: 1,000.
	EventsMaxCount int
	// The conversation's items this device keeps in its view: 1,000, the oldest updated first out.
	ConversationMaxItemCount int
	// The client's state file, and one outbox message's: 64 MiB, a full view of 16 KiB messages.
	StateMaxByteCount int64
	// How long one call of ur support watch waits for an update before it answers none and is called again: 25 s,
	// inside a control session's request timeout.
	WatchWait time.Duration
	// The most one ur support export archive holds: 40 MiB, so the daemon's reply, base64 in JSON, stays within ur's
	// 64 MiB answer (DaemonClientSettings.AnswerByteCount); one message's, 3 files of 10 MiB and its bundle, fits.
	ExportMaxByteCount int64
	// The most a sent message's bundle opens to when the person reads it whole: 64 MiB, sixteen times
	// BundleMaxByteCount, past what the ring's events render to. A bundle past it is refused, never cut.
	BundleDocumentMaxByteCount int64
	// The times a page of the person's conversation or their read mark (support_reading.go), a Send or the outbox's
	// pass (support_state.go's write owner), or a sent bundle's read takes its store's scope (support_sent_bundle.go)
	// before it answers ErrSupportUnavailable: 40, a second in all, since a client generation's start takes these locks
	// one after another and its writes may each wait for a slow disk. A scope refuses at once, without waiting, while
	// an enrollment, keychain or document step holds one of its locks. A captured operation keeps that owner, and each
	// later check of it, a write's rename among them, takes the same count of tries for a lock held; a non-positive
	// count takes one attempt.
	ScopeAttemptCount int
	// The wait between two such attempts, on the client's clock: 25 ms, past a keychain or document write's sync. Zero
	// tries again at once, for a host whose clock moves only when a test moves it.
	ScopeRetryInterval time.Duration `settings:"zero"`
	// The items a page of the person's conversation holds when its caller names no count (AN-46): 50, a screen's
	// scroll or two.
	PageItemCount int

	// Automatic reports (support_auto.go; FEEDBACK-SYSTEM.md sections 5, 8 and 11). How long a person's grant of them
	// stands where they name no other time, 30 days, and the longest it can, 90 days.
	AutoGrantDefaultPeriod time.Duration
	AutoGrantMaxPeriod     time.Duration
	// The least time between two reports of one code by one sender: a day, FB section 10.4's roll-up of occurrences.
	AutoRepeatInterval time.Duration
	// The new codes a day one sender reports, 5, and the network as this device counts it, 20: FB section 11's, which
	// the service counts across the network's devices.
	AutoAgentDayMaxCount   int
	AutoNetworkDayMaxCount int
	// The automatic reports that wait in the outbox, 100, the oldest dropped past it, beside the messages' own bounds.
	AutoOutboxMaxCount int
	// The service's refusals in a row after which a sender's automatic reports stop until ur starts again: 3.
	AutoRefusalMaxCount int
	// How long the device remembers a code it reported under another version of ur's: 90 days, past which a report of
	// it counts as new.
	AutoReportRetention time.Duration

	// The phrases, in lower case, that make a number or a word right beside them a sign-in code, which a message does not
	// carry (§28.6), and how far around one the scan looks. A space in one stands for a hyphen, an underscore or nothing
	// too, as a program's keys join words. Bare "code" is not one: an error code is what a report is about.
	SignInCodeWords            []string
	SignInCodeContextByteCount int
	// The words that, between "4821 is" and such a phrase, make the number no code: "4821 is where my code ends".
	SignInCodeNotWords []string
	// The words that, right before a number, say where something is, and right after one what it counts: no code either.
	// Only such as do not follow a code: "493021 times out" is one.
	SignInCodePlaceWords []string
	SignInCodeUnitWords  []string
	// The fewest characters of a part of a sign-in link's path that is taken for its secret, and of its longest run with a
	// digit, for words may end in "v2". And the parts, in lower case, that say a page of a repository follows, whose hashes
	// and numbers are none.
	SignInPathSecretMinCharacterCount    int
	SignInPathSecretRunMinCharacterCount int
	SignInPathSourceWords                []string
	// The keys of a link's query that hold no secret, beside mail's own (MailSignInSettings.PlainKeys): what an OAuth
	// request and its error say openly.
	SignInLinkPlainKeys []string
}

// The release embeds one immutable manifest. Parse it once even when the
// caller only needs ring settings. Invalid or old manifests expose no skill.
var supportEnabledInBuild = sync.OnceValue(func() bool {
	return supportEnabledInManifest(inferManifestJson)
})

// Treat every parse failure the same as an omitted switch.
func supportEnabledInManifest(data []byte) bool {
	manifest, err := ParseInferManifest(data, DefaultInferSettings())
	return err == nil && manifest.Support
}

// Test releases can carry their own manifest. No local preference can open the switch.
func supportReleaseEnabled() bool {
	if fixture := inferReleaseManifestForTest.Load(); fixture != nil {
		return supportEnabledInManifest(*fixture)
	}
	return supportEnabledInBuild()
}

// The component's defaults, the only place one is set.
func DefaultSupportSettings() *SupportSettings {
	return &SupportSettings{
		RingMaxByteCount:      8 * 1024 * 1024,
		RingMaxAge:            7 * 24 * time.Hour,
		SegmentMaxByteCount:   512 * 1024,
		SegmentMaxAge:         24 * time.Hour,
		PendingMaxByteCount:   64 * 1024,
		FlushInterval:         1 * time.Second,
		OpenRetryInterval:     1 * time.Minute,
		EventMaxFieldCount:    16,
		VersionMaxByteCount:   32,
		RecordMaxByteCount:    4 * 1024,
		RingKeyByteCount:      32,
		RingTokenByteCount:    16,
		BundleMaxByteCount:    4 * 1024 * 1024,
		BundleDefaultWindow:   24 * time.Hour,
		BundleMaxWindow:       7 * 24 * time.Hour,
		BundleTokenByteCount:  8,
		BundleSaltByteCount:   32,
		BundleFitAttemptCount: 24,

		ServiceEnabled:           supportReleaseEnabled(),
		MessageMaxByteCount:      DefaultCanonicalActionSettings().SupportTextMaxByteCount,
		FileMaxCount:             DefaultCanonicalActionSettings().SupportFileMaxCount,
		FileMaxByteCount:         10 * 1024 * 1024,
		FilePathMaxByteCount:     1023,
		AgentHourMaxCount:        5,
		AgentDayMaxCount:         20,
		NetworkDayMaxCount:       50,
		PersonHourMaxCount:       10,
		PersonDayMaxCount:        50,
		OutboxAgentMaxCount:      10,
		OutboxDeviceMaxCount:     50,
		HiddenSpanMaxCount:       1024,
		NoticeQueueMaxCount:      256,
		PersonKeyTimeout:         15 * time.Second,
		PersonKeyWait:            2 * time.Second,
		WatchUpdateMaxCount:      256,
		BundleMinInterval:        5 * time.Minute,
		RetryFirstInterval:       1 * time.Minute,
		RetryMaxInterval:         1 * time.Hour,
		RetryWindow:              7 * 24 * time.Hour,
		SentBundleRetention:      7 * 24 * time.Hour,
		LoopInterval:             30 * time.Second,
		PostTimeout:              30 * time.Second,
		ResponseMaxByteCount:     1024 * 1024,
		EventStreamMaxByteCount:  16 * 1024 * 1024,
		EventMaxByteCount:        64 * 1024,
		EventsMaxCount:           1000,
		ConversationMaxItemCount: 1000,
		StateMaxByteCount:        64 * 1024 * 1024,
		WatchWait:                25 * time.Second,
		ExportMaxByteCount:       40 * 1024 * 1024,
		// sixteen times BundleMaxByteCount
		BundleDocumentMaxByteCount: 16 * 4 * 1024 * 1024,
		ScopeAttemptCount:          40,
		ScopeRetryInterval:         25 * time.Millisecond,
		PageItemCount:              50,
		AutoGrantDefaultPeriod:     30 * 24 * time.Hour,
		AutoGrantMaxPeriod:         90 * 24 * time.Hour,
		AutoRepeatInterval:         24 * time.Hour,
		AutoAgentDayMaxCount:       5,
		AutoNetworkDayMaxCount:     20,
		AutoOutboxMaxCount:         100,
		AutoRefusalMaxCount:        3,
		AutoReportRetention:        90 * 24 * time.Hour,
		SignInCodeWords: []string{
			"passcode", "otp", "otp code", "totp", "totp code", "one time password", "your code", "my code", "your pin", "my pin",
			"verification code", "security code", "login code", "log in code", "sign in code", "access code", "confirmation code",
			"authentication code", "authenticator code", "auth code", "recovery code", "one time code", "2fa code", "mfa code",
			"backup code", "bestätigungscode", "sicherheitscode", "code de vérification", "código de verificación",
			"codice di verifica", "код подтверждения", "验证码", "認証コード", "確認コード", "인증번호",
		},
		SignInCodeNotWords:                   []string{"where", "when", "before", "after", "than", "because"},
		SignInCodePlaceWords:                 []string{"line", "lines", "column", "port", "pid", "offset", "byte"},
		SignInCodeUnitWords:                  []string{"lines", "rows", "bytes", "characters", "kb", "mb", "gb", "kib", "mib", "gib", "ms", "milliseconds", "%"},
		SignInCodeContextByteCount:           128,
		SignInPathSecretMinCharacterCount:    12,
		SignInPathSecretRunMinCharacterCount: 8,
		SignInPathSourceWords: []string{"commit", "commits", "blob", "tree", "raw", "blame", "compare", "runs", "job", "jobs", "issues", "pull",
			"releases", "merge_requests"},
		SignInLinkPlainKeys: []string{"client_id", "redirect_uri", "response_type", "response_mode", "grant_type", "scope", "audience",
			"error", "error_description", "error_uri", "code_challenge_method", "v", "version", "page"},
	}
}

// How long a change of the person's switches or grants may take: in a browser the person's key is asked for within it.
func (self *SupportSettings) personWriteTimeout() time.Duration {
	if harnessSavesInBrowser {
		return self.PersonKeyTimeout + harnessSaveWait
	}
	return self.PersonKeyTimeout
}
