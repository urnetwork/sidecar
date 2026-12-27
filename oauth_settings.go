//go:build !ios_extension && !sidecar_http

// Connected services' settings, DESIGN-COMPUTE §25's, which CONN's tasks fill. Every limit, size, count, time,
// interval, threshold, retry or budget the component reads is a field here, its default set only in
// DefaultOauthSettings, protocol and format limits included; only identifiers stay constants (QD-702). The struct is
// created empty by the compute skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go:
// SidecarSettings holds it, and DefaultSidecarSettings sets it from DefaultOauthSettings. CONN-M13-02 filled it with
// every limit §25 names, at its design default, so the later tasks only read it (CONN-M13-04 to -10).
//
// The egress's rule is one a calendar link keeps too (§23.7, "as a connection's is"), so its fields are a struct of
// their own, ServiceEgressSettings, with its one default here, which a link's settings carry rather than a second copy
// of the numbers; the seal's are DeviceSealSettings, oauth_seal.go's, for the same reason.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"time"
)

// DESIGN-COMPUTE §25, connected services: definitions, sign-in, the connection store and rotation, and service calls.
type OauthSettings struct {
	// A service definition (§25.4): its id and name at most 24 bytes, [a-z][a-z0-9-]{0,23}, a format limit the signed
	// policy's services line shares.
	ServiceIdMaxByteCount int
	// The name the apps show for a service: at most 64 bytes, a reading of §25.4, which bounds none.
	ServiceNameMaxByteCount int
	// The services line as CONN decodes it (oauth_definition.go): at most 512 KiB in all, 64 KiB a definition and 256
	// definitions, the most connect.services may name (§16.4); objects nested at most 16 deep, any list at most 256
	// entries and any string at most 2 KiB; each a reading, inside the policy's own bounds (AttestSettings).
	DefinitionsLineMaxByteCount  int
	DefinitionMaxByteCount       int
	DefinitionMaxCount           int
	DefinitionMaxDepth           int
	DefinitionListMaxCount       int
	DefinitionStringMaxByteCount int
	// A host name in a definition or a call: at most 253 bytes, DNS's longest name.
	HostMaxByteCount int
	// A rule's path pattern (§25.4): at most 32 segments, a reading.
	RulePatternMaxSegmentCount int
	// The longest grace a strict definition may give a used token: 60 s, the most Okta's rotation offers (§25.3).
	RotationGraceMax time.Duration
	// An issuer's discovery document (§25.4, RFC 8414, OIDC Discovery 1.0): at most 64 KiB, fetched within 20 s, each
	// a reading; past either, discovery fails and nothing connects.
	DiscoveryMaxByteCount int
	DiscoveryTimeout      time.Duration

	// The sign-in's request (§25.5, RFC 7636): a PKCE verifier of 32 random bytes, a state and a nonce of 16 each, kept
	// in memory at most 10 minutes and spent at first use.
	PkceVerifierByteCount int
	FlowStateByteCount    int
	FlowNonceByteCount    int
	FlowLifetime          time.Duration
	// The ID token's iat within 10 minutes of the device's clock (§25.5).
	IdTokenIssuedSkew time.Duration
	// A token endpoint's or userinfo's answer (§25.5's exchange, §25.7's refresh; CONN-M13-05, -06): within 20 s, as a
	// call's (§25.8), and at most 64 KiB, a reading past the largest ID token a provider sends; past either the answer
	// is lost, which a strict definition's refresh counts as an answer that may have been applied.
	TokenRequestTimeout       time.Duration
	TokenResponseMaxByteCount int
	// The loopback's one request (§25.5's Desktops): its headers read within 10 s and at most 16 KiB, each a reading;
	// a request past either is refused, and the flow goes on waiting for its redirect.
	LoopbackReadTimeout        time.Duration
	LoopbackHeaderMaxByteCount int

	// A connection's label (§25.6), [a-z0-9][a-z0-9-]{0,31}: at most 32 bytes.
	LabelMaxByteCount int
	// The connections a member keeps (§25.6): at most 16, each its own secret repo.
	ConnectionMaxCount int
	// How long a new connection waits to hear whether the network can keep its login, before it asks the service and
	// before it saves what the service gave: a device asks core again after each change to the network, and knows no
	// answer until then. 10 s, PlanSettings.SignInGateWaitMax's; zero asks once.
	ConnectionGateWaitMax time.Duration
	// The token entries one connection.json keeps (§25.6's tokens): at most 8, a reading past the most a definition's
	// clients give (desktop and ios for a per_platform one, any for a per_client one), so a record a newer build
	// widened still reads. A record with more is refused.
	ConnectionTokenMaxCount int
	// How many times a write of connection.json that lost to another device's, each held to the version it read
	// (EXACT_HEAD), reads the record again and decides again: 3, as the seal's keeper and a calendar link do. Past it the
	// write fails, and the call it serves with it. Negative counts as 0.
	ConnectionWriteRetryCount int
	// The bound of one save, and of undoing one, which go on when the person leaves: 60 s, a reading.
	SaveTimeout time.Duration
	// How long a listing of the member's connections, a sign-in's before it saves among them, waits before it reads their
	// repos again where another of the person's devices is making or deleting one of them at that moment: a quarter of a
	// second, a repo's group forming in less.
	ListRepoWait time.Duration
	// How many times it waits so before the listing ends with the repo's error: 40, ten seconds in all. settings:"zero":
	// zero waits never.
	ListRepoWaitCount int `settings:"zero"`
	// A strict definition's refresh attempt (§25.6, §25.7): its id of 16 random bytes; and how long another device
	// waits for the attempt's written answer, 30 s, past which (and any grace since the attempt's time) a device that
	// finds the attempt marks the connection rejected for a lost refresh.
	RefreshAttemptIdByteCount int
	StrictAttemptWait         time.Duration
	// While it waits on another device's strict attempt, a device reads the record again at least every 2 s, a
	// reading, besides each change its repo's watch reports (CONN-M13-06).
	StrictAttemptPollInterval time.Duration
	// A strict token's presentation goes on without the call that asked for it, to its answer's write (oauth_present.go):
	// at most 2 minutes, a reading, past an exit's replacements and a store that comes back. Positive.
	StrictPresentTimeout time.Duration
	// A rotating definition's new refresh token (Microsoft's) is written back only once the stored one is 7 days old,
	// so an hour of refreshes shows storage no write (§25.6).
	RotatingWriteBackAge time.Duration
	// A device refreshes when it holds no access token, holds one within 2 minutes of its expiry, or gets a 401 (§25.7).
	RefreshBeforeExpiry time.Duration
	// The longest an access token is held in memory, an hour, its providers' lifetime (§25.7; CONN-M13-06).
	AccessTokenMaxAge time.Duration
	// Use on this device (§25.7): a connection's tools in a run the person is attached to wait up to 10 minutes for
	// the person to make the connection usable here, as connection_request waits.
	ConnectOnDeviceWait time.Duration
	// When an idle connection lapses, for the screen (§25.7's Idle): a rotating definition's stored token 90 days after
	// it was issued (Microsoft's), and any other's 180 days, six months, after this device's last refresh (Google's),
	// as their providers document them (§25.3).
	RotatingTokenLapse time.Duration
	UnusedTokenLapse   time.Duration

	// service_call's caps (§25.8): 1 MiB a request body, 32 KiB in a tainted run, whose approval card shows it whole;
	// 4 MiB a response; 20 s a call.
	RequestBodyMaxByteCount        int
	TaintedRequestBodyMaxByteCount int
	ResponseMaxByteCount           int
	CallTimeout                    time.Duration
	// A branch at a git host (oauth_git.go; §43.12), each a reading, since §25.8 bounds none: a request within 5
	// minutes, a push at most 256 MiB, and the host's branches or its answer to a push at most 16 MiB.
	GitTimeout            time.Duration
	GitPushMaxByteCount   int64
	GitAnswerMaxByteCount int
	// service_call's rates (§25.8): 30 calls a minute per agent, 5 a second per device, 300 a run, and in a tainted run
	// 50 reads a run.
	AgentCallMaxCount      int
	AgentCallWindow        time.Duration
	DeviceCallMaxCount     int
	DeviceCallWindow       time.Duration
	RunCallMaxCount        int
	TaintedRunReadMaxCount int
	// How a call waits at the device's rate (DESIGN-THIRD-PASS §53.6). Nil takes DefaultDeviceLimitSettings.
	DeviceLimit *DeviceLimitSettings
	// service_call's path argument (§25.9's schema): at most 2,048 bytes as the agent writes it.
	CallPathMaxByteCount int
	// A call's query as the daemon encodes it: at most 8 KiB, a reading of §25.9, which bounds none, so a request line
	// stays within what an API takes and a card shows.
	CallQueryMaxByteCount int
	// The runs whose counts the rates keep on this device: the last 4,096 that called, a reading; past them the run
	// that called least goes.
	CallRunKeptMaxCount int
	// What the model reads of a result's body (§25.9): at most 32,000 characters, with the total.
	ModelBodyMaxCharacterCount int
	// A result's JSON nested at most 256 deep, a reading; past it the body is unsupported_content.
	ResponseMaxDepth int
	// How many times over a credential that holds a % of its own is looked for percent-encoded in a result: 4, a
	// reading, a URL in a URL in a URL being three. One without is found however often it was encoded.
	ResponsePercentMaxDepth int
	// A header of a result the model reads (§25.9's etag, last-modified, retry-after and link): at most 8 KiB, a
	// reading; a longer one is left out. And a write's ETag, id and etag (§25.9): at most 1 KiB each, a reading, past
	// which one is left out, so a write's result holds tokens and never text.
	ResponseHeaderValueMaxByteCount int
	WriteValueMaxByteCount          int
	// Kind 26's uses this device keeps (oauth_action.go): each 30 days, a reading well past an approval's longest life
	// and its completion window, and at most 4,096 at once, past which a call is refused before it leaves rather than
	// one kept use forgotten.
	EffectEntryKeepTimeout time.Duration
	EffectEntryMaxCount    int

	// connection_request (§25.9): its reason at most 300 characters (the schema's); while a person is attached it
	// waits up to 10 minutes for the answer, else answers pending; one pending request a run, and three a run a day.
	RequestReasonMaxCharacterCount int
	RequestWait                    time.Duration
	RunRequestPendingMaxCount      int
	RunRequestDayMaxCount          int
	RunRequestDayWindow            time.Duration

	// The offers to replace a lost device (§25.7's A lost device; CONN-M13-09), each a reading, since §25.7 bounds none.
	// How far a connecting device's clock may stand from the log's: a connection made within a day of a device's
	// revocation stood while the device was admitted, so it is offered for Replace.
	ReplaceClockMargin time.Duration
	// How long the listing of what a revoked device could read waits before it goes again where it failed, a minute,
	// doubled up to 15 while it fails (oauth_lifecycle.go), a reading. Positive.
	ReplaceListRetryWait    time.Duration
	ReplaceListRetryMaxWait time.Duration
	// The offers a device keeps: at most 256, the 16 connections a member keeps times 16 devices, each 90 days, past which
	// what the lost device held of a rotating token has lapsed (RotatingTokenLapse).
	ReplaceOfferMaxCount    int
	ReplaceOfferKeepTimeout time.Duration

	// How long a person's read of their connections or of the services on offer is made again while the network's log or
	// policy moves under it, and how often (SettledConnectionRead): one that began within 5 s of the first, however long
	// it took, a reading, past any device's follow of one statement, and 50 ms.
	ConnectionReadMovedTimeout  time.Duration
	ConnectionReadMovedInterval time.Duration

	// The one exit a connection's calls leave by, and a calendar link's (§25.8, §23.7).
	Egress *ServiceEgressSettings

	// Every credential sealed again to the devices that use it, and the keeper that answers their asks (§25.6;
	// CONN-M13-01, oauth_seal.go).
	Seal *DeviceSealSettings
}

// The service egress's rule (§25.8's One exit, §23.7), which a connection and a calendar link keep alike.
type ServiceEgressSettings struct {
	// An exit that does not answer within 20 s is replaced by the next, chosen by the same rule. Must be positive:
	// NewServiceEgress refuses settings without a bound.
	ExitAnswerTimeout time.Duration
	// A call lasts no longer than an exit's 20 s, so what calls waited on an exit in vain counts until it answers
	// (oauth_egress_silence.go). However long that is, the next call waits at least 10 s on it, a reading: enough for a
	// window and a lookup, and half of the call's own 20 s, which leaves the rest for the exit after it. Must be positive.
	ExitAnswerAgainTimeout time.Duration
	// How long after a lookup that heard nothing from the exit it is asked again: 1 s, a reading. Must be positive.
	ExitAskAgainInterval time.Duration
	// The changes counted, those of the last 30 days; and past how many of them the Connected services screen offers
	// direct: two, since each change is a new address at the next refresh, which a provider may score as a stolen
	// token (§25.3).
	ExitChangeWindow           time.Duration
	ExitChangeOfferDirectAfter int
	// The changes a record keeps, the newest: 32, a reading, room for every change a window counts past the screen's
	// offer, so the record's size stays bounded however often an exit fails.
	ExitChangeKeptMaxCount int
	// The replacements one session makes before its call answers unreachable: 3, a reading, so a network whose exits
	// all fail costs a bounded number of 20 s waits and record writes. Not negative: NewServiceEgress refuses that, and
	// 0 replaces none.
	ExitReplaceMaxCount int
	// A response's headers: at most 64 KiB, as §22.4's fetch takes them, a reading for §25.8, which bounds the body
	// alone.
	ResponseHeaderMaxByteCount int
	// How long a session keeps an idle connection to a host for its next call: 90 s, a reading, after which the next
	// call dials again through the same exit.
	IdleConnectionTimeout time.Duration
	// A private name's key read at save (ServiceEgress.PrivateKeyPin): the dial and handshake within 20 s, a reading,
	// as an exit's answer is bounded. Must be positive: NewServiceEgress refuses settings without a bound.
	PrivateKeyPinTimeout time.Duration

	// The direct route (oauth_egress_direct.go; §25.8's and §23.7's Path rows, Q-CONN-16, QD-1466), whose names, ports
	// and answer bound are §22.4's, FetchSettings' own. Each must be positive: NewServiceEgressDirect refuses settings
	// without one.

	// The direct sessions held at once for every caller but model calls, each with its own resolver: 16, as many as the
	// egress holds windows, a reading. A session past them waits its turn (DeviceLimit), then is refused as busy.
	DirectSessionMaxCount int
	// The model calls' direct sessions, apart from those and waited for alike, since a call holds its session for its whole
	// stream: as many as the egress holds windows for them (FetchSettings.EgressModelWindowMaxCount, DESIGN-COMPUTE §53.7).
	DirectModelSessionMaxCount int
	// One lookup by DoH from the device, both families together: within 10 s, as a lookup through the egress, a reading.
	DirectResolveTimeout time.Duration
	// One pinned dial from the device, its checked addresses raced: within 10 s, as a dial through the egress, a reading.
	DirectDialTimeout time.Duration
	// How long a pinned dial waits on one address before it starts the next: 250 ms, RFC 8305's Connection Attempt
	// Delay (section 5), as connect's own dial race takes it.
	DirectDialFallbackDelay time.Duration
}

// The component's defaults, the only place one is set.
func DefaultOauthSettings() *OauthSettings {
	return &OauthSettings{
		ServiceIdMaxByteCount:        24,
		ServiceNameMaxByteCount:      64,
		DefinitionsLineMaxByteCount:  512 * 1024,
		DefinitionMaxByteCount:       64 * 1024,
		DefinitionMaxCount:           256,
		DefinitionMaxDepth:           16,
		DefinitionListMaxCount:       256,
		DefinitionStringMaxByteCount: 2 * 1024,
		HostMaxByteCount:             253,
		RulePatternMaxSegmentCount:   32,
		RotationGraceMax:             60 * time.Second,
		DiscoveryMaxByteCount:        64 * 1024,
		DiscoveryTimeout:             20 * time.Second,

		PkceVerifierByteCount: 32,
		FlowStateByteCount:    16,
		FlowNonceByteCount:    16,
		FlowLifetime:          10 * time.Minute,
		IdTokenIssuedSkew:     10 * time.Minute,

		TokenRequestTimeout:        20 * time.Second,
		TokenResponseMaxByteCount:  64 * 1024,
		LoopbackReadTimeout:        10 * time.Second,
		LoopbackHeaderMaxByteCount: 16 * 1024,

		LabelMaxByteCount:         32,
		ConnectionMaxCount:        16,
		ConnectionGateWaitMax:     10 * time.Second,
		ConnectionTokenMaxCount:   8,
		ConnectionWriteRetryCount: 3,
		SaveTimeout:               60 * time.Second,
		ListRepoWait:              250 * time.Millisecond,
		ListRepoWaitCount:         40,
		RefreshAttemptIdByteCount: 16,
		StrictAttemptWait:         30 * time.Second,
		StrictAttemptPollInterval: 2 * time.Second,
		StrictPresentTimeout:      2 * time.Minute,
		RotatingWriteBackAge:      7 * 24 * time.Hour,
		RefreshBeforeExpiry:       2 * time.Minute,
		AccessTokenMaxAge:         time.Hour,
		ConnectOnDeviceWait:       10 * time.Minute,
		RotatingTokenLapse:        90 * 24 * time.Hour,
		UnusedTokenLapse:          180 * 24 * time.Hour,

		RequestBodyMaxByteCount:        1024 * 1024,
		TaintedRequestBodyMaxByteCount: 32 * 1024,
		ResponseMaxByteCount:           4 * 1024 * 1024,
		CallTimeout:                    20 * time.Second,
		GitTimeout:                     5 * time.Minute,
		GitPushMaxByteCount:            256 * 1024 * 1024,
		GitAnswerMaxByteCount:          16 * 1024 * 1024,
		AgentCallMaxCount:              30,
		AgentCallWindow:                time.Minute,
		DeviceCallMaxCount:             5,
		DeviceCallWindow:               time.Second,
		RunCallMaxCount:                300,
		TaintedRunReadMaxCount:         50,
		DeviceLimit:                    DefaultDeviceLimitSettings(),
		CallPathMaxByteCount:           2048,
		CallQueryMaxByteCount:          8 * 1024,
		CallRunKeptMaxCount:            4096,
		ModelBodyMaxCharacterCount:     32000,

		ResponseMaxDepth:                256,
		ResponsePercentMaxDepth:         4,
		ResponseHeaderValueMaxByteCount: 8 * 1024,
		WriteValueMaxByteCount:          1024,
		EffectEntryKeepTimeout:          30 * 24 * time.Hour,
		EffectEntryMaxCount:             4096,

		RequestReasonMaxCharacterCount: 300,
		RequestWait:                    10 * time.Minute,
		RunRequestPendingMaxCount:      1,
		RunRequestDayMaxCount:          3,
		RunRequestDayWindow:            24 * time.Hour,

		ReplaceClockMargin:      24 * time.Hour,
		ReplaceListRetryWait:    time.Minute,
		ReplaceListRetryMaxWait: 15 * time.Minute,
		ReplaceOfferMaxCount:    256,
		ReplaceOfferKeepTimeout: 90 * 24 * time.Hour,

		ConnectionReadMovedTimeout:  5 * time.Second,
		ConnectionReadMovedInterval: 50 * time.Millisecond,

		Egress: DefaultServiceEgressSettings(),

		Seal: DefaultDeviceSealSettings(),
	}
}

// The egress's defaults, the only place one is set: a connection's (OauthSettings.Egress) and a calendar link's alike.
func DefaultServiceEgressSettings() *ServiceEgressSettings {
	return &ServiceEgressSettings{
		ExitAnswerTimeout:          20 * time.Second,
		ExitAnswerAgainTimeout:     10 * time.Second,
		ExitAskAgainInterval:       time.Second,
		ExitChangeWindow:           30 * 24 * time.Hour,
		ExitChangeOfferDirectAfter: 2,
		ExitChangeKeptMaxCount:     32,
		ExitReplaceMaxCount:        3,
		ResponseHeaderMaxByteCount: 64 * 1024,
		IdleConnectionTimeout:      90 * time.Second,
		PrivateKeyPinTimeout:       20 * time.Second,

		DirectSessionMaxCount:      16,
		DirectModelSessionMaxCount: defaultEgressModelWindowMaxCount(),
		DirectResolveTimeout:       10 * time.Second,
		DirectDialTimeout:          10 * time.Second,
		DirectDialFallbackDelay:    250 * time.Millisecond,
	}
}
