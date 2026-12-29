// §6.6's subprotocol bounds, on every leg. Timings and policy sizes are settings; protocol values such
// as the 4,080 B envelope are constants (D-PROTO-16), in envelope_constants.go. Process-wide caps sit
// inside SidecarSettings.MemoryBudgetByteCount and answer RESOURCE_EXHAUSTED (envelope_budget.go). Every
// number here must be positive, as settings.go's header says, which holds for the head checks above
// all: a zero there would read as no witness ever asked for.

package sidecar

import (
	"crypto/sha256"
	"fmt"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// §6.6's table. Defaults are the desktop's, mobile on the phone and js legs; a mobile value follows a semicolon.
type SidecarProtocolSettings struct {
	// How long a peer's Hello stands: 10 min. Since connect signals no sequence exit, it ends sooner at
	// any change of the peer's C15 key, checked per frame, or on a send's ack error
	// (plan-PROTO-small-readings.md's reading 1), or when connect reports that the peer lost its session
	// with this client (QD-1185).
	HelloCacheTimeout time.Duration
	// A call's timeout when its caller sets none: 15 s. The protocol's maximum is 55 s, before the 60 s
	// sequence exit (§6.6).
	DefaultCallTimeout time.Duration
	// sidecar_ids Hello's admission check remembers a catch-up left unknown, each at the state position it
	// left them at, so a Hello from one gets no second catch-up until the state moves and a peer cannot
	// make every Hello cost a follow of the log: 1,024, the oldest forgotten past it (rpc_admission.go).
	HelloUnknownPeerCount int
	// HelloResults to one peer that may wait at once for connect to take them (QD-1464): 1, as a peer's unasked
	// HelloResults start at most one fresh Hello at a time. Each waits on a goroutine of its own, for what is left of
	// its Hello's timeout_ms, since the session it rides back is the one its Hello just arrived on, which may still be
	// being established; past this, a HelloResult goes with zero wait, as the dispatcher's other replies do
	// (rpc_hello.go).
	HelloResultPeerWaitCount int
	// The largest Hello or HelloResult body: 10,240 B, at most three envelopes, chunked past 4,016 B (§6.5): §5.5's
	// binding at about 5.5 KB and the session proof at about 3.6 KB under double signatures (owner decision 821). A
	// longer one is refused TOO_LARGE at its first chunk, and this side sends none.
	HelloMaxBodyByteCount int64
	// How long a peer with no verified Hello may hold a partial Hello or HelloResult, one of each at a time: 10 s from
	// its first chunk, whatever its later chunks do, then it is dropped (§6.5). A fresh first chunk replaces it.
	HelloPartialTimeout time.Duration
	// How many times a Hello runs again when it failed because this side's own session moved to another epoch under
	// it, a rekey connect starts at a new send sequence landing between the session proof and its check: 1
	// (D-PROTO-28; rpc_hello.go). The retry rides the new epoch, which the first try's sequence leaves established.
	HelloSessionMovedRetryCount int
	// How long a call waits before it sends again a request connect refused before the call's deadline,
	// keeping its request_id (§6.6's failure rule): 250 ms, so a refusal that clears quickly costs little
	// and one that does not costs a few sends a call.
	CallSendRetryInterval time.Duration
	// Requests one peer may have queued past the inline handler, which answers RESOURCE_EXHAUSTED
	// past this without waiting: 64.
	PeerQueueMessageCount int
	// The largest body reassembled from chunks: 256 KiB. The protocol's maximum is 1 MiB.
	ReassemblyMaxBodyByteCount int64
	// Bodies reassembling at once from one peer: 8; 4: two search pages (§11.14) and HeadCheck both
	// ways at one peer.
	ReassemblyPeerCount int
	// Bytes reassembling from one peer: 2 MiB; 512 KiB.
	ReassemblyPeerByteCount int64
	// Bytes reassembling in the process: 16 MiB; 2 MiB.
	ReassemblyProcessByteCount int64
	// How long a partial body waits after its last chunk: 30 s.
	ReassemblyIdleTimeout time.Duration
	// How long a mutating call's response stays cached by (source, request_id), so a retry gets it
	// and nothing runs twice: 10 min.
	IdempotencyTimeout time.Duration
	// Cached responses from one peer: 256 KiB; 64 KiB.
	IdempotencyPeerByteCount int64
	// Cached responses in the process: 4 MiB; 512 KiB.
	IdempotencyProcessByteCount int64
	// The largest response cached: 16 KiB. A retry of a larger one gets Error{ALREADY_EXISTS} with a
	// result_ref (§6.6).
	IdempotencyMaxResponseByteCount int64
	// What a stream may send an acceptor before StreamAccept: 16 KiB, advertised in Hello, and the
	// value without a Hello, as from edges (§6.7).
	StreamInitialWindowByteCount int64
	// The credit a receiver commits before it sends a window, else StreamReject{BUSY}: 256 KiB;
	// 64 KiB.
	StreamMinWindowByteCount int64
	// What a new window commits instead, if less, while the process is above half of GOMEMLIMIT: 64 KiB
	// (§6.7's window row, §13.6).
	StreamPressureMinWindowByteCount int64
	// The most a window grows to while the reader keeps up: 1 MiB; 256 KiB.
	StreamMaxWindowByteCount int64
	// Credit across one peer's streams: 8 MiB; 1 MiB. Edge peers: grows with streams, so one slow
	// visitor cannot stall the rest.
	StreamPeerCreditByteCount int64
	// Credit across every stream: 64 MiB; 8 MiB.
	StreamProcessCreditByteCount int64
	// The share of a peer's credit one stream's window may reach: 1/8.
	StreamMaxPeerCreditFraction float64
	// How long open streams go without inbound traffic before a Ping: 15 s.
	PingTimeout time.Duration
	// How long they go before the peer's streams reset with PEER_TIMEOUT: 45 s, before connect's 60 s
	// exit.
	PeerSilenceTimeout time.Duration
	// How long after a Ping with no answer the peer gets a new contract asked for, and between two such asks
	// until PeerSilenceTimeout: 10 s, so the last leaves connect's longest resend, 8 s, to pass. Zero asks for none.
	ContractRenewTimeout time.Duration `settings:"zero"`
	// How long a frame of a call, a Hello or an open waits for the peer's client to acknowledge it before the peer gets
	// a new contract asked for: 1 s, so that connect's resend at some 2 s goes under it, well within DialAcceptTimeout;
	// then again each ContractRenewTimeout (rpc_contract_ack.go). Zero asks for none.
	ContractAckTimeout time.Duration `settings:"zero"`
	// How long a sidecar stream holds frames that came at an epoch of its session no Hello has proved yet, before it
	// resets with IDENTITY: 30 s, twice DefaultCallTimeout, so a fresh Hello that runs its whole time still proves the
	// epoch in time (QD-1864, D-PROTO-28; stream_session.go).
	StreamSessionHoldTimeout time.Duration
	// The most frames other than StreamData with bytes a sidecar stream holds for such a Hello: 64; its held
	// StreamData is bounded by the credit the stream committed for its window, which an honest peer never passes.
	StreamSessionHoldControlFrameCount int
	// How often a round of HeadCheck runs: 1 h per peer; overdue after 1 h without a consistent result
	// (§6.4).
	HeadCheckInterval time.Duration
	// Peers a round checks: 4: up to 2 of other members, the rest own devices and agents (§6.4; owner
	// decision 129).
	HeadCheckRoundPeerCount int
	// Of a round's picks, the most that are other members' devices or agents: 2 (§6.4's round row), the rest this
	// member's own. A protocol value, read from here (QD-702).
	HeadCheckRoundOtherMemberCount int
	// How long a scheduled HeadCheck call waits: 10 s; a silent own device may be summoned then (HeadCheckWakeAge).
	HeadCheckTimeout time.Duration
	// How long api gets to serve a peer's newer entries, before asking the peer for a HeadCheckProof:
	// 10 min (2 tries).
	HeadCheckFetchTimeout time.Duration
	// The most entry bytes a HeadCheckProof holds, served or accepted: 1 MiB, what §7.9's retain row keeps on every
	// sidecar, phones included (§6.4, §6.5; owner decisions 147, 821). A protocol value, read from here (QD-702).
	HeadCheckMaxProofByteCount int
	// How often a round runs while a revocation this device signed is unwitnessed: 10 min.
	HeadCheckUnwitnessedInterval time.Duration
	// How old this device's last consistent witness is before a round summons an own device that stays silent: 12 h,
	// half of the alarm's 24 h, so a phone asleep through an ordinary day is left alone and its hourly wake is a
	// notice's (§6.4's Bound).
	HeadCheckWakeAge time.Duration
	// How long after such a summons the rounds leave that device alone: 4 h, so they ask at 12, 16 and 20 h, before
	// the alarm, and take at most one of a device's hourly wakes in four.
	HeadCheckWakeInterval time.Duration
	// The least time between wakes of one device, whoever asks and for whatever: 1 h, as the api enforces; woken
	// sidecars check first. A summons or a notice api refused may ask again this long after. Neither witness bound is a local setting: the stop at ServiceSettings.witness_bound_hours
	// is per-network config (§7.9), and the 24 h alarm is a protocol constant fixed by owner decision 129
	// (plan-PROTO-small-readings.md's reading 3).
	WakeInterval time.Duration
	// How often a client resyncs its topics, so correctness never rests on a hint's delivery: 1 h
	// (§6.8).
	SyncRefetchInterval time.Duration
	// How long after one resync a client asks for the next while no push reaches it and a person waits at it:
	// 15 s in a browser, whose socket to the platform may be refused, by an environment that does not name the
	// page's origin yet or by a network between, while its requests pass. Zero leaves it to SyncRefetchInterval, as on
	// every other leg, which spares a phone's battery (§6.8).
	UnhintedRefetchInterval time.Duration `settings:"zero"`
	// §6.5's StreamOpen budget, protocol values both ends hold alike (QD-702), beginning with a target's most
	// bytes: 128, a <net>:<name> socket or a service target.
	StreamTargetMaxByteCount int
	// A StreamOpen's metadata's most bytes: 1,024, the target's own schema, such as §13.5's TlsEdgeOpen.
	StreamMetadataMaxByteCount int
	// A StreamOpen's ticket's most bytes: 512, §9's SignedSocketTicket.
	StreamTicketMaxByteCount int
	// The most a whole StreamOpen takes: 3,800 B, so it fits one envelope with its early data.
	StreamOpenMaxByteCount int
	// Whether this sidecar asks for P2P to a same-network sidecar peer whose Hello verified (D-PROTO-10;
	// QD-045, QD-583; FS-126, owner decision 296): true, while the network's direct_links is on
	// (config_direct_links.go). A send to such a peer rides connect's stream lane, which a P2P route may carry
	// where the two reach each other and the relay carries where they do not, and a reply keeps the lane its
	// request rode; Required, Hello and HeadCheck hold across a move, since a route is not an identity, and
	// push still comes only over platform carriers (D-PROTO-8), whatever this says. False in a browser, whose
	// page has no route of its own. §2.8's connect rows and §2.10 say what P2P shows (QD-045).
	EnablePeerP2p bool
	// SEARCH's wire values, which its envelope rules and remote search's builders and parsers read here
	// (envelope_search_settings.go). A value, so these settings compare.
	Search SearchWireSettings
}

// The one source of §6.6's defaults: the desktop's, and the mobile ones on the phone legs and on js/wasm,
// which keep a browser Worker inside its 64 MiB heap (ApplyMobileSidecarProtocolSettings; owner decision
// 815). A fresh value each call, as DefaultSidecarSettings's is.
func DefaultSidecarProtocolSettings() *SidecarProtocolSettings {
	settings := &SidecarProtocolSettings{
		HelloCacheTimeout:                10 * time.Minute,
		DefaultCallTimeout:               15 * time.Second,
		HelloUnknownPeerCount:            1024,
		HelloResultPeerWaitCount:         1,
		HelloMaxBodyByteCount:            10240,
		HelloPartialTimeout:              10 * time.Second,
		HelloSessionMovedRetryCount:      1,
		CallSendRetryInterval:            250 * time.Millisecond,
		PeerQueueMessageCount:            64,
		ReassemblyMaxBodyByteCount:       256 * 1024,
		ReassemblyPeerCount:              8,
		ReassemblyPeerByteCount:          2 * 1024 * 1024,
		ReassemblyProcessByteCount:       16 * 1024 * 1024,
		ReassemblyIdleTimeout:            30 * time.Second,
		IdempotencyTimeout:               10 * time.Minute,
		IdempotencyPeerByteCount:         256 * 1024,
		IdempotencyProcessByteCount:      4 * 1024 * 1024,
		IdempotencyMaxResponseByteCount:  16 * 1024,
		StreamInitialWindowByteCount:     16 * 1024,
		StreamMinWindowByteCount:         256 * 1024,
		StreamPressureMinWindowByteCount: 64 * 1024,
		StreamMaxWindowByteCount:         1024 * 1024,
		StreamPeerCreditByteCount:        8 * 1024 * 1024,
		StreamProcessCreditByteCount:     64 * 1024 * 1024,
		StreamMaxPeerCreditFraction:      1.0 / 8,
		PingTimeout:                      15 * time.Second,
		PeerSilenceTimeout:               45 * time.Second,
		ContractRenewTimeout:             10 * time.Second,
		ContractAckTimeout:               1 * time.Second,
		HeadCheckInterval:                1 * time.Hour,
		HeadCheckRoundPeerCount:          4,
		HeadCheckRoundOtherMemberCount:   2,
		HeadCheckTimeout:                 10 * time.Second,
		HeadCheckFetchTimeout:            10 * time.Minute,
		HeadCheckMaxProofByteCount:       1024 * 1024,
		HeadCheckUnwitnessedInterval:     10 * time.Minute,
		HeadCheckWakeAge:                 12 * time.Hour,
		HeadCheckWakeInterval:            4 * time.Hour,
		WakeInterval:                     1 * time.Hour,
		SyncRefetchInterval:              1 * time.Hour,
		StreamTargetMaxByteCount:         128,
		StreamMetadataMaxByteCount:       1024,
		StreamTicketMaxByteCount:         512,
		StreamOpenMaxByteCount:           3800,
		EnablePeerP2p:                    true,
		Search:                           *DefaultSearchWireSettings(),

		// QD-1864's hold of a stream's frames at an epoch no Hello has proved yet (stream_session.go)
		StreamSessionHoldTimeout:           30 * time.Second,
		StreamSessionHoldControlFrameCount: 64,
	}
	switch sidecarSettingsLeg {
	case sidecarLegIos, sidecarLegAndroid, sidecarLegWorker:
		ApplyMobileSidecarProtocolSettings(settings)
	}
	if sidecarSettingsLeg == sidecarLegWorker {
		settings.UnhintedRefetchInterval = 15 * time.Second
	}
	// a page's Worker has no peer connections
	settings.EnablePeerP2p = sidecarSettingsLeg != sidecarLegWorker
	return settings
}

// §6.6's values after each semicolon, for a host that runs on a phone, as sdk's
// applyMobileLowMemoryClientSettings narrows connect's defaults (§18.4): 2 MiB of reassembly and 8 MiB
// of stream credit a process among them. The phone and js legs' DefaultSidecarProtocolSettings applies
// it (owner decision 815); exported so a host keeps no second copy of a number, and it leaves every field
// §6.6 gives one value alone.
func ApplyMobileSidecarProtocolSettings(settings *SidecarProtocolSettings) {
	settings.ReassemblyPeerCount = 4
	settings.ReassemblyPeerByteCount = 512 * 1024
	settings.ReassemblyProcessByteCount = 2 * 1024 * 1024
	settings.IdempotencyPeerByteCount = 64 * 1024
	settings.IdempotencyProcessByteCount = 512 * 1024
	settings.StreamMinWindowByteCount = 64 * 1024
	settings.StreamMaxWindowByteCount = 256 * 1024
	settings.StreamPeerCreditByteCount = 1024 * 1024
	settings.StreamProcessCreditByteCount = 8 * 1024 * 1024
}

// The wire body includes a tag and length for each retained entry. An AuthEntry includes
// its previous chain digest (field 3), which alone takes 34 bytes. The proof's framing
// costs two bytes at that size and a smaller fraction for longer entries.
func (self *SidecarProtocolSettings) headCheckMaxProofBodyByteCount() int64 {
	minEntryByteCount := minHeadCheckProofEntryByteCount()
	framingByteCount := protowire.SizeTag(1) + protowire.SizeVarint(uint64(minEntryByteCount))
	entryByteCount := int64(self.HeadCheckMaxProofByteCount)
	return entryByteCount + entryByteCount*int64(framingByteCount)/int64(minEntryByteCount)
}

// Every encoded AuthEntry needs at least the previous chain digest and its field tag and length.
func minHeadCheckProofEntryByteCount() int {
	return protowire.SizeTag(3) + protowire.SizeBytes(sha256.Size)
}

// §6.6's protocol maximums, which no adjustment may pass: a call past MaxCallTimeout outlives its
// sequence, and a body past MaxReassemblyBodyByteCount is no peer's to take.
func (self *SidecarProtocolSettings) validate() error {
	if MaxCallTimeout < self.DefaultCallTimeout {
		return fmt.Errorf("%w: ProtocolSettings.DefaultCallTimeout is past the protocol's maximum", errInvalidSettings)
	}
	if MaxReassemblyBodyByteCount < self.ReassemblyMaxBodyByteCount {
		return fmt.Errorf("%w: ProtocolSettings.ReassemblyMaxBodyByteCount is past the protocol's maximum", errInvalidSettings)
	}
	if self.HelloMaxBodyByteCount <= MaxEnvelopeBodyByteCount || self.ReassemblyMaxBodyByteCount < self.HelloMaxBodyByteCount {
		return fmt.Errorf("%w: ProtocolSettings.HelloMaxBodyByteCount is outside one envelope's body and the reassembly maximum", errInvalidSettings)
	}
	if self.HelloPartialTimeout <= 0 {
		return fmt.Errorf("%w: ProtocolSettings.HelloPartialTimeout is unset", errInvalidSettings)
	}
	if self.HeadCheckMaxProofByteCount <= 0 {
		return fmt.Errorf("%w: ProtocolSettings.HeadCheckMaxProofByteCount is unset", errInvalidSettings)
	}
	if MaxReassemblyBodyByteCount < self.HeadCheckMaxProofByteCount {
		return fmt.Errorf("%w: ProtocolSettings.HeadCheckMaxProofByteCount exceeds the protocol's entry maximum", errInvalidSettings)
	}
	if self.Search.RequestByteCount <= 0 || self.Search.StepByteCount <= 0 || self.Search.MaxStepCount <= 0 {
		return fmt.Errorf("%w: ProtocolSettings.Search is unset", errInvalidSettings)
	}
	return nil
}
