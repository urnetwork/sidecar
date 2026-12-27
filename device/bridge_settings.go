// device.Bridge's tunables (§17.5, §17.8): every timing and size a bridge reads comes from here, with §17's values as
// the defaults. DefaultBridgeSettings is the desktop's, and MobileBridgeSettings adjusts it for a phone's memory, as
// connect's applyMobile settings do, so each number has one default. The few functions here are what the device's
// host hands the bridge: the sidecar role's signer, the binding fetch, the interface subnets and the resolver upstream.

package device

import (
	"errors"
	"net/netip"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The tunables of one bridge. A settings value is read, never changed, once a bridge holds it.
type BridgeSettings struct {
	// What the bridge reads time from: drains, expiries, pins, idles and the reject bucket. Nil is real time.
	Clock Clock
	// The longest the bridge's waits go before they read the clock again (§17.8's after sleep or a clock step, owner
	// decision 789): run's, for the next time a row's meaning changes, and the link manager's. Each wait is a runtime
	// timer, which stops while the system sleeps, so one armed for a wall-clock time, a rule's expiry or a drain's end,
	// comes late by the time slept, or by how far the clock stepped forward. Capped, a wait reads the wall clock again
	// at least this often while something is timed, and run publishes once a time has passed, so a device that slept is
	// late by at most this after it wakes. 30 s on a desktop, which has no one wake signal Go reads portably: a read of
	// the clock each half minute while anything is timed. 0, a phone's (MobileBridgeSettings), caps nothing, so a phone
	// adds no periodic wakeup, and its platform calls Bridge.CheckClock at each wake and clock change instead.
	// Non-negative.
	ClockCheckInterval time.Duration
	// The posture the bridge embeds. Nil is DefaultPostureSettings.
	PostureSettings *PostureSettings
	// Which of §17.6's tables the bridge's provider hook runs: a sidecar-owned host's, the zero value, the sdk exit NAT's
	// until C16 (BridgePolicyProfileSdkProvider), or an app device's that hosts after it (BridgePolicyProfileSdkHost).
	PolicyProfile BridgePolicyProfile
	// Reserve the daemon's overlay-only attach port. Nil leaves a host
	// without a device daemon on its ordinary routing rules.
	DeviceSsh *BridgeDeviceSsh
	// The revocations Bridge.Revoke holds between states, each until a state at or past its position confirms or
	// reverses it: 4,096, as many as the posture's overlay. Past it Revoke refuses, and the next state, which carries
	// the revocation, applies it. Positive.
	RevocationMaxCount int
	// The longest id Bridge.Revoke takes: 64 bytes, a grant's or a rule's 32 with room for an atom's. A longer one is
	// refused. Positive.
	RevocationIdMaxByteCount int

	// The slots of the sender's pin table (§17.5's pins row): 8,192 on desktop, 1,024 on mobile. A pin keeps one live
	// pair on its link where an entry offers a choice. With no free slot a pair routes by the hash, unpinned, and
	// nothing is refused (owner decision 66). Rounded up to a power of two; at least 1.
	PinSlotCount int
	// How long a TCP pair or connection keeps its pin after its last packet: 600 s, a link's TCP idle (§17.5's idle
	// row). It is also how long a window holds TCP pairs after an entry first offers a choice, and the least a removed
	// link keeps its TCP pins (the removed row's max(drain_seconds, 600 s)). Positive.
	PinTcpIdleTimeout time.Duration
	// The same for UDP, ICMP and every other protocol: 5 min. Positive.
	PinIdleTimeout time.Duration
	// The least time between two writes of one pin's last-seen time, so a busy pair costs at most one atomic store a
	// second (§17.5's record row). Pins keep whole seconds, so it rounds up to one; 0 is one second. Non-negative.
	PinTouchInterval time.Duration

	// How long a refusal or a connect timeout marks a link down (§17.5's health row): 30 s. A down link takes no new
	// pairs while another advertiser of its entry is up, and keeps its pins. A build that failed is tried again only
	// after it. Positive.
	LinkDownTimeout time.Duration
	// How long a link has to form its sealed session before that counts as a refusal (§17.5's health row,
	// plan-BRIDGE-small-readings #15): 3 s from the first packet it is handed. Positive.
	LinkConnectTimeout time.Duration
	// How long a link idles before it closes: 600 s, as long as a TCP pin (§17.5's links row). Positive.
	LinkIdleTimeout time.Duration
	// How old a link grows before it is rebuilt, the old one draining until its window clients' strict_exp: 6 days,
	// inside §7.4's 7-day strict_exp. Positive.
	LinkRebuildInterval time.Duration
	// How long fetching a link target's binding may take before the build fails as a refusal would: 30 s, a window
	// client's own setup bound. The host's NewBridgeLink only constructs, and window clients set up on their own bound.
	// Positive.
	LinkBuildTimeout time.Duration
	// The largest SignedSidecarIdentityBinding a link reads of its target: 8 KiB, where a canonical binding is about
	// 5.5 KB, the identity key's 1,984 bytes and its 3,373-byte double signature among it (owner decision 821), so this
	// only stops a decoder reading garbage whole. Positive.
	LinkBindingMaxByteCount int
	// The WindowDelegation format's limits, which this host's verifier and its links' signers share
	// (bridge.DefaultWindowDelegationSettings). Nil is the format's own.
	WindowDelegation *bridge.WindowDelegationSettings
	// The ShareCert format's limits a host holds a share link's certificate to (§17.9's admit row): 168 h and §8.6's
	// 60 s (bridge.DefaultShareCertSettings), which the accepting network's keyring shares. Nil is the format's own.
	ShareCert *bridge.ShareCertSettings
	// Whether this host's links may go direct, peer to peer, where the rules let one (D-PROTO-10, D-BRIDGE-5;
	// bridge_link_direct.go): true. A link of a share, to a paired device or to a model exit relays whatever this says.
	LinkAllowDirect bool
	// How many links a bridge holds open before building another closes its least recently used idle one: §18.4's
	// memory budget counted in links, since a window client carries a whole client graph (§17.5's memory row). It is
	// no cap: a busy link is never closed for room and no build is refused for count (R-BRIDGE-11), so past it with no
	// idle link the build goes ahead. 64 on desktop, 8 on mobile and 2 in the iOS tunnel, where a link holds 0.9 to
	// 1.1 MiB (§22.9). 0 builds no link at all, and every link entry answers with a reject. Negative holds any number
	// open.
	LinkCountMax int
	// How many links a process has the memory for, busy or not. 0, everywhere but in the iOS tunnel, is no bound. The
	// system ends that process whole past about 50 MB, and every device's connection with it, so there one more link
	// takes the place of the one that has been quiet longest (R-BRIDGE-11's exception, owner decision 1625). With all
	// of them in use its packets are answered with rejects, and a packet asks again after LinkMemoryIdleTimeout. A
	// link and the one that replaces it count as one.
	LinkMemoryMax int
	// How long a link must have carried nothing to count as not in use where LinkMemoryMax needs its place: 5 s. A
	// closed link is built again by its next packet. Positive.
	LinkMemoryIdleTimeout time.Duration
	// How long a link must have carried nothing before a bridge past LinkCountMax may close it for room: 60 s, so a
	// link carrying a live exchange is never the one closed. Positive.
	LinkRoomIdleTimeout time.Duration
	// Signs each window client's WindowDelegation as this device's sidecar role (§17.9's sign, §18.6's signer row):
	// in process, or over §18.6's channel for a keyless device role. Nil builds no link, so every link entry answers
	// with a reject.
	LinkSign BridgeSignFunction
	// Fetches a link target's identity binding, which the link verifies against the key the rules pin before any
	// contract (§17.9's target check). Nil builds no link.
	LinkTargetKey BridgeTargetKeyFunction

	// The zones the private names answer under (§12.9), where this device knows them before a state brings them: past
	// legacy and with no state in force, a name below one waits, so it is asked again and never leaves the device. The
	// labels the network's zone publishes, which no client name shadows, pass through all the same; nil while they are
	// not known, which has every name below a zone wait. Read at each query, inline, so it takes no lock. Nil, or an
	// answer of no zone, has every name pass through until a state.
	WaitingNameZones func() (zones []string, publishedNames []string)

	// The per-source token bucket a reject enters the tun through (§17.5's rejects row): 20 a second, a burst of 40,
	// since connect writes policy resets unthrottled. Both positive, and the burst at most 16,383.
	RejectPerSecond int
	RejectBurst     int
	// The sources whose buckets a bridge keeps at once: 256, rounded up to a power of two. A source whose hash finds
	// every slot it may take held by another source short of a full bucket sends no reject, which is counted.
	// Positive.
	RejectSourceSlotCount int
	// How long an entry whose last advertiser was revoked answers its packets with a reset or a prohibited reply
	// before it leaves the table (§17.8's revocation row): 600 s. Positive.
	RejectEntryHoldTimeout time.Duration
	// The device's interface subnets, which a granted subnet route may not overlap (§17.7's sender conflicts): nil
	// reads connect.LocalIpv4Networks, which is itself nil where interfaces cannot be enumerated, and then only the
	// carve of Bridge.SetLocalAddresses applies.
	LocalIpv4Networks func() []netip.Prefix
	// Leaves every packet no entry holds on today's route, whatever the egress spec of the state in force says (§17.9,
	// D-BRIDGE-13): an app device's VPN component, whose forwarding is the device's IP and port forwarding alone (owner
	// decision 197), until §17.9's egress spec on app devices is switched on (§18.17; BRIDGE-M8-02). The bridge then
	// builds no link to an exit and its status reads the spec as auto. Entries are routed as ever. False, the default,
	// routes such packets by the spec: an approved exit's link under exits, a reject under none.
	EgressSpecOff bool
	// EnclaveEgressNone holds the sender's default traffic closed for a measured enclave daemon. Each
	// adopted state keeps its overlay routes and projects its default egress as none, but for the mode
	// the daemon opened (Bridge.SetEnclaveEgress) while the state carries that same mode.
	EnclaveEgressNone bool

	// How long a private name's answer may be cached (§12.9): 60 s, so a name a new state moves resolves anew within
	// a minute. Positive.
	NameTtl time.Duration
	// Where `ur tun`'s resolver sends a query for a name the zone does not own (§12.9's pass-through): the host's
	// system resolver, never this bridge's own <block>.0.53. Nil answers such a query with a server failure.
	ResolverUpstream BridgeResolverUpstream
	// The pass-through queries waiting for the upstream at once: 64. One more is dropped and counted. Positive.
	ResolverQueueCount int
	// The pass-through queries in flight at once, each on a worker of its own: 4, so one slow answer holds up few.
	// Positive.
	ResolverWorkerCount int
	// How long one pass-through query may take upstream: 5 s, a stub resolver's own retry interval. Positive.
	ResolverUpstreamTimeout time.Duration
	// The window the resolver's stateless TCP advertises: 65,535 B, TCP's largest without scaling. Positive, at most
	// 65,535.
	ResolverTcpWindow int
	// The most one TCP answer segment carries: 536 B, the MSS a peer that names none takes (RFC 9293 §3.7.1), since a
	// stateless resolver keeps no MSS the SYN named. Positive.
	ResolverTcpSegmentByteCount int

	// The TTL of every DNS-SD answer and denial the device gives (§12.9.1; owner decision 778): 10 s, RFC 8766
	// §5.5.1's cap for clients without DNS Push, so a withdrawn instance leaves a unicast client's cache within it.
	// Positive, at least a second.
	DiscoveryTtl time.Duration
	// The largest UDP DNS-SD answer for an asker that sends no EDNS0 record: 512 B (RFC 1035 §4.2.1); past it the
	// answer drops its additionals, then sets TC, and the asker comes again over TCP. Positive.
	DiscoveryUdpByteCount int
	// The largest UDP DNS-SD answer an EDNS0 asker's payload size may raise it to: 1,232 B, a payload that crosses
	// IPv6's minimum MTU unfragmented. Positive.
	DiscoveryEdnsByteCount int
	// The most instances a discovery view holds: 16,384, §17.7.1's InstanceCount from each of its WatchHostCount hosts
	// (256 times 64). An instance past it is left out and counted. Positive.
	DiscoveryInstanceCount int
	// §17.5's IPv6 translator (bridge_translate.go): the least tun MTU it runs on, 1,280 B, IPv6's minimum link MTU
	// (RFC 8200 §5), which is also the most a translated ICMPv6 error grows to (RFC 4443 §2.4); and the largest
	// translated IPv4 packet that may still fragment downstream, taking an identification with DF clear, 1,260 B, that
	// minimum less the 20 bytes the smaller header saves (RFC 7915 §5.1), a larger one going with DF set. Both positive.
	TranslatorMinMtu                int
	TranslatorFragmentableByteCount int

	// The slots of the ring the provider hook reports reach events into (bridge_reach.go): 1,024 on desktop, 256 on
	// mobile, about 112 bytes each, held for the bridge's life. A flow a granted row admits while every slot is held
	// goes on unreported, which is counted. Rounded up to a power of two. Non-positive reports no reach at all.
	ReachQueueCount int
	// The coalesced reach events a bridge holds while no callback takes them, as while an app's sidecar role is not
	// running, one per (kind, grant, peer, source network, target port): 1,024 on desktop, 256 on mobile. One more
	// distinct event is dropped and counted. Non-positive holds none.
	ReachWaitingCount int

	// The most clients whose refused contracts the provider hook keeps apart, so that a state that binds one to its
	// device ends its part of the principal_mismatch alarm (bridge_refused_client.go): 64, the sidecar role's
	// RefusedClientMaxCount. The refusals of one past it stand in the alarm. Non-positive keeps none.
	RefusedClientMaxCount int

	// The largest marshalled BridgeRules ParseBridgeRules reads: 8 MiB, as large as the posture keeps a state. Positive.
	RulesMaxByteCount int
	// The most messages, strings and byte fields ParseBridgeRules decodes, at every depth. Decoding allocates per
	// field, so with RulesMaxByteCount this bounds what a parse holds whatever the bytes say. Positive.
	RulesMaxFieldCount int
}

// §17's values, for a desktop: a daemon, a desktop network process or a VPS.
func DefaultBridgeSettings() *BridgeSettings {
	return &BridgeSettings{
		ClockCheckInterval:              30 * time.Second,
		PinSlotCount:                    8192,
		PinTcpIdleTimeout:               600 * time.Second,
		PinIdleTimeout:                  5 * time.Minute,
		PinTouchInterval:                1 * time.Second,
		LinkDownTimeout:                 30 * time.Second,
		LinkConnectTimeout:              3 * time.Second,
		LinkIdleTimeout:                 600 * time.Second,
		LinkRebuildInterval:             6 * 24 * time.Hour,
		LinkBuildTimeout:                30 * time.Second,
		LinkBindingMaxByteCount:         8 * 1024,
		WindowDelegation:                bridge.DefaultWindowDelegationSettings(),
		ShareCert:                       bridge.DefaultShareCertSettings(),
		LinkAllowDirect:                 true,
		LinkCountMax:                    64,
		LinkRoomIdleTimeout:             60 * time.Second,
		LinkMemoryIdleTimeout:           5 * time.Second,
		RejectPerSecond:                 20,
		RejectBurst:                     40,
		RejectSourceSlotCount:           256,
		RejectEntryHoldTimeout:          600 * time.Second,
		NameTtl:                         60 * time.Second,
		ResolverQueueCount:              64,
		ResolverWorkerCount:             4,
		ResolverUpstreamTimeout:         5 * time.Second,
		ResolverTcpWindow:               65535,
		ResolverTcpSegmentByteCount:     536,
		DiscoveryTtl:                    10 * time.Second,
		DiscoveryUdpByteCount:           512,
		DiscoveryEdnsByteCount:          1232,
		DiscoveryInstanceCount:          16 * 1024,
		TranslatorMinMtu:                1280,
		TranslatorFragmentableByteCount: 1260,
		RulesMaxByteCount:               8 * 1024 * 1024,
		RulesMaxFieldCount:              1024 * 1024,
		RevocationMaxCount:              4 * 1024,
		RevocationIdMaxByteCount:        64,
		ReachQueueCount:                 1024,
		ReachWaitingCount:               1024,
		RefusedClientMaxCount:           64,
	}
}

// The defaults adjusted for a phone (§17.5): 1,024 pin slots, which §22.9's mobile churn case runs past, 8 links
// before one idle for LinkRoomIdleTimeout closes for room, and 256 reach slots and waiting reach events. The iOS tunnel
// sets its own LinkCountMax and LinkMemoryMax on top of these. Its waits take no cap, so it wakes only for what is due,
// and its platform calls Bridge.CheckClock at each wake and clock change (§17.8; owner decision 789).
func MobileBridgeSettings() *BridgeSettings {
	settings := DefaultBridgeSettings()
	settings.ClockCheckInterval = 0
	settings.PinSlotCount = 1024
	settings.LinkCountMax = 8
	settings.ReachQueueCount = 256
	settings.ReachWaitingCount = 256
	return settings
}

// Settings a bridge cannot run on.
var ErrBridgeSettingsInvalid = errors.New("bridge settings invalid")

// Whether the settings can run a bridge; ErrBridgeSettingsInvalid names the first field that cannot.
func (self *BridgeSettings) validate() error {
	positiveDurations := []struct {
		name  string
		value time.Duration
	}{
		{name: "PinTcpIdleTimeout", value: self.PinTcpIdleTimeout},
		{name: "PinIdleTimeout", value: self.PinIdleTimeout},
		{name: "LinkDownTimeout", value: self.LinkDownTimeout},
		{name: "LinkConnectTimeout", value: self.LinkConnectTimeout},
		{name: "LinkIdleTimeout", value: self.LinkIdleTimeout},
		{name: "LinkRebuildInterval", value: self.LinkRebuildInterval},
		{name: "LinkBuildTimeout", value: self.LinkBuildTimeout},
		{name: "LinkRoomIdleTimeout", value: self.LinkRoomIdleTimeout},
		{name: "LinkMemoryIdleTimeout", value: self.LinkMemoryIdleTimeout},
		{name: "RejectEntryHoldTimeout", value: self.RejectEntryHoldTimeout},
		{name: "NameTtl", value: self.NameTtl},
		{name: "ResolverUpstreamTimeout", value: self.ResolverUpstreamTimeout},
		{name: "DiscoveryTtl", value: self.DiscoveryTtl},
	}
	for _, duration := range positiveDurations {
		if duration.value <= 0 {
			return errors.Join(ErrBridgeSettingsInvalid, errors.New(duration.name+" is not positive"))
		}
	}
	positiveCounts := []struct {
		name  string
		value int
	}{
		{name: "PinSlotCount", value: self.PinSlotCount},
		{name: "RejectPerSecond", value: self.RejectPerSecond},
		{name: "RejectBurst", value: self.RejectBurst},
		{name: "RejectSourceSlotCount", value: self.RejectSourceSlotCount},
		{name: "ResolverQueueCount", value: self.ResolverQueueCount},
		{name: "ResolverWorkerCount", value: self.ResolverWorkerCount},
		{name: "RulesMaxByteCount", value: self.RulesMaxByteCount},
		{name: "RulesMaxFieldCount", value: self.RulesMaxFieldCount},
		{name: "RevocationMaxCount", value: self.RevocationMaxCount},
		{name: "RevocationIdMaxByteCount", value: self.RevocationIdMaxByteCount},
		{name: "LinkBindingMaxByteCount", value: self.LinkBindingMaxByteCount},
		{name: "ResolverTcpWindow", value: self.ResolverTcpWindow},
		{name: "ResolverTcpSegmentByteCount", value: self.ResolverTcpSegmentByteCount},
		{name: "DiscoveryUdpByteCount", value: self.DiscoveryUdpByteCount},
		{name: "DiscoveryEdnsByteCount", value: self.DiscoveryEdnsByteCount},
		{name: "DiscoveryInstanceCount", value: self.DiscoveryInstanceCount},
		{name: "TranslatorMinMtu", value: self.TranslatorMinMtu},
		{name: "TranslatorFragmentableByteCount", value: self.TranslatorFragmentableByteCount},
	}
	for _, count := range positiveCounts {
		if count.value <= 0 {
			return errors.Join(ErrBridgeSettingsInvalid, errors.New(count.name+" is not positive"))
		}
	}
	if self.LinkMemoryMax < 0 || 0 < self.LinkMemoryMax && self.LinkMemoryMax < self.LinkCountMax {
		return errors.Join(ErrBridgeSettingsInvalid, errors.New("LinkMemoryMax is negative or under LinkCountMax"))
	}
	if self.PinTouchInterval < 0 {
		return errors.Join(ErrBridgeSettingsInvalid, errors.New("PinTouchInterval is negative"))
	}
	if self.ClockCheckInterval < 0 {
		return errors.Join(ErrBridgeSettingsInvalid, errors.New("ClockCheckInterval is negative"))
	}
	if 0xFFFF < self.ResolverTcpWindow {
		return errors.Join(ErrBridgeSettingsInvalid, errors.New("ResolverTcpWindow is past what TCP's header holds"))
	}
	if self.DiscoveryTtl < time.Second {
		return errors.Join(ErrBridgeSettingsInvalid, errors.New("DiscoveryTtl is under a second"))
	}
	if bridgeRejectTokensMax < self.RejectBurst {
		return errors.Join(ErrBridgeSettingsInvalid, errors.New("RejectBurst is past what a bucket holds"))
	}
	return nil
}

// The clock the settings name, real time when none.
func (self *BridgeSettings) clock() Clock {
	if self.Clock == nil {
		return RealClock{}
	}
	return self.Clock
}
