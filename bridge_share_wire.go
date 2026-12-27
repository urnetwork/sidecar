//go:build !ios_extension && !sidecar_http && !js

// What the daemon's share methods take and answer (bridge_share_daemon.go; §17.9, §17.11), apart from the daemon so that
// every app that can be attached to one speaks them: the Mac's app is built with the phones' binding, and has no daemon in
// it.

package sidecar

import "time"

// The share's control methods.
const (
	DaemonMethodBridgeInvite       = "bridge.invite"
	DaemonMethodBridgeAcceptInvite = "bridge.accept_invite"
	DaemonMethodBridgeActivate     = "bridge.activate"
	DaemonMethodBridgeLookInvite   = "bridge.look_invite"
	DaemonMethodBridgeShares       = "bridge.shares"
	DaemonMethodBridgeUseShare     = "bridge.use_share"
	DaemonMethodBridgeEndShare     = "bridge.end_share"
)

// One target of bridge.invite.
type DaemonBridgeShareTargetParams struct {
	// The host as a person names it: a sidecar id, a private name or an overlay address.
	Host string `json:"host"`
	// What the host reaches for the other network: an IPv4 prefix.
	Prefix string `json:"prefix"`
	// "" for every protocol, or tcp or udp with ports.
	Protocol  string `json:"protocol,omitempty"`
	FirstPort uint32 `json:"first_port,omitempty"`
	LastPort  uint32 `json:"last_port,omitempty"`
}

// bridge.invite's params.
type DaemonBridgeInviteParams struct {
	Network string                           `json:"network,omitempty"`
	Targets []*DaemonBridgeShareTargetParams `json:"targets"`
}

// bridge.invite's answer. Code is shown to the person once and kept nowhere.
type DaemonBridgeInviteReply struct {
	ShareId    Id         `json:"share_id"`
	Code       string     `json:"code"`
	UseCount   int        `json:"use_count,omitempty"`
	ExpireTime *time.Time `json:"expire_time,omitempty"`
}

// bridge.accept_invite's params.
type DaemonBridgeAcceptInviteParams struct {
	Network string `json:"network,omitempty"`
	Code    string `json:"code"`
	// The digest of what bridge.look_invite showed the person, hex, as BridgeShareOffer.Digest answered it.
	Digest string `json:"digest"`
}

// One alias of an accepted share: the target's index and its block in this network's upper half.
type DaemonBridgeShareAlias struct {
	Index    uint32 `json:"index"`
	HostBits uint32 `json:"host_bits"`
	Length   uint32 `json:"length"`
}

// bridge.accept_invite's answer: the share active with its aliases, or refused with the room there was.
type DaemonBridgeAcceptInviteReply struct {
	ShareId          *Id                       `json:"share_id,omitempty"`
	SharingNetworkId *Id                       `json:"sharing_network_id,omitempty"`
	Status           string                    `json:"status"`
	Aliases          []*DaemonBridgeShareAlias `json:"aliases,omitempty"`
	// The ShareKey's fingerprint (FormatBridgeShareKeyFingerprint) for an active share: what the sharing network's
	// approving admin is shown before activating, for the two admins to compare.
	ShareKeyFingerprint string `json:"share_key_fingerprint,omitempty"`
	// A refusal's figures: the target that did not fit and its length, the addresses free, and the largest free block.
	RefusedIndex      uint32 `json:"refused_index,omitempty"`
	RefusedLength     uint32 `json:"refused_length,omitempty"`
	FreeAddressCount  uint32 `json:"free_address_count,omitempty"`
	LargestFreeLength uint32 `json:"largest_free_length,omitempty"`
}

// bridge.activate's params. Without PreviewDigest the call answers the share's preview and files nothing; with it, the
// call activates the share as that preview showed it.
type DaemonBridgeActivateParams struct {
	Network string `json:"network,omitempty"`
	ShareId Id     `json:"share_id"`
	// The preview's digest the person confirmed, hex, as DaemonBridgeSharePreview.PreviewDigest answered it.
	PreviewDigest string `json:"preview_digest,omitempty"`
	// How long the other network may use it, with PreviewDigest: one of BridgeShareLifetimes in seconds, 0 for the preset.
	LifetimeSeconds int64 `json:"lifetime_seconds,omitempty"`
}

// bridge.look_invite's params; it answers a BridgeShareOffer.
type DaemonBridgeLookInviteParams struct {
	Network string `json:"network,omitempty"`
	Code    string `json:"code"`
}

// bridge.shares' params.
type DaemonBridgeSharesParams struct {
	Network string `json:"network,omitempty"`
	// Answer what the network can share too.
	Candidates bool `json:"candidates,omitempty"`
}

// bridge.shares' answer.
type DaemonBridgeSharesReply struct {
	List       *BridgeShareList        `json:"list"`
	Candidates []*BridgeShareCandidate `json:"candidates,omitempty"`
}

// bridge.use_share's and bridge.end_share's params.
type DaemonBridgeNetworkShareParams struct {
	Network string `json:"network,omitempty"`
	ShareId Id     `json:"share_id"`
}

// One target of a share as its approving admin is shown it, with the alias the accepting network gave it.
type DaemonBridgeShareTarget struct {
	Index uint32 `json:"index"`
	// The host of this network that serves the target.
	HostSidecarId Id `json:"host_sidecar_id"`
	// What the host reaches for the other network: an IPv4 prefix.
	Prefix string `json:"prefix"`
	// "" for every protocol, or tcp or udp with its port ranges, each "<port>" or "<first>-<last>".
	Protocol string   `json:"protocol,omitempty"`
	Ports    []string `json:"ports,omitempty"`
	// Its block in the accepting network's upper half; nil until that network accepted.
	Alias *DaemonBridgeShareAlias `json:"alias,omitempty"`
}

// bridge.activate's answer to a call with no preview digest: the share as its approving admin is shown it before
// approving (DESIGN-DETAILS 12.2.7's activate row), as PreviewShare opened it, and the digest a confirmed call sends
// back. A confirmed call with the digest answers DaemonBridgeFilingReply instead.
type DaemonBridgeSharePreview struct {
	ShareId Id `json:"share_id"`
	// Y, the network that accepted the invite; nil while the invite is open.
	AcceptingNetworkId *Id `json:"accepting_network_id,omitempty"`
	// network_bridge_share.accept_status: "" while the invite is open, active, or a refusal's.
	Status  string                     `json:"status"`
	Targets []*DaemonBridgeShareTarget `json:"targets"`
	// The ShareKey's fingerprint (FormatBridgeShareKeyFingerprint); empty unless the share is active.
	ShareKeyFingerprint string `json:"share_key_fingerprint,omitempty"`
	// Each table's SHA-256 as the row stores it, hex, and its version: what the activation pins. The alias table's
	// are empty while the invite is open.
	TargetTableSha256  string `json:"target_table_sha256"`
	TargetTableVersion uint64 `json:"target_table_version"`
	AliasTableSha256   string `json:"alias_table_sha256,omitempty"`
	AliasTableVersion  uint64 `json:"alias_table_version,omitempty"`
	// A refusal's figures, as bridge.accept_invite answers them.
	RefusedIndex      uint32 `json:"refused_index,omitempty"`
	RefusedLength     uint32 `json:"refused_length,omitempty"`
	FreeAddressCount  uint32 `json:"free_address_count,omitempty"`
	LargestFreeLength uint32 `json:"largest_free_length,omitempty"`
	// What the confirmed call sends back, hex: the SHA-256 of everything the activation is held to.
	PreviewDigest string `json:"preview_digest"`
}

// What a filing answers: the ids it filed, or the approval it waits on.
type DaemonBridgeFilingReply struct {
	// The decision the filing waits for: `ur approve <id>` on an approval-capable device, then the call again.
	ApprovalPendingId *Id `json:"approval_pending_id,omitempty"`
	// An exposure's or a closed rule's id, hex.
	RuleId string `json:"rule_id,omitempty"`
	// A forward's or a revoked grant's id, hex.
	GrantId string `json:"grant_id,omitempty"`
	// The decision a filing spent under; nil under a standing grant.
	ApprovalId *Id `json:"approval_id,omitempty"`
	// This host's overlay address a map answers on, and whether this call filed it.
	Address      string `json:"address,omitempty"`
	AddressFiled bool   `json:"address_filed,omitempty"`
	// The prefix of the block senders reach a remapped route's subnet by, host bits kept.
	Exposed string `json:"exposed,omitempty"`
	// bridge.forward's listener.
	Forward *DaemonBridgeForwardStatus `json:"forward,omitempty"`
	// bridge.close ended a forward the daemon held.
	ForwardClosed bool `json:"forward_closed,omitempty"`
	// bridge.block's block in force and the one draining.
	Block         string `json:"block,omitempty"`
	PreviousBlock string `json:"previous_block,omitempty"`
}

// One forward as bridge.status lists it. Nothing secret: this host's own listener and the grant's opaque id.
type DaemonBridgeForwardStatus struct {
	// The forward's opaque id, which bridge.close takes.
	ForwardId string `json:"forward_id"`
	NetworkId Id     `json:"network_id"`
	// The sidecar it dials, and the protocol and port there.
	Target   Id     `json:"target"`
	Protocol string `json:"protocol"`
	Port     uint32 `json:"port"`
	// The listener: its port and host:port of each bound address.
	LocalPort      int      `json:"local_port"`
	LocalAddresses []string `json:"local_addresses"`
	// A host on the LAN can reach the listener, and so the target's port (D-BRIDGE-10).
	LanExposed bool `json:"lan_exposed"`
	// Its grant's id, hex; empty under a standing grant.
	GrantId string `json:"grant_id,omitempty"`
	// When its grant ends, in ms; 0 for one that does not.
	ExpiresMs int64 `json:"expires_ms,omitempty"`
	// The TCP connections or UDP sources it carries now.
	ConnCount int `json:"conn_count"`
}
