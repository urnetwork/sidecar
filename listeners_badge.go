//go:build !ios_extension && !sidecar_http

// An entry's badge (DESIGN-COMPUTE §26.7's badge table, §26.4's own view; R-LSTN-5, R-LSTN-6, D-LSTN-6, IC-21;
// LSTN-M13-11): whether this viewer may reach an entry another device lists, decided as the host's hook would decide
// it, by the hook's own code (ListenersReachFunction: device's BridgeListenerReach, which cli and the sdk install,
// since the root may not import device/) over the host's rules as this viewer compiles them for the host, itself the
// source, and the host's listed set from its file. Where the two share a state they agree; where they differ, by a
// list's age or a policy change in flight, the host decides.
//
//	offline        the host's list is older than OfflineAge and it answered no live ask since
//	no address     the host holds no overlay address: socket, map, forward and ssh entries, which are reached there
//	not from here  this device cannot send into the overlay (no ur tun on a desktop, the app's VPN off): the same kinds
//	socket, map    the evaluation: reachable, naming what admits (DESIGN's allow-all as no policy, the listeners rule, a
//	               rule, or a requested grant's id); shared port; or blocked, naming its fix: no listeners rule in the
//	               document, or an admin's narrowing past this viewer or entry, with Ask where a requests rule lets
//	               this viewer file one (DESIGN §8.6); and for a tagged viewer in a network with no document, whose
//	               implicit listeners rule admits only while an Owner's or Admin's acknowledgment of listeners:publish
//	               stands for the network (§26.6, §26.7), that acknowledgment
//	forward        the same evaluation over its port, which no listed set holds (Q-LSTN-4): reachable only by DESIGN's
//	               allow-all or a rule naming the host and port
//	sock           dial on its socket name, as the network's policy answers it here
//	tls            its audience: public for every viewer, members and members-device for a member's device
//	ssh            §12.5's rules, which this build does not evaluate: blocked, unevaluated
//
// With no reach function installed, no host rules compiled here, or a policy that does not read, no entry reads
// reachable: blocked, its fix unevaluated, the closed direction. Waiting, hidden and left-out devices list no entry,
// so their badge is the device's (ListenersDeviceView). This device's own entries take listed, hidden or the own-view
// kinds: this device only (loopback, "map it"), not over the overlay (the daemon's own, IPv6 alone) and map it (one
// other address, a container's). Showing an entry changes nothing (R-LSTN-6). Pure.

package sidecar

import (
	"net/netip"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A badge's kind: §26.7's table's words, and this device's own entries' (the file's comment).
type ListenersBadgeKind string

const (
	ListenersBadgeReachable   ListenersBadgeKind = "reachable"
	ListenersBadgeBlocked     ListenersBadgeKind = "blocked"
	ListenersBadgeSharedPort  ListenersBadgeKind = "shared_port"
	ListenersBadgeNotFromHere ListenersBadgeKind = "not_from_here"
	ListenersBadgeNoAddress   ListenersBadgeKind = "no_address"
	// a device's: it publishes nothing yet (ListenersBadge.Waiting names the act)
	ListenersBadgeWaiting ListenersBadgeKind = "waiting"
	ListenersBadgeOffline ListenersBadgeKind = "offline"
	// this device's own-view entries
	ListenersBadgeThisDeviceOnly    ListenersBadgeKind = "this_device_only"
	ListenersBadgeNotOverTheOverlay ListenersBadgeKind = "not_over_the_overlay"
	ListenersBadgeMapIt             ListenersBadgeKind = "map_it"
	// this device's own entries its file lists, or would list once it publishes, and those its person hid
	ListenersBadgeListed ListenersBadgeKind = "listed"
	ListenersBadgeHidden ListenersBadgeKind = "hidden"
)

// What admits a reachable entry.
type ListenersAdmits string

const (
	// DESIGN's allow-all, in a network with no document: "no policy"
	ListenersAdmitsNoPolicy ListenersAdmits = "no_policy"
	// the listeners rule
	ListenersAdmitsListenersRule ListenersAdmits = "listeners_rule"
	// a rule of the document naming the host and port, or a requested grant (ListenersBadge.GrantId)
	ListenersAdmitsRule ListenersAdmits = "rule"
	// a tls entry's audience
	ListenersAdmitsAudience ListenersAdmits = "audience"
	// dial on a sock entry's socket name
	ListenersAdmitsSocketRule ListenersAdmits = "socket_rule"
)

// A blocked entry's fix.
type ListenersBlockedFix string

const (
	// the network's document holds no listeners rule: its admins may add it (Q-LSTN-8)
	ListenersFixNoListenersRule ListenersBlockedFix = "no_listeners_rule"
	// an admin's narrowing leaves this viewer or this entry out
	ListenersFixNarrowed ListenersBlockedFix = "narrowed"
	// a tagged viewer in a network with no document: the implicit listeners rule admits it only once an Owner or Admin
	// acknowledges listeners:publish for the network (§26.6's for the network), which none has, or whose grace ended
	ListenersFixNetworkAck ListenersBlockedFix = "network_ack"
	// nothing here evaluates it: no reach function installed, no host rules compiled, or a kind this build does not
	// judge
	ListenersFixUnevaluated ListenersBlockedFix = "unevaluated"
)

// One badge (the file's comment).
type ListenersBadge struct {
	Kind ListenersBadgeKind
	// reachable: what admits it, and the requested grant's id where one does
	Admits  ListenersAdmits
	GrantId []byte
	// blocked: its fix, and whether a requests rule lets this viewer ask for it (DESIGN §8.6's "Ask")
	Fix ListenersBlockedFix
	Ask bool
	// waiting: the act the host still waits for, disclosure, device or network_ack; unspecified for a device that
	// has written no list yet
	Waiting protocol.ListenersWithheld
	// an own-view entry that a map of its person's would open (Q-LSTN-5): "map it"
	MapIt bool
}

// What a badge reads of the network's policy beside the host's compiled rows, as this viewer holds it.
type ListenersBadgePolicy interface {
	// Whether the network's document holds a listeners rule in force at now, so a blocked entry's fix is an
	// admin's narrowing; false names the rule's absence. With no document, the implicit document's rule where the
	// listeners feature is on.
	HasListenersRule(now time.Time) bool
	// Whether the network has no document, this viewer is tagged, and no network acknowledgment of listeners:publish
	// stands at now, so the implicit listeners rule admits this viewer nothing until one does.
	WaitsForNetworkAck(now time.Time) bool
	// Whether a requests rule lets this viewer ask for dial on host at protocol and port (DESIGN §8.6).
	MayAsk(host Id, proto protocol.ListenersProtocol, port uint16, now time.Time) bool
	// Whether this viewer may dial host's socket name, and whether that could be judged here.
	MayDialSock(host Id, name string, now time.Time) (allowed bool, judged bool)
	// Whether this viewer is a member's device, an untagged admission, which tls's members audiences admit.
	MemberDevice() bool
}

// One entry's badge question: an entry another device's published file lists (the file's comment).
type ListenersBadgeQuestion struct {
	Entry *protocol.ListenersEntry
	// The host.
	HostId Id
	// The host's overlay address; invalid where it holds none.
	Address netip.Addr
	// The host's list is older than OfflineAge and it answered no live ask since.
	Offline bool
	// This device can send into the overlay.
	Overlay bool
	// The host's rules as this viewer compiled them for it, its subject alone; nil where none compiled here.
	State *bridge.BridgeState
	// The host's listed set, from its file.
	Listed *ListenersListedSet
	Viewer Id
	Now    time.Time
	// The hook's own evaluation; nil evaluates nothing.
	Reach ListenersReachFunction
	// Nil judges nothing beyond the rows: no fix named, no Ask, and no sock entry or members' tls entry reachable.
	Policy ListenersBadgePolicy
}

// The badge of an entry another device lists (the file's comment). Pure.
func ListenersBadgeOf(question *ListenersBadgeQuestion) ListenersBadge {
	entry := question.Entry
	kind := entry.GetKind()
	overlayKind := kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET || kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP ||
		kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD || kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SSH
	switch {
	case question.Offline:
		return ListenersBadge{Kind: ListenersBadgeOffline}
	case overlayKind && !question.Address.IsValid():
		return ListenersBadge{Kind: ListenersBadgeNoAddress}
	case overlayKind && !question.Overlay:
		return ListenersBadge{Kind: ListenersBadgeNotFromHere}
	}
	switch kind {
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP,
		protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD:
		return listenersReachBadge(question)
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCK:
		if question.Policy != nil {
			allowed, judged := question.Policy.MayDialSock(question.HostId, entry.GetName(), question.Now)
			switch {
			case judged && allowed:
				return ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsSocketRule}
			case judged:
				return ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixNarrowed}
			}
		}
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS:
		return listenersAudienceBadge(entry.GetAudience(), question.Policy)
	}
	return ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixUnevaluated}
}

// A socket's, map's or forward's badge: the hook's own evaluation (the file's socket and forward rows).
func listenersReachBadge(question *ListenersBadgeQuestion) ListenersBadge {
	unevaluated := ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixUnevaluated}
	entry := question.Entry
	port := entry.GetPort()
	if question.Reach == nil || question.State == nil || port == 0 || 0xffff < port {
		return unevaluated
	}
	listed := question.Listed
	if listed == nil {
		listed = &ListenersListedSet{Entries: []*ListenersListedEntry{}}
	}
	shared := entry.GetShared()
	if shared {
		// no listed set holds a shared port, and the hook admits no listeners flow to one: it is evaluated as though
		// listed, and what the listeners rule alone would admit reads shared port, as device's own evaluation reads a
		// shared mark
		held := ListenersListedPort{Protocol: entry.GetProto(), Port: uint16(port)}
		listed = &ListenersListedSet{Entries: []*ListenersListedEntry{{ListenersListedPort: held}}}
	}
	reach := question.Reach(&ListenersReachQuery{
		State:    question.State,
		Listed:   listed,
		Viewer:   question.Viewer,
		Protocol: entry.GetProto(),
		Port:     uint16(port),
		Now:      question.Now,
	})
	switch reach.Verdict {
	case ListenersReachAllowAll:
		return ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsNoPolicy}
	case ListenersReachListenersRule:
		if shared {
			return ListenersBadge{Kind: ListenersBadgeSharedPort}
		}
		return ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsListenersRule}
	case ListenersReachRule:
		return ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsRule, GrantId: slices.Clone(reach.RuleId)}
	case ListenersReachShared:
		return ListenersBadge{Kind: ListenersBadgeSharedPort}
	}
	blocked := ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixNarrowed}
	if question.Policy == nil {
		blocked.Fix = ListenersFixUnevaluated
		return blocked
	}
	if !question.Policy.HasListenersRule(question.Now) {
		blocked.Fix = ListenersFixNoListenersRule
	}
	blocked.Ask = question.Policy.MayAsk(question.HostId, entry.GetProto(), uint16(port), question.Now)
	if blocked.Fix == ListenersFixNarrowed && question.Policy.WaitsForNetworkAck(question.Now) {
		blocked.Fix = ListenersFixNetworkAck
	}
	return blocked
}

// A tls entry's badge, by its audience (the file's tls row).
func listenersAudienceBadge(audience protocol.AclAudience, policy ListenersBadgePolicy) ListenersBadge {
	reachable := ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsAudience}
	switch audience {
	case protocol.AclAudience_ACL_AUDIENCE_PUBLIC:
		return reachable
	case protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED, protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE:
		// unspecified is members, the default
		if policy == nil {
			break
		}
		if policy.MemberDevice() {
			return reachable
		}
		return ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixNarrowed}
	}
	// a link's audience holds a link this viewer may not, and an audience this build does not know is judged nowhere
	return ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixUnevaluated}
}

// The badge of one of this device's own entries (the file's comment): its own-view kind, or listed or hidden.
func ListenersOwnBadgeOf(entry *protocol.ListenersEntry) ListenersBadge {
	switch entry.GetOwnView() {
	case protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED:
		return ListenersBadge{Kind: ListenersBadgeListed}
	case protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK:
		return ListenersBadge{Kind: ListenersBadgeThisDeviceOnly, MapIt: true}
	case protocol.ListenersOwnView_LISTENERS_OWN_VIEW_ONE_ADDRESS, protocol.ListenersOwnView_LISTENERS_OWN_VIEW_CONTAINER:
		return ListenersBadge{Kind: ListenersBadgeMapIt, MapIt: true}
	case protocol.ListenersOwnView_LISTENERS_OWN_VIEW_IPV6_ONLY, protocol.ListenersOwnView_LISTENERS_OWN_VIEW_DAEMON:
		return ListenersBadge{Kind: ListenersBadgeNotOverTheOverlay}
	case protocol.ListenersOwnView_LISTENERS_OWN_VIEW_HIDDEN:
		return ListenersBadge{Kind: ListenersBadgeHidden}
	}
	return ListenersBadge{Kind: ListenersBadgeThisDeviceOnly}
}

// ListenersBadgePolicy over an AclState: the viewer's own view of the network's policy.
type listenersAclBadgePolicy struct {
	acl    *AclState
	state  *ConfigState
	viewer Id
	// the network's acknowledgment of listeners:publish, as the viewer's compile of each host holds the implicit rule
	// to it (BridgeCompileLocal.ListenersNetworkAck): nil where none stands
	networkAck *BridgeListenersNetworkAck
}

// See ListenersBadgePolicy. Any rule in force allowing dial on a listener: target.
func (self *listenersAclBadgePolicy) HasListenersRule(now time.Time) bool {
	if self.acl == nil || len(self.acl.computeTargets) == 0 {
		return false
	}
	nowMs := now.UnixMilli()
	for i := range self.acl.rules {
		rule := &self.acl.rules[i]
		if !rule.activeAt(nowMs) || !rule.allows(protocol.AclAction_ACL_ACTION_DIAL) {
			continue
		}
		if targets := self.acl.computeTargets[rule.index]; targets != nil && 0 < len(targets.listenerAtoms) {
			return true
		}
	}
	return false
}

// See ListenersBadgePolicy.
func (self *listenersAclBadgePolicy) WaitsForNetworkAck(now time.Time) bool {
	if self.acl == nil || self.acl.HasDocument() || self.state == nil {
		return false
	}
	if row := self.state.SidecarRow(self.viewer); row == nil || len(row.GetTagIds()) == 0 {
		return false
	}
	return self.networkAck == nil || (!self.networkAck.Until.IsZero() && !now.Before(self.networkAck.Until))
}

// See ListenersBadgePolicy: MatchAclRequest over an ask for dial on the host's port.
func (self *listenersAclBadgePolicy) MayAsk(host Id, proto protocol.ListenersProtocol, port uint16, now time.Time) bool {
	if self.acl == nil || port == 0 {
		return false
	}
	ipProtocol := uint32(aclIpProtocolTcp)
	if proto == protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		ipProtocol = aclIpProtocolUdp
	}
	_, err := MatchAclRequest(self.acl, &AclGrantAsk{
		Subject: self.viewer,
		Dst:     []*protocol.AclTarget{{SidecarId: host.Bytes()}},
		Ports:   []*protocol.AclPortRange{{Protocol: ipProtocol, First: uint32(port), Last: uint32(port)}},
		Allow:   []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL},
	}, now)
	return err == nil
}

// See ListenersBadgePolicy. A socket name's token path is the network's socket component's to derive (§9.4), which
// this view does not hold, so nothing is judged here.
func (self *listenersAclBadgePolicy) MayDialSock(host Id, name string, now time.Time) (bool, bool) {
	return false, false
}

// See ListenersBadgePolicy.
func (self *listenersAclBadgePolicy) MemberDevice() bool {
	if self.state == nil {
		return false
	}
	row := self.state.SidecarRow(self.viewer)
	return row != nil && len(row.GetTagIds()) == 0 && 0 < len(row.GetMemberId())
}
