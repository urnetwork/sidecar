//go:build !ios_extension && !sidecar_http

// Bridge's subnet column (DESIGN-UI BR1 and BR2, AN-21). A host's served rows are compiled before the subjects'
// reach is built. Only those rows describe its subnets. The viewer cannot count an audience from its own subject's
// reach, or tell that a /32 is a shared LAN device. Neither is inferred here.
//
// A List call carries its own receiver through the viewer's single Config call. The reader keeps the usual list
// intact when local detail is missing or changes. No route, address, policy or identity enters a log.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"slices"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only the component's app list asks for this column. Other callers still read the same network.
type listenersAppNetwork struct {
	view     ListenersViewNetwork
	follower func() *SidecarConfigFollower
}

// The view network the component on sidecar lists through: the stock one, and its config follower for the column.
func newListenersAppNetwork(sidecar *Sidecar) *listenersAppNetwork {
	return &listenersAppNetwork{
		view:     &listenersSidecarViewNetwork{sidecar: sidecar},
		follower: sidecar.ConfigFollower,
	}
}

// The context key under which an app list hands the column's receiver to its own Config call.
type listenersAppSubnetsKey struct{}

// Local to one call, used synchronously. Never retain the host's bridge state, identities or share keys.
type listenersAppSubnets struct {
	maxCount int
	viewerId Id
	state    *ConfigState
	byDevice map[string]listenersAppSubnetSource
	current  func() bool
}

// A view's compiled rules remain immutable. Keep a reference only until this app list returns.
type listenersAppSubnetSource struct {
	id     Id
	rules  []byte
	pinned bool
}

// Read the installed detail and its change notification together before the viewer compiles. The original Config
// call reads the head named by the verified base and that same installed detail. Require both to match the state
// that actually supplied the badges, including after the files and disclosure have been read.
func (self *listenersAppNetwork) Config(ctx context.Context, viewerId Id) (*ListenersViewConfig, error) {
	subnets, _ := ctx.Value(listenersAppSubnetsKey{}).(*listenersAppSubnets)
	if subnets == nil || subnets.maxCount <= 0 {
		return self.view.Config(ctx, viewerId)
	}
	follower := self.follower()
	if follower == nil {
		return self.view.Config(ctx, viewerId)
	}
	client, acl := follower.Client(), follower.AclFollower()
	if client == nil || acl == nil {
		return self.view.Config(ctx, viewerId)
	}
	local, changed := acl.Local()
	config, err := self.view.Config(ctx, viewerId)
	if err != nil || config == nil || local == nil {
		return config, err
	}
	policy, _ := config.Policy.(*listenersAclBadgePolicy)
	if policy == nil || policy.viewer != viewerId || policy.state == nil || policy.state.Base() == nil {
		return config, nil
	}
	state := policy.state
	signed, err := state.Acl()
	if err != nil || signed != policy.acl || len(state.Base().GetConfigHeadSha256()) != sha256.Size {
		return config, nil
	}
	compiled, head := acl.localForState(state)
	if compiled != local || head == nil || policy.acl == nil || policy.acl.HasDocument() != local.HasDocument {
		return config, nil
	}
	if _, standing := state.standingSidecar(viewerId, state.TimeMs()); !standing || state.Suspended(viewerId) {
		return config, nil
	}
	current := func() bool {
		if self.follower() != follower || follower.Client() != client || follower.AclFollower() != acl || client.State() != state {
			return false
		}
		if detail, currentHead := acl.localForState(state); detail != local || currentHead != head {
			return false
		}
		select {
		case <-changed:
			return false
		default:
			return true
		}
	}
	if !current() {
		return config, nil
	}
	subnets.current = current
	subnets.viewerId = viewerId
	subnets.state = state
	subnets.byDevice = map[string]listenersAppSubnetSource{}
	pin := state.Pin()
	for _, device := range config.Devices {
		if device.SidecarId == viewerId || device.Suspended || device.State == nil {
			continue
		}
		host := device.State
		subnets.byDevice[device.SidecarId.String()] = listenersAppSubnetSource{
			id:    device.SidecarId,
			rules: host.GetRules(),
			pinned: proto.Equal(host.GetAuth(), pin) && bytes.Equal(host.GetGenesisSha256(), state.genesisChain[:]) &&
				host.GetHasDocument() == local.HasDocument,
		}
	}
	return config, nil
}

// Wait until the final list has resolved file and live visibility. No withheld, waiting or offline peer's rules
// are decoded or charged against another device's answer. Only a complete, still current projection is published.
func (self *listenersAppSubnets) addTo(answer *ListenersAppList, component *ListenersComponent) {
	if self.current == nil || !self.current() {
		return
	}
	now := max(self.state.TimeMs(), component.clock.Now().UnixMilli())
	viewer, standing := self.state.standingSidecar(self.viewerId, now)
	if !standing {
		return
	}
	until := viewer.GetNotAfter()
	remaining := self.maxCount
	projected := map[*ListenersAppDevice][]string{}
	for _, device := range answer.Devices {
		if !device.Online || device.Suspended || device.Withheld != nil || device.Whose == string(ListenersGroupThisDevice) {
			continue
		}
		source, found := self.byDevice[device.Sidecar]
		if !found {
			continue
		}
		peer, standing := self.state.standingSidecar(source.id, now)
		if !standing || self.state.Suspended(source.id) {
			continue
		}
		if !source.pinned {
			return
		}
		values, ok := listenersAppSubnetPrefixes(source.rules, &remaining)
		if !ok {
			return
		}
		if len(values) == 0 && remaining >= 0 {
			continue
		}
		if expiry := peer.GetNotAfter(); expiry != 0 && (until == 0 || expiry < until) {
			until = expiry
		}
		if remaining < 0 {
			break
		}
		projected[device] = values
	}
	viewerId, ok := component.args.SidecarId()
	if !ok || viewerId != self.viewerId || !self.current() {
		return
	}
	if until != 0 && until <= component.clock.Now().UnixMilli() {
		return
	}
	if remaining < 0 {
		answer.SubnetsIncomplete = true
		return
	}
	for device, values := range projected {
		device.Subnets = values
	}
}

// Scan the host's immutable compiler output once. Decode only BridgeRules.served, one record at a time.
// A remap shows only its exposed prefix. A duplicate, exit or draining route costs no output slot. A negative
// remaining count means the next distinct subnet could not fit. A malformed row refuses the projection.
func listenersAppSubnetPrefixes(raw []byte, remaining *int) ([]string, bool) {
	const servedField = 7
	seen := map[bridgePrefix]bool{}
	prefixes := []bridgePrefix{}
	for len(raw) != 0 {
		field, kind, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return nil, false
		}
		raw = raw[n:]
		if field != servedField {
			count := protowire.ConsumeFieldValue(field, kind, raw)
			if count < 0 {
				return nil, false
			}
			raw = raw[count:]
			continue
		}
		if kind != protowire.BytesType {
			return nil, false
		}
		data, count := protowire.ConsumeBytes(raw)
		route := &bridge.BridgeRuleServed{}
		if count < 0 || proto.Unmarshal(data, route) != nil {
			return nil, false
		}
		raw = raw[count:]
		if route.GetKind() != bridge.BridgeRouteKind_BRIDGE_ROUTE_KIND_SUBNET ||
			route.GetDrainingSince() != 0 || route.GetDrainUntil() != 0 {
			continue
		}
		prefix, err := bridgePrefixOf(route.GetPrefix())
		if err != nil || prefix.length == 0 {
			return nil, false
		}
		if exposed := route.GetExposedPrefix(); exposed != nil {
			mapped, err := bridgePrefixOf(exposed)
			if err != nil || mapped.length != prefix.length {
				return nil, false
			}
			prefix = mapped
		}
		if seen[prefix] {
			continue
		}
		*remaining--
		if *remaining < 0 {
			return nil, true
		}
		seen[prefix] = true
		prefixes = append(prefixes, prefix)
	}
	slices.SortFunc(prefixes, func(a bridgePrefix, b bridgePrefix) int {
		return cmp.Or(cmp.Compare(a.address, b.address), cmp.Compare(a.length, b.length))
	})
	var values []string
	for _, prefix := range prefixes {
		values = append(values, prefix.String())
	}
	return values, true
}
