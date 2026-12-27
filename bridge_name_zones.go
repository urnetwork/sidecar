//go:build !sidecar_http && !ios_extension

// Where a running member's bridge takes its private names' zones from (§12.9; owner decision 85): <net>.<root> and the
// alias zone where one is chosen, by the network's row in the label table, which api's label answer and every zone
// fetched write (dns_label_refresh.go, dns_component.go) and which outlives a restart, so the names answer while api is
// unreachable; and the owners the network's zone publishes, as GET /dns/zone last answered this sidecar, which no
// client name may shadow. Until a label is known no name answers, as while labels are not served.
//
// FollowBridgeNameZones hands them on each change of the table's row and of the zone's version.

package sidecar

import (
	"context"
	"slices"
	"strings"
	"time"
)

// How often FollowBridgeNameZones reads again with no change told.
type BridgeNameZonesSettings struct {
	// The wait after a read that found no label or no zone, doubling to ResyncInterval: 1 min, the label refresh's own
	// first wait (NetworkLabelRefreshSettings.RetryInterval).
	RetryInterval time.Duration
	// The wait after a read that found both: §6.8's hourly resync, as DnsClient holds its zone.
	ResyncInterval time.Duration
}

// A fresh value each call.
func DefaultBridgeNameZonesSettings() *BridgeNameZonesSettings {
	return &BridgeNameZonesSettings{RetryInterval: time.Minute, ResyncInterval: time.Hour}
}

// Calls set with the network's zones and published names, first as the label table holds them, with nil published names,
// then as the zone's first read has them, changed or not, and then on each change, until ctx ends or the answer is
// called, which waits for a call in flight. Nil settings are the defaults. Returns at once: set is called on one
// goroutine of its own, in order.
func (self *Sidecar) FollowBridgeNameZones(ctx context.Context, settings *BridgeNameZonesSettings, set func(names *BridgeNameZones)) func() {
	if settings == nil {
		settings = DefaultBridgeNameZonesSettings()
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		clock := clockOrReal(self.clock)
		var held *BridgeNameZones
		take := func(names *BridgeNameZones) {
			if ctx.Err() == nil && names != nil && (!names.equal(held) || held.PublishedNames == nil && names.PublishedNames != nil) {
				held = names
				set(names)
			}
		}
		wait := settings.RetryInterval
		for ctx.Err() == nil {
			var labelsChanged <-chan struct{}
			if labels, err := self.NetworkLabels(); err == nil {
				labelsChanged = labels.Changed()
			}
			// the row first, which a restart kept and which no fetch below delays
			names := self.bridgeNameZones(nil)
			if names != nil && held != nil {
				names.PublishedNames = held.PublishedNames
			}
			take(names)
			var zoneChanged <-chan struct{}
			var zone *DnsZone
			if client, err := self.Dns(); err == nil {
				_, zoneChanged = client.WatchVersion()
				zone, _ = client.Zone(ctx)
			}
			next := settings.ResyncInterval
			if zone != nil {
				take(self.bridgeNameZones(zone))
				wait = settings.RetryInterval
			} else {
				next = min(wait, settings.ResyncInterval)
				wait = min(2*wait, settings.ResyncInterval)
			}
			select {
			case <-ctx.Done():
			case <-labelsChanged:
			case <-zoneChanged:
			case <-clock.After(next):
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// The network's zones by its label row under the user root, and the owners zone publishes, nil zone for none known. Nil
// while no label is known.
func (self *Sidecar) bridgeNameZones(zone *DnsZone) *BridgeNameZones {
	networkId := self.knownNetworkId()
	if networkId == nil {
		return nil
	}
	label, alias, root := "", "", self.userRoot()
	if zone != nil {
		label, alias, root = zone.Label, zone.Alias, zone.Root
	} else if labels, err := self.NetworkLabels(); err == nil {
		for _, row := range labels.Networks() {
			if row.NetworkId == *networkId && row.Root == canonicalNetworkLabelRoot(root) {
				label, alias = row.Label, row.Alias
			}
		}
	}
	if label == "" || root == "" {
		return nil
	}
	names := &BridgeNameZones{Zones: []string{label + "." + root}}
	if alias != "" {
		names.Zones = append(names.Zones, alias+"."+root)
	}
	if zone != nil {
		names.PublishedNames = bridgePublishedNames(zone, names.Zones)
	}
	return names
}

// Whether host, in lowercase, lies under one of the zones and under no label that they publish, so only the overlay
// answers it. Nil holds no zone.
func (self *BridgeNameZones) private(host string) bool {
	if self == nil {
		return false
	}
	for _, zone := range self.Zones {
		if under, ok := strings.CutSuffix(host, "."+zone); ok {
			return !slices.Contains(self.PublishedNames, under[strings.LastIndexByte(under, '.')+1:])
		}
	}
	return false
}

// The labels right under a zone that an owner of zone's records takes, each once in byte order. An underscore owner and
// a wildcard are no client's name.
func bridgePublishedNames(zone *DnsZone, zones []string) []string {
	published := []string{}
	for _, recordSet := range zone.RecordSets {
		owner := strings.ToLower(strings.TrimSuffix(recordSet.Name, "."))
		for _, apex := range zones {
			label, under := strings.CutSuffix(owner, "."+apex)
			if under && !strings.ContainsAny(label, ".*_") {
				published = append(published, label)
			}
		}
	}
	slices.Sort(published)
	return slices.Compact(published)
}
