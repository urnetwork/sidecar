//go:build !ios_extension

// The sidecar a person names by its overlay address or its private label, on every host that files bridge changes: the
// daemon's listeners and forwards, and an enclave's exit in the apps (DESIGN-COMPUTE §11.8).

package sidecar

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Resolves an overlay address or a private sidecar label from the verified head and ledger.
func (self *BridgeFiler) ResolvePeer(ctx context.Context, name string) (Id, error) {
	view, err := self.view(ctx)
	if err != nil {
		return Id{}, err
	}
	if addr, err := netip.ParseAddr(name); err == nil && addr.Is4() {
		octets := addr.As4()
		address := binary.BigEndian.Uint32(octets[:])
		for _, row := range view.ledger.Addresses() {
			if block := view.block.GetIpv4Prefix(); block != nil && block.GetAddress()|row.HostBits == address {
				return row.SidecarId, nil
			}
			if block := view.block.GetPreviousPrefix(); block != nil && self.clock.Now().UnixMilli() < view.block.GetDrainUntil() &&
				block.GetAddress()|row.HostBits == address {
				return row.SidecarId, nil
			}
		}
	} else if view.head != nil {
		names, err := view.head.Names()
		if err != nil {
			return Id{}, err
		}
		var rows []*bridge.SidecarRow
		for _, id := range view.state.SidecarIds() {
			rows = append(rows, view.state.SidecarRow(id))
		}
		labels, err := ConfigNames(names, rows, nil)
		if err != nil {
			return Id{}, err
		}
		for id, label := range labels {
			if strings.EqualFold(strings.TrimSuffix(name, "."), label) {
				return id, nil
			}
		}
	}
	return Id{}, fmt.Errorf("%w: no target for %q", ErrBridgeFileRefused, name)
}
