// The shares of other networks as an app's own VPN component links to them (BRIDGE-M6-04; §17.9's share signers): the
// Forwarder reads each share's signer from the head it compiles, as the sidecar role's component does, and its
// ForwardingSigner signs the share's links with it (bridge_forward_sign.go), so a device whose app runs no sidecar role
// uses a share as any other does.
//
//	read     at each compile the sink took, before its record shows it in force
//	restart  no record holds a signer, so a state in force that links over a share is compiled again at the start; its
//	         links sign nothing until then, and until the share's host's binding was fetched again
//	floor    the newest generation signed with, a share, sealed in the Forwarder's store before the first signature of
//	         it, so a restart signs with none below it
//	resign   a new signer has the device role sign the share's live window clients again (BridgeShareResigner)

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
)

// The floors record's format: a reader refuses another rather than misread it.
const forwarderShareFloorsFormat = 1

// The oldest generation of each share that this device still takes, as it is saved so that a restart can't go back.
type forwarderShareFloors struct {
	Format int                   `json:"format"`
	Floors []forwarderShareFloor `json:"floors"`
}

// One share's lowest acceptable generation.
type forwarderShareFloor struct {
	ShareId    Id     `json:"share_id"`
	Generation uint64 `json:"generation"`
}

// The stored floors, nil for none.
func (self *forwarderRecords) shareFloors() (map[Id]uint64, error) {
	data, err := self.read(forwarderShareFloorsName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	record := &forwarderShareFloors{}
	if err := json.Unmarshal(data, record); err != nil {
		return nil, err
	}
	if record.Format != forwarderShareFloorsFormat {
		return nil, fmt.Errorf("a share floors record of format %d", record.Format)
	}
	floors := map[Id]uint64{}
	for _, floor := range record.Floors {
		floors[floor.ShareId] = floor.Generation
	}
	return floors, nil
}

// Has the shares' signers held to the floors the store keeps, before anything signs.
func (self *Forwarder) openShares() {
	floors, err := self.records.shareFloors()
	if err != nil {
		// the log's pin holds the head they are read from, so what is lost is the second fence alone
		self.log.Warningf("[forward]%s the share signers' floors did not read: %v", self.args.NetworkId, err)
	}
	self.shares.setFloors(NewBridgeShareSignerFloors(floors, func(floors map[Id]uint64) error {
		record := &forwarderShareFloors{Format: forwarderShareFloorsFormat}
		for shareId, generation := range floors {
			record.Floors = append(record.Floors, forwarderShareFloor{ShareId: shareId, Generation: generation})
		}
		data, err := json.Marshal(record)
		if err != nil {
			return err
		}
		return self.records.write(forwarderShareFloorsName, data)
	}))
}

// Whether the state in force links over a share, of which a process that just started holds no signer.
func (self *Forwarder) shareSignersUnread() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.compiled != nil && 0 < len(self.compiled.ShareLinks)
}

// Has the device role sign the shares' links again, where the sink does that.
func (self *Forwarder) resignShares(shareIds []Id) {
	resigner, ok := self.args.Sink.(BridgeShareResigner)
	if !ok || len(shareIds) == 0 {
		return
	}
	if err := resigner.ResignShares(shareIds); err != nil {
		self.log.Warningf("[forward]%s the device role did not re-sign %d shares: %v", self.args.NetworkId, len(shareIds), err)
	}
}
