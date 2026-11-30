// What the external tests of the listeners rule reach in this package's own tests: a lone policy's listed set and
// whether a deliverer stands, set as Bridge.SetListedPorts and Bridge.SetDeliverer set them on a bridge's policy.

package device

// Swaps ports in as the policy's listed set under generation, as SetListedPorts does, with no flows to close.
func (self *BridgeEgressPolicy) SetListedForTest(ports []BridgeListedPort, generation uint64) error {
	set, err := newBridgeListedSet(ports, generation)
	if err != nil {
		return err
	}
	self.listed.Store(set)
	return nil
}

// Has the hook answer Deliver for the listeners rule's rule 3 flows, or map them, as a deliverer's coming and going does.
func (self *BridgeEgressPolicy) SetDeliversForTest(delivers bool) {
	self.delivers.Store(delivers)
}
