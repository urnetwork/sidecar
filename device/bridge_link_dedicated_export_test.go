package device

// The dedicated link's manager, which a test watches the passes of.
func (self *BridgeDedicatedLink) LinksForTest() *BridgeLinkManager {
	return self.manager
}
