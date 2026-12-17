//go:build !ios_extension && !sidecar_http

package sidecar

// Reads the owning Sidecar's verified compute block at each use, with §16.5's defaults for omitted settings.
type computeNetworkSupportSource struct {
	sidecar *Sidecar
}

// See SupportNetworkSource. Returns ErrComputePolicyUnread while the device has no verified, compiled head.
func (self *computeNetworkSupportSource) SupportNetwork() (*SupportNetworkSettings, error) {
	policy, err := self.sidecar.ComputePolicy()
	if err != nil {
		return nil, err
	}
	support := policy.Support()
	return &SupportNetworkSettings{Egress: support.Egress, Agents: support.Agents, Logs: support.Logs}, nil
}
