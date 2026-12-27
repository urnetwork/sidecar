//go:build ios_extension

package sidecar

// The forwarding leg shares nothing: it holds no config to share from (network_shares.go).
type sidecarNetworkShares struct{}

// It took none either.
func (self *Sidecar) runShareRenewals(client *ConfigClient, taken func() <-chan struct{}) {}
