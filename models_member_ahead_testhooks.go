//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import "context"

// Whether this device keeps a copy of its person's settings that a start without a network could use, for a test that ends the app only
// once what it read ahead is there. It asks the network for nothing.
func (self *Sidecar) KeepsSettingsForTest(ctx context.Context) bool {
	store, err := self.MemberHarnessConfig()
	return err == nil && store.holdsCopy(ctx)
}
