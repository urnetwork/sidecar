//go:build ios_extension || sidecar_http || sidecar_page

package sidecar

// Forwarding and Worker roles open standing designations with installed
// config keys alone. They never ask a store join for another generation.
func (*Sidecar) indexerHeldConfigKey(Id, uint64) *EvsRepoKey {
	return nil
}
