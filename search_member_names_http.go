//go:build sidecar_http && !ios_extension

package sidecar

// The page's build lists no names, so its search holds a hit against the paths it read alone.
func (self *memberSearchSource) pinnedNames(repoId Id, pin *EvsPin) map[string]uint64 {
	return nil
}
