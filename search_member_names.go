//go:build !ios_extension && !sidecar_http

// The names a member's search holds a hit against once its device has read past the index (search_member_host.go).
package sidecar

// Each file's version at pin, from the complete verified names this device kept when it last listed the ref there; nil
// where it kept none at that very pin. Never a fetch.
func (self *memberSearchSource) pinnedNames(repoId Id, pin *EvsPin) map[string]uint64 {
	state := self.state()
	if state == nil {
		return nil
	}
	cached := self.evs.Repo(repoId).cachedFileNames(pin, state.Pin().GetChain())
	if cached == nil {
		return nil
	}
	names := make(map[string]uint64, len(cached.Files))
	for _, file := range cached.Files {
		names[file.Path] = file.Version
	}
	return names
}
