//go:build ios_extension

package sidecar

// A mirror host's settings, which the forwarding extension does not run (evs_mirror_host.go on the others).
type EvsMirrorHostSettings struct{}

// Nothing: this leg keeps no mirror.
func DefaultEvsMirrorHostSettings() *EvsMirrorHostSettings {
	return &EvsMirrorHostSettings{}
}
