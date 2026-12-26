//go:build js || android

package evsservice

// EvacuatorSettings.SpoolByteCount's default: what a run may hold of one repo anyway while it builds its container
// (EvacuatorSettings.RepoMoveByteCount). The last minute taken may pass either, since a minute is taken whole.
const evacuateSpoolByteCount = 64 * 1024 * 1024

// A new spool in memory. directory names none here.
func openSpoolFile(directory string) (spoolFile, error) {
	return &spoolMemoryFile{}, nil
}
