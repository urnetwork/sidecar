//go:build !ios_extension && !sidecar_http && js

package tuning

// A browser's runs have their folders in memory, which are gone with the page.
func readyFolder(folder string) error {
	return nil
}
