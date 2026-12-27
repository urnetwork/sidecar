//go:build !windows && (!darwin || ios) && !sidecar_http && !ios_extension

package sidecar

// Marks nothing: these systems keep no such mark, a phone's app opens a file in the program its person picks, and a saved
// file is never executable.
func markMailAttachment(path string) error {
	return nil
}
