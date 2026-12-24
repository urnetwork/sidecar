//go:build !ios_extension && ((!darwin && !windows) || ios)

package sidecar

// This system keeps no mark on a file that came from outside: nothing is done.
func MarkFileFromInternet(path string) error {
	return nil
}
