//go:build !(darwin || linux) && !ios_extension && !sidecar_http

// The no-follow open of a message's files from storage (support_send_files.go) on the platforms that have no walk for
// it: every place is refused file_refused, so no file is read there by a walk that could follow a link.

package sidecar

import "os"

// Refuses on-disk source opens: these targets have no supported descriptor-relative no-follow walk, so every name is
// refused.
func openSupportSendFile(*os.Root, string) (*os.File, os.FileInfo) {
	return nil, nil
}
