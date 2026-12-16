//go:build !(darwin || linux) && !ios_extension && !sidecar_http

package sidecar

import "os"

// These targets have no supported descriptor-relative no-follow walk. Reject every nonempty path.
const supportSendFilePathMaxByteCount = 0

// Refuses on-disk source opens where no no-follow walk is available.
func openSupportSendFile(*os.Root, string) (*os.File, os.FileInfo) {
	return nil, nil
}
