//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !unix

// The Windows pipe implementation cancels pending operations when closed.

package sidecar

import "io"

// Off unix the helper relays its own stdio unchanged, with nothing to release.
func evsGitHelperStdio(stdin io.Reader, stdout io.Writer) (io.Reader, io.Writer, func(), error) {
	return stdin, stdout, func() {}, nil
}
