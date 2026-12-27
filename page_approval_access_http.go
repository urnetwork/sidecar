//go:build !ios_extension && sidecar_http

package sidecar

// This leg follows no directory, so its page decides no request for access.
func newPageAccessHost(running *Sidecar) pageAccessHost {
	return nil
}
