//go:build !ios_extension && !sidecar_http && js

package sidecar

// "map it"'s root session on a page, which runs no SSH client: none, so a map refuses (ErrListenersMapUnavailable).
func newListenersRootSession(core *Sidecar) ListenersRootSession {
	return nil
}
