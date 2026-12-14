//go:build !ios_extension && !sidecar_http && !(linux && !android)

// No container's namespace to dump on this leg (DESIGN-COMPUTE §26.4's Enclaves; LSTN-M14-01): an enclave's daemon runs
// on Linux alone (§11.10), whose opener is listeners_discover_netns_linux.go's.

package sidecar

// None on this leg: ErrListenersNoDiscovery, so an enclave discoverer here lists no container socket.
func listenersOpenInNamespace(settings *ListenersSettings) listenersNamespaceOpen {
	return func(pid int) (ListenersDiscoverer, error) {
		return nil, ErrListenersNoDiscovery
	}
}
