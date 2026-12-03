//go:build !ios_extension && !sidecar_http

// The enclave's discoverers for the external tests (package sidecar_test), over a namespace opener a test sets in place
// of Linux's.

package sidecar

// The container's discoverer over open, a test's namespace opener.
func NewListenersContainerDiscovererForTest(container ListenersContainer, open func(pid int) (ListenersDiscoverer, error)) ListenersDiscoverer {
	return newListenersContainerDiscoverer(container, open)
}

// The enclave daemon's discoverer over own and a container's discoverer, logging to log.
func NewListenersEnclaveDiscovererForTest(own ListenersDiscoverer, container ListenersDiscoverer, log Logger) ListenersDiscoverer {
	return newListenersEnclaveDiscoverer(own, container, log)
}
