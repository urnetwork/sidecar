//go:build !sidecar_http && !ios_extension

// Public names on a person's cloud computer (DESIGN.md, 13.10; DESIGN-COMPUTE.md §57.9; owner decision 1593): the
// daemon of an agents' enclave gives a port of its agents' container a name, by the approval, the rules and the ends that
// hold on every computer of the person's.
//
//	target    the container's own address, and nothing else that the daemon could dial: what the daemon serves outside
//	          the container never gets a name. In there 127.0.0.1 is the container, so a target of it means its address,
//	          and a program that listens on 127.0.0.1 alone isn't reached
//	internet  a name lets strangers in, and every answer to them is a way out. So an enclave without internet access
//	          gives none, and its names end as its access is turned off (tls_names_container.go)

package sidecar

import (
	"errors"
	"fmt"
	"net/netip"
)

// This cloud computer has no internet access, so nobody outside the network may reach it either.
var ErrTlsPublishNoInternet = errors.New("tls publish: this cloud computer has no internet access; a public name needs it")

// The agents' container whose ports alone get a name.
type TlsPublishContainer struct {
	// Its address, as the daemon dials it.
	Address netip.Addr
	// Whether the enclave has internet access now; an error while that isn't known.
	Internet func() (bool, error)
}

// Holds a plan to the container, and to the enclave's internet access. Nothing to hold on any other computer, nil's.
func (self *TlsPublishContainer) hold(plan *tlsPublishPlan) error {
	if self == nil {
		return nil
	}
	address := plan.localAddress.Addr().Unmap()
	if !self.Address.IsValid() || !address.IsLoopback() && address != self.Address.Unmap() {
		return fmt.Errorf("%w: a cloud computer gives a public name to a port of its agents' alone", ErrTlsPublishInvalid)
	}
	plan.localAddress = netip.AddrPortFrom(self.Address.Unmap(), plan.localAddress.Port())
	return self.allowed()
}

// Whether a name may open now, as its error. ErrTlsPublishNoInternet where the enclave has no internet access.
func (self *TlsPublishContainer) allowed() error {
	if self == nil {
		return nil
	}
	internet, err := self.Internet()
	if err != nil {
		return fmt.Errorf("%w: the cloud computer's internet access is not known", ErrTlsPublishUnavailable)
	}
	if !internet {
		return ErrTlsPublishNoInternet
	}
	return nil
}

// The internet access of the enclave that this Sidecar's daemon runs, as TlsPublishContainer.Internet.
func (self *Sidecar) EnclaveInternet() (bool, error) {
	component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
	if err != nil {
		return false, err
	}
	egress := component.installedEgress()
	if egress == nil {
		return false, ErrEnclaveDaemonUnavailable
	}
	route, err := egress.EnclaveEgressRoute()
	if err != nil {
		return false, err
	}
	return route.Mode != WebFetchEnclaveModeNone, nil
}

// Of what the enclave's listeners read, the sockets of the container that a connection from outside it reaches, each as
// bound to the container's address; on any other computer, nil's, all of them.
func (self *TlsPublishContainer) sockets(read []*ListenersSocket) []*ListenersSocket {
	if self == nil {
		return read
	}
	address := self.Address.Unmap()
	reached := []*ListenersSocket{}
	for _, socket := range read {
		bind := socket.Bind.Unmap()
		if socket.ContainerAddress.Unmap() != address || !address.IsValid() || bind != address && (!bind.IsUnspecified() || bind.Is6() && socket.V6Only) {
			continue
		}
		inside := *socket
		// its pid is the container's, never this process's
		inside.ContainerAddress, inside.Bind, inside.Pid = netip.Addr{}, address, 0
		reached = append(reached, &inside)
	}
	return reached
}
